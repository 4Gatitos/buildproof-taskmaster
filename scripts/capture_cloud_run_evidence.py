"""Capture fail-closed, hash-bound Cloud Run evidence using two read-only queries.

The default mode is a pure preflight: it does not invoke Git, ``gcloud``, or a
network client.  Live mode is deliberately awkward and requires an immutable
commit, immutable image digest, exact deployment identifiers, and an exact
operator approval sentence.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlparse

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json


REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_TYPE = "BUILDPROOF_CLOUD_RUN_CAPTURE"
EXACT_LIVE_APPROVAL = (
    "I AUTHORIZE EXACTLY TWO READ-ONLY GCLOUD QUERIES FOR BUILDPROOF CLOUD RUN EVIDENCE"
)
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
REGION_RE = re.compile(r"^[a-z]+(?:-[a-z0-9]+)+[0-9]$")
LOCATION_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
LABEL_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
REVISION_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
OUTPUT_RE = re.compile(r"^cloud_run[A-Za-z0-9._-]{0,116}\.json$")
IMAGE_RE = re.compile(r"^(?P<name>[^@\s]+)@sha256:(?P<digest>[0-9a-f]{64})$")
PLACEHOLDER_RE = re.compile(
    r"(?i)(?:placeholder|pending|unset|change[-_ ]?me|your[-_ ]|<[^>]+>|\[[^]]+])"
)
TIMESTAMP_FIELDS = ("timestamp", "receiveTimestamp")
F04_ID = "F04_stale_readme_command"
F06_ID = "F06_held_out_planner_ablation"
MODEL_RE = re.compile(r"^gemini-(\d+)\.(\d+)(?:[-.][A-Za-z0-9]+)*$")
STRUCTURED_RUN_EVENT = "BUILDPROOF_RUN_OBSERVATION_V1"
START_ACTION = "START_RUN_RETURNED"
RESUME_ACTION = "RESUME_RUN_RETURNED"
EXPECTED_F04_DECISIONS = [
    {
        "requirement_id": "REQ_INVENTORY",
        "decision": "PASS",
        "reason_code": "ALL_REQUIRED_EVIDENCE_BOUND",
    },
    {
        "requirement_id": "REQ_DOCUMENTED_COMMAND",
        "decision": "HOLD",
        "reason_code": "UNEXPECTED_EXIT_CODE",
    },
    {
        "requirement_id": "REQ_RELEASE_SUMMARY",
        "decision": "PASS",
        "reason_code": "ALL_REQUIRED_EVIDENCE_BOUND",
    },
]
STRUCTURED_LOG_KEYS = {
    "buildproof_event",
    "action",
    "fixture_id",
    "run_id",
    "status",
    "planner_mode",
    "model",
    "framework",
    "backend",
    "sdk",
    "eligible_stack_evidence",
    "response_sha256",
    "response_id_sha256",
    "plan_sha256",
    "receipt_count",
    "receipt_set_sha256",
    "final_ledger_head_sha256",
    "result_sha256",
    "verdict",
    "requirement_decisions",
    "requirement_decisions_sha256",
    "observation_sha256",
}


class CloudEvidenceGateError(ValueError):
    """The live evidence gate failed before an eligible capture could exist."""


Runner = Callable[..., subprocess.CompletedProcess[str]]
ProvenanceProbe = Callable[[Path, str], Mapping[str, Any]]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _require(value: str | None, pattern: re.Pattern[str], name: str) -> str:
    normalized = (value or "").strip().lower()
    if not normalized or PLACEHOLDER_RE.search(normalized) or not pattern.fullmatch(normalized):
        raise CloudEvidenceGateError(f"{name} is unresolved or invalid")
    return normalized


def _validate_url(value: str | None) -> str:
    candidate = (value or "").strip()
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if (
        PLACEHOLDER_RE.search(candidate)
        or parsed.scheme != "https"
        or not host.endswith(".run.app")
        or parsed.username
        or parsed.password
        or parsed.port is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise CloudEvidenceGateError("expected URL must be an exact HTTPS run.app origin")
    return f"https://{host}"


def _validate_image(value: str | None) -> tuple[str, str]:
    candidate = (value or "").strip()
    match = IMAGE_RE.fullmatch(candidate)
    if not match or PLACEHOLDER_RE.search(candidate):
        raise CloudEvidenceGateError("image URI must be immutable and end in @sha256:<64hex>")
    return candidate, match.group("digest")


def _eligible_model(value: Any) -> bool:
    match = MODEL_RE.fullmatch(value) if isinstance(value, str) else None
    return bool(match and (int(match.group(1)), int(match.group(2))) >= (3, 5))


def _run_process(argv: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(argv), capture_output=True, text=True, check=False, shell=False
    )


def _git_snapshot(repo_root: Path, expected_commit: str) -> dict[str, Any]:
    root = repo_root.resolve()

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            check=False,
            shell=False,
        )

    root_result = git("rev-parse", "--show-toplevel")
    head_result = git("rev-parse", "--verify", "HEAD")
    status_result = git("status", "--porcelain=v1", "--untracked-files=all")
    try:
        root_matches = (
            root_result.returncode == 0
            and Path(root_result.stdout.strip()).resolve() == root
        )
    except OSError:
        root_matches = False
    head = head_result.stdout.strip().lower() if head_result.returncode == 0 else ""
    dirty = [line for line in status_result.stdout.splitlines() if line.strip()]
    clean = status_result.returncode == 0 and not dirty
    eligible = bool(
        root_matches
        and COMMIT_RE.fullmatch(head)
        and head == expected_commit
        and clean
    )
    return {
        "repository_detected": root_result.returncode == 0,
        "repository_root_matches": root_matches,
        "head_commit": head if COMMIT_RE.fullmatch(head) else None,
        "expected_commit": expected_commit,
        "head_matches_expected_commit": head == expected_commit,
        "clean": clean,
        "dirty_entry_count": len(dirty) if status_result.returncode == 0 else None,
        "eligible": eligible,
    }


def _require_provenance(value: Mapping[str, Any]) -> None:
    if not value.get("eligible"):
        raise CloudEvidenceGateError(
            "live capture requires the exact expected commit in a clean repository"
        )


def _parse_json(result: subprocess.CompletedProcess[str], label: str) -> Any:
    if result.returncode != 0:
        raise CloudEvidenceGateError(f"{label} read-only query failed")
    try:
        return json.loads(result.stdout)
    except (json.JSONDecodeError, TypeError) as exc:
        raise CloudEvidenceGateError(f"{label} returned invalid JSON") from exc


def _f06_binding(
    repo_root: Path,
    raw_path: str | Path | None,
    *,
    commit: str,
    project_id_sha256: str,
    project_alias: str,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    relative = Path(raw_path or "")
    if (
        relative.is_absolute()
        or ".." in relative.parts
        or len(relative.parts) != 3
        or relative.parts[:2] != ("evidence", "live")
        or F06_ID not in relative.name
        or relative.suffix != ".json"
    ):
        raise CloudEvidenceGateError("F06 evidence must be a confined evidence/live JSON")
    path = (repo_root.resolve() / relative).resolve(strict=False)
    live_root = (repo_root.resolve() / "evidence" / "live").resolve(strict=True)
    if path.parent != live_root or not path.is_file() or _is_link_or_junction(path):
        raise CloudEvidenceGateError("F06 evidence is missing or not a safe regular file")
    try:
        raw = path.read_bytes()
        value = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CloudEvidenceGateError("F06 evidence is unreadable") from exc
    provenance = value.get("git_provenance") if isinstance(value, dict) else None
    if not (
        isinstance(value, dict)
        and raw == canonical_bytes(value) + b"\n"
        and value.get("schema_version") == 1
        and value.get("evidence_type") == "BUILDPROOF_GEMINI_PLANNER_CAPTURE"
        and value.get("fixture_id") == F06_ID
        and value.get("mode") == "LIVE_GEMINI"
        and value.get("status") == "LIVE_PLAN_EXECUTED"
        and value.get("real_call_made") is True
        and value.get("eligible_stack_evidence") is True
        and value.get("eligible_f06_materiality") is True
        and value.get("sdk_call_count") == 1
        and value.get("backend") in {"gemini_api", "vertex"}
        and _eligible_model(value.get("model"))
        and SHA_RE.fullmatch(str(value.get("response_sha256", "")))
        and _timestamp(value.get("call_started_at_utc")) is not None
        and isinstance(provenance, dict)
        and provenance.get("head_commit") == commit
        and provenance.get("expected_commit") == commit
        and provenance.get("clean") is True
        and provenance.get("stable_during_capture") is True
        and provenance.get("eligible_live_provenance") is True
    ):
        raise CloudEvidenceGateError("F06 evidence is not an eligible same-commit live record")
    file_sha = sha256_bytes(raw)
    call = {
        "backend": value["backend"],
        "model": value["model"],
        "response_sha256": value["response_sha256"],
        "call_started_at_utc": _timestamp(value["call_started_at_utc"]),
        "f06_evidence_sha256": file_sha,
    }
    vertex: dict[str, Any] | None = None
    if value["backend"] == "vertex":
        backend_binding = value.get("backend_binding")
        if not (
            isinstance(backend_binding, dict)
            and backend_binding.get("project_id_sha256") == project_id_sha256
            and backend_binding.get("project_alias") == project_alias
            and isinstance(backend_binding.get("location"), str)
            and LOCATION_RE.fullmatch(backend_binding["location"])
        ):
            raise CloudEvidenceGateError(
                "F06 Vertex project/location does not match the Cloud Run capture"
            )
        vertex = {
            **call,
            "project_alias": project_alias,
            "location": backend_binding["location"],
        }
    elif value.get("backend_binding") is not None:
        raise CloudEvidenceGateError("Gemini API F06 evidence has an unexpected cloud binding")
    return call, vertex


def _service_record(
    raw: Any,
    *,
    service: str,
    region: str,
    revision: str,
    image_uri: str,
    image_digest: str,
    expected_url: str,
) -> tuple[dict[str, Any], str]:
    if not isinstance(raw, dict):
        raise CloudEvidenceGateError("service description is not an object")
    metadata = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    status = raw.get("status") if isinstance(raw.get("status"), dict) else {}
    spec = raw.get("spec") if isinstance(raw.get("spec"), dict) else {}
    template = spec.get("template") if isinstance(spec.get("template"), dict) else {}
    template_spec = template.get("spec") if isinstance(template.get("spec"), dict) else {}
    containers = template_spec.get("containers")
    observed_image = (
        containers[0].get("image")
        if isinstance(containers, list)
        and len(containers) == 1
        and isinstance(containers[0], dict)
        else None
    )
    observed_revision = status.get("latestReadyRevisionName")
    observed_url = status.get("url")
    conditions = status.get("conditions") if isinstance(status.get("conditions"), list) else []
    ready_times = [
        _timestamp(condition.get("lastTransitionTime"))
        for condition in conditions
        if isinstance(condition, dict)
        and condition.get("type") == "Ready"
        and condition.get("status") in {True, "True"}
    ]
    ready_at = next((value for value in ready_times if value is not None), None)
    if metadata.get("name") != service:
        raise CloudEvidenceGateError("service name mismatch")
    if observed_revision != revision:
        raise CloudEvidenceGateError("service revision mismatch")
    if observed_image != image_uri:
        raise CloudEvidenceGateError("service image digest URI mismatch")
    if observed_url != expected_url:
        raise CloudEvidenceGateError("service URL mismatch")
    if ready_at is None:
        raise CloudEvidenceGateError("service Ready transition timestamp is missing or invalid")
    image_uri_sha256 = sha256_bytes(image_uri.encode("utf-8"))
    digest_label = f"sha256:{image_digest}"
    return (
        {
            "service_name": service,
            "region": region,
            "revision": revision,
            "image_uri_sha256": image_uri_sha256,
            "image_digest": digest_label,
            "service_url": expected_url,
            "ready_transition_at_utc": ready_at,
        },
        ready_at,
    )


def _log_records(
    raw: Any, *, service: str, revision: str, run_id: str, expected_backend: str
) -> list[dict[str, Any]]:
    if not isinstance(raw, list) or not raw:
        raise CloudEvidenceGateError("logging query returned no entries")
    safe: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise CloudEvidenceGateError("logging query returned a malformed entry")
        resource = entry.get("resource") if isinstance(entry.get("resource"), dict) else {}
        labels = resource.get("labels") if isinstance(resource.get("labels"), dict) else {}
        timestamp = next(
            (_timestamp(entry.get(name)) for name in TIMESTAMP_FIELDS if _timestamp(entry.get(name))),
            None,
        )
        json_payload = (
            entry.get("jsonPayload") if isinstance(entry.get("jsonPayload"), dict) else {}
        )
        payload_content = {
            key: child
            for key, child in json_payload.items()
            if key != "observation_sha256"
        }
        decisions = json_payload.get("requirement_decisions")
        response_id = json_payload.get("response_id_sha256")
        if (
            resource.get("type") != "cloud_run_revision"
            or labels.get("service_name") != service
            or labels.get("revision_name") != revision
            or set(json_payload) != STRUCTURED_LOG_KEYS
            or json_payload.get("buildproof_event") != STRUCTURED_RUN_EVENT
            or json_payload.get("action") not in {START_ACTION, RESUME_ACTION}
            or json_payload.get("fixture_id") != F04_ID
            or json_payload.get("run_id") != run_id
            or timestamp is None
            or json_payload.get("planner_mode") != "LIVE_GEMINI"
            or not _eligible_model(json_payload.get("model"))
            or json_payload.get("framework") != "Google GenAI SDK"
            or json_payload.get("backend") != expected_backend
            or json_payload.get("sdk") != "google-genai"
            or json_payload.get("eligible_stack_evidence") is not True
            or not SHA_RE.fullmatch(str(json_payload.get("response_sha256", "")))
            or not (
                response_id is None
                or (isinstance(response_id, str) and SHA_RE.fullmatch(response_id))
            )
            or not SHA_RE.fullmatch(str(json_payload.get("plan_sha256", "")))
            or not SHA_RE.fullmatch(str(json_payload.get("receipt_set_sha256", "")))
            or not SHA_RE.fullmatch(
                str(json_payload.get("final_ledger_head_sha256", ""))
            )
            or not isinstance(decisions, list)
            or json_payload.get("requirement_decisions_sha256") != sha256_json(decisions)
            or json_payload.get("observation_sha256") != sha256_json(payload_content)
        ):
            raise CloudEvidenceGateError(
                "logging entry is not one exact structured F04 run observation"
            )
        content = {
            **payload_content,
            "observation_sha256": json_payload["observation_sha256"],
            "revision": revision,
            "timestamp_utc": timestamp,
        }
        safe.append({**content, "entry_sha256": sha256_json(content)})
    starts = [item for item in safe if item["action"] == START_ACTION]
    resumes = [item for item in safe if item["action"] == RESUME_ACTION]
    if len(starts) != 1 or len(resumes) != 1:
        raise CloudEvidenceGateError(
            "logging evidence requires exactly one structured start and one structured resume"
        )
    started, resumed = starts[0], resumes[0]
    shared_fields = (
        "fixture_id",
        "run_id",
        "planner_mode",
        "model",
        "framework",
        "backend",
        "sdk",
        "response_sha256",
        "response_id_sha256",
        "plan_sha256",
    )
    if any(started.get(key) != resumed.get(key) for key in shared_fields):
        raise CloudEvidenceGateError("start and resume observations do not share one accepted plan")
    if not (
        started.get("status") == "INTERRUPTED_AFTER_DURABLE_CHECKPOINT"
        and started.get("receipt_count") == 1
        and not isinstance(started.get("receipt_count"), bool)
        and started.get("result_sha256") is None
        and started.get("verdict") is None
        and started.get("requirement_decisions") == []
        and resumed.get("status") == "COMPLETE"
        and resumed.get("receipt_count") == 3
        and not isinstance(resumed.get("receipt_count"), bool)
        and SHA_RE.fullmatch(str(resumed.get("result_sha256", "")))
        and resumed.get("verdict") == "HOLD"
        and resumed.get("requirement_decisions") == EXPECTED_F04_DECISIONS
        and started["timestamp_utc"] <= resumed["timestamp_utc"]
    ):
        raise CloudEvidenceGateError(
            "structured F04 observations do not prove interrupt, resume, receipts, and HOLD"
        )
    return safe


def _is_link_or_junction(path: Path) -> bool:
    is_junction = getattr(os.path, "isjunction", lambda _path: False)
    return path.is_symlink() or bool(is_junction(path))


def _resolve_output(repo_root: Path, output: str | Path) -> Path:
    relative = Path(output)
    if (
        relative.is_absolute()
        or ".." in relative.parts
        or len(relative.parts) != 3
        or relative.parts[:2] != ("evidence", "live")
        or not OUTPUT_RE.fullmatch(relative.name)
    ):
        raise CloudEvidenceGateError(
            "output must match evidence/live/cloud_run*.json"
        )
    root = repo_root.resolve()
    evidence = root / "evidence"
    live = evidence / "live"
    for directory in (evidence, live):
        if directory.exists() and (_is_link_or_junction(directory) or not directory.is_dir()):
            raise CloudEvidenceGateError("evidence output directory is not a safe directory")
        directory.mkdir(exist_ok=True)
    resolved_live = live.resolve(strict=True)
    if root != resolved_live and root not in resolved_live.parents:
        raise CloudEvidenceGateError("evidence/live escapes the repository")
    resolved = (live / relative.name).resolve(strict=False)
    if resolved.parent != resolved_live or resolved.exists() or _is_link_or_junction(resolved):
        raise CloudEvidenceGateError("output already exists or is not a safe evidence file")
    return resolved


def _write(path: Path, value: Mapping[str, Any]) -> None:
    try:
        with path.open("xb") as handle:
            handle.write(canonical_bytes(value) + b"\n")
    except FileExistsError as exc:
        raise CloudEvidenceGateError("output already exists") from exc


def capture_cloud_run_evidence(
    *,
    repo_root: Path = REPO_ROOT,
    output: str | Path = "evidence/live/cloud_run-preflight.json",
    execute_live_query: bool = False,
    expected_commit: str | None = None,
    project: str | None = None,
    region: str | None = None,
    service: str | None = None,
    revision: str | None = None,
    run_id: str | None = None,
    image_uri: str | None = None,
    expected_url: str | None = None,
    f06_evidence: str | Path | None = None,
    approval: str | None = None,
    runner: Runner | None = None,
    runner_is_test_double: bool = False,
    provenance_probe: ProvenanceProbe | None = None,
) -> dict[str, Any]:
    """Capture preflight or exactly two live read-only observations."""

    root = repo_root.resolve()
    resolved = _resolve_output(root, output)

    if not execute_live_query:
        if runner is not None or provenance_probe is not None:
            raise CloudEvidenceGateError("preflight cannot accept process or provenance injectors")
        report = {
            "schema_version": 1,
            "evidence_type": EVIDENCE_TYPE,
            "status": "PREFLIGHT_NO_GCLOUD_CALL",
            "explicit_live_flag": False,
            "gcp_evidence_verified": False,
            "eligible_cloud_run_evidence": False,
            "external_actions": {"read_only_queries": 0, "writes": 0},
            "gcloud_commands_executed": 0,
            "network_request_count": None,
            "network_request_count_instrumented": False,
            "record": None,
            "record_sha256": None,
        }
        _write(resolved, report)
        return report

    commit = _require(expected_commit, COMMIT_RE, "expected commit")
    project_id = _require(project, PROJECT_RE, "project")
    safe_region = _require(region, REGION_RE, "region")
    safe_service = _require(service, LABEL_RE, "service")
    safe_revision = _require(revision, REVISION_RE, "revision")
    safe_run_id = _require(run_id, RUN_ID_RE, "run_id")
    exact_image, digest = _validate_image(image_uri)
    safe_url = _validate_url(expected_url)
    if approval != EXACT_LIVE_APPROVAL:
        raise CloudEvidenceGateError("exact read-only query approval text is required")
    if runner is not None and not runner_is_test_double:
        raise CloudEvidenceGateError("injected runners must be declared test doubles")
    if provenance_probe is not None and not runner_is_test_double:
        raise CloudEvidenceGateError(
            "injected provenance probes must be declared test doubles"
        )
    if runner_is_test_double and runner is None:
        raise CloudEvidenceGateError("test-double mode requires an injected runner")

    project_hash = sha256_bytes(project_id.encode("utf-8"))
    project_alias = f"project-sha256-{project_hash[:16]}"
    planner_call, vertex_call = _f06_binding(
        root,
        f06_evidence,
        commit=commit,
        project_id_sha256=project_hash,
        project_alias=project_alias,
    )
    probe = provenance_probe or _git_snapshot
    started = dict(probe(root, commit))
    _require_provenance(started)
    execute = runner or _run_process
    describe_argv = [
        "gcloud", "run", "services", "describe", safe_service,
        "--project", project_id, "--region", safe_region, "--format=json",
    ]
    log_filter = (
        f'resource.type="cloud_run_revision" AND '
        f'resource.labels.service_name="{safe_service}" AND '
        f'resource.labels.revision_name="{safe_revision}" AND '
        f'jsonPayload.buildproof_event="{STRUCTURED_RUN_EVENT}" AND '
        f'jsonPayload.fixture_id="{F04_ID}" AND '
        f'jsonPayload.run_id="{safe_run_id}" AND '
        f'(jsonPayload.action="{START_ACTION}" OR jsonPayload.action="{RESUME_ACTION}")'
    )
    logs_argv = [
        "gcloud", "logging", "read", log_filter,
        "--project", project_id, "--limit=100", "--format=json",
    ]

    results: list[subprocess.CompletedProcess[str]] = []
    for argv in (describe_argv, logs_argv):
        results.append(
            execute(argv, capture_output=True, text=True, check=False, shell=False)
            if runner is not None
            else execute(argv)
        )
    service_raw = _parse_json(results[0], "service describe")
    logs_raw = _parse_json(results[1], "logging read")
    safe_description, ready_at = _service_record(
        service_raw,
        service=safe_service,
        region=safe_region,
        revision=safe_revision,
        image_uri=exact_image,
        image_digest=digest,
        expected_url=safe_url,
    )
    safe_logs = _log_records(
        logs_raw,
        service=safe_service,
        revision=safe_revision,
        run_id=safe_run_id,
        expected_backend=planner_call["backend"],
    )
    completed = dict(probe(root, commit))
    stable = bool(
        completed.get("eligible")
        and started.get("head_commit") == completed.get("head_commit") == commit
        and started.get("clean") is True
        and completed.get("clean") is True
    )
    real_queries = not runner_is_test_double
    eligible = bool(stable and real_queries)
    image_uri_sha256 = sha256_bytes(exact_image.encode("utf-8"))
    digest_label = f"sha256:{digest}"
    record = {
        "source_commit": commit,
        "observed_at_utc": _utc_now(),
        "project_alias": project_alias,
        "project_id_sha256": project_hash,
        "region": safe_region,
        "service_name": safe_service,
        "revision": safe_revision,
        "f04_run_id": safe_run_id,
        "fixture_id": safe_logs[0]["fixture_id"],
        "ready_transition_at_utc": ready_at,
        "service_url": safe_url,
        "image_uri_sha256": image_uri_sha256,
        "image_digest": digest_label,
        "service_description": safe_description,
        "service_description_sha256": sha256_json(safe_description),
        "request_logs": safe_logs,
        "request_logs_sha256": sha256_json(safe_logs),
        "git_provenance": {
            "capture_started": started,
            "capture_completed": completed,
            "stable_during_capture": stable,
        },
        "query_hashes": {
            "service_describe_argv_sha256": sha256_json(describe_argv),
            "logging_read_argv_sha256": sha256_json(logs_argv),
        },
        "f06_evidence_sha256": planner_call["f06_evidence_sha256"],
        "planner_call_binding": planner_call,
        "planner_call_binding_sha256": sha256_json(planner_call),
    }
    if vertex_call is not None:
        record["vertex_model_call"] = vertex_call
        record["vertex_model_call_sha256"] = sha256_json(vertex_call)
    status = "LIVE_CLOUD_RUN_VERIFIED" if eligible else "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE"
    external_query_count = 0 if runner_is_test_double else 2
    report = {
        "schema_version": 1,
        "evidence_type": EVIDENCE_TYPE,
        "status": status,
        "explicit_live_flag": True,
        "gcp_evidence_verified": eligible,
        "eligible_cloud_run_evidence": eligible,
        "external_actions": {"read_only_queries": external_query_count, "writes": 0},
        "gcloud_commands_executed": external_query_count,
        "network_request_count": None,
        "network_request_count_instrumented": False,
        "simulated_read_only_queries": 2 if runner_is_test_double else 0,
        "test_double_used": runner_is_test_double,
        "record": record,
        "record_sha256": sha256_json(record),
    }
    _write(resolved, report)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--output", default="evidence/live/cloud_run-preflight.json")
    parser.add_argument("--execute-live-query", action="store_true")
    parser.add_argument("--expected-commit")
    parser.add_argument("--project")
    parser.add_argument("--region")
    parser.add_argument("--service")
    parser.add_argument("--revision")
    parser.add_argument("--run-id")
    parser.add_argument("--image-uri")
    parser.add_argument("--expected-url")
    parser.add_argument("--f06-evidence")
    parser.add_argument("--approval")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = capture_cloud_run_evidence(
            repo_root=args.repo_root,
            output=args.output,
            execute_live_query=args.execute_live_query,
            expected_commit=args.expected_commit,
            project=args.project,
            region=args.region,
            service=args.service,
            revision=args.revision,
            run_id=args.run_id,
            image_uri=args.image_uri,
            expected_url=args.expected_url,
            f06_evidence=args.f06_evidence,
            approval=args.approval,
        )
    except CloudEvidenceGateError as exc:
        sys.stderr.write(f"cloud evidence gate rejected: {exc}\n")
        return 2
    sys.stdout.buffer.write(canonical_bytes(report) + b"\n")
    return 0 if report["status"] == "PREFLIGHT_NO_GCLOUD_CALL" or report["eligible_cloud_run_evidence"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
