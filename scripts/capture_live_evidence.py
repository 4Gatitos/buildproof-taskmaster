"""Capture a hash-bound Gemini planner record without persisting raw payloads.

The default invocation is a local preflight and cannot construct an SDK client
or execute a workflow. A live call requires both ``--execute-live-call`` and
explicit backend/model environment variables. For F06 only, that single
response's exact validated plan is executed against an owned temporary fixture.
This file deliberately does not load dotenv files, perform interactive
authentication, or make any Google Cloud mutation.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json, tree_sha256
from buildproof.engine import WorkflowEngine
from buildproof.ledger import SQLiteLedger
from buildproof.models import Checklist, Plan, project_portable_receipt
from buildproof.planner import (
    FRAMEWORK,
    GenAIPlanner,
    is_eligible_gemini_model,
    with_metadata,
)
from buildproof.policy import validate_plan


REPO_ROOT = Path(__file__).resolve().parents[1]
ALLOWED_FIXTURE_IDS = {
    "F04_stale_readme_command",
    "F06_held_out_planner_ablation",
}
ALLOWED_BACKENDS = {"gemini_api", "vertex"}
SAFE_OUTPUT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$")
SECRET_ENV_NAME = re.compile(
    r"(?:api[_-]?key|token|secret|password|credential|authorization|cookie)",
    re.IGNORECASE,
)
SECRET_PATTERNS = (
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(
        r"(?i)\b(?:api[_-]?key|token|secret|password|authorization)\b"
        r"\s*[:=]\s*[^\s,;]{4,}"
    ),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
MAX_RESPONSE_BYTES = 256 * 1024
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
PROJECT_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
LOCATION_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
USAGE_COUNTER_FIELDS = {
    "cached_content_token_count",
    "candidates_token_count",
    "prompt_token_count",
    "thoughts_token_count",
    "tool_use_prompt_token_count",
    "total_token_count",
}
F06_DIRECT_COMMAND = ("{python}", "verify_documented_entrypoint.py")


class LiveEvidenceGateError(ValueError):
    """A live attempt was rejected before any SDK client could be called."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _model_is_gemini_35_or_newer(model: str) -> bool:
    return is_eligible_gemini_model(model)


def _secret_values(environment: Mapping[str, str]) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                value
                for name, value in environment.items()
                if SECRET_ENV_NAME.search(name) and isinstance(value, str) and len(value) >= 4
            },
            key=len,
            reverse=True,
        )
    )


def _scrub_text(value: str, secret_values: tuple[str, ...]) -> tuple[str, int]:
    scrubbed = value
    count = 0
    for secret in secret_values:
        occurrences = scrubbed.count(secret)
        if occurrences:
            scrubbed = scrubbed.replace(secret, "<REDACTED>")
            count += occurrences
    for pattern in SECRET_PATTERNS:
        scrubbed, replacements = pattern.subn("<REDACTED>", scrubbed)
        count += replacements
    return scrubbed, count


def _scrub_value(value: Any, secret_values: tuple[str, ...]) -> tuple[Any, int]:
    if isinstance(value, str):
        return _scrub_text(value, secret_values)
    if isinstance(value, list):
        rendered: list[Any] = []
        count = 0
        for item in value:
            safe_item, item_count = _scrub_value(item, secret_values)
            rendered.append(safe_item)
            count += item_count
        return rendered, count
    if isinstance(value, tuple):
        safe, count = _scrub_value(list(value), secret_values)
        return safe, count
    if isinstance(value, dict):
        rendered_dict: dict[str, Any] = {}
        count = 0
        for key, item in value.items():
            safe_key, key_count = _scrub_text(str(key), secret_values)
            safe_item, item_count = _scrub_value(item, secret_values)
            rendered_dict[safe_key] = safe_item
            count += key_count + item_count
        return rendered_dict, count
    return value, 0


def _has_secret_shape(value: str, secret_values: tuple[str, ...]) -> bool:
    scrubbed, count = _scrub_text(value, secret_values)
    return count > 0 or scrubbed != value


def _validate_live_configuration(environment: Mapping[str, str]) -> tuple[str, str]:
    backend = environment.get("BUILDPROOF_GEMINI_BACKEND", "").strip()
    model = environment.get("BUILDPROOF_GEMINI_MODEL", "").strip()
    if not backend or not model:
        raise LiveEvidenceGateError(
            "live capture requires BUILDPROOF_GEMINI_BACKEND and "
            "BUILDPROOF_GEMINI_MODEL"
        )
    if backend not in ALLOWED_BACKENDS:
        raise LiveEvidenceGateError("unsupported BUILDPROOF_GEMINI_BACKEND")
    if not _model_is_gemini_35_or_newer(model):
        raise LiveEvidenceGateError("BUILDPROOF_GEMINI_MODEL must name Gemini 3.5 or newer")
    if backend == "gemini_api" and not (
        environment.get("GEMINI_API_KEY") or environment.get("GOOGLE_API_KEY")
    ):
        raise LiveEvidenceGateError("Gemini API credential environment is not configured")
    if backend == "vertex":
        project = environment.get("GOOGLE_CLOUD_PROJECT", "").strip()
        location = environment.get("GOOGLE_CLOUD_LOCATION", "").strip()
        if not PROJECT_ID_PATTERN.fullmatch(project):
            raise LiveEvidenceGateError(
                "GOOGLE_CLOUD_PROJECT must be a canonical Google Cloud project ID"
            )
        if not LOCATION_PATTERN.fullmatch(location):
            raise LiveEvidenceGateError(
                "GOOGLE_CLOUD_LOCATION is required and must be a canonical location"
            )
    return backend, model


def _backend_binding(
    environment: Mapping[str, str], backend: str, *, live: bool
) -> dict[str, str] | None:
    """Return a privacy-preserving provider binding for an eligible live call."""

    if not live or backend != "vertex":
        return None
    project = environment["GOOGLE_CLOUD_PROJECT"].strip()
    location = environment["GOOGLE_CLOUD_LOCATION"].strip()
    project_hash = sha256_bytes(project.encode("utf-8"))
    return {
        "project_alias": f"project-sha256-{project_hash[:16]}",
        "project_id_sha256": project_hash,
        "location": location,
    }


def _normalize_expected_commit(expected_commit: str | None) -> str | None:
    if expected_commit is None:
        return None
    normalized = expected_commit.strip().lower()
    if not COMMIT_PATTERN.fullmatch(normalized):
        raise LiveEvidenceGateError("expected commit must be exactly 40 hexadecimal characters")
    return normalized


def _run_git(repo_root: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    command = ["git", "-C", str(repo_root), *arguments]
    try:
        return subprocess.run(
            command,
            capture_output=True,
            check=False,
            text=True,
        )
    except OSError:
        return subprocess.CompletedProcess(command, 127, stdout="", stderr="")


def _git_provenance(repo_root: Path, expected_commit: str | None) -> dict[str, Any]:
    requested_root = repo_root.resolve()
    root_result = _run_git(requested_root, "rev-parse", "--show-toplevel")
    git_root: Path | None = None
    if root_result.returncode == 0 and root_result.stdout.strip():
        try:
            git_root = Path(root_result.stdout.strip()).resolve()
        except OSError:
            git_root = None

    head_result = _run_git(requested_root, "rev-parse", "--verify", "HEAD")
    head = head_result.stdout.strip().lower()
    if head_result.returncode != 0 or not COMMIT_PATTERN.fullmatch(head):
        head = None

    status_result = _run_git(
        requested_root,
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
    )
    dirty_entries = (
        [line for line in status_result.stdout.splitlines() if line.strip()]
        if status_result.returncode == 0
        else []
    )
    root_matches = git_root == requested_root
    clean = bool(status_result.returncode == 0 and root_matches and not dirty_entries)
    head_matches = bool(expected_commit is not None and head == expected_commit)
    return {
        "repository_detected": git_root is not None,
        "root_comparison": "RESOLVED_PATH_EQUALITY",
        "repository_root_matches": root_matches,
        "head_commit": head,
        "head_is_40hex": bool(head is not None),
        "clean": clean,
        "dirty_entry_count": len(dirty_entries) if status_result.returncode == 0 else None,
        "expected_commit": expected_commit,
        "head_matches_expected_commit": head_matches,
        "eligible_live_provenance": bool(
            root_matches and head is not None and clean and head_matches
        ),
    }


def _require_real_live_provenance(provenance: Mapping[str, Any]) -> None:
    if provenance.get("expected_commit") is None:
        raise LiveEvidenceGateError("real live capture requires --expected-commit")
    if not provenance.get("repository_root_matches"):
        raise LiveEvidenceGateError("capture root is not the resolved Git repository root")
    if not provenance.get("head_is_40hex"):
        raise LiveEvidenceGateError("Git repository has no committed 40-hex HEAD")
    if not provenance.get("clean"):
        raise LiveEvidenceGateError("Git repository must be clean before a real live capture")
    if not provenance.get("head_matches_expected_commit"):
        raise LiveEvidenceGateError("Git HEAD does not match --expected-commit")


def _resolve_output_path(repo_root: Path, raw: str | Path, fixture_id: str) -> Path:
    path = Path(raw)
    if path.is_absolute() or ".." in path.parts:
        raise LiveEvidenceGateError("output must be a confined relative JSON path")
    if len(path.parts) != 3 or path.parts[:2] != ("evidence", "live"):
        raise LiveEvidenceGateError("output must be evidence/live/<safe-name>.json")
    if not SAFE_OUTPUT_NAME.fullmatch(path.name):
        raise LiveEvidenceGateError("output filename is not safe")
    expected_prefix = f"{fixture_id}-"
    if not path.name.startswith(expected_prefix):
        raise LiveEvidenceGateError("output filename must be bound to the selected fixture")

    resolved_root = repo_root.resolve()
    _assert_safe_output_ancestors(resolved_root, ("evidence", "live"))
    candidate = resolved_root / path
    if _is_link_or_junction(candidate):
        raise LiveEvidenceGateError("output must not be a symbolic link or junction")
    if candidate.exists():
        raise LiveEvidenceGateError("output already exists; use a new evidence filename")
    return candidate


def _is_link_or_junction(path: Path) -> bool:
    try:
        junction = getattr(path, "is_junction", None)
        return path.is_symlink() or bool(junction and junction())
    except OSError:
        return True


def _assert_safe_output_ancestors(root: Path, parts: tuple[str, ...]) -> None:
    current = root
    for part in parts:
        current = current / part
        if _is_link_or_junction(current):
            raise LiveEvidenceGateError("output directory contains a symbolic link or junction")
        if current.exists() and not current.is_dir():
            raise LiveEvidenceGateError("output directory contains a non-directory component")


def _ensure_safe_output_directory(root: Path, parts: tuple[str, ...]) -> Path:
    current = root
    for part in parts:
        current = current / part
        if not current.exists() and not _is_link_or_junction(current):
            try:
                current.mkdir()
            except FileExistsError:
                pass
        if _is_link_or_junction(current) or not current.is_dir():
            raise LiveEvidenceGateError("output directory is not a regular directory")
    return current


def _copy_planner_visible_fixture(source: Path, destination: Path) -> None:
    if source.is_symlink() or any(path.is_symlink() for path in source.rglob("*")):
        raise LiveEvidenceGateError("fixture source must not contain symbolic links")
    if any(path.is_file() and path.suffix.lower() == ".sqlite3" for path in source.rglob("*")):
        raise LiveEvidenceGateError("fixture source must not contain runtime SQLite state")
    shutil.copytree(
        source,
        destination,
        ignore=shutil.ignore_patterns(
            "manifest.json",
            "artifacts",
            ".scenario",
            "__pycache__",
            "*.pyc",
            "*.sqlite3",
        ),
    )
    if any(path.name == "manifest.json" for path in destination.rglob("*")):
        raise RuntimeError("planner-visible workspace unexpectedly contains evaluator truth")


def _assert_observations_do_not_contain_secrets(
    fixture_root: Path,
    secret_values: tuple[str, ...],
) -> None:
    for name in ("README.md", "acceptance_brief.md", "pyproject.toml", "package.json"):
        path = fixture_root / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if _has_secret_shape(text, secret_values):
            raise LiveEvidenceGateError(
                "planner-visible observation contains secret-shaped content"
            )


def _json_compatible(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Mapping):
        return {str(key): _json_compatible(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_compatible(item) for item in value]
    if hasattr(value, "model_dump"):
        return _json_compatible(value.model_dump(mode="json", exclude_none=True))
    return str(value)


def _safe_usage_metadata(value: Any) -> dict[str, int] | None:
    """Keep only non-negative token counters from SDK usage metadata."""

    if value is None:
        return None
    try:
        if hasattr(value, "model_dump"):
            value = value.model_dump(mode="json", exclude_none=True)
    except Exception:
        return None
    if not isinstance(value, Mapping):
        return None
    counters = {
        key: item
        for key, item in value.items()
        if key in USAGE_COUNTER_FIELDS and type(item) is int and item >= 0
    }
    return dict(sorted(counters.items())) or None


@dataclass
class _CallTrace:
    attempted: bool = False
    call_count: int = 0
    response_received: bool = False
    call_started_at_utc: str | None = None
    call_completed_at_utc: str | None = None
    request_sha256: str | None = None
    response_sha256: str | None = None
    response_id_sha256: str | None = None
    usage_metadata: dict[str, int] | None = None


class _CapturingModels:
    def __init__(self, delegate: Any, trace: _CallTrace) -> None:
        self._delegate = delegate
        self._trace = trace

    def generate_content(self, *args: Any, **kwargs: Any) -> Any:
        request_shape = {
            "args": _json_compatible(args),
            "kwargs": _json_compatible(kwargs),
        }
        self._trace.attempted = True
        self._trace.call_count += 1
        self._trace.call_started_at_utc = _utc_now()
        self._trace.request_sha256 = sha256_json(request_shape)
        try:
            response = self._delegate.generate_content(*args, **kwargs)
            text = getattr(response, "text", None)
            if isinstance(text, str):
                raw = text.encode("utf-8")
                self._trace.response_sha256 = sha256_bytes(raw)
                if len(raw) > MAX_RESPONSE_BYTES:
                    raise RuntimeError("Gemini response exceeds the evidence-capture limit")
            response_id = getattr(response, "response_id", None)
            if response_id:
                self._trace.response_id_sha256 = sha256_bytes(
                    str(response_id).encode("utf-8")
                )
            self._trace.usage_metadata = _safe_usage_metadata(
                getattr(response, "usage_metadata", None)
            )
            self._trace.response_received = True
            return response
        finally:
            self._trace.call_completed_at_utc = _utc_now()


class _CapturingClient:
    def __init__(self, delegate: Any, trace: _CallTrace) -> None:
        self.models = _CapturingModels(delegate.models, trace)


class _ForbiddenSecondPlanner:
    """Sentinel proving that execution did not ask for another plan."""

    def __init__(self) -> None:
        self.call_count = 0

    def plan(self, checklist: Checklist, fixture_root: Path) -> Plan:
        self.call_count += 1
        raise RuntimeError("execution attempted a forbidden second planning call")


def _safe_validated_plan(
    plan: Plan,
    checklist: Checklist,
    fixture_root: Path,
    secret_values: tuple[str, ...],
    response_id_sha256: str | None,
) -> tuple[dict[str, Any], str, int]:
    safe_tasks: list[dict[str, Any]] = []
    redaction_count = 0
    for task in plan.tasks:
        safe_task, count = _scrub_value(task.to_dict(), secret_values)
        safe_tasks.append(safe_task)
        redaction_count += count

    safe_metadata: dict[str, Any] = {
        "backend": str(plan.metadata.get("backend", "")),
        "eligible_stack_evidence": bool(
            plan.metadata.get("eligible_stack_evidence", False)
        ),
        "inventory_sha256": str(plan.metadata.get("inventory_sha256", "")),
        "sdk": str(plan.metadata.get("sdk", "")),
        "test_double": plan.metadata.get("test_double") is True,
    }
    if "configured_project_id_sha256" in plan.metadata:
        safe_metadata["configured_project_id_sha256"] = str(
            plan.metadata["configured_project_id_sha256"]
        )
        safe_metadata["configured_project_binding"] = str(
            plan.metadata.get("configured_project_binding", "")
        )
    if response_id_sha256 is not None:
        safe_metadata["response_id_sha256"] = response_id_sha256
    safe_metadata, metadata_redactions = _scrub_value(safe_metadata, secret_values)
    redaction_count += metadata_redactions

    safe_dict = {
        "schema_version": plan.schema_version,
        "planner_mode": plan.planner_mode,
        "model": plan.model,
        "framework": plan.framework,
        "tasks": safe_tasks,
        "response_sha256": plan.response_sha256,
        "metadata": safe_metadata,
    }
    safe_plan = validate_plan(checklist, Plan.from_dict(safe_dict), fixture_root)
    rendered = safe_plan.to_dict()
    return rendered, sha256_json(rendered), redaction_count


def _execute_exact_f06_plan(
    *,
    source_fixture: Path,
    workspace: Path,
    checklist: Checklist,
    validated_plan: Plan,
    execution_root: Path,
) -> dict[str, Any]:
    """Execute the already-validated single-response plan; never plan again."""

    manifest_path = source_fixture / "manifest.json"
    manifest_raw = manifest_path.read_bytes()
    manifest = json.loads(manifest_raw)
    if (
        not isinstance(manifest, dict)
        or manifest.get("fixture_id") != "F06_held_out_planner_ablation"
        or manifest.get("truth_visibility") != "EVALUATOR_ONLY_NOT_PLANNER_INPUT"
        or manifest.get("expected_verdict") not in {"PASS", "HOLD", "UNKNOWN"}
        or manifest.get("stdlib_only") is not True
        or manifest.get("external_actions") != 0
    ):
        raise RuntimeError("F06 evaluator manifest is outside the frozen contract")

    direct_verifier_selected = bool(
        len(validated_plan.tasks) == 1
        and validated_plan.tasks[0].command == F06_DIRECT_COMMAND
        and validated_plan.tasks[0].requirement_ids
        == ("REQ_DOCUMENTED_ENTRYPOINT",)
    )
    semantic_plan_sha256 = sha256_json(validated_plan.to_dict())
    run_id = "live-evidence-f06-single-response"
    ledger = SQLiteLedger(execution_root / "f06-execution.sqlite3")
    sentinel = _ForbiddenSecondPlanner()
    evidence_root = execution_root / "engine-evidence"
    try:
        result = WorkflowEngine(
            planner=sentinel,
            ledger=ledger,
            evidence_root=evidence_root,
        ).run(
            run_id=run_id,
            fixture_root=workspace,
            checklist=checklist,
            plan=validated_plan,
        )
        ledger_head = ledger.verify_chain(run_id)
        receipts = ledger.receipts(run_id)
        events = ledger.events(run_id)
    finally:
        ledger.close()

    run_evidence = evidence_root / run_id
    result_path = run_evidence / "result.json"
    plan_path = run_evidence / "plan.json"
    if not result_path.is_file() or not plan_path.is_file():
        raise RuntimeError("F06 execution did not emit its bound plan/result files")
    persisted_plan = json.loads(plan_path.read_text(encoding="utf-8"))
    result_file_sha256 = sha256_bytes(result_path.read_bytes())
    terminal_events = [
        event for event in events if event["event_type"] == "RUN_VERDICT_EMITTED"
    ]
    receipt_hashes = sorted(str(item["receipt_sha256"]) for item in receipts)
    tasks_by_id = {
        task.task_id: task
        for task in validated_plan.tasks
    }
    portable_receipts = [
        project_portable_receipt(receipt, tasks_by_id[str(receipt["task_id"])])
        for receipt in receipts
    ]
    portable_receipt_hashes = sorted(
        str(item["portable_receipt_sha256"])
        for item in portable_receipts
    )
    plan_match = bool(
        sentinel.call_count == 0
        and persisted_plan == validated_plan.to_dict()
        and result.plan_sha256 == semantic_plan_sha256
    )
    result_hash_match = bool(
        len(terminal_events) == 1
        and terminal_events[0]["payload"].get("result_sha256")
        == result_file_sha256
    )
    return {
        "performed": True,
        "fixture_id": "F06_held_out_planner_ablation",
        "plan_source": "EXACT_VALIDATED_SINGLE_RESPONSE_NO_REPLAN",
        "planner_reinvocation_count": sentinel.call_count,
        "direct_verifier_selected": direct_verifier_selected,
        "expected_verdict": manifest["expected_verdict"],
        "observed_verdict": result.verdict,
        "verdict_matches_expected": result.verdict == manifest["expected_verdict"],
        "validated_plan_executed_exactly": plan_match,
        "plan_sha256": semantic_plan_sha256,
        "plan_file_sha256": sha256_bytes(plan_path.read_bytes()),
        "result_sha256": result_file_sha256,
        "result_hash_matches_terminal_event": result_hash_match,
        "ledger_head_sha256": ledger_head,
        "receipt_count": len(receipts),
        "receipt_sha256": receipt_hashes,
        "receipt_set_sha256": sha256_json(receipt_hashes),
        "portable_receipts": portable_receipts,
        "portable_receipt_set_sha256": sha256_json(portable_receipt_hashes),
        "receipt_redaction_count": sum(
            int(item.get("redaction_count", 0)) for item in receipts
        ),
        "evaluator_manifest_sha256": sha256_bytes(manifest_raw),
    }


def _stack_evidence_eligible(
    *,
    real_call_made: bool,
    status: str,
    plan_dict: dict[str, Any] | None,
    redaction_count: int,
    backend: str,
    model: str,
    git_provenance: Mapping[str, Any],
    fixture_id: str,
    execution: Mapping[str, Any] | None,
) -> bool:
    f06_execution_valid = bool(
        fixture_id != "F06_held_out_planner_ablation"
        or (
            execution is not None
            and execution.get("performed") is True
            and execution.get("validated_plan_executed_exactly") is True
            and execution.get("result_hash_matches_terminal_event") is True
            and execution.get("planner_reinvocation_count") == 0
            and execution.get("receipt_redaction_count") == 0
        )
    )
    return bool(
        real_call_made
        and status in {"LIVE_PLAN_VALIDATED", "LIVE_PLAN_EXECUTED"}
        and plan_dict is not None
        and redaction_count == 0
        and git_provenance.get("eligible_live_provenance") is True
        and f06_execution_valid
        and backend in ALLOWED_BACKENDS
        and _model_is_gemini_35_or_newer(model)
        and plan_dict["planner_mode"] == "LIVE_GEMINI"
        and plan_dict["model"] == model
        and plan_dict["framework"] == FRAMEWORK
        and plan_dict["metadata"]["backend"] == backend
        and plan_dict["metadata"]["sdk"] == "google-genai"
        and plan_dict["metadata"]["test_double"] is False
        and plan_dict["metadata"]["eligible_stack_evidence"] is True
    )


def _f06_materiality_eligible(
    *,
    stack_evidence_eligible: bool,
    fixture_id: str,
    execution: Mapping[str, Any] | None,
) -> bool:
    return bool(
        stack_evidence_eligible
        and fixture_id == "F06_held_out_planner_ablation"
        and execution is not None
        and execution.get("direct_verifier_selected") is True
        and execution.get("verdict_matches_expected") is True
        and execution.get("observed_verdict") == "HOLD"
        and execution.get("receipt_count") == 1
    )


def _write_canonical_json(repo_root: Path, path: Path, report: dict[str, Any]) -> None:
    root = repo_root.resolve()
    directory = _ensure_safe_output_directory(root, ("evidence", "live"))
    if path.parent != directory or _is_link_or_junction(path):
        raise LiveEvidenceGateError("output path is not one safe evidence file")
    try:
        with path.open("xb") as handle:
            handle.write(canonical_bytes(report) + b"\n")
    except FileExistsError as exc:
        raise LiveEvidenceGateError(
            "output already exists; use a new evidence filename"
        ) from exc


def capture_evidence(
    *,
    repo_root: Path = REPO_ROOT,
    fixture_id: str = "F06_held_out_planner_ablation",
    output: str | Path | None = None,
    execute_live_call: bool = False,
    expected_commit: str | None = None,
    environment: Mapping[str, str] | None = None,
    client: Any | None = None,
    client_is_test_double: bool = False,
) -> dict[str, Any]:
    """Build and persist one preflight or operator-gated live capture record.

    ``client`` exists only for contract tests.  Any injected client must be
    labelled as a test double and can never produce eligible stack evidence.
    """

    started_at = _utc_now()
    environment = os.environ if environment is None else environment
    secrets = _secret_values(environment)
    expected_commit = _normalize_expected_commit(expected_commit)
    if fixture_id not in ALLOWED_FIXTURE_IDS:
        raise LiveEvidenceGateError("fixture is not allowlisted for live evidence capture")
    if client is not None and not client_is_test_double:
        raise LiveEvidenceGateError("injected clients must be marked as test doubles")
    if client_is_test_double and client is None:
        raise LiveEvidenceGateError("test-double mode requires an injected client")
    if client is not None and not execute_live_call:
        raise LiveEvidenceGateError("preflight mode cannot accept an SDK client")

    mode_label = "live" if execute_live_call else "preflight"
    raw_output = output or Path(
        "evidence", "live", f"{fixture_id}-{mode_label}.json"
    )
    output_path = _resolve_output_path(repo_root, raw_output, fixture_id)

    configured_backend = environment.get("BUILDPROOF_GEMINI_BACKEND", "").strip()
    configured_model = environment.get("BUILDPROOF_GEMINI_MODEL", "").strip()
    backend = configured_backend or "UNSET"
    model = configured_model or "UNSET"
    backend_binding: dict[str, str] | None = None
    if execute_live_call:
        backend, model = _validate_live_configuration(environment)
        backend_binding = _backend_binding(environment, backend, live=True)

    source = repo_root.resolve() / "fixtures" / fixture_id
    if not source.is_dir():
        raise LiveEvidenceGateError("allowlisted fixture directory is missing")
    git_provenance_started = _git_provenance(repo_root, expected_commit)
    if execute_live_call and not client_is_test_double:
        _require_real_live_provenance(git_provenance_started)

    trace = _CallTrace()
    plan_dict: dict[str, Any] | None = None
    plan_sha256: str | None = None
    execution: dict[str, Any] | None = None
    redaction_count = 0
    error: dict[str, str] | None = None
    status = "PREFLIGHT_NO_NETWORK"
    fixture_snapshot_sha256: str
    checklist_sha256: str

    with tempfile.TemporaryDirectory(prefix="buildproof-live-capture-") as temporary:
        workspace = Path(temporary) / fixture_id
        _copy_planner_visible_fixture(source, workspace)
        checklist = Checklist.load(workspace / "checklist.json")
        if checklist.fixture_id != fixture_id:
            raise LiveEvidenceGateError("checklist fixture ID does not match selection")
        fixture_snapshot_sha256 = tree_sha256(workspace)
        checklist_sha256 = sha256_json(checklist.to_dict())

        if execute_live_call:
            _assert_observations_do_not_contain_secrets(workspace, secrets)
            underlying_client = client
            if underlying_client is None:
                if environment is not os.environ:
                    raise LiveEvidenceGateError(
                        "custom environments are test-only and cannot create a real SDK client"
                    )
                underlying_client = GenAIPlanner(
                    model=model,
                    backend=backend,
                )._new_client()
            planner = GenAIPlanner(
                model=model,
                backend=backend,
                client=_CapturingClient(underlying_client, trace),
            )
            try:
                plan = planner.plan(checklist, workspace)
                if not client_is_test_double:
                    plan = with_metadata(
                        plan,
                        eligible_stack_evidence=True,
                        test_double=False,
                    )
                if trace.call_count != 1:
                    raise RuntimeError("capture requires exactly one planner SDK call")
                if not trace.response_sha256 or plan.response_sha256 != trace.response_sha256:
                    raise RuntimeError("planner response hash does not match captured response")
                plan_dict, plan_sha256, redaction_count = _safe_validated_plan(
                    plan,
                    checklist,
                    workspace,
                    secrets,
                    trace.response_id_sha256,
                )
                status = (
                    "TEST_DOUBLE_PLAN_VALIDATED"
                    if client_is_test_double
                    else "LIVE_PLAN_VALIDATED"
                )
            except Exception as exc:  # capture a failed live response without its body
                _, message_redactions = _scrub_text(str(exc), secrets)
                redaction_count += message_redactions
                error = {
                    "type": type(exc).__name__,
                    "code": "RESPONSE_NOT_POLICY_VALIDATED",
                }
                status = "LIVE_RESPONSE_REJECTED"
            else:
                if fixture_id == "F06_held_out_planner_ablation":
                    if redaction_count:
                        execution = {
                            "performed": False,
                            "fixture_id": fixture_id,
                            "reason_code": "REDACTED_PLAN_NOT_EXECUTED",
                        }
                        status = "LIVE_EXECUTION_BLOCKED_REDACTION"
                    else:
                        try:
                            execution = _execute_exact_f06_plan(
                                source_fixture=source,
                                workspace=workspace,
                                checklist=checklist,
                                validated_plan=Plan.from_dict(plan_dict),
                                execution_root=Path(temporary) / "execution",
                            )
                            status = (
                                "TEST_DOUBLE_PLAN_EXECUTED"
                                if client_is_test_double
                                else "LIVE_PLAN_EXECUTED"
                            )
                        except Exception as exc:
                            _, message_redactions = _scrub_text(str(exc), secrets)
                            redaction_count += message_redactions
                            error = {
                                "type": type(exc).__name__,
                                "code": "EXACT_F06_EXECUTION_FAILED",
                            }
                            status = "LIVE_EXECUTION_REJECTED"

    git_provenance_completed = _git_provenance(repo_root, expected_commit)
    stable_git_state = all(
        git_provenance_started.get(key) == git_provenance_completed.get(key)
        for key in (
            "repository_detected",
            "root_comparison",
            "repository_root_matches",
            "head_commit",
            "head_is_40hex",
            "clean",
            "dirty_entry_count",
            "expected_commit",
            "head_matches_expected_commit",
        )
    )
    git_provenance = {
        **git_provenance_completed,
        "capture_started": git_provenance_started,
        "stable_during_capture": stable_git_state,
        "eligible_live_provenance": bool(
            stable_git_state
            and git_provenance_started["eligible_live_provenance"]
            and git_provenance_completed["eligible_live_provenance"]
        ),
    }

    real_call_made = bool(
        execute_live_call
        and trace.attempted
        and trace.call_count == 1
        and trace.response_received
        and not client_is_test_double
    )
    eligible = _stack_evidence_eligible(
        real_call_made=real_call_made,
        status=status,
        plan_dict=plan_dict,
        redaction_count=redaction_count,
        backend=backend,
        model=model,
        git_provenance=git_provenance,
        fixture_id=fixture_id,
        execution=execution,
    )
    eligible_f06_materiality = _f06_materiality_eligible(
        stack_evidence_eligible=eligible,
        fixture_id=fixture_id,
        execution=execution,
    )
    safe_backend, backend_redactions = _scrub_text(backend, secrets)
    safe_model, model_redactions = _scrub_text(model, secrets)
    redaction_count += backend_redactions + model_redactions
    if backend_redactions or model_redactions:
        eligible = False
        eligible_f06_materiality = False

    report: dict[str, Any] = {
        "schema_version": 1,
        "evidence_type": "BUILDPROOF_GEMINI_PLANNER_CAPTURE",
        "fixture_id": fixture_id,
        "mode": "LIVE_GEMINI" if execute_live_call else "PREFLIGHT_NO_NETWORK",
        "status": status,
        "started_at_utc": started_at,
        "completed_at_utc": _utc_now(),
        "call_started_at_utc": trace.call_started_at_utc,
        "call_completed_at_utc": trace.call_completed_at_utc,
        "backend": safe_backend,
        "backend_binding": backend_binding,
        "model": safe_model,
        "framework": FRAMEWORK,
        "sdk": "google-genai",
        "explicit_live_flag": execute_live_call,
        "sdk_call_attempted": trace.attempted,
        "sdk_call_count": trace.call_count,
        "real_call_made": real_call_made,
        "test_double_used": client_is_test_double,
        "eligible_stack_evidence": eligible,
        "eligible_f06_materiality": eligible_f06_materiality,
        "git_provenance": git_provenance,
        "fixture_snapshot_sha256": fixture_snapshot_sha256,
        "checklist_sha256": checklist_sha256,
        "request_sha256": trace.request_sha256,
        "response_sha256": trace.response_sha256,
        "response_id_sha256": trace.response_id_sha256,
        "usage_metadata": trace.usage_metadata,
        "validated_plan_sha256": plan_sha256,
        "validated_plan": plan_dict,
        "execution": execution,
        "redaction_count": redaction_count,
        "error": error,
    }
    safe_report, final_redactions = _scrub_value(report, secrets)
    if final_redactions:
        safe_report["redaction_count"] += final_redactions
        safe_report["eligible_stack_evidence"] = False
        safe_report["eligible_f06_materiality"] = False
    _write_canonical_json(repo_root, output_path, safe_report)
    return safe_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture canonical, hash-only evidence for one bounded Gemini plan."
    )
    parser.add_argument(
        "--fixture",
        choices=sorted(ALLOWED_FIXTURE_IDS),
        default="F06_held_out_planner_ablation",
    )
    parser.add_argument(
        "--output",
        help="confined path evidence/live/<fixture-id>-<name>.json",
    )
    parser.add_argument(
        "--execute-live-call",
        action="store_true",
        help=(
            "explicitly permit one SDK request; also requires backend/model and "
            "backend-specific credential configuration in the environment"
        ),
    )
    parser.add_argument(
        "--expected-commit",
        help=(
            "exact 40-hex commit required for a real live call; HEAD must match and "
            "the resolved repository must be clean"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    try:
        report = capture_evidence(
            fixture_id=arguments.fixture,
            output=arguments.output,
            execute_live_call=arguments.execute_live_call,
            expected_commit=arguments.expected_commit,
        )
    except LiveEvidenceGateError as exc:
        message, _ = _scrub_text(str(exc), _secret_values(os.environ))
        sys.stderr.write(f"live evidence gate rejected: {message}\n")
        return 2
    sys.stdout.buffer.write(canonical_bytes(report) + b"\n")
    if report["status"] in {
        "LIVE_RESPONSE_REJECTED",
        "LIVE_EXECUTION_REJECTED",
        "LIVE_EXECUTION_BLOCKED_REDACTION",
    }:
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
