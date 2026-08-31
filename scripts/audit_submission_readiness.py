"""Fail-closed, offline audit of BuildProof submission readiness.

The auditor never performs network requests and never treats environment
variables, deployment scripts, URLs, preflights, or self-asserted booleans as
live evidence.  It validates local deliverables and a small set of canonical,
hash-bound evidence contracts produced after the corresponding human gates.

An absent external record is a known ``HOLD``.  An unreadable local artifact or
an unavailable Git observation is ``UNKNOWN``.  A verified requirement is
``PASS``.  The process exits successfully only when every check is ``PASS`` or
when the operator explicitly requests ``--allow-incomplete``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlparse


PASS = "PASS"
HOLD = "HOLD"
UNKNOWN = "UNKNOWN"
REPO_ROOT = Path(__file__).resolve().parents[1]

SHA256 = re.compile(r"^[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
MODEL = re.compile(r"^gemini-(\d+)\.(\d+)(?:[-.][A-Za-z0-9][A-Za-z0-9._-]*)?$")
SAFE_LABEL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
PLACEHOLDER = re.compile(
    r"(?i)(?:PENDING(?:_[A-Z]+)?|UNSET|PLACEHOLDER|<[^>]+>|\[enter\b|"
    r"example\.(?:com|org|net)|localhost|127\.0\.0\.1)"
)

F06_ID = "F06_held_out_planner_ablation"
F04_ID = "F04_stale_readme_command"
DIRECT_F06_COMMAND = ["{python}", "verify_documented_entrypoint.py"]
DEVPOST_DEADLINE_UTC = datetime(2026, 9, 1, 0, 0, 0, tzinfo=timezone.utc)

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
ZERO_COST_SUBMISSION_HOLD_REASON = (
    "BILLING_WINDOW_DOES_NOT_ENCLOSE_F06_AND_F04_AND_"
    "RECOMPUTABLE_WORKFLOW_PROJECTIONS_ARE_ABSENT"
)
FUTURE_LIVE_REQUIRED_PROJECTIONS = (
    "F06_CANONICAL_REQUEST_RESPONSE_PLAN_AND_EXECUTION",
    "F04_CANONICAL_PLAN_RESULT_EVENTS_AND_RECEIPTS",
    "F04_RECOMPUTABLE_EVENT_CHAIN_RECEIPT_HASHES_AND_IDEMPOTENCY_KEYS",
    "BILLING_DISABLED_BEFORE_AND_AFTER_F06",
    "BILLING_DISABLED_BEFORE_AND_AFTER_F04",
    "SAME_PROJECT_BACKEND_MODEL_FRAMEWORK_AND_COMMIT_BINDING",
)

INTEGRATED_CAPTURE_TYPE = "BUILDPROOF_INTEGRATED_ZERO_COST_CAPTURE"
INTEGRATED_CAPTURE_SCHEMA_VERSION = 2
INTEGRATED_EXECUTION_STEPS = (
    "B01_BEFORE_F06",
    "F06_CALL",
    "F06_EXECUTION",
    "B02_AFTER_F06",
    "B03_BEFORE_F04",
    "F04_CALL",
    "F04_INTERRUPT",
    "F04_RESUME",
    "F04_FIRESTORE_READ_1",
    "F04_INSPECT",
    "F04_FIRESTORE_READ_2",
    "B04_AFTER_F04",
)
INTEGRATED_SOURCE_ELIGIBILITY_FIELDS = (
    "eligible_competition_stack_evidence",
    "eligible_gemini_evidence",
    "eligible_firestore_evidence",
    "eligible_integrated_zero_cost_evidence",
)
INTEGRATED_FORBIDDEN_KEYS = {
    "argv",
    "error",
    "error_message",
    "project",
    "project_id",
    "raw_request",
    "raw_response",
    "request_body",
    "service_url",
    "source_receipts",
    "url",
}
INTEGRATED_PLAN_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "tasks": {
            "type": "array",
            "minItems": 1,
            "maxItems": 24,
            "items": {
                "type": "object",
                "properties": {
                    "task_id": {"type": "string"},
                    "requirement_ids": {"type": "array", "items": {"type": "string"}},
                    "dependency_ids": {"type": "array", "items": {"type": "string"}},
                    "command": {"type": "array", "items": {"type": "string"}},
                    "cwd": {"type": "string", "enum": ["."]},
                    "timeout_seconds": {"type": "integer"},
                    "rationale": {"type": "string"},
                },
                "required": [
                    "task_id",
                    "requirement_ids",
                    "dependency_ids",
                    "command",
                    "cwd",
                    "timeout_seconds",
                    "rationale",
                ],
                "additionalProperties": False,
            },
        }
    },
    "required": ["tasks"],
    "additionalProperties": False,
}


def canonical_bytes(value: Any) -> bytes:
    """Serialize using the same canonical JSON profile as BuildProof."""

    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


def _is_sha(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256.fullmatch(value))


def _is_commit(value: Any) -> bool:
    return isinstance(value, str) and bool(COMMIT.fullmatch(value))


def _is_json_int(value: Any) -> bool:
    """Accept a JSON integer without Python's bool/int or float equality traps."""

    return isinstance(value, int) and not isinstance(value, bool)


def _is_timestamp(value: Any) -> bool:
    return _timestamp_utc(value) is not None


def _timestamp_utc(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _devpost_project_url(value: Any) -> bool:
    if not _https_url(value, allowed_hosts=("devpost.com",)):
        return False
    parsed = urlparse(value)
    segments = [part for part in parsed.path.split("/") if part]
    return bool(
        not parsed.query
        and not parsed.fragment
        and len(segments) == 2
        and segments[0] == "software"
        and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,98}[a-z0-9]", segments[1])
    )


def _resolved(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and not PLACEHOLDER.search(value)
    )


def _substantive(value: Any, minimum_characters: int) -> bool:
    return _resolved(value) and len(" ".join(value.split())) >= minimum_characters


def _https_url(value: Any, *, allowed_hosts: Sequence[str] | None = None) -> bool:
    if not _resolved(value):
        return False
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
        return False
    host = (parsed.hostname or "").lower()
    if allowed_hosts is None:
        return True
    return any(host == item or host.endswith(f".{item}") for item in allowed_hosts)


def _check(
    check_id: str,
    group: str,
    status: str,
    reason_code: str,
    **evidence: Any,
) -> dict[str, Any]:
    if status not in {PASS, HOLD, UNKNOWN}:  # pragma: no cover - internal guard
        raise ValueError(f"invalid readiness status: {status}")
    return {
        "evidence": evidence,
        "group": group,
        "id": check_id,
        "reason_code": reason_code,
        "status": status,
    }


def _file_evidence(root: Path, relative: str) -> dict[str, Any]:
    path = root / relative
    raw = path.read_bytes()
    return {
        "bytes": len(raw),
        "path": relative,
        "sha256": sha256_bytes(raw),
    }


def _text_artifact(
    root: Path,
    *,
    check_id: str,
    relative: str,
    markers: Sequence[str],
    minimum_bytes: int,
) -> dict[str, Any]:
    path = root / relative
    if not path.exists():
        return _check(check_id, "local_deliverables", UNKNOWN, "LOCAL_ARTIFACT_MISSING", path=relative)
    if not path.is_file() or path.is_symlink():
        return _check(check_id, "local_deliverables", HOLD, "LOCAL_ARTIFACT_NOT_REGULAR_FILE", path=relative)
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return _check(check_id, "local_deliverables", UNKNOWN, "LOCAL_ARTIFACT_UNREADABLE", path=relative)
    missing = [marker for marker in markers if marker.lower() not in text.lower()]
    if len(raw) < minimum_bytes or missing:
        return _check(
            check_id,
            "local_deliverables",
            HOLD,
            "LOCAL_ARTIFACT_CONTRACT_FAILED",
            **_file_evidence(root, relative),
            missing_marker_count=len(missing),
        )
    return _check(
        check_id,
        "local_deliverables",
        PASS,
        "LOCAL_ARTIFACT_VERIFIED",
        **_file_evidence(root, relative),
    )


def _audit_license(root: Path) -> dict[str, Any]:
    return _text_artifact(
        root,
        check_id="license_mit",
        relative="LICENSE",
        markers=(
            "MIT License",
            "Permission is hereby granted, free of charge",
            'THE SOFTWARE IS PROVIDED "AS IS"',
        ),
        minimum_bytes=800,
    )


def _audit_dependency_notice_alignment(root: Path) -> dict[str, Any]:
    """Prove that every exact lock entry appears once in the notice table."""

    lock_relative = "requirements.lock"
    notice_relative = "THIRD_PARTY_NOTICES.md"
    lock_path = root / lock_relative
    notice_path = root / notice_relative
    if not lock_path.is_file() or not notice_path.is_file():
        return _check(
            "third_party_lock_alignment",
            "local_deliverables",
            UNKNOWN,
            "LOCK_OR_NOTICE_MISSING",
        )
    try:
        lock_text = lock_path.read_text(encoding="utf-8")
        notice_text = notice_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return _check(
            "third_party_lock_alignment",
            "local_deliverables",
            UNKNOWN,
            "LOCK_OR_NOTICE_UNREADABLE",
        )
    locked: list[tuple[str, str]] = []
    for raw in lock_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([^\s;]+)", line)
        if match is None:
            return _check(
                "third_party_lock_alignment",
                "local_deliverables",
                HOLD,
                "LOCK_CONTAINS_UNPARSED_REQUIREMENT",
                lock_sha256=sha256_bytes(lock_text.encode("utf-8")),
            )
        locked.append((match.group(1).lower().replace("_", "-"), match.group(2)))
    rows = [
        (match.group(1).strip().lower().replace("_", "-"), match.group(2).strip())
        for match in re.finditer(
            r"(?m)^\|\s*([A-Za-z0-9_.-]+)\s*\|\s*([^|\s]+)\s*\|[^\n]+$",
            notice_text,
        )
        if match.group(1).strip().lower() not in {"package", "---"}
    ]
    if not locked or len(locked) != len(set(locked)) or sorted(rows) != sorted(locked):
        return _check(
            "third_party_lock_alignment",
            "local_deliverables",
            HOLD,
            "NOTICE_ROWS_DO_NOT_EXACTLY_MATCH_LOCK",
            lock_entry_count=len(locked),
            notice_row_count=len(rows),
            lock_sha256=sha256_bytes(lock_text.encode("utf-8")),
            notice_sha256=sha256_bytes(notice_text.encode("utf-8")),
        )
    return _check(
        "third_party_lock_alignment",
        "local_deliverables",
        PASS,
        "NOTICE_PACKAGE_VERSIONS_EXACTLY_MATCH_LOCK",
        lock_entry_count=len(locked),
        lock_sha256=sha256_bytes(lock_text.encode("utf-8")),
        notice_sha256=sha256_bytes(notice_text.encode("utf-8")),
    )


def _audit_architecture_svg(root: Path) -> dict[str, Any]:
    relative = "docs/architecture.svg"
    path = root / relative
    if not path.exists():
        return _check("architecture_svg", "local_deliverables", UNKNOWN, "LOCAL_ARTIFACT_MISSING", path=relative)
    if not path.is_file() or path.is_symlink():
        return _check("architecture_svg", "local_deliverables", HOLD, "LOCAL_ARTIFACT_NOT_REGULAR_FILE", path=relative)
    try:
        raw = path.read_bytes()
        parsed = ET.fromstring(raw)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError, ET.ParseError):
        return _check("architecture_svg", "local_deliverables", HOLD, "SVG_INVALID", path=relative)
    serialized = text.lower()
    required = (
        "gemini 3.5 flash",
        "google genai sdk",
        "firestore ledger",
        "workflow engine",
        "pass / hold / unknown",
        "integrated lane pending",
        "zero_cost_only gates",
        "local rehearsal is not gcp evidence",
    )
    unsafe = (
        "<script" in serialized
        or "https://" in serialized
        or "http://" in serialized.replace("http://www.w3.org/2000/svg", "")
    )
    svg_tag = parsed.tag == "{http://www.w3.org/2000/svg}svg"
    if unsafe or not svg_tag or any(marker not in serialized for marker in required):
        return _check(
            "architecture_svg",
            "local_deliverables",
            HOLD,
            "SVG_CONTRACT_FAILED",
            **_file_evidence(root, relative),
        )
    return _check(
        "architecture_svg",
        "local_deliverables",
        PASS,
        "SVG_SELF_CONTAINED_AND_BOUNDARY_LABELLED",
        **_file_evidence(root, relative),
    )


def _audit_ui_assets(root: Path) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    for relative in ("docs/ui_interrupted_v15.png", "docs/ui_resumed_hold_v15.png"):
        path = root / relative
        if not path.exists():
            return _check("ui_demo_assets", "local_deliverables", UNKNOWN, "UI_ASSET_MISSING", path=relative)
        if not path.is_file() or path.is_symlink():
            return _check("ui_demo_assets", "local_deliverables", HOLD, "UI_ASSET_NOT_REGULAR_FILE", path=relative)
        try:
            raw = path.read_bytes()
        except OSError:
            return _check("ui_demo_assets", "local_deliverables", UNKNOWN, "UI_ASSET_UNREADABLE", path=relative)
        png_signature = b"\x89PNG\r\n\x1a\n"
        png_iend = b"\x00\x00\x00\x00IEND\xaeB`\x82"
        width = int.from_bytes(raw[16:20], "big") if len(raw) >= 24 else 0
        height = int.from_bytes(raw[20:24], "big") if len(raw) >= 24 else 0
        if (
            len(raw) <= 50_000
            or not raw.startswith(png_signature)
            or not raw.endswith(png_iend)
            or width < 1_200
            or height < 650
        ):
            return _check(
                "ui_demo_assets",
                "local_deliverables",
                HOLD,
                "UI_ASSET_NOT_VERIFIED_PNG",
                path=relative,
                bytes=len(raw),
                width=width,
                height=height,
                sha256=sha256_bytes(raw),
            )
        records.append(
            {
                "bytes": len(raw),
                "height": height,
                "path": relative,
                "sha256": sha256_bytes(raw),
                "width": width,
            }
        )
    return _check(
        "ui_demo_assets",
        "local_deliverables",
        PASS,
        "UI_INTERRUPTION_AND_RESUME_ASSETS_VERIFIED",
        assets=records,
    )


def _git(root: Path, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *arguments],
        cwd=root,
        capture_output=True,
        check=False,
        text=True,
        timeout=15,
    )


def _audit_git(root: Path) -> tuple[dict[str, Any], str | None]:
    try:
        top = _git(root, "rev-parse", "--show-toplevel")
        head = _git(root, "rev-parse", "HEAD")
        status = _git(root, "status", "--porcelain", "--untracked-files=all")
    except (OSError, subprocess.TimeoutExpired):
        return _check("git_frozen_clean", "local_provenance", UNKNOWN, "GIT_OBSERVATION_UNAVAILABLE"), None
    commit = head.stdout.strip()
    try:
        root_matches = top.returncode == 0 and Path(top.stdout.strip()).resolve() == root.resolve()
    except (OSError, ValueError):
        root_matches = False
    dirty_count = len([line for line in status.stdout.splitlines() if line.strip()]) if status.returncode == 0 else None
    if top.returncode or head.returncode or status.returncode or not _is_commit(commit):
        return _check(
            "git_frozen_clean",
            "local_provenance",
            UNKNOWN,
            "GIT_REPOSITORY_OR_HEAD_UNVERIFIED",
            repository_root_matches=root_matches,
        ), None
    if not root_matches or dirty_count:
        return _check(
            "git_frozen_clean",
            "local_provenance",
            HOLD,
            "GIT_ROOT_MISMATCH_OR_DIRTY",
            commit=commit,
            dirty_entry_count=dirty_count,
            repository_root_matches=root_matches,
        ), commit
    return _check(
        "git_frozen_clean",
        "local_provenance",
        PASS,
        "GIT_COMMITTED_CLEAN_AND_ROOT_MATCHED",
        commit=commit,
        dirty_entry_count=0,
        repository_root_matches=True,
    ), commit


def _read_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, child in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = child
        return result

    def reject_constant(_: str) -> None:
        raise ValueError("non-finite JSON number")

    try:
        raw = path.read_bytes()
        if len(raw) > 5_000_000:
            return None, None
        value = json.loads(
            raw,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None, None
    if not isinstance(value, dict) or not _valid_unicode_json(value):
        return None, None
    return value, sha256_bytes(raw)


def _valid_unicode_json(value: Any) -> bool:
    """Reject escaped lone surrogates before any canonical UTF-8 hashing."""

    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return True
    if isinstance(value, dict):
        return all(
            isinstance(key, str)
            and _valid_unicode_json(key)
            and _valid_unicode_json(child)
            for key, child in value.items()
        )
    if isinstance(value, list):
        return all(_valid_unicode_json(child) for child in value)
    return True


def _candidate_files(root: Path, directory: str, pattern: str) -> list[Path]:
    base = root / directory
    if not base.is_dir() or base.is_symlink():
        return []
    resolved_root = root.resolve()
    confined: list[Path] = []
    for path in base.glob(pattern):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            path.resolve().relative_to(resolved_root)
        except (OSError, ValueError):
            continue
        confined.append(path)
    return sorted(confined, key=lambda path: path.as_posix())


def _canonical_input(path: Path, value: Mapping[str, Any]) -> bool:
    try:
        return path.read_bytes() == canonical_bytes(value) + b"\n"
    except (OSError, TypeError, ValueError, UnicodeEncodeError):
        return False


def _eligible_model(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    match = MODEL.fullmatch(value)
    return bool(match and (int(match.group(1)), int(match.group(2))) >= (3, 5))


def _validate_f06(value: Mapping[str, Any], path: Path, head: str | None, root: Path) -> bool:
    execution = value.get("execution")
    provenance = value.get("git_provenance")
    plan = value.get("validated_plan")
    if not isinstance(execution, dict) or not isinstance(provenance, dict) or not isinstance(plan, dict):
        return False
    model = value.get("model")
    backend = value.get("backend")
    backend_binding = value.get("backend_binding")
    if not (
        value.get("schema_version") == 1
        and value.get("evidence_type") == "BUILDPROOF_GEMINI_PLANNER_CAPTURE"
        and value.get("fixture_id") == F06_ID
        and value.get("mode") == "LIVE_GEMINI"
        and value.get("status") == "LIVE_PLAN_EXECUTED"
        and value.get("explicit_live_flag") is True
        and value.get("sdk_call_attempted") is True
        and value.get("sdk_call_count") == 1
        and value.get("real_call_made") is True
        and value.get("test_double_used") is False
        and value.get("eligible_stack_evidence") is True
        and value.get("eligible_f06_materiality") is True
        and value.get("framework") == "Google GenAI SDK"
        and value.get("sdk") == "google-genai"
        and backend == "gemini_api"
        and _eligible_model(model)
        and value.get("redaction_count") == 0
        and _is_timestamp(value.get("started_at_utc"))
        and _is_timestamp(value.get("completed_at_utc"))
        and _is_timestamp(value.get("call_started_at_utc"))
        and _is_timestamp(value.get("call_completed_at_utc"))
        and all(_is_sha(value.get(name)) for name in ("fixture_snapshot_sha256", "checklist_sha256", "request_sha256", "response_sha256", "validated_plan_sha256"))
        and (value.get("response_id_sha256") is None or _is_sha(value.get("response_id_sha256")))
        and _canonical_input(path, value)
    ):
        return False
    if backend_binding is not None:
        return False
    expected_commit = provenance.get("expected_commit")
    if not (
        head is not None
        and provenance.get("repository_detected") is True
        and provenance.get("repository_root_matches") is True
        and provenance.get("root_comparison") == "RESOLVED_PATH_EQUALITY"
        and provenance.get("head_is_40hex") is True
        and provenance.get("clean") is True
        and provenance.get("dirty_entry_count") == 0
        and provenance.get("stable_during_capture") is True
        and provenance.get("eligible_live_provenance") is True
        and _is_commit(provenance.get("head_commit"))
        and _is_commit(expected_commit)
        and provenance.get("head_commit") == expected_commit == head
        and provenance.get("head_matches_expected_commit") is True
    ):
        return False
    started = provenance.get("capture_started")
    if not isinstance(started, dict) or not all(
        (
            started.get("repository_detected") is True,
            started.get("repository_root_matches") is True,
            started.get("head_is_40hex") is True,
            started.get("clean") is True,
            started.get("dirty_entry_count") == 0,
            started.get("eligible_live_provenance") is True,
            started.get("head_matches_expected_commit") is True,
            started.get("head_commit") == expected_commit,
            started.get("expected_commit") == expected_commit,
        )
    ):
        return False
    metadata = plan.get("metadata")
    tasks = plan.get("tasks")
    if not (
        plan.get("schema_version") == 1
        and plan.get("planner_mode") == "LIVE_GEMINI"
        and plan.get("model") == model
        and plan.get("framework") == "Google GenAI SDK"
        and plan.get("response_sha256") == value.get("response_sha256")
        and isinstance(metadata, dict)
        and metadata.get("backend") == backend
        and metadata.get("sdk") == "google-genai"
        and metadata.get("eligible_stack_evidence") is True
        and isinstance(tasks, list)
        and len(tasks) == 1
        and sha256_json(plan) == value.get("validated_plan_sha256")
    ):
        return False
    task = tasks[0]
    if not (
        isinstance(task, dict)
        and task.get("command") == DIRECT_F06_COMMAND
        and task.get("requirement_ids") == ["REQ_DOCUMENTED_ENTRYPOINT"]
        and task.get("dependency_ids") == []
        and task.get("cwd") == "."
    ):
        return False
    hashes = (
        "plan_sha256",
        "plan_file_sha256",
        "result_sha256",
        "ledger_head_sha256",
        "receipt_set_sha256",
        "evaluator_manifest_sha256",
    )
    receipt_hashes = execution.get("receipt_sha256")
    if not (
        execution.get("performed") is True
        and execution.get("fixture_id") == F06_ID
        and execution.get("plan_source") == "EXACT_VALIDATED_SINGLE_RESPONSE_NO_REPLAN"
        and execution.get("planner_reinvocation_count") == 0
        and execution.get("direct_verifier_selected") is True
        and execution.get("expected_verdict") == "HOLD"
        and execution.get("observed_verdict") == "HOLD"
        and execution.get("verdict_matches_expected") is True
        and execution.get("validated_plan_executed_exactly") is True
        and execution.get("result_hash_matches_terminal_event") is True
        and execution.get("plan_sha256") == value.get("validated_plan_sha256")
        and execution.get("receipt_count") == 1
        and execution.get("receipt_redaction_count") == 0
        and isinstance(receipt_hashes, list)
        and len(receipt_hashes) == 1
        and _is_sha(receipt_hashes[0])
        and all(_is_sha(execution.get(name)) for name in hashes)
        and execution.get("receipt_set_sha256") == sha256_json(sorted(receipt_hashes))
    ):
        return False
    manifest = root / "fixtures" / F06_ID / "manifest.json"
    try:
        manifest_hash = sha256_bytes(manifest.read_bytes())
    except OSError:
        return False
    return execution.get("evaluator_manifest_sha256") == manifest_hash


def _audit_f06(root: Path, head: str | None) -> tuple[dict[str, Any], dict[str, Any] | None]:
    candidates = _candidate_files(root, "evidence/live", "*.json")
    typed: list[tuple[Path, dict[str, Any], str]] = []
    malformed = 0
    for path in candidates:
        value, file_hash = _read_json(path)
        if value is None:
            malformed += 1
            continue
        if value.get("evidence_type") == "BUILDPROOF_GEMINI_PLANNER_CAPTURE" and value.get("fixture_id") == F06_ID:
            typed.append((path, value, file_hash or ""))
    live_attempts = [
        item
        for item in typed
        if item[1].get("explicit_live_flag") is True
        or item[1].get("sdk_call_attempted") is True
        or item[1].get("mode") == "LIVE_GEMINI"
    ]
    valid = [item for item in typed if _validate_f06(item[1], item[0], head, root)]
    if (
        len(valid) != 1
        or len(live_attempts) != 1
        or live_attempts[0][0] != valid[0][0]
    ):
        return _check(
            "live_gemini_f06",
            "live_evidence",
            HOLD,
            "EXACTLY_ONE_ELIGIBLE_F06_RECORD_REQUIRED",
            candidate_count=len(typed),
            eligible_record_count=len(valid),
            live_attempt_record_count=len(live_attempts),
            malformed_json_count=malformed,
        ), None
    path, value, file_hash = valid[0]
    return _check(
        "live_gemini_f06",
        "live_evidence",
        PASS,
        "F06_ONE_CALL_EXACT_PLAN_MATERIALITY_VERIFIED",
        backend=value["backend"],
        evidence_sha256=file_hash,
        model=value["model"],
        path=path.relative_to(root).as_posix(),
        source_commit=head,
    ), value


def _hash_bound_record(value: Mapping[str, Any]) -> Mapping[str, Any] | None:
    record = value.get("record")
    try:
        valid = bool(
            isinstance(record, dict)
            and _valid_unicode_json(record)
            and value.get("record_sha256") == sha256_json(record)
        )
    except (TypeError, ValueError, UnicodeEncodeError):
        valid = False
    return record if valid else None


def _single_record(
    root: Path,
    *,
    pattern: str,
    evidence_type: str,
    validator: Callable[[Mapping[str, Any], Mapping[str, Any], str | None], bool],
    head: str | None,
    check_id: str,
    group: str,
    pass_reason: str,
    hold_reason: str,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    candidates: list[tuple[Path, dict[str, Any], str]] = []
    malformed = 0
    for path in _candidate_files(root, "evidence", pattern):
        value, file_hash = _read_json(path)
        if value is None:
            malformed += 1
            continue
        if value.get("evidence_type") == evidence_type:
            candidates.append((path, value, file_hash or ""))
    valid: list[tuple[Path, dict[str, Any], str]] = []
    for path, value, file_hash in candidates:
        try:
            record = _hash_bound_record(value)
            accepted = bool(
                record is not None
                and _canonical_input(path, value)
                and validator(value, record, head)
            )
        except (KeyError, TypeError, ValueError, OverflowError, UnicodeEncodeError):
            accepted = False
        if accepted:
            valid.append((path, value, file_hash))
    if len(valid) != 1:
        return _check(
            check_id,
            group,
            HOLD,
            hold_reason,
            candidate_count=len(candidates),
            eligible_record_count=len(valid),
            malformed_json_count=malformed,
        ), None
    path, value, file_hash = valid[0]
    return _check(
        check_id,
        group,
        PASS,
        pass_reason,
        evidence_sha256=file_hash,
        path=path.relative_to(root).as_posix(),
        source_commit=head,
    ), value


def _base_record(value: Mapping[str, Any], record: Mapping[str, Any], head: str | None, *, status: str) -> bool:
    return bool(
        _is_json_int(value.get("schema_version"))
        and value.get("schema_version") == 1
        and value.get("status") == status
        and head is not None
        and record.get("source_commit") == head
        and _is_timestamp(record.get("observed_at_utc"))
    )


def _eligible_pair_provenance(record: Mapping[str, Any], head: str | None) -> bool:
    provenance = record.get("git_provenance")
    if not isinstance(provenance, dict) or head is None:
        return False
    if set(provenance) != {
        "capture_started",
        "capture_completed",
        "stable_during_capture",
    }:
        return False
    started = provenance.get("capture_started")
    completed = provenance.get("capture_completed")
    if not isinstance(started, dict) or not isinstance(completed, dict):
        return False
    expected_snapshot_keys = {
        "repository_detected",
        "repository_root_matches",
        "head_commit",
        "expected_commit",
        "head_matches_expected_commit",
        "clean",
        "dirty_entry_count",
        "eligible",
    }
    if set(started) != expected_snapshot_keys or set(completed) != expected_snapshot_keys:
        return False
    return bool(
        provenance.get("stable_during_capture") is True
        and all(
            snapshot.get("repository_detected") is True
            and snapshot.get("repository_root_matches") is True
            and snapshot.get("eligible") is True
            and snapshot.get("clean") is True
            and _is_json_int(snapshot.get("dirty_entry_count"))
            and snapshot.get("dirty_entry_count") == 0
            and snapshot.get("head_commit") == head
            and snapshot.get("expected_commit") == head
            and snapshot.get("head_matches_expected_commit") is True
            for snapshot in (started, completed)
        )
    )


def _eligible_public_provenance(record: Mapping[str, Any], head: str | None) -> bool:
    provenance = record.get("git_provenance")
    return bool(
        isinstance(provenance, dict)
        and head is not None
        and provenance.get("head_commit") == head
        and provenance.get("expected_commit") == head
        and provenance.get("clean_before") is True
        and provenance.get("clean_after") is True
        and provenance.get("stable_after_observation") is True
    )


def _validate_container(value: Mapping[str, Any], record: Mapping[str, Any], head: str | None) -> bool:
    image_uri_sha256 = record.get("image_uri_sha256")
    image_digest = record.get("image_digest")
    health = record.get("health_response")
    logs = record.get("logs")
    build_network = record.get("build_network")
    expected_network_scope = (
        "DOCKERFILE_BASE_IMAGE_PULLS_AND_PINNED_PYTHON_DEPENDENCY_DOWNLOADS"
    )
    external_actions = value.get("external_actions")
    if not isinstance(external_actions, list) or len(external_actions) != 4:
        return False
    health_action = external_actions[2]
    health_request_count = (
        health_action.get("request_count") if isinstance(health_action, dict) else None
    )
    if (
        not isinstance(health_request_count, int)
        or isinstance(health_request_count, bool)
        or not 1 <= health_request_count <= 20
    ):
        return False
    expected_external_actions = [
        {
            "kind": "LOCAL_CONTAINER_BUILD",
            "network_scope": expected_network_scope,
            "request_count": None,
            "request_count_instrumented": False,
            "cloud_action": False,
        },
        {
            "kind": "LOCAL_CONTAINER_RUN",
            "network_scope": "LOOPBACK_ONLY",
            "cloud_action": False,
        },
        {
            "kind": "LOOPBACK_HTTP_HEALTH",
            "request_count": health_request_count,
            "cloud_action": False,
        },
        {
            "kind": "LOOPBACK_HTTP_STATIC",
            "request_count": 1,
            "cloud_action": False,
        },
    ]
    engine_command_count = record.get("container_engine_command_count")
    return bool(
        _base_record(value, record, head, status="CONTAINER_SMOKE_VERIFIED")
        and value.get("evidence_type") == "BUILDPROOF_CONTAINER_SMOKE_CAPTURE"
        and value.get("container_smoke_verified") is True
        and value.get("mode") == "LOCAL_CONTAINER_SMOKE"
        and value.get("test_double_used") is False
        and external_actions == expected_external_actions
        and _is_sha(image_uri_sha256)
        and isinstance(image_digest, str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest)
        and "image_uri" not in record
        and record.get("build_exit_code") == 0
        and record.get("container_started") is True
        and record.get("non_root_verified") is True
        and record.get("cloud_actions_performed") == 0
        and isinstance(engine_command_count, int)
        and not isinstance(engine_command_count, bool)
        and engine_command_count > 0
        and record.get("loopback_http_request_count") == health_request_count + 1
        and record.get("app_image_pull_performed") is False
        and isinstance(build_network, dict)
        and build_network.get("authorized") is True
        and build_network.get("scope") == expected_network_scope
        and build_network.get("request_count") is None
        and build_network.get("request_count_instrumented") is False
        and _resolved(record.get("container_engine"))
        and isinstance(health, dict)
        and health.get("http_status") == 200
        and health.get("body") == {"status": "ok"}
        and isinstance(logs, dict)
        and _is_sha(record.get("logs_sha256"))
        and record.get("logs_sha256") == sha256_json(logs)
        and record.get("git_provenance_stable") is True
        and isinstance(record.get("git_provenance_before"), dict)
        and isinstance(record.get("git_provenance_after"), dict)
        and all(
            snapshot.get("eligible") is True
            and snapshot.get("clean") is True
            and snapshot.get("dirty_entry_count") == 0
            and snapshot.get("head_commit") == head
            and snapshot.get("expected_commit") == head
            and snapshot.get("head_matches_expected_commit") is True
            for snapshot in (
                record["git_provenance_before"],
                record["git_provenance_after"],
            )
        )
    )


def _validate_cloud(value: Mapping[str, Any], record: Mapping[str, Any], head: str | None) -> bool:
    service = record.get("service_description")
    logs = record.get("request_logs")
    revision = record.get("revision")
    run_id = record.get("f04_run_id")
    image_uri_sha256 = record.get("image_uri_sha256")
    image_digest = record.get("image_digest")
    planner_call = record.get("planner_call_binding")
    if not isinstance(run_id, str):
        return False
    service_host = (
        (urlparse(record.get("service_url")).hostname or "").lower()
        if isinstance(record.get("service_url"), str)
        else ""
    )
    if not (
        _base_record(value, record, head, status="LIVE_CLOUD_RUN_VERIFIED")
        and value.get("evidence_type") == "BUILDPROOF_CLOUD_RUN_CAPTURE"
        and value.get("gcp_evidence_verified") is True
        and value.get("eligible_cloud_run_evidence") is True
        and value.get("explicit_live_flag") is True
        and value.get("test_double_used") is False
        and value.get("gcloud_commands_executed") == 2
        and value.get("network_request_count") is None
        and value.get("network_request_count_instrumented") is False
        and value.get("external_actions") == {"read_only_queries": 2, "writes": 0}
        and _eligible_pair_provenance(record, head)
        and isinstance(service, dict)
        and isinstance(logs, list)
        and bool(logs)
        and _resolved(record.get("project_alias"))
        and _resolved(record.get("region"))
        and _resolved(record.get("service_name"))
        and record.get("fixture_id") == "F04_stale_readme_command"
        and _resolved(revision)
        and SAFE_LABEL.fullmatch(run_id or "")
        and _is_timestamp(record.get("ready_transition_at_utc"))
        and _https_url(record.get("service_url"))
        and service_host.endswith(".run.app")
        and _is_sha(record.get("project_id_sha256"))
        and _is_sha(image_uri_sha256)
        and isinstance(image_digest, str)
        and re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest)
        and "image_uri" not in record
        and record.get("service_description_sha256") == sha256_json(service)
        and record.get("request_logs_sha256") == sha256_json(logs)
        and service.get("service_name") == record.get("service_name")
        and service.get("revision") == revision
        and service.get("region") == record.get("region")
        and service.get("image_uri_sha256") == image_uri_sha256
        and service.get("image_digest") == image_digest
        and service.get("ready_transition_at_utc") == record.get("ready_transition_at_utc")
        and "image_uri" not in service
        and _is_sha(record.get("f06_evidence_sha256"))
        and isinstance(planner_call, dict)
        and record.get("planner_call_binding_sha256") == sha256_json(planner_call)
        and planner_call.get("backend") in {"gemini_api", "vertex"}
        and _eligible_model(planner_call.get("model"))
        and _is_sha(planner_call.get("response_sha256"))
        and _is_timestamp(planner_call.get("call_started_at_utc"))
        and planner_call.get("f06_evidence_sha256") == record.get("f06_evidence_sha256")
    ):
        return False
    vertex = record.get("vertex_model_call")
    if planner_call.get("backend") == "vertex":
        if not (
            isinstance(vertex, dict)
            and record.get("vertex_model_call_sha256") == sha256_json(vertex)
            and vertex.get("backend") == "vertex"
            and vertex.get("model") == planner_call.get("model")
            and vertex.get("response_sha256") == planner_call.get("response_sha256")
            and vertex.get("call_started_at_utc") == planner_call.get("call_started_at_utc")
            and vertex.get("f06_evidence_sha256") == record.get("f06_evidence_sha256")
            and vertex.get("project_alias") == record.get("project_alias")
            and _resolved(vertex.get("location"))
        ):
            return False
    elif vertex is not None or "vertex_model_call_sha256" in record:
        return False
    expected_log_keys = {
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
        "revision",
        "timestamp_utc",
        "entry_sha256",
    }
    if len(logs) != 2:
        return False
    for item in logs:
        if not isinstance(item, dict) or set(item) != expected_log_keys:
            return False
        content = {key: child for key, child in item.items() if key != "entry_sha256"}
        observation = {
            key: child
            for key, child in item.items()
            if key
            not in {"entry_sha256", "observation_sha256", "revision", "timestamp_utc"}
        }
        decisions = item.get("requirement_decisions")
        if not (
            item.get("buildproof_event") == "BUILDPROOF_RUN_OBSERVATION_V1"
            and item.get("action") in {"START_RUN_RETURNED", "RESUME_RUN_RETURNED"}
            and item.get("fixture_id") == "F04_stale_readme_command"
            and record.get("fixture_id") == item.get("fixture_id")
            and item.get("revision") == revision
            and item.get("run_id") == run_id
            and _is_timestamp(item.get("timestamp_utc"))
            and item.get("planner_mode") == "LIVE_GEMINI"
            and _eligible_model(item.get("model"))
            and item.get("framework") == "Google GenAI SDK"
            and item.get("backend") == planner_call.get("backend")
            and item.get("sdk") == "google-genai"
            and item.get("eligible_stack_evidence") is True
            and _is_sha(item.get("response_sha256"))
            and (
                item.get("response_id_sha256") is None
                or _is_sha(item.get("response_id_sha256"))
            )
            and _is_sha(item.get("plan_sha256"))
            and _is_sha(item.get("receipt_set_sha256"))
            and _is_sha(item.get("final_ledger_head_sha256"))
            and isinstance(decisions, list)
            and item.get("requirement_decisions_sha256") == sha256_json(decisions)
            and item.get("observation_sha256") == sha256_json(observation)
            and item.get("entry_sha256") == sha256_json(content)
        ):
            return False
    starts = [item for item in logs if item["action"] == "START_RUN_RETURNED"]
    resumes = [item for item in logs if item["action"] == "RESUME_RUN_RETURNED"]
    if len(starts) != 1 or len(resumes) != 1:
        return False
    started, resumed = starts[0], resumes[0]
    shared = (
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
    expected_decisions = [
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
    return bool(
        all(started.get(key) == resumed.get(key) for key in shared)
        and started.get("status") == "INTERRUPTED_AFTER_DURABLE_CHECKPOINT"
        and started.get("receipt_count") == 1
        and not isinstance(started.get("receipt_count"), bool)
        and started.get("result_sha256") is None
        and started.get("verdict") is None
        and started.get("requirement_decisions") == []
        and resumed.get("status") == "COMPLETE"
        and resumed.get("receipt_count") == 3
        and not isinstance(resumed.get("receipt_count"), bool)
        and _is_sha(resumed.get("result_sha256"))
        and resumed.get("verdict") == "HOLD"
        and resumed.get("requirement_decisions") == expected_decisions
        and started["timestamp_utc"] <= resumed["timestamp_utc"]
    )


# Cloud Run and the local container smoke are retained as legacy validators
# above, but they are not qualifying gates for the ZERO_COST_ONLY lane.  The
# primary Google Cloud contract is the read-only capture emitted by
# ``capture_zero_cost_cloud_evidence.py`` after an already-completed, real
# Gemini + Firestore F04 run.
def _validate_legacy_summary_zero_cost_firestore(
    value: Mapping[str, Any],
    record: Mapping[str, Any],
    head: str | None,
) -> bool:
    """Validate one bounded Gemini/Firestore capture without widening its claim.

    The producer deliberately reports ``zero_cost_stack_verified=false``: its
    billing observations cover the later read-only capture window, not the
    earlier Gemini call, and API-key ownership is not provider-verified.  This
    validator therefore proves only the integrated F04 execution plus real
    Firestore state and a billing-disabled capture window.  The separate human
    and publication gates remain mandatory.
    """

    expected_value_keys = {
        "schema_version",
        "evidence_type",
        "status",
        "eligible_zero_cost_cloud_evidence",
        "eligible_firestore_evidence",
        "zero_cost_stack_verified",
        "gcp_evidence_verified",
        "submission_qualification_status",
        "submission_qualification_reason",
        "qualifying_projection_schema_version",
        "recomputable_workflow_projections_present",
        "future_live_required_projections",
        "test_double_used",
        "test_double_gate",
        "external_actions",
        "simulated_read_only_requests",
        "subprocess_invocation_count",
        "subprocess_invocation_count_instrumented",
        "subprocess_invocation_count_scope",
        "network_command_count",
        "network_command_count_instrumented",
        "application_http_get_request_count",
        "application_http_get_request_count_instrumented",
        "network_request_count",
        "network_request_count_instrumented",
        "network_request_count_lower_bound",
        "credential_refresh_request_count",
        "credential_refresh_request_count_instrumented",
        "record",
        "record_sha256",
    }
    expected_record_keys = {
        "source_commit",
        "observed_at_utc",
        "project_alias",
        "project_id_sha256",
        "database",
        "namespace",
        "billing_observations",
        "billing_temporal_scope",
        "billing_workflow_enclosure",
        "firestore_observed_at_utc",
        "firestore_document_timestamps",
        "run_binding",
        "run_binding_sha256",
        "recomputable_workflow_projections",
        "missing_qualifying_projections",
        "git_provenance",
        "cloud_shell_marker_observed_not_evidence",
        "claim_boundary",
    }
    expected_run_keys = {
        "fixture_id",
        "run_id",
        "status",
        "verdict",
        "planner_mode",
        "backend",
        "model",
        "framework",
        "sdk",
        "test_double",
        "plan_sha256",
        "result_sha256",
        "final_ledger_head_sha256",
        "response_sha256",
        "response_id_sha256",
        "configured_project_id_sha256",
        "configured_project_binding",
        "same_project_operator_confirmed",
        "same_project_provider_verified",
        "adaptive_direct_verifier_selected",
        "shallow_handoff_check_selected",
        "first_receipt_checkpoint_binding",
        "event_count",
        "event_set_sha256",
        "receipt_count",
        "receipt_set_sha256",
        "interruption_event_count",
        "resume_skip_event_count",
        "requirement_decisions",
        "requirement_decisions_sha256",
        "inspect_observed_at_utc",
    }
    if set(value) != expected_value_keys or set(record) != expected_record_keys:
        return False

    actions = value.get("external_actions")
    run = record.get("run_binding")
    billing = record.get("billing_observations")
    timestamps = record.get("firestore_document_timestamps")
    project_hash = record.get("project_id_sha256")
    request_count = value.get("application_http_get_request_count")
    if not (
        _base_record(
            value,
            record,
            head,
            status="FIRESTORE_READ_VERIFIED_BILLING_DISABLED_AT_CAPTURE",
        )
        and value.get("evidence_type") == "BUILDPROOF_ZERO_COST_FIRESTORE_CAPTURE"
        and value.get("eligible_zero_cost_cloud_evidence") is False
        and value.get("eligible_firestore_evidence") is True
        and value.get("zero_cost_stack_verified") is False
        and value.get("gcp_evidence_verified") is True
        and value.get("submission_qualification_status") == HOLD
        and value.get("submission_qualification_reason")
        == ZERO_COST_SUBMISSION_HOLD_REASON
        and value.get("qualifying_projection_schema_version") is None
        and value.get("recomputable_workflow_projections_present") is False
        and value.get("future_live_required_projections")
        == list(FUTURE_LIVE_REQUIRED_PROJECTIONS)
        and value.get("test_double_used") is False
        and value.get("test_double_gate") == "NOT_APPLICABLE"
        and isinstance(actions, dict)
        and set(actions)
        == {
            "accounting_scope",
            "explicit_native_read_only_application_gets",
            "cloud_writes",
            "gemini_calls",
            "deployments",
        }
        and actions.get("accounting_scope")
        == "THIS_CAPTURE_PRODUCER_ONLY_AFTER_EXISTING_RUN"
        and isinstance(request_count, int)
        and not isinstance(request_count, bool)
        and 6 <= request_count <= 256
        and all(
            _is_json_int(actions.get(name))
            for name in (
                "explicit_native_read_only_application_gets",
                "cloud_writes",
                "gemini_calls",
                "deployments",
            )
        )
        and actions.get("explicit_native_read_only_application_gets") == request_count
        and actions.get("cloud_writes") == 0
        and actions.get("gemini_calls") == 0
        and actions.get("deployments") == 0
        and all(
            _is_json_int(value.get(name))
            for name in (
                "simulated_read_only_requests",
                "subprocess_invocation_count",
                "network_command_count",
                "network_request_count_lower_bound",
            )
        )
        and value.get("simulated_read_only_requests") == 0
        and value.get("subprocess_invocation_count") == 6
        and value.get("subprocess_invocation_count_instrumented") is True
        and value.get("subprocess_invocation_count_scope")
        == "EXPLICIT_PRODUCER_CALLS_ONLY"
        and value.get("network_command_count") == 0
        and value.get("network_command_count_instrumented") is True
        and value.get("application_http_get_request_count_instrumented") is True
        and value.get("network_request_count") is None
        and value.get("network_request_count_instrumented") is False
        and value.get("network_request_count_lower_bound") == request_count
        and value.get("credential_refresh_request_count") is None
        and value.get("credential_refresh_request_count_instrumented") is False
        and _eligible_pair_provenance(record, head)
        and _is_sha(project_hash)
        and record.get("project_alias") == f"project-sha256-{project_hash[:16]}"
        and record.get("database") == "(default)"
        and isinstance(record.get("namespace"), str)
        and re.fullmatch(r"[a-z][a-z0-9_]{0,62}", record["namespace"])
        and record.get("billing_temporal_scope")
        == "CAPTURE_WINDOW_ONLY_NOT_RETROACTIVE_TO_THE_EXISTING_GEMINI_CALL"
        and isinstance(record.get("billing_workflow_enclosure"), dict)
        and set(record["billing_workflow_enclosure"])
        == {
            "capture_started_after_existing_f04_completed",
            "f06_call_enclosed",
            "f04_workflow_enclosed",
        }
        and record["billing_workflow_enclosure"].get(
            "capture_started_after_existing_f04_completed"
        )
        is True
        and record["billing_workflow_enclosure"].get("f06_call_enclosed") is False
        and record["billing_workflow_enclosure"].get("f04_workflow_enclosed")
        is False
        and record.get("recomputable_workflow_projections") is None
        and record.get("missing_qualifying_projections")
        == list(FUTURE_LIVE_REQUIRED_PROJECTIONS)
        and isinstance(record.get("cloud_shell_marker_observed_not_evidence"), bool)
        and record.get("claim_boundary")
        == (
            "FIRESTORE_READ_AND_LOOPBACK_RUN_MATCHED_WITH_BILLING_DISABLED_ONLY_DURING_"
            "CAPTURE;API_KEY_PROJECT_OWNERSHIP_AND_ZERO_COST_STACK_NOT_PROVIDER_VERIFIED;"
            "NO_GEMINI_CALL_DATABASE_CREATION_API_ENABLEMENT_DEPLOYMENT_OR_CLOUD_WRITE_"
            "BY_THIS_CAPTURE_PRODUCER"
        )
        and isinstance(run, dict)
        and set(run) == expected_run_keys
        and record.get("run_binding_sha256") == sha256_json(run)
        and isinstance(billing, list)
        and len(billing) == 2
        and isinstance(timestamps, dict)
        and set(timestamps) == {"run", "events", "receipts"}
    ):
        return False

    expected_billing_keys = {
        "phase",
        "billing_enabled",
        "observed_at_utc",
        "application_request_count",
    }
    for index, phase in enumerate(("before", "after")):
        item = billing[index]
        if not (
            isinstance(item, dict)
            and set(item) == expected_billing_keys
            and item.get("phase") == phase
            and item.get("billing_enabled") is False
            and _is_json_int(item.get("application_request_count"))
            and item.get("application_request_count") == 1
            and _is_timestamp(item.get("observed_at_utc"))
        ):
            return False

    first_binding = run.get("first_receipt_checkpoint_binding")
    if not isinstance(first_binding, dict):
        return False
    first_binding_content = {
        key: child
        for key, child in first_binding.items()
        if key != "binding_sha256"
    }
    if not (
        set(first_binding)
        == {
            "task_id",
            "idempotency_key",
            "receipt_sha256",
            "commit_event_sha256",
            "interruption_event_sha256",
            "resume_skip_event_sha256",
            "binding_sha256",
        }
        and _resolved(first_binding.get("task_id"))
        and all(
            _is_sha(first_binding.get(name))
            for name in (
                "idempotency_key",
                "receipt_sha256",
                "commit_event_sha256",
                "interruption_event_sha256",
                "resume_skip_event_sha256",
            )
        )
        and first_binding.get("binding_sha256") == sha256_json(first_binding_content)
        and run.get("fixture_id") == F04_ID
        and isinstance(run.get("run_id"), str)
        and re.fullmatch(r"[0-9a-f]{32}", run["run_id"])
        and run.get("status") == "COMPLETE"
        and run.get("verdict") == "HOLD"
        and run.get("planner_mode") == "LIVE_GEMINI"
        and run.get("backend") == "gemini_api"
        and _eligible_model(run.get("model"))
        and run.get("framework") == "Google GenAI SDK"
        and run.get("sdk") == "google-genai"
        and run.get("test_double") is False
        and all(
            _is_sha(run.get(name))
            for name in (
                "plan_sha256",
                "result_sha256",
                "final_ledger_head_sha256",
                "response_sha256",
                "response_id_sha256",
                "configured_project_id_sha256",
                "event_set_sha256",
                "receipt_set_sha256",
            )
        )
        and run.get("configured_project_id_sha256") == project_hash
        and run.get("configured_project_binding")
        == "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
        and run.get("same_project_operator_confirmed") is True
        and run.get("same_project_provider_verified") is False
        and run.get("adaptive_direct_verifier_selected") is True
        and run.get("shallow_handoff_check_selected") is False
        and all(
            _is_json_int(run.get(name))
            for name in (
                "event_count",
                "receipt_count",
                "interruption_event_count",
                "resume_skip_event_count",
            )
        )
        and run.get("event_count") == 10
        and run.get("receipt_count") == 3
        and run.get("interruption_event_count") == 1
        and run.get("resume_skip_event_count") == 1
        and run.get("requirement_decisions") == EXPECTED_F04_DECISIONS
        and run.get("requirement_decisions_sha256")
        == sha256_json(EXPECTED_F04_DECISIONS)
        and _is_timestamp(run.get("inspect_observed_at_utc"))
    ):
        return False

    run_times = timestamps.get("run")
    event_times = timestamps.get("events")
    receipt_times = timestamps.get("receipts")
    timestamp_records = (
        [run_times]
        + event_times
        + receipt_times
        if isinstance(event_times, list) and isinstance(receipt_times, list)
        else []
    )
    if not (
        isinstance(run_times, dict)
        and isinstance(event_times, list)
        and isinstance(receipt_times, list)
        and len(event_times) == run["event_count"]
        and len(receipt_times) == run["receipt_count"]
        and len(timestamp_records) == 1 + run["event_count"] + run["receipt_count"]
    ):
        return False
    document_updates: list[datetime] = []
    for item in timestamp_records:
        created = (
            _timestamp_utc(item.get("create_time_utc"))
            if isinstance(item, dict)
            else None
        )
        updated = (
            _timestamp_utc(item.get("update_time_utc"))
            if isinstance(item, dict)
            else None
        )
        if not (
            isinstance(item, dict)
            and set(item) == {"create_time_utc", "update_time_utc"}
            and created is not None
            and updated is not None
            and created <= updated
        ):
            return False
        document_updates.append(updated)

    before = _timestamp_utc(billing[0]["observed_at_utc"])
    firestore_observed = _timestamp_utc(record.get("firestore_observed_at_utc"))
    inspect_observed = _timestamp_utc(run["inspect_observed_at_utc"])
    after = _timestamp_utc(billing[1]["observed_at_utc"])
    captured = _timestamp_utc(record.get("observed_at_utc"))
    return bool(
        None not in {before, firestore_observed, inspect_observed, after, captured}
        and before <= firestore_observed <= inspect_observed <= after <= captured
        and all(item <= firestore_observed for item in document_updates)
    )


def _exact_object(value: Any, keys: set[str]) -> bool:
    return isinstance(value, dict) and set(value) == keys


def _utc_text(value: Any) -> datetime | None:
    """Accept an explicit UTC timestamp, never an offset-local lookalike."""

    if not isinstance(value, str) or not (
        value.endswith("Z") or value.endswith("+00:00")
    ):
        return None
    return _timestamp_utc(value)


def _bounded_integrated_payload(value: Any) -> bool:
    """Reject fields and strings that can launder secrets or host provenance."""

    if isinstance(value, dict):
        return all(
            isinstance(key, str)
            and key.lower() not in INTEGRATED_FORBIDDEN_KEYS
            and _bounded_integrated_payload(child)
            for key, child in value.items()
        )
    if isinstance(value, list):
        return all(_bounded_integrated_payload(child) for child in value)
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, str):
        lowered = value.lower()
        return bool(
            len(value) <= 256_000
            and "http://" not in lowered
            and "https://" not in lowered
            and re.search(
                r"(?i)(?:^|[\s\"'=])(?:[a-z]:[\\/]|\\\\|/(?:home|users|tmp|var)/)",
                value,
            )
            is None
            and re.search(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", value)
            is None
            and re.search(r"AIza[0-9A-Za-z_-]{20,}", value) is None
        )
    return value is None or type(value) in {bool, int}


def _validate_integrated_provenance(
    value: Any,
    head: str | None,
    tree: str | None,
) -> bool:
    if not _exact_object(
        value,
        {
            "source_commit",
            "source_tree",
            "capture_started",
            "capture_completed",
            "endpoint_observations_match",
        },
    ):
        return False
    if head is None or tree is None or not _is_commit(tree):
        return False
    snapshots = (value["capture_started"], value["capture_completed"])
    expected = {
        "repository_detected",
        "repository_root_matches",
        "head_commit",
        "expected_commit",
        "tree_sha256",
        "clean",
        "dirty_entry_count",
        "eligible",
    }
    return bool(
        value.get("source_commit") == head
        and value.get("source_tree") == tree
        and value.get("endpoint_observations_match") is True
        and all(
            _exact_object(snapshot, expected)
            and snapshot.get("repository_detected") is True
            and snapshot.get("repository_root_matches") is True
            and snapshot.get("head_commit") == head
            and snapshot.get("expected_commit") == head
            and snapshot.get("tree_sha256") == tree
            and snapshot.get("clean") is True
            and _is_json_int(snapshot.get("dirty_entry_count"))
            and snapshot.get("dirty_entry_count") == 0
            and snapshot.get("eligible") is True
            for snapshot in snapshots
        )
        and snapshots[0] == snapshots[1]
    )


def _integrated_source_eligibility_flag_count(value: Mapping[str, Any]) -> int:
    """Count source assertions; never interpret them as auditor eligibility."""

    return sum(value.get(field) is True for field in INTEGRATED_SOURCE_ELIGIBILITY_FIELDS)


def _validate_integrated_contract_preflight(
    value: Mapping[str, Any],
    record: Mapping[str, Any],
    head: str | None,
    tree: str | None,
) -> bool:
    """Recognize the inert schema-v2 contract without treating it as evidence."""

    expected_value_keys = {
        "schema_version",
        "evidence_type",
        "capture_kind",
        "status",
        "submission_qualification_status",
        "submission_qualification_reason",
        "technical_capture_complete",
        "technical_projection_schema_version",
        "qualifying_projection_schema_version",
        "eligible_competition_stack_evidence",
        "eligible_gemini_evidence",
        "eligible_firestore_evidence",
        "recomputable_workflow_projections_present",
        "four_billing_boundaries_verified",
        "eligible_integrated_zero_cost_evidence",
        "zero_cost_stack_verified",
        "provider_key_project_binding_verified",
        "live_execution_supported",
        "live_execution_attempted",
        "test_double_execution_attempted",
        "test_double_used",
        "injected_components_used",
        "external_actions",
        "simulated_actions",
        "record",
        "record_sha256",
    }
    expected_record_keys = {
        "source_commit",
        "git_preflight_binding",
        "required_sequence",
        "required_billing_observations",
        "required_workflows",
        "real_runner_status",
    }
    external_action_keys = {
        "billing_api_read_invocation_count",
        "gemini_sdk_generate_content_invocation_count",
        "f06_gemini_sdk_invocation_count",
        "f04_gemini_sdk_invocation_count",
        "f04_resume_gemini_sdk_invocation_count",
        "firestore_provider_read_invocation_count",
        "loopback_inspect_request_count",
        "network_request_count",
        "network_request_count_instrumented",
        "billing_mutation_count",
        "deployment_count",
        "injected_probe_invocation_count",
    }
    provenance_keys = {
        "repository_detected",
        "repository_root_matches",
        "head_commit",
        "expected_commit",
        "tree_sha256",
        "clean",
        "dirty_entry_count",
        "eligible",
    }
    actions = value.get("external_actions")
    provenance = record.get("git_preflight_binding")
    billing = record.get("required_billing_observations")
    expected_billing = [
        {
            "observation_id": observation_id,
            "sequence": sequence,
            "workflow_id": workflow_id,
            "boundary": boundary,
            "required_http_status": 200,
            "required_billing_enabled": False,
        }
        for sequence, (observation_id, workflow_id, boundary) in enumerate(
            (
                ("B01_BEFORE_F06", F06_ID, "BEFORE"),
                ("B02_AFTER_F06", F06_ID, "AFTER"),
                ("B03_BEFORE_F04", F04_ID, "BEFORE"),
                ("B04_AFTER_F04", F04_ID, "AFTER"),
            ),
            start=1,
        )
    ]
    false_fields = (
        "technical_capture_complete",
        "eligible_competition_stack_evidence",
        "eligible_gemini_evidence",
        "eligible_firestore_evidence",
        "recomputable_workflow_projections_present",
        "four_billing_boundaries_verified",
        "eligible_integrated_zero_cost_evidence",
        "zero_cost_stack_verified",
        "provider_key_project_binding_verified",
        "live_execution_supported",
        "live_execution_attempted",
        "test_double_execution_attempted",
        "test_double_used",
        "injected_components_used",
    )
    return bool(
        _exact_object(value, expected_value_keys)
        and _exact_object(record, expected_record_keys)
        and _is_json_int(value.get("schema_version"))
        and value.get("schema_version") == INTEGRATED_CAPTURE_SCHEMA_VERSION
        and value.get("evidence_type") == INTEGRATED_CAPTURE_TYPE
        and value.get("capture_kind") == "CONTRACT_PREFLIGHT"
        and value.get("status") == "PREFLIGHT_NO_EXTERNAL_ACTION"
        and value.get("submission_qualification_status") == HOLD
        and value.get("submission_qualification_reason") == "NO_LIVE_INTEGRATED_CAPTURE"
        and all(value.get(field) is False for field in false_fields)
        and _integrated_source_eligibility_flag_count(value) == 0
        and value.get("technical_projection_schema_version") is None
        and value.get("qualifying_projection_schema_version") is None
        and value.get("simulated_actions") is None
        and value.get("record") is record
        and value.get("record_sha256") == sha256_json(record)
        and _exact_object(actions, external_action_keys)
        and actions.get("network_request_count_instrumented") is True
        and all(
            _is_json_int(actions.get(key)) and actions.get(key) == 0
            for key in external_action_keys - {"network_request_count_instrumented"}
        )
        and _exact_object(provenance, provenance_keys)
        and head is not None
        and tree is not None
        and provenance.get("repository_detected") is True
        and provenance.get("repository_root_matches") is True
        and provenance.get("head_commit") == head
        and provenance.get("expected_commit") == head
        and provenance.get("tree_sha256") == tree
        and provenance.get("clean") is True
        and _is_json_int(provenance.get("dirty_entry_count"))
        and provenance.get("dirty_entry_count") == 0
        and provenance.get("eligible") is True
        and record.get("source_commit") == head
        and record.get("required_sequence") == list(INTEGRATED_EXECUTION_STEPS)
        and billing == expected_billing
        and record.get("required_workflows")
        == [
            "F06_REAL_GEMINI_EXACT_PLAN_EXECUTION",
            "F04_REAL_GEMINI_FIRESTORE_PROCESS_RESTART_IDEMPOTENT_RESUME",
        ]
        and record.get("real_runner_status") == "NOT_REVIEWED_FAIL_CLOSED"
        and _bounded_integrated_payload(value)
    )


def _validate_integrated_checklist(value: Any, fixture_id: str) -> bool:
    if not _exact_object(value, {"schema_version", "fixture_id", "requirements"}):
        return False
    requirements = value.get("requirements")
    if not (
        _is_json_int(value.get("schema_version"))
        and value.get("schema_version") == 1
        and value.get("fixture_id") == fixture_id
        and isinstance(requirements, list)
        and requirements
    ):
        return False
    expected_keys = {
        "requirement_id",
        "description",
        "mandatory",
        "dependencies",
        "allowed_commands",
        "expected_exit_code",
        "required_artifacts",
        "timeout_seconds",
        "evidence_policy",
    }
    ids: list[str] = []
    for requirement in requirements:
        if not _exact_object(requirement, expected_keys):
            return False
        allowed = requirement.get("allowed_commands")
        dependencies = requirement.get("dependencies")
        artifacts = requirement.get("required_artifacts")
        requirement_id = requirement.get("requirement_id")
        if not (
            isinstance(requirement_id, str)
            and SAFE_LABEL.fullmatch(requirement_id)
            and _substantive(requirement.get("description"), 10)
            and type(requirement.get("mandatory")) is bool
            and isinstance(dependencies, list)
            and all(isinstance(item, str) and SAFE_LABEL.fullmatch(item) for item in dependencies)
            and isinstance(allowed, list)
            and allowed
            and all(
                isinstance(command, list)
                and command
                and command[0] == "{python}"
                and all(isinstance(item, str) and item for item in command)
                for command in allowed
            )
            and _is_json_int(requirement.get("expected_exit_code"))
            and isinstance(artifacts, list)
            and all(isinstance(item, str) and _resolved(item) for item in artifacts)
            and _is_json_int(requirement.get("timeout_seconds"))
            and 1 <= requirement["timeout_seconds"] <= 30
            and _resolved(requirement.get("evidence_policy"))
        ):
            return False
        ids.append(requirement_id)
    return len(ids) == len(set(ids)) and all(
        set(requirement["dependencies"]).issubset(ids) for requirement in requirements
    )


def _validate_integrated_task(value: Any) -> bool:
    if not _exact_object(
        value,
        {
            "task_id",
            "requirement_ids",
            "dependency_ids",
            "command",
            "cwd",
            "timeout_seconds",
            "rationale",
        },
    ):
        return False
    command = value.get("command")
    requirements = value.get("requirement_ids")
    dependencies = value.get("dependency_ids")
    return bool(
        isinstance(value.get("task_id"), str)
        and SAFE_LABEL.fullmatch(value["task_id"])
        and isinstance(requirements, list)
        and requirements
        and all(isinstance(item, str) and SAFE_LABEL.fullmatch(item) for item in requirements)
        and len(requirements) == len(set(requirements))
        and isinstance(dependencies, list)
        and all(isinstance(item, str) and SAFE_LABEL.fullmatch(item) for item in dependencies)
        and len(dependencies) == len(set(dependencies))
        and isinstance(command, list)
        and command
        and command[0] == "{python}"
        and all(isinstance(item, str) and item for item in command)
        and value.get("cwd") == "."
        and _is_json_int(value.get("timeout_seconds"))
        and 1 <= value["timeout_seconds"] <= 30
        and isinstance(value.get("rationale"), str)
        and 1 <= len(value["rationale"]) <= 2_000
    )


def _validate_integrated_plan(
    value: Any,
    *,
    fixture_id: str,
    model: str,
    project_hash: str,
    provider_response_sha256: str,
    response_id_sha256: str,
    expected_task_count: int,
    test_double_mode: bool,
) -> bool:
    if not _exact_object(
        value,
        {
            "schema_version",
            "planner_mode",
            "model",
            "framework",
            "tasks",
            "response_sha256",
            "metadata",
        },
    ):
        return False
    metadata = value.get("metadata")
    tasks = value.get("tasks")
    if not (
        _is_json_int(value.get("schema_version"))
        and value.get("schema_version") == 1
        and value.get("planner_mode") == "LIVE_GEMINI"
        and value.get("model") == model
        and value.get("framework") == "Google GenAI SDK"
        and value.get("response_sha256") == provider_response_sha256
        and isinstance(tasks, list)
        and len(tasks) == expected_task_count
        and all(_validate_integrated_task(task) for task in tasks)
        and len({task["task_id"] for task in tasks}) == expected_task_count
        and _exact_object(
            metadata,
            {
                "backend",
                "configured_project_binding",
                "configured_project_id_sha256",
                "eligible_stack_evidence",
                "inventory_sha256",
                "response_id_sha256",
                "sdk",
                "test_double",
            },
        )
        and metadata.get("backend") == "gemini_api"
        and metadata.get("configured_project_binding")
        == "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
        and metadata.get("configured_project_id_sha256") == project_hash
        and metadata.get("eligible_stack_evidence") is (not test_double_mode)
        and _is_sha(metadata.get("inventory_sha256"))
        and metadata.get("response_id_sha256") == response_id_sha256
        and metadata.get("sdk") == "google-genai"
        and metadata.get("test_double") is test_double_mode
    ):
        return False
    task_ids = {task["task_id"] for task in tasks}
    return all(set(task["dependency_ids"]).issubset(task_ids) for task in tasks) and bool(fixture_id)


def _portable_path_map(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    for path, digest in value.items():
        if not (
            isinstance(path, str)
            and re.fullmatch(r"[A-Za-z0-9._/-]{1,512}", path)
            and "\\" not in path
            and ":" not in path
            and not path.startswith("/")
            and all(part not in {"", ".", ".."} for part in path.split("/"))
            and (digest is None or _is_sha(digest))
        ):
            return False
    return True


def _validate_portable_receipt_v2(
    value: Any,
    *,
    task: Mapping[str, Any],
    run_id: str,
    fixture_id: str,
    fixture_sha256: str,
    checklist_sha256: str,
    plan_sha256: str,
) -> bool:
    keys = {
        "schema_version",
        "projection_type",
        "source_receipt_schema_version",
        "source_receipt_sha256",
        "run_id",
        "fixture_id",
        "fixture_sha256",
        "checklist_sha256",
        "plan_sha256",
        "task_id",
        "task_sha256",
        "idempotency_key",
        "semantic_command",
        "command_sha256",
        "requirement_ids",
        "previous_event_sha256",
        "started_unix_ns",
        "completed_unix_ns",
        "duration_ms",
        "exit_code",
        "timed_out",
        "stdout_sha256",
        "stderr_sha256",
        "artifact_hashes",
        "redaction_count",
        "portable_receipt_sha256",
    }
    if not _exact_object(value, keys):
        return False
    command = value.get("semantic_command")
    requirement_ids = value.get("requirement_ids")
    duration = value.get("duration_ms")
    if not (
        _is_json_int(value.get("schema_version"))
        and value.get("schema_version") == 1
        and value.get("projection_type") == "BUILDPROOF_PORTABLE_RECEIPT"
        and _is_json_int(value.get("source_receipt_schema_version"))
        and value.get("source_receipt_schema_version") == 1
        and all(
            _is_sha(value.get(field))
            for field in (
                "source_receipt_sha256",
                "fixture_sha256",
                "checklist_sha256",
                "plan_sha256",
                "task_sha256",
                "idempotency_key",
                "command_sha256",
                "previous_event_sha256",
                "stdout_sha256",
                "stderr_sha256",
                "portable_receipt_sha256",
            )
        )
        and value.get("run_id") == run_id
        and value.get("fixture_id") == fixture_id
        and value.get("fixture_sha256") == fixture_sha256
        and value.get("checklist_sha256") == checklist_sha256
        and value.get("plan_sha256") == plan_sha256
        and value.get("task_id") == task.get("task_id")
        and value.get("task_sha256") == sha256_json(task)
        and isinstance(command, list)
        and command == task.get("command")
        and value.get("command_sha256") == sha256_json(command)
        and isinstance(requirement_ids, list)
        and requirement_ids == task.get("requirement_ids")
        and _is_json_int(value.get("started_unix_ns"))
        and _is_json_int(value.get("completed_unix_ns"))
        and 0 <= value["started_unix_ns"] <= value["completed_unix_ns"]
        and type(duration) in {int, float}
        and math.isfinite(duration)
        and duration >= 0
        and duration
        == round((value["completed_unix_ns"] - value["started_unix_ns"]) / 1_000_000, 3)
        and _is_json_int(value.get("exit_code"))
        and type(value.get("timed_out")) is bool
        and _portable_path_map(value.get("artifact_hashes"))
        and _is_json_int(value.get("redaction_count"))
        and value.get("redaction_count") == 0
    ):
        return False
    expected_key = sha256_json(
        {
            "run_id": run_id,
            "task": task,
            "fixture_sha256": fixture_sha256,
            "checklist_sha256": checklist_sha256,
            "plan_sha256": plan_sha256,
        }
    )
    unsigned = {key: child for key, child in value.items() if key != "portable_receipt_sha256"}
    return bool(
        value.get("idempotency_key") == expected_key
        and value.get("portable_receipt_sha256") == sha256_json(unsigned)
    )


def _safe_usage_projection(value: Any) -> bool:
    allowed = {
        "cached_content_token_count",
        "candidates_token_count",
        "prompt_token_count",
        "thoughts_token_count",
        "tool_use_prompt_token_count",
        "total_token_count",
    }
    return value is None or bool(
        isinstance(value, dict)
        and value
        and set(value).issubset(allowed)
        and all(_is_json_int(item) and item >= 0 for item in value.values())
    )


def _validate_f06_result_and_events(
    *,
    result: Any,
    result_file_sha256: str,
    events: Any,
    plan: Mapping[str, Any],
    plan_sha256: str,
    fixture_sha256: str,
    checklist_sha256: str,
    receipt: Mapping[str, Any],
) -> tuple[bool, str | None]:
    run_id = "live-evidence-f06-single-response"
    if not isinstance(events, list) or len(events) != 4:
        return False, None
    event_types = (
        "PLAN_ACCEPTED",
        "TASK_STARTED",
        "TASK_RECEIPT_COMMITTED",
        "RUN_VERDICT_EMITTED",
    )
    previous = "0" * 64
    for sequence, (event, event_type) in enumerate(zip(events, event_types, strict=True), start=1):
        if not _exact_object(
            event,
            {"sequence", "event_type", "payload", "previous_sha256", "event_sha256"},
        ):
            return False, None
        envelope = {
            "run_id": run_id,
            "sequence": sequence,
            "event_type": event_type,
            "payload": event.get("payload"),
            "previous_sha256": previous,
        }
        if not (
            event.get("sequence") == sequence
            and _is_json_int(event.get("sequence"))
            and event.get("event_type") == event_type
            and isinstance(event.get("payload"), dict)
            and event.get("previous_sha256") == previous
            and event.get("event_sha256") == sha256_json(envelope)
        ):
            return False, None
        previous = event["event_sha256"]
    task = plan["tasks"][0]
    accepted = events[0]["payload"]
    started = events[1]["payload"]
    committed = events[2]["payload"]
    terminal = events[3]["payload"]
    if not (
        _exact_object(
            accepted,
            {
                "schema_version",
                "fixture_id",
                "fixture_sha256",
                "checklist_sha256",
                "plan_sha256",
                "planner_mode",
                "model",
                "framework",
                "plan",
            },
        )
        and accepted.get("schema_version") == 1
        and accepted.get("fixture_id") == F06_ID
        and accepted.get("fixture_sha256") == fixture_sha256
        and accepted.get("checklist_sha256") == checklist_sha256
        and accepted.get("plan_sha256") == plan_sha256
        and accepted.get("planner_mode") == "LIVE_GEMINI"
        and accepted.get("model") == plan.get("model")
        and accepted.get("framework") == "Google GenAI SDK"
        and accepted.get("plan") == plan
        and _exact_object(started, {"task_id", "idempotency_key"})
        and started.get("task_id") == task["task_id"]
        and started.get("idempotency_key") == receipt.get("idempotency_key")
        and receipt.get("previous_event_sha256") == events[1]["event_sha256"]
        and _exact_object(
            committed,
            {"task_id", "idempotency_key", "receipt_sha256", "exit_code"},
        )
        and committed.get("task_id") == task["task_id"]
        and committed.get("idempotency_key") == receipt.get("idempotency_key")
        and committed.get("receipt_sha256") == receipt.get("source_receipt_sha256")
        and committed.get("exit_code") == 1
        and _exact_object(terminal, {"verdict", "result_sha256", "receipt_count"})
        and terminal.get("verdict") == "HOLD"
        and terminal.get("result_sha256") == result_file_sha256
        and terminal.get("receipt_count") == 1
        and _is_json_int(terminal.get("receipt_count"))
    ):
        return False, None
    if not _exact_object(
        result,
        {
            "run_id",
            "fixture_id",
            "verdict",
            "requirement_verdicts",
            "plan_sha256",
            "ledger_head_before_verdict_sha256",
            "receipt_count",
            "planner_mode",
            "evidence_scope",
        },
    ):
        return False, None
    verdicts = result.get("requirement_verdicts")
    if not (
        result_file_sha256 == sha256_bytes(canonical_bytes(result) + b"\n")
        and result.get("run_id") == run_id
        and result.get("fixture_id") == F06_ID
        and result.get("verdict") == "HOLD"
        and result.get("plan_sha256") == plan_sha256
        and result.get("ledger_head_before_verdict_sha256") == events[2]["event_sha256"]
        and result.get("receipt_count") == 1
        and _is_json_int(result.get("receipt_count"))
        and result.get("planner_mode") == "LIVE_GEMINI"
        and result.get("evidence_scope") == "LIVE_GEMINI_LOCAL_EXECUTION"
        and isinstance(verdicts, list)
        and len(verdicts) == 1
    ):
        return False, None
    verdict = verdicts[0]
    return bool(
        _exact_object(
            verdict,
            {
                "requirement_id",
                "decision",
                "reason_code",
                "task_ids",
                "receipt_sha256",
                "exit_codes",
                "log_sha256",
            },
        )
        and verdict.get("requirement_id") == "REQ_DOCUMENTED_ENTRYPOINT"
        and verdict.get("decision") == "HOLD"
        and verdict.get("reason_code") == "UNEXPECTED_EXIT_CODE"
        and verdict.get("task_ids") == [task["task_id"]]
        and verdict.get("receipt_sha256") == [receipt["source_receipt_sha256"]]
        and verdict.get("exit_codes") == [1]
        and verdict.get("log_sha256")
        == [{"stdout": receipt["stdout_sha256"], "stderr": receipt["stderr_sha256"]}]
    ), previous


def _validate_integrated_f06(
    value: Any,
    *,
    project_hash: str,
    model: str,
    test_double_mode: bool,
) -> tuple[bool, dict[str, datetime]]:
    expected_keys = {
        "fixture_id",
        "backend",
        "model",
        "provider_model_version",
        "framework",
        "sdk",
        "sdk_version",
        "sdk_lock_entry_sha256",
        "test_double_used",
        "injected_components_used",
        "real_gemini_call_count",
        "simulated_gemini_call_count",
        "planner_reinvocation_count",
        "process_instance_sha256",
        "timestamps",
        "canonical_projection",
        "canonical_projection_sha256",
    }
    if not _exact_object(value, expected_keys):
        return False, {}
    timestamps = value.get("timestamps")
    projection = value.get("canonical_projection")
    if not (
        value.get("fixture_id") == F06_ID
        and value.get("backend") == "gemini_api"
        and value.get("model") == model
        and value.get("provider_model_version") == model
        and _eligible_model(value.get("provider_model_version"))
        and value.get("framework") == "Google GenAI SDK"
        and value.get("sdk") == "google-genai"
        and isinstance(value.get("sdk_version"), str)
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value["sdk_version"])
        and _is_sha(value.get("sdk_lock_entry_sha256"))
        and value.get("test_double_used") is test_double_mode
        and value.get("injected_components_used") is test_double_mode
        and _is_json_int(value.get("real_gemini_call_count"))
        and value.get("real_gemini_call_count") == (0 if test_double_mode else 1)
        and _is_json_int(value.get("simulated_gemini_call_count"))
        and value.get("simulated_gemini_call_count")
        == (1 if test_double_mode else 0)
        and _is_json_int(value.get("planner_reinvocation_count"))
        and value.get("planner_reinvocation_count") == 0
        and _is_sha(value.get("process_instance_sha256"))
        and _exact_object(
            timestamps,
            {
                "workflow_started_at_utc",
                "call_started_at_utc",
                "call_completed_at_utc",
                "execution_completed_at_utc",
            },
        )
        and isinstance(projection, dict)
        and value.get("canonical_projection_sha256") == sha256_json(projection)
    ):
        return False, {}
    parsed_times = {key: _utc_text(item) for key, item in timestamps.items()}
    if any(item is None for item in parsed_times.values()):
        return False, {}
    ordered = [
        parsed_times["workflow_started_at_utc"],
        parsed_times["call_started_at_utc"],
        parsed_times["call_completed_at_utc"],
        parsed_times["execution_completed_at_utc"],
    ]
    if not all(left < right for left, right in zip(ordered, ordered[1:])):
        return False, {}

    projection_keys = {
        "fixture_snapshot_sha256",
        "checklist",
        "checklist_sha256",
        "evaluator_manifest",
        "evaluator_manifest_projection_sha256",
        "evaluator_manifest_file_sha256",
        "request_projection",
        "request_projection_sha256",
        "provider_request_sha256",
        "request_hash_scope",
        "response_projection",
        "response_projection_sha256",
        "provider_response_sha256",
        "response_hash_scope",
        "plan",
        "plan_sha256",
        "result",
        "result_file_sha256",
        "events",
        "event_set_sha256",
        "final_ledger_head_sha256",
        "execution",
        "execution_sha256",
    }
    if not _exact_object(projection, projection_keys):
        return False, {}
    checklist = projection.get("checklist")
    manifest = projection.get("evaluator_manifest")
    request = projection.get("request_projection")
    response = projection.get("response_projection")
    plan = projection.get("plan")
    result = projection.get("result")
    events = projection.get("events")
    execution = projection.get("execution")
    fixture_hash = projection.get("fixture_snapshot_sha256")
    provider_request_hash = projection.get("provider_request_sha256")
    provider_response_hash = projection.get("provider_response_sha256")
    if not isinstance(request, dict) or not isinstance(response, dict):
        return False, {}
    contents = request.get("contents")
    response_text = response.get("response_text")
    prefix = "You are the planning component of BuildProof Taskmaster. Return JSON only.\n"
    try:
        prompt_payload = (
            _strict_json_bytes(contents[len(prefix) :].encode("utf-8"))
            if isinstance(contents, str) and contents.startswith(prefix)
            else None
        )
        parsed_response = (
            _strict_json_bytes(response_text.encode("utf-8"))
            if isinstance(response_text, str)
            else None
        )
    except (json.JSONDecodeError, UnicodeError, ValueError):
        return False, {}
    inventory = prompt_payload.get("repository_inventory") if isinstance(prompt_payload, dict) else None
    observations = prompt_payload.get("bounded_repository_observations") if isinstance(prompt_payload, dict) else None
    prompt_checklist = prompt_payload.get("checklist") if isinstance(prompt_payload, dict) else None
    expected_prompt_checklist = (
        {**checklist, "fixture_id": "OWNED_FIXTURE"}
        if isinstance(checklist, dict)
        else None
    )
    if not (
        _is_sha(fixture_hash)
        and _validate_integrated_checklist(checklist, F06_ID)
        and projection.get("checklist_sha256") == sha256_json(checklist)
        and _exact_object(
            manifest,
            {
                "schema_version",
                "fixture_id",
                "truth_visibility",
                "expected_verdict",
                "fault_ids",
                "evaluation_role",
                "ablation_expectation",
                "required_artifacts",
                "stdlib_only",
                "external_actions",
            },
        )
        and manifest.get("schema_version") == 1
        and manifest.get("fixture_id") == F06_ID
        and manifest.get("truth_visibility") == "EVALUATOR_ONLY_NOT_PLANNER_INPUT"
        and manifest.get("expected_verdict") == "HOLD"
        and manifest.get("fault_ids") == ["FAULT_STALE_DOCUMENTED_ENTRYPOINT"]
        and manifest.get("evaluation_role") == "LIVE_GEMINI_ABLATION_HELD_OUT"
        and _resolved(manifest.get("ablation_expectation"))
        and manifest.get("required_artifacts") == []
        and manifest.get("stdlib_only") is True
        and _is_json_int(manifest.get("external_actions"))
        and manifest.get("external_actions") == 0
        and projection.get("evaluator_manifest_projection_sha256") == sha256_json(manifest)
        and _is_sha(projection.get("evaluator_manifest_file_sha256"))
        and _exact_object(request, {"model", "contents", "config"})
        and request.get("model") == model
        and isinstance(contents, str)
        and len(contents.encode("utf-8")) <= 256_000
        and _exact_object(
            request.get("config"),
            {"temperature", "response_mime_type", "response_json_schema"},
        )
        and request["config"].get("temperature") == 0
        and _is_json_int(request["config"].get("temperature"))
        and request["config"].get("response_mime_type") == "application/json"
        and request["config"].get("response_json_schema") == INTEGRATED_PLAN_RESPONSE_SCHEMA
        and _exact_object(
            prompt_payload,
            {
                "objective",
                "checklist",
                "repository_inventory",
                "bounded_repository_observations",
                "constraints",
            },
        )
        and _substantive(prompt_payload.get("objective"), 80)
        and prompt_checklist == expected_prompt_checklist
        and isinstance(inventory, list)
        and inventory
        and all(
            _exact_object(item, {"path", "length", "sha256"})
            and isinstance(item.get("path"), str)
            and re.fullmatch(r"[A-Za-z0-9._/-]{1,512}", item["path"])
            and not item["path"].startswith("/")
            and ".." not in item["path"].split("/")
            and _is_json_int(item.get("length"))
            and item["length"] >= 0
            and _is_sha(item.get("sha256"))
            for item in inventory
        )
        and len({item["path"] for item in inventory}) == len(inventory)
        and isinstance(observations, dict)
        and all(isinstance(key, str) and isinstance(child, str) for key, child in observations.items())
        and _exact_object(
            prompt_payload.get("constraints"),
            {
                "task_id",
                "cwd",
                "cardinality",
                "aggregate_timeout_seconds",
                "execution_authority",
                "network",
                "external_writes",
            },
        )
        and prompt_payload["constraints"].get("external_writes") == 0
        and _is_json_int(prompt_payload["constraints"].get("external_writes"))
        and plan.get("metadata", {}).get("inventory_sha256") == sha256_json(inventory)
        and projection.get("request_projection_sha256") == sha256_json(request)
        and provider_request_hash == sha256_json({"args": [], "kwargs": request})
        and projection.get("request_hash_scope")
        == "GOOGLE_GENAI_GENERATE_CONTENT_ARGS_KWARGS_CANONICAL_JSON"
        and _exact_object(
            response,
            {"response_text", "response_json", "response_id_sha256", "usage_metadata"},
        )
        and isinstance(response_text, str)
        and 0 < len(response_text.encode("utf-8")) <= 65_536
        and provider_response_hash == sha256_bytes(response_text.encode("utf-8"))
        and _exact_object(parsed_response, {"tasks"})
        and response.get("response_json") == parsed_response
        and parsed_response.get("tasks") == plan.get("tasks")
        and _is_sha(response.get("response_id_sha256"))
        and _safe_usage_projection(response.get("usage_metadata"))
        and projection.get("response_projection_sha256") == sha256_json(response)
        and projection.get("response_hash_scope")
        == "UTF8_PROVIDER_RESPONSE_TEXT_WITH_PARSED_JSON_BINDING"
        and projection.get("plan_sha256") == sha256_json(plan)
        and _is_sha(projection.get("result_file_sha256"))
        and isinstance(events, list)
        and projection.get("execution_sha256") == sha256_json(execution)
        and _validate_integrated_plan(
            plan,
            fixture_id=F06_ID,
            model=model,
            project_hash=project_hash,
            provider_response_sha256=provider_response_hash,
            response_id_sha256=response["response_id_sha256"],
            expected_task_count=1,
            test_double_mode=test_double_mode,
        )
    ):
        return False, {}
    task = plan["tasks"][0]
    portable = execution.get("portable_receipts") if isinstance(execution, dict) else None
    receipt_hashes = execution.get("receipt_sha256") if isinstance(execution, dict) else None
    execution_keys = {
        "performed",
        "fixture_id",
        "plan_source",
        "planner_reinvocation_count",
        "direct_verifier_selected",
        "expected_verdict",
        "observed_verdict",
        "verdict_matches_expected",
        "validated_plan_executed_exactly",
        "plan_sha256",
        "plan_file_sha256",
        "result_sha256",
        "result_hash_matches_terminal_event",
        "ledger_head_sha256",
        "receipt_count",
        "receipt_sha256",
        "receipt_set_sha256",
        "portable_receipts",
        "portable_receipt_set_sha256",
        "receipt_redaction_count",
        "evaluator_manifest_sha256",
    }
    if not (
        _exact_object(execution, execution_keys)
        and task.get("command") == DIRECT_F06_COMMAND
        and task.get("requirement_ids") == ["REQ_DOCUMENTED_ENTRYPOINT"]
        and task.get("dependency_ids") == []
        and execution.get("performed") is True
        and execution.get("fixture_id") == F06_ID
        and execution.get("plan_source") == "EXACT_VALIDATED_SINGLE_RESPONSE_NO_REPLAN"
        and _is_json_int(execution.get("planner_reinvocation_count"))
        and execution.get("planner_reinvocation_count") == 0
        and execution.get("direct_verifier_selected") is True
        and execution.get("expected_verdict") == "HOLD"
        and execution.get("observed_verdict") == "HOLD"
        and execution.get("verdict_matches_expected") is True
        and execution.get("validated_plan_executed_exactly") is True
        and execution.get("plan_sha256") == projection.get("plan_sha256")
        and _is_sha(execution.get("plan_file_sha256"))
        and _is_sha(execution.get("result_sha256"))
        and execution.get("result_hash_matches_terminal_event") is True
        and _is_sha(execution.get("ledger_head_sha256"))
        and _is_json_int(execution.get("receipt_count"))
        and execution.get("receipt_count") == 1
        and isinstance(receipt_hashes, list)
        and len(receipt_hashes) == 1
        and _is_sha(receipt_hashes[0])
        and execution.get("receipt_set_sha256") == sha256_json(sorted(receipt_hashes))
        and isinstance(portable, list)
        and len(portable) == 1
        and _validate_portable_receipt_v2(
            portable[0],
            task=task,
            run_id=portable[0].get("run_id", ""),
            fixture_id=F06_ID,
            fixture_sha256=fixture_hash,
            checklist_sha256=projection["checklist_sha256"],
            plan_sha256=projection["plan_sha256"],
        )
        and portable[0].get("source_receipt_sha256") == receipt_hashes[0]
        and portable[0].get("exit_code") == 1
        and portable[0].get("timed_out") is False
        and execution.get("portable_receipt_set_sha256")
        == sha256_json([portable[0]["portable_receipt_sha256"]])
        and _is_json_int(execution.get("receipt_redaction_count"))
        and execution.get("receipt_redaction_count") == 0
        and execution.get("evaluator_manifest_sha256")
        == projection.get("evaluator_manifest_file_sha256")
    ):
        return False, {}
    result_ok, final_head = _validate_f06_result_and_events(
        result=result,
        result_file_sha256=projection["result_file_sha256"],
        events=events,
        plan=plan,
        plan_sha256=projection["plan_sha256"],
        fixture_sha256=fixture_hash,
        checklist_sha256=projection["checklist_sha256"],
        receipt=portable[0],
    )
    if not (
        result_ok
        and final_head is not None
        and projection.get("event_set_sha256")
        == sha256_json([event["event_sha256"] for event in events])
        and projection.get("final_ledger_head_sha256") == final_head
        and execution.get("result_sha256") == projection.get("result_file_sha256")
        and execution.get("ledger_head_sha256") == final_head
    ):
        return False, {}
    return True, {key: item for key, item in parsed_times.items() if item is not None}


def _validate_f04_task_graph(
    plan: Mapping[str, Any],
    checklist: Mapping[str, Any],
) -> bool:
    tasks = plan.get("tasks")
    requirements = checklist.get("requirements")
    if not isinstance(tasks, list) or not isinstance(requirements, list):
        return False
    by_requirement: dict[str, dict[str, Any]] = {}
    for task in tasks:
        if len(task.get("requirement_ids", [])) != 1:
            return False
        requirement_id = task["requirement_ids"][0]
        if requirement_id in by_requirement:
            return False
        by_requirement[requirement_id] = task
    if set(by_requirement) != {
        "REQ_INVENTORY",
        "REQ_DOCUMENTED_COMMAND",
        "REQ_RELEASE_SUMMARY",
    }:
        return False
    inventory = by_requirement["REQ_INVENTORY"]
    documented = by_requirement["REQ_DOCUMENTED_COMMAND"]
    summary = by_requirement["REQ_RELEASE_SUMMARY"]
    expected_commands = {
        "REQ_INVENTORY": ["{python}", "inspect_repo.py", "--output", "artifacts/inventory.json"],
        "REQ_DOCUMENTED_COMMAND": ["{python}", "verify_readme.py"],
        "REQ_RELEASE_SUMMARY": ["{python}", "summarize.py", "--output", "artifacts/summary.json"],
    }
    requirements_by_id = {item.get("requirement_id"): item for item in requirements}
    return bool(
        all(by_requirement[key].get("command") == command for key, command in expected_commands.items())
        and inventory.get("dependency_ids") == []
        and documented.get("dependency_ids") == [inventory.get("task_id")]
        and summary.get("dependency_ids") == [documented.get("task_id")]
        and all(
            by_requirement[key].get("command") in requirements_by_id[key].get("allowed_commands", [])
            for key in expected_commands
        )
    )


def _validate_f04_event_chain(
    events: Any,
    *,
    run_id: str,
    plan: Mapping[str, Any],
    plan_sha256: str,
    fixture_sha256: str,
    checklist_sha256: str,
    portable_by_task: Mapping[str, Mapping[str, Any]],
    result_file_sha256: str,
) -> tuple[bool, str | None]:
    expected_types = [
        "PLAN_ACCEPTED",
        "TASK_STARTED",
        "TASK_RECEIPT_COMMITTED",
        "INTERRUPTION_FORCED_AFTER_CHECKPOINT",
        "RESUME_SKIPPED_COMPLETED_TASK",
        "TASK_STARTED",
        "TASK_RECEIPT_COMMITTED",
        "TASK_STARTED",
        "TASK_RECEIPT_COMMITTED",
        "RUN_VERDICT_EMITTED",
    ]
    if not isinstance(events, list) or len(events) != len(expected_types):
        return False, None
    previous = "0" * 64
    for sequence, (event, expected_type) in enumerate(zip(events, expected_types, strict=True), start=1):
        if not _exact_object(
            event,
            {"sequence", "event_type", "payload", "previous_sha256", "event_sha256"},
        ):
            return False, None
        payload = event.get("payload")
        envelope = {
            "run_id": run_id,
            "sequence": sequence,
            "event_type": expected_type,
            "payload": payload,
            "previous_sha256": previous,
        }
        if not (
            _is_json_int(event.get("sequence"))
            and event.get("sequence") == sequence
            and event.get("event_type") == expected_type
            and isinstance(payload, dict)
            and event.get("previous_sha256") == previous
            and event.get("event_sha256") == sha256_json(envelope)
        ):
            return False, None
        previous = event["event_sha256"]
    tasks = plan["tasks"]
    first, second, third = tasks
    first_receipt = portable_by_task.get(first["task_id"])
    if not isinstance(first_receipt, dict):
        return False, None
    accepted = events[0]["payload"]
    if not (
        _exact_object(
            accepted,
            {
                "schema_version",
                "fixture_id",
                "fixture_sha256",
                "checklist_sha256",
                "plan_sha256",
                "planner_mode",
                "model",
                "framework",
                "plan",
            },
        )
        and accepted.get("schema_version") == 1
        and accepted.get("fixture_id") == F04_ID
        and accepted.get("fixture_sha256") == fixture_sha256
        and accepted.get("checklist_sha256") == checklist_sha256
        and accepted.get("plan_sha256") == plan_sha256
        and accepted.get("planner_mode") == "LIVE_GEMINI"
        and accepted.get("model") == plan.get("model")
        and accepted.get("framework") == "Google GenAI SDK"
        and accepted.get("plan") == plan
    ):
        return False, None
    task_event_pairs = ((events[1], events[2], first), (events[5], events[6], second), (events[7], events[8], third))
    for started, committed, task in task_event_pairs:
        receipt = portable_by_task.get(task["task_id"])
        if not isinstance(receipt, dict):
            return False, None
        if not (
            _exact_object(started["payload"], {"task_id", "idempotency_key"})
            and started["payload"].get("task_id") == task["task_id"]
            and started["payload"].get("idempotency_key") == receipt["idempotency_key"]
            and receipt.get("previous_event_sha256") == started["event_sha256"]
            and _exact_object(
                committed["payload"],
                {"task_id", "idempotency_key", "receipt_sha256", "exit_code"},
            )
            and committed["payload"].get("task_id") == task["task_id"]
            and committed["payload"].get("idempotency_key") == receipt["idempotency_key"]
            and committed["payload"].get("receipt_sha256") == receipt["source_receipt_sha256"]
            and committed["payload"].get("exit_code") == receipt["exit_code"]
        ):
            return False, None
    interrupted = events[3]["payload"]
    skipped = events[4]["payload"]
    terminal = events[9]["payload"]
    if not (
        _exact_object(interrupted, {"task_id", "receipt_sha256"})
        and interrupted.get("task_id") == first["task_id"]
        and interrupted.get("receipt_sha256") == first_receipt["source_receipt_sha256"]
        and _exact_object(skipped, {"task_id", "idempotency_key", "receipt_sha256"})
        and skipped.get("task_id") == first["task_id"]
        and skipped.get("idempotency_key") == first_receipt["idempotency_key"]
        and skipped.get("receipt_sha256") == first_receipt["source_receipt_sha256"]
        and _exact_object(terminal, {"verdict", "result_sha256", "receipt_count"})
        and terminal.get("verdict") == "HOLD"
        and terminal.get("result_sha256") == result_file_sha256
        and _is_json_int(terminal.get("receipt_count"))
        and terminal.get("receipt_count") == 3
    ):
        return False, None
    return True, previous


def _validate_f04_result(
    value: Any,
    *,
    run_id: str,
    plan_sha256: str,
    before_terminal_head: str,
    portable_by_task: Mapping[str, Mapping[str, Any]],
) -> bool:
    if not _exact_object(
        value,
        {
            "run_id",
            "fixture_id",
            "verdict",
            "requirement_verdicts",
            "plan_sha256",
            "ledger_head_before_verdict_sha256",
            "receipt_count",
            "planner_mode",
            "evidence_scope",
        },
    ):
        return False
    decisions = value.get("requirement_verdicts")
    if not (
        value.get("run_id") == run_id
        and value.get("fixture_id") == F04_ID
        and value.get("verdict") == "HOLD"
        and value.get("plan_sha256") == plan_sha256
        and value.get("ledger_head_before_verdict_sha256") == before_terminal_head
        and _is_json_int(value.get("receipt_count"))
        and value.get("receipt_count") == 3
        and value.get("planner_mode") == "LIVE_GEMINI"
        and value.get("evidence_scope") == "LIVE_GEMINI_LOCAL_EXECUTION"
        and isinstance(decisions, list)
        and len(decisions) == 3
    ):
        return False
    expected = {
        "REQ_INVENTORY": ("PASS", "ALL_REQUIRED_EVIDENCE_BOUND", 0),
        "REQ_DOCUMENTED_COMMAND": ("HOLD", "UNEXPECTED_EXIT_CODE", 1),
        "REQ_RELEASE_SUMMARY": ("PASS", "ALL_REQUIRED_EVIDENCE_BOUND", 0),
    }
    if [item.get("requirement_id") for item in decisions if isinstance(item, dict)] != list(expected):
        return False
    for item in decisions:
        if not _exact_object(
            item,
            {
                "requirement_id",
                "decision",
                "reason_code",
                "task_ids",
                "receipt_sha256",
                "exit_codes",
                "log_sha256",
            },
        ):
            return False
        requirement_id = item["requirement_id"]
        decision, reason, exit_code = expected[requirement_id]
        task_ids = item.get("task_ids")
        if not isinstance(task_ids, list) or len(task_ids) != 1:
            return False
        receipt = portable_by_task.get(task_ids[0])
        if not isinstance(receipt, dict):
            return False
        if not (
            item.get("decision") == decision
            and item.get("reason_code") == reason
            and item.get("receipt_sha256") == [receipt["source_receipt_sha256"]]
            and item.get("exit_codes") == [exit_code]
            and item.get("log_sha256")
            == [{"stdout": receipt["stdout_sha256"], "stderr": receipt["stderr_sha256"]}]
        ):
            return False
    return True


def _validate_integrated_f04_planner_io(
    projection: Mapping[str, Any],
    *,
    model: str,
    plan: Mapping[str, Any],
    checklist: Mapping[str, Any],
) -> bool:
    manifest = projection.get("evaluator_manifest")
    request = projection.get("request_projection")
    response = projection.get("response_projection")
    if not all(
        isinstance(item, dict)
        for item in (manifest, request, response, plan, checklist)
    ):
        return False
    contents = request.get("contents")
    response_text = response.get("response_text")
    prefix = "You are the planning component of BuildProof Taskmaster. Return JSON only.\n"
    try:
        prompt_payload = (
            _strict_json_bytes(contents[len(prefix) :].encode("utf-8"))
            if isinstance(contents, str) and contents.startswith(prefix)
            else None
        )
        parsed_response = (
            _strict_json_bytes(response_text.encode("utf-8"))
            if isinstance(response_text, str)
            else None
        )
    except (json.JSONDecodeError, UnicodeError, ValueError):
        return False
    inventory = (
        prompt_payload.get("repository_inventory")
        if isinstance(prompt_payload, dict)
        else None
    )
    observations = (
        prompt_payload.get("bounded_repository_observations")
        if isinstance(prompt_payload, dict)
        else None
    )
    expected_prompt_checklist = {**checklist, "fixture_id": "OWNED_FIXTURE"}
    return bool(
        _exact_object(
            manifest,
            {
                "schema_version",
                "fixture_id",
                "truth_visibility",
                "expected_verdict",
                "fault_ids",
                "interruption_demo_after_requirement",
                "expected_terminal_receipts_after_resume",
                "required_artifacts",
                "stdlib_only",
                "external_actions",
            },
        )
        and manifest.get("schema_version") == 1
        and _is_json_int(manifest.get("schema_version"))
        and manifest.get("fixture_id") == F04_ID
        and manifest.get("truth_visibility") == "EVALUATOR_ONLY_NOT_PLANNER_INPUT"
        and manifest.get("expected_verdict") == "HOLD"
        and manifest.get("fault_ids") == ["FAULT_03"]
        and manifest.get("interruption_demo_after_requirement") == "REQ_INVENTORY"
        and manifest.get("expected_terminal_receipts_after_resume") == 3
        and _is_json_int(manifest.get("expected_terminal_receipts_after_resume"))
        and manifest.get("required_artifacts")
        == ["artifacts/inventory.json", "artifacts/summary.json"]
        and manifest.get("stdlib_only") is True
        and manifest.get("external_actions") == 0
        and _is_json_int(manifest.get("external_actions"))
        and projection.get("evaluator_manifest_projection_sha256")
        == sha256_json(manifest)
        and _is_sha(projection.get("evaluator_manifest_file_sha256"))
        and _exact_object(request, {"model", "contents", "config"})
        and request.get("model") == model
        and isinstance(contents, str)
        and 0 < len(contents.encode("utf-8")) <= 256_000
        and _exact_object(
            request.get("config"),
            {"temperature", "response_mime_type", "response_json_schema"},
        )
        and request["config"].get("temperature") == 0
        and _is_json_int(request["config"].get("temperature"))
        and request["config"].get("response_mime_type") == "application/json"
        and request["config"].get("response_json_schema")
        == INTEGRATED_PLAN_RESPONSE_SCHEMA
        and _exact_object(
            prompt_payload,
            {
                "objective",
                "checklist",
                "repository_inventory",
                "bounded_repository_observations",
                "constraints",
            },
        )
        and _substantive(prompt_payload.get("objective"), 80)
        and prompt_payload.get("checklist") == expected_prompt_checklist
        and isinstance(inventory, list)
        and inventory
        and all(
            _exact_object(item, {"path", "length", "sha256"})
            and isinstance(item.get("path"), str)
            and re.fullmatch(r"[A-Za-z0-9._/-]{1,512}", item["path"])
            and not item["path"].startswith("/")
            and ".." not in item["path"].split("/")
            and _is_json_int(item.get("length"))
            and item["length"] >= 0
            and _is_sha(item.get("sha256"))
            for item in inventory
        )
        and len({item["path"] for item in inventory}) == len(inventory)
        and isinstance(observations, dict)
        and all(
            isinstance(key, str) and isinstance(child, str)
            for key, child in observations.items()
        )
        and _exact_object(
            prompt_payload.get("constraints"),
            {
                "task_id",
                "cwd",
                "cardinality",
                "aggregate_timeout_seconds",
                "execution_authority",
                "network",
                "external_writes",
            },
        )
        and prompt_payload["constraints"].get("external_writes") == 0
        and _is_json_int(prompt_payload["constraints"].get("external_writes"))
        and plan.get("metadata", {}).get("inventory_sha256")
        == sha256_json(inventory)
        and projection.get("request_projection_sha256") == sha256_json(request)
        and projection.get("provider_request_sha256")
        == sha256_json({"args": [], "kwargs": request})
        and projection.get("request_hash_scope")
        == "GOOGLE_GENAI_GENERATE_CONTENT_ARGS_KWARGS_CANONICAL_JSON"
        and _exact_object(
            response,
            {"response_text", "response_json", "response_id_sha256", "usage_metadata"},
        )
        and isinstance(response_text, str)
        and 0 < len(response_text.encode("utf-8")) <= 65_536
        and projection.get("provider_response_sha256")
        == sha256_bytes(response_text.encode("utf-8"))
        and _exact_object(parsed_response, {"tasks"})
        and response.get("response_json") == parsed_response
        and parsed_response.get("tasks") == plan.get("tasks")
        and _is_sha(response.get("response_id_sha256"))
        and response.get("response_id_sha256")
        == projection.get("response_id_sha256")
        and _safe_usage_projection(response.get("usage_metadata"))
        and projection.get("response_projection_sha256") == sha256_json(response)
        and projection.get("response_hash_scope")
        == "UTF8_PROVIDER_RESPONSE_TEXT_WITH_PARSED_JSON_BINDING"
    )


def _validate_integrated_f04(
    value: Any,
    *,
    project_hash: str,
    model: str,
    test_double_mode: bool,
) -> tuple[bool, dict[str, datetime]]:
    expected_keys = {
        "fixture_id",
        "backend",
        "model",
        "provider_model_version",
        "framework",
        "sdk",
        "sdk_version",
        "sdk_lock_entry_sha256",
        "test_double_used",
        "injected_components_used",
        "real_gemini_call_count",
        "simulated_gemini_call_count",
        "resume_additional_gemini_call_count",
        "start_process_instance_sha256",
        "resume_process_instance_sha256",
        "process_instance_binding",
        "process_observations",
        "timestamps",
        "canonical_projection",
        "canonical_projection_sha256",
    }
    if not _exact_object(value, expected_keys):
        return False, {}
    timestamps = value.get("timestamps")
    projection = value.get("canonical_projection")
    timestamp_keys = {
        "workflow_started_at_utc",
        "call_started_at_utc",
        "call_completed_at_utc",
        "interrupted_at_utc",
        "resume_started_at_utc",
        "resume_completed_at_utc",
        "provider_read_1_started_at_utc",
        "provider_read_1_completed_at_utc",
        "inspect_started_at_utc",
        "inspect_completed_at_utc",
        "provider_read_2_started_at_utc",
        "provider_read_2_completed_at_utc",
        "workflow_completed_at_utc",
    }
    process_observations = value.get("process_observations")
    start_process = value.get("start_process_instance_sha256")
    resume_process = value.get("resume_process_instance_sha256")
    if not (
        value.get("fixture_id") == F04_ID
        and value.get("backend") == "gemini_api"
        and value.get("model") == model
        and value.get("provider_model_version") == model
        and _eligible_model(value.get("provider_model_version"))
        and value.get("framework") == "Google GenAI SDK"
        and value.get("sdk") == "google-genai"
        and isinstance(value.get("sdk_version"), str)
        and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value["sdk_version"])
        and _is_sha(value.get("sdk_lock_entry_sha256"))
        and value.get("test_double_used") is test_double_mode
        and value.get("injected_components_used") is test_double_mode
        and _is_json_int(value.get("real_gemini_call_count"))
        and value.get("real_gemini_call_count") == (0 if test_double_mode else 1)
        and _is_json_int(value.get("simulated_gemini_call_count"))
        and value.get("simulated_gemini_call_count")
        == (1 if test_double_mode else 0)
        and _is_json_int(value.get("resume_additional_gemini_call_count"))
        and value.get("resume_additional_gemini_call_count") == 0
        and _is_sha(start_process)
        and _is_sha(resume_process)
        and start_process != resume_process
        and value.get("process_instance_binding")
        == "OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE"
        and isinstance(process_observations, list)
        and len(process_observations) == 2
        and _exact_object(
            timestamps,
            timestamp_keys,
        )
        and isinstance(projection, dict)
        and value.get("canonical_projection_sha256") == sha256_json(projection)
    ):
        return False, {}
    parsed_times = {key: _utc_text(item) for key, item in timestamps.items()}
    if any(item is None for item in parsed_times.values()):
        return False, {}
    ordered_keys = (
        "workflow_started_at_utc",
        "call_started_at_utc",
        "call_completed_at_utc",
        "interrupted_at_utc",
        "resume_started_at_utc",
        "resume_completed_at_utc",
        "provider_read_1_started_at_utc",
        "provider_read_1_completed_at_utc",
        "inspect_started_at_utc",
        "inspect_completed_at_utc",
        "provider_read_2_started_at_utc",
        "provider_read_2_completed_at_utc",
        "workflow_completed_at_utc",
    )
    ordered = [parsed_times[key] for key in ordered_keys]
    if not all(left < right for left, right in zip(ordered, ordered[1:])):
        return False, {}
    start_observation, resume_observation = process_observations
    exit_observed = (
        _utc_text(start_observation.get("process_exit_observed_at_utc"))
        if isinstance(start_observation, dict)
        else None
    )
    if not (
        _exact_object(
            start_observation,
            {
                "action",
                "process_instance_sha256",
                "observed_at_utc",
                "process_exit_observed",
                "process_exit_observed_at_utc",
                "persisted_checkpoint_sha256",
            },
        )
        and start_observation.get("action") == "START_RUN_RETURNED"
        and start_observation.get("process_instance_sha256") == start_process
        and start_observation.get("observed_at_utc")
        == timestamps["interrupted_at_utc"]
        and start_observation.get("process_exit_observed") is True
        and exit_observed is not None
        and parsed_times["interrupted_at_utc"] < exit_observed
        and exit_observed < parsed_times["resume_started_at_utc"]
        and _is_sha(start_observation.get("persisted_checkpoint_sha256"))
        and _exact_object(
            resume_observation,
            {
                "action",
                "process_instance_sha256",
                "observed_at_utc",
                "persisted_checkpoint_sha256",
            },
        )
        and resume_observation.get("action") == "RESUME_RUN_RETURNED"
        and resume_observation.get("process_instance_sha256") == resume_process
        and resume_observation.get("observed_at_utc")
        == timestamps["resume_completed_at_utc"]
        and resume_observation.get("persisted_checkpoint_sha256")
        == start_observation.get("persisted_checkpoint_sha256")
    ):
        return False, {}

    projection_keys = {
        "run_id",
        "fixture_snapshot_sha256",
        "checklist",
        "checklist_sha256",
        "evaluator_manifest",
        "evaluator_manifest_projection_sha256",
        "evaluator_manifest_file_sha256",
        "request_projection",
        "request_projection_sha256",
        "provider_request_sha256",
        "request_hash_scope",
        "response_projection",
        "response_projection_sha256",
        "provider_response_sha256",
        "response_hash_scope",
        "response_id_sha256",
        "plan",
        "plan_sha256",
        "result",
        "result_file_sha256",
        "events",
        "event_set_sha256",
        "final_ledger_head_sha256",
        "portable_receipts",
        "portable_receipt_set_sha256",
        "firestore_projection",
        "firestore_projection_sha256",
    }
    if not _exact_object(projection, projection_keys):
        return False, {}
    run_id = projection.get("run_id")
    fixture_hash = projection.get("fixture_snapshot_sha256")
    checklist = projection.get("checklist")
    checklist_hash = projection.get("checklist_sha256")
    response_hash = projection.get("provider_response_sha256")
    response_id_hash = projection.get("response_id_sha256")
    plan = projection.get("plan")
    plan_hash = projection.get("plan_sha256")
    portable = projection.get("portable_receipts")
    result = projection.get("result")
    result_file_hash = projection.get("result_file_sha256")
    events = projection.get("events")
    if not (
        isinstance(run_id, str)
        and re.fullmatch(r"[0-9a-f]{32}", run_id)
        and _is_sha(fixture_hash)
        and _validate_integrated_checklist(checklist, F04_ID)
        and checklist_hash == sha256_json(checklist)
        and _validate_integrated_f04_planner_io(
            projection,
            model=model,
            plan=plan,
            checklist=checklist,
        )
        and _is_sha(response_hash)
        and _is_sha(response_id_hash)
        and plan_hash == sha256_json(plan)
        and _validate_integrated_plan(
            plan,
            fixture_id=F04_ID,
            model=model,
            project_hash=project_hash,
            provider_response_sha256=response_hash,
            response_id_sha256=response_id_hash,
            expected_task_count=3,
            test_double_mode=test_double_mode,
        )
        and _validate_f04_task_graph(plan, checklist)
        and isinstance(portable, list)
        and len(portable) == 3
        and len({item.get("task_id") for item in portable if isinstance(item, dict)}) == 3
        and _is_sha(result_file_hash)
        and isinstance(events, list)
    ):
        return False, {}
    tasks_by_id = {task["task_id"]: task for task in plan["tasks"]}
    portable_by_task: dict[str, Mapping[str, Any]] = {}
    for receipt in portable:
        task = tasks_by_id.get(receipt.get("task_id")) if isinstance(receipt, dict) else None
        if not isinstance(task, dict) or not _validate_portable_receipt_v2(
            receipt,
            task=task,
            run_id=run_id,
            fixture_id=F04_ID,
            fixture_sha256=fixture_hash,
            checklist_sha256=checklist_hash,
            plan_sha256=plan_hash,
        ):
            return False, {}
        portable_by_task[receipt["task_id"]] = receipt
    portable_hashes = sorted(item["portable_receipt_sha256"] for item in portable)
    if projection.get("portable_receipt_set_sha256") != sha256_json(portable_hashes):
        return False, {}
    chain_ok, final_head = _validate_f04_event_chain(
        events,
        run_id=run_id,
        plan=plan,
        plan_sha256=plan_hash,
        fixture_sha256=fixture_hash,
        checklist_sha256=checklist_hash,
        portable_by_task=portable_by_task,
        result_file_sha256=result_file_hash,
    )
    if not chain_ok or final_head is None:
        return False, {}
    persisted_checkpoint_sha256 = sha256_json(
        {
            "receipt_sha256": portable[0]["source_receipt_sha256"],
            "interruption_event_sha256": events[3]["event_sha256"],
        }
    )
    if not (
        projection.get("event_set_sha256")
        == sha256_json([event["event_sha256"] for event in events])
        and projection.get("final_ledger_head_sha256") == final_head
        and result_file_hash == sha256_bytes(canonical_bytes(result) + b"\n")
        and _validate_f04_result(
            result,
            run_id=run_id,
            plan_sha256=plan_hash,
            before_terminal_head=events[-2]["event_sha256"],
            portable_by_task=portable_by_task,
        )
        and start_observation.get("persisted_checkpoint_sha256")
        == persisted_checkpoint_sha256
    ):
        return False, {}

    firestore = projection.get("firestore_projection")
    if not _exact_object(
        firestore,
        {
            "snapshot",
            "snapshot_sha256",
            "provider_read_before",
            "loopback_inspect",
            "provider_read_after",
        },
    ) or projection.get("firestore_projection_sha256") != sha256_json(firestore):
        return False, {}
    snapshot = firestore.get("snapshot")
    if not _exact_object(
        snapshot,
        {
            "run_id",
            "fixture_id",
            "status",
            "verdict",
            "plan_sha256",
            "result_file_sha256",
            "head_sequence",
            "head_sha256",
            "event_count",
            "event_set_sha256",
            "receipt_count",
            "portable_receipt_set_sha256",
            "run_update_time_utc",
        },
    ):
        return False, {}
    snapshot_hash = firestore.get("snapshot_sha256")
    if not (
        snapshot_hash == sha256_json(snapshot)
        and snapshot.get("run_id") == run_id
        and snapshot.get("fixture_id") == F04_ID
        and snapshot.get("status") == "COMPLETE"
        and snapshot.get("verdict") == "HOLD"
        and snapshot.get("plan_sha256") == plan_hash
        and snapshot.get("result_file_sha256") == result_file_hash
        and _is_json_int(snapshot.get("head_sequence"))
        and snapshot.get("head_sequence") == 10
        and snapshot.get("head_sha256") == final_head
        and _is_json_int(snapshot.get("event_count"))
        and snapshot.get("event_count") == 10
        and snapshot.get("event_set_sha256") == projection.get("event_set_sha256")
        and _is_json_int(snapshot.get("receipt_count"))
        and snapshot.get("receipt_count") == 3
        and snapshot.get("portable_receipt_set_sha256")
        == projection.get("portable_receipt_set_sha256")
        and _utc_text(snapshot.get("run_update_time_utc")) is not None
        and _utc_text(snapshot["run_update_time_utc"])
        < parsed_times["provider_read_1_started_at_utc"]
    ):
        return False, {}
    observation_keys = {
        "source",
        "request_started_at_utc",
        "response_completed_at_utc",
        "observed_snapshot_sha256",
    }
    observations = (
        (
            firestore.get("provider_read_before"),
            "FIRESTORE_REST",
            "provider_read_1_started_at_utc",
            "provider_read_1_completed_at_utc",
        ),
        (
            firestore.get("loopback_inspect"),
            "LOOPBACK_INSPECT",
            "inspect_started_at_utc",
            "inspect_completed_at_utc",
        ),
        (
            firestore.get("provider_read_after"),
            "FIRESTORE_REST",
            "provider_read_2_started_at_utc",
            "provider_read_2_completed_at_utc",
        ),
    )
    for observation, source, start_key, end_key in observations:
        if not (
            _exact_object(observation, observation_keys)
            and observation.get("source") == source
            and observation.get("request_started_at_utc") == timestamps[start_key]
            and observation.get("response_completed_at_utc") == timestamps[end_key]
            and observation.get("observed_snapshot_sha256") == snapshot_hash
        ):
            return False, {}
    if timestamps["workflow_completed_at_utc"] <= timestamps["provider_read_2_completed_at_utc"]:
        return False, {}
    return True, {key: item for key, item in parsed_times.items() if item is not None}


def _git_blob_bytes(root: Path, head: str, relative: str) -> bytes | None:
    try:
        completed = subprocess.run(
            ["git", "show", f"{head}:{relative}"],
            cwd=root,
            capture_output=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return completed.stdout if completed.returncode == 0 else None


def _git_fixture_manifest(
    root: Path,
    head: str,
    fixture_id: str,
) -> list[dict[str, Any]] | None:
    prefix = f"fixtures/{fixture_id}"
    try:
        listed = subprocess.run(
            ["git", "ls-tree", "-r", "-z", head, "--", prefix],
            cwd=root,
            capture_output=True,
            check=False,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if listed.returncode != 0:
        return None
    manifest: list[dict[str, Any]] = []
    try:
        records = [item for item in listed.stdout.split(b"\0") if item]
        for raw in records:
            metadata, raw_path = raw.split(b"\t", 1)
            _mode, kind, _object_id = metadata.decode("ascii").split(" ", 2)
            path = raw_path.decode("utf-8")
            relative = path[len(prefix) + 1 :]
            parts = relative.split("/")
            if (
                kind != "blob"
                or not relative
                or any(part in {"__pycache__", ".pytest_cache", ".git", ".buildproof", "artifacts", ".scenario", "manifest.json"} for part in parts)
                or relative.endswith(".pyc")
            ):
                continue
            blob = _git_blob_bytes(root, head, path)
            if blob is None:
                return None
            manifest.append(
                {
                    "path": relative,
                    "length": len(blob),
                    "sha256": sha256_bytes(blob),
                }
            )
    except (UnicodeDecodeError, ValueError):
        return None
    return sorted(manifest, key=lambda item: item["path"])


def _strict_json_bytes(raw: bytes) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    return json.loads(
        raw,
        object_pairs_hook=unique,
        parse_constant=lambda _value: (_ for _ in ()).throw(ValueError("non-finite")),
    )


def _validate_integrated_git_blobs(
    root: Path | None,
    head: str | None,
    f06_projection: Mapping[str, Any],
    f04_projection: Mapping[str, Any],
) -> bool:
    if root is None or head is None:
        return False
    f06_manifest = _git_fixture_manifest(root, head, F06_ID)
    f04_manifest = _git_fixture_manifest(root, head, F04_ID)
    f06_checklist_raw = _git_blob_bytes(root, head, f"fixtures/{F06_ID}/checklist.json")
    f04_checklist_raw = _git_blob_bytes(root, head, f"fixtures/{F04_ID}/checklist.json")
    f06_evaluator_raw = _git_blob_bytes(root, head, f"fixtures/{F06_ID}/manifest.json")
    f04_evaluator_raw = _git_blob_bytes(root, head, f"fixtures/{F04_ID}/manifest.json")
    if any(
        item is None
        for item in (
            f06_manifest,
            f04_manifest,
            f06_checklist_raw,
            f04_checklist_raw,
            f06_evaluator_raw,
            f04_evaluator_raw,
        )
    ):
        return False
    try:
        f06_checklist = _strict_json_bytes(f06_checklist_raw or b"")
        f04_checklist = _strict_json_bytes(f04_checklist_raw or b"")
        f06_evaluator = _strict_json_bytes(f06_evaluator_raw or b"")
        f04_evaluator = _strict_json_bytes(f04_evaluator_raw or b"")
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return False
    request = f06_projection.get("request_projection")
    contents = request.get("contents") if isinstance(request, dict) else None
    prefix = "You are the planning component of BuildProof Taskmaster. Return JSON only.\n"
    try:
        f06_prompt = (
            _strict_json_bytes(contents[len(prefix) :].encode("utf-8"))
            if isinstance(contents, str) and contents.startswith(prefix)
            else None
        )
        f04_request = f04_projection.get("request_projection")
        f04_contents = (
            f04_request.get("contents")
            if isinstance(f04_request, dict)
            else None
        )
        f04_prompt = (
            _strict_json_bytes(f04_contents[len(prefix) :].encode("utf-8"))
            if isinstance(f04_contents, str) and f04_contents.startswith(prefix)
            else None
        )
    except (json.JSONDecodeError, UnicodeError, ValueError):
        return False
    return bool(
        f06_projection.get("checklist") == f06_checklist
        and f04_projection.get("checklist") == f04_checklist
        and f06_projection.get("evaluator_manifest") == f06_evaluator
        and f04_projection.get("evaluator_manifest") == f04_evaluator
        and f06_projection.get("evaluator_manifest_file_sha256")
        == sha256_bytes(f06_evaluator_raw or b"")
        and f04_projection.get("evaluator_manifest_file_sha256")
        == sha256_bytes(f04_evaluator_raw or b"")
        and f06_projection.get("fixture_snapshot_sha256") == sha256_json(f06_manifest)
        and f04_projection.get("fixture_snapshot_sha256") == sha256_json(f04_manifest)
        and isinstance(f06_prompt, dict)
        and f06_prompt.get("repository_inventory") == f06_manifest
        and isinstance(f04_prompt, dict)
        and f04_prompt.get("repository_inventory") == f04_manifest
    )


def _validate_integrated_sdk_lock(
    root: Path | None,
    head: str | None,
    *,
    sdk_version: Any,
    sdk_lock_entry_sha256: Any,
) -> bool:
    """Bind the observed SDK version to one exact source-commit lock entry."""

    if (
        root is None
        or head is None
        or not isinstance(sdk_version, str)
        or re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", sdk_version) is None
        or not _is_sha(sdk_lock_entry_sha256)
    ):
        return False
    raw = _git_blob_bytes(root, head, "requirements.lock")
    if raw is None:
        return False
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError:
        return False
    expected = f"google-genai=={sdk_version}"
    return bool(
        lines.count(expected) == 1
        and sdk_lock_entry_sha256 == sha256_bytes(expected.encode("utf-8"))
    )


def _validate_integrated_sidecar(
    root: Path | None,
    value: Mapping[str, Any],
    record: Mapping[str, Any],
) -> bool:
    """Verify the completed lock sidecar independently of producer counters."""

    binding = value.get("sidecar_binding")
    relative = "evidence/live/.integrated_zero_cost_capture.lock.json"
    if root is None or not _exact_object(
        binding,
        {
            "relative_path",
            "sidecar_sha256",
            "report_core_sha256",
            "readback_verified",
        },
    ):
        return False
    core = {key: child for key, child in value.items() if key != "sidecar_binding"}
    if not (
        binding.get("relative_path") == relative
        and _is_sha(binding.get("sidecar_sha256"))
        and binding.get("report_core_sha256") == sha256_json(core)
        and binding.get("readback_verified") is True
    ):
        return False
    path = root / relative
    try:
        resolved = path.resolve(strict=True)
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        return False
    if path.is_symlink() or not path.is_file():
        return False
    sidecar, file_sha256 = _read_json(path)
    if not _exact_object(
        sidecar,
        {
            "schema_version",
            "lock_type",
            "status",
            "attempt_id",
            "output_relative_path",
            "report_core_sha256",
            "automatic_retry_count",
            "manual_recovery_required",
            "sidecar_self_sha256",
        },
    ):
        return False
    unsigned = {
        key: child
        for key, child in sidecar.items()
        if key != "sidecar_self_sha256"
    }
    attempt = record.get("attempt_binding")
    return bool(
        _canonical_input(path, sidecar)
        and file_sha256 == binding.get("sidecar_sha256")
        and _is_json_int(sidecar.get("schema_version"))
        and sidecar.get("schema_version") == 1
        and sidecar.get("lock_type")
        == "BUILDPROOF_INTEGRATED_CAPTURE_GLOBAL_LOCK"
        and sidecar.get("status") == "COMPLETE_LOCKED_NO_AUTOMATIC_RETRY"
        and isinstance(attempt, dict)
        and sidecar.get("attempt_id") == attempt.get("attempt_id")
        and sidecar.get("output_relative_path")
        == attempt.get("output_relative_path")
        and sidecar.get("report_core_sha256")
        == binding.get("report_core_sha256")
        and _is_json_int(sidecar.get("automatic_retry_count"))
        and sidecar.get("automatic_retry_count") == 0
        and sidecar.get("manual_recovery_required") is True
        and sidecar.get("sidecar_self_sha256") == sha256_json(unsigned)
    )


def _validate_zero_cost_firestore(
    value: Mapping[str, Any],
    record: Mapping[str, Any],
    head: str | None,
    tree: str | None = None,
    root: Path | None = None,
    *,
    allow_self_asserted_projection_recomputation: bool = False,
    allow_self_asserted_technical_projection: bool | None = None,
) -> bool:
    """Recompute structural, hash, Git-binding and timeline consistency.

    A ``True`` result says only that a self-asserted schema-v2 projection is
    internally consistent with local immutable inputs.  It is not independent
    evidence of Gemini, Firestore, billing state, process identity or any
    provider action, and the public auditor must keep it on ``HOLD``.  The
    legacy ``allow_self_asserted_technical_projection`` keyword remains solely
    for source compatibility; its name does not confer technical or provider
    proof.
    """

    if allow_self_asserted_technical_projection is not None:
        allow_self_asserted_projection_recomputation = (
            allow_self_asserted_technical_projection
        )
    if not allow_self_asserted_projection_recomputation:
        return False
    try:
        canonical_bytes(value)
    except (TypeError, ValueError, UnicodeEncodeError):
        return False

    expected_value_keys = {
        "schema_version",
        "evidence_type",
        "capture_kind",
        "status",
        "submission_qualification_status",
        "submission_qualification_reason",
        "technical_capture_complete",
        "technical_projection_schema_version",
        "qualifying_projection_schema_version",
        "eligible_competition_stack_evidence",
        "eligible_gemini_evidence",
        "eligible_firestore_evidence",
        "recomputable_workflow_projections_present",
        "four_billing_boundaries_verified",
        "eligible_integrated_zero_cost_evidence",
        "zero_cost_stack_verified",
        "provider_key_project_binding_verified",
        "live_execution_supported",
        "live_execution_attempted",
        "test_double_execution_attempted",
        "test_double_used",
        "injected_components_used",
        "external_actions",
        "simulated_actions",
        "sidecar_binding",
        "record",
        "record_sha256",
    }
    expected_record_keys = {
        "source_provenance",
        "pre_network_human_gate",
        "attempt_binding",
        "project_binding",
        "billing_observations",
        "workflows",
        "execution_order",
        "captured_at_utc",
        "claim_boundary",
    }
    self_asserted_live_projection = bool(
        value.get("capture_kind") == "LIVE_INTEGRATED_CAPTURE"
        and value.get("status")
        == "INTEGRATED_TECHNICAL_CAPTURE_COMPLETE_PROVIDER_GATE_OPEN"
        and value.get("submission_qualification_status") == HOLD
        and value.get("submission_qualification_reason")
        == "PROVIDER_KEY_PROJECT_BINDING_NOT_VERIFIED"
        and value.get("technical_capture_complete") is True
        and value.get("technical_projection_schema_version") == 2
        and _is_json_int(value.get("technical_projection_schema_version"))
        and value.get("qualifying_projection_schema_version") == 2
        and _is_json_int(value.get("qualifying_projection_schema_version"))
        and value.get("eligible_competition_stack_evidence") is True
        and value.get("eligible_gemini_evidence") is True
        and value.get("eligible_firestore_evidence") is True
        and value.get("recomputable_workflow_projections_present") is True
        and value.get("four_billing_boundaries_verified") is True
        and value.get("eligible_integrated_zero_cost_evidence") is False
        and value.get("zero_cost_stack_verified") is False
        and value.get("provider_key_project_binding_verified") is False
        and value.get("live_execution_supported") is True
        and value.get("live_execution_attempted") is True
        and value.get("test_double_execution_attempted") is False
        and value.get("test_double_used") is False
        and value.get("injected_components_used") is False
        and value.get("simulated_actions") is None
    )
    test_double_projection = bool(
        value.get("capture_kind") == "TEST_DOUBLE_INTEGRATED_CAPTURE"
        and value.get("status") == "TEST_DOUBLE_NOT_EVIDENCE"
        and value.get("submission_qualification_status") == HOLD
        and value.get("submission_qualification_reason")
        == "INJECTED_COMPONENTS_NOT_EVIDENCE"
        and value.get("technical_capture_complete") is False
        and value.get("technical_projection_schema_version") == 2
        and _is_json_int(value.get("technical_projection_schema_version"))
        and value.get("qualifying_projection_schema_version") is None
        and value.get("eligible_competition_stack_evidence") is False
        and value.get("eligible_gemini_evidence") is False
        and value.get("eligible_firestore_evidence") is False
        and value.get("recomputable_workflow_projections_present") is True
        and value.get("four_billing_boundaries_verified") is False
        and value.get("eligible_integrated_zero_cost_evidence") is False
        and value.get("zero_cost_stack_verified") is False
        and value.get("provider_key_project_binding_verified") is False
        and value.get("live_execution_supported") is False
        and value.get("live_execution_attempted") is False
        and value.get("test_double_execution_attempted") is True
        and value.get("test_double_used") is True
        and value.get("injected_components_used") is True
    )
    test_double_mode = test_double_projection
    if not (
        _exact_object(value, expected_value_keys)
        and _exact_object(record, expected_record_keys)
        and _is_json_int(value.get("schema_version"))
        and value.get("schema_version") == INTEGRATED_CAPTURE_SCHEMA_VERSION
        and value.get("evidence_type") == INTEGRATED_CAPTURE_TYPE
        and (self_asserted_live_projection or test_double_projection)
        and value.get("record") is record
        and value.get("record_sha256") == sha256_json(record)
        and _bounded_integrated_payload(value)
        and _validate_integrated_provenance(record.get("source_provenance"), head, tree)
        and _validate_integrated_sidecar(root, value, record)
        and _resolved(record.get("claim_boundary"))
    ):
        return False

    actions = value.get("external_actions")
    expected_action_keys = {
        "billing_api_read_invocation_count",
        "gemini_sdk_generate_content_invocation_count",
        "f06_gemini_sdk_invocation_count",
        "f04_gemini_sdk_invocation_count",
        "f04_resume_gemini_sdk_invocation_count",
        "firestore_provider_read_invocation_count",
        "loopback_inspect_request_count",
        "network_request_count",
        "network_request_count_instrumented",
        "billing_mutation_count",
        "deployment_count",
        "injected_probe_invocation_count",
        "external_action_counts_instrumented",
    }
    simulated = value.get("simulated_actions")
    simulated_keys = {
        "billing_read_observations",
        "gemini_sdk_generate_content_invocations",
        "resume_gemini_sdk_generate_content_invocations",
        "firestore_snapshot_observations",
        "loopback_inspect_observations",
    }
    count_keys = expected_action_keys - {
        "network_request_count_instrumented",
        "external_action_counts_instrumented",
    }
    actions_disclaimed = bool(
        _exact_object(actions, expected_action_keys)
        and all(actions.get(key) is None for key in count_keys)
        and actions.get("network_request_count_instrumented") is False
        and actions.get("external_action_counts_instrumented") is False
    )
    simulated_shape_ok = bool(
        simulated is None
        if not test_double_mode
        else (
            _exact_object(simulated, simulated_keys)
            and all(
                _is_json_int(simulated.get(key)) and simulated[key] >= 0
                for key in simulated_keys
            )
        )
    )
    if not (actions_disclaimed and simulated_shape_ok):
        return False

    project = record.get("project_binding")
    project_keys = {
        "project_id_sha256",
        "project_alias",
        "database",
        "namespace",
        "backend",
        "model",
        "framework",
        "sdk",
        "google_cloud_service",
        "configured_project_binding",
        "operator_configured_same_project",
        "provider_key_project_binding_verified",
    }
    if not _exact_object(project, project_keys):
        return False
    project_hash = project.get("project_id_sha256")
    model = project.get("model")
    if not (
        _is_sha(project_hash)
        and project.get("project_alias") == f"project-sha256-{project_hash[:16]}"
        and project.get("database") == "(default)"
        and isinstance(project.get("namespace"), str)
        and re.fullmatch(r"[a-z][a-z0-9_]{0,62}", project["namespace"])
        and project.get("backend") == "gemini_api"
        and _eligible_model(model)
        and project.get("framework") == "Google GenAI SDK"
        and project.get("sdk") == "google-genai"
        and project.get("google_cloud_service") == "Cloud Firestore"
        and project.get("configured_project_binding")
        == "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
        and project.get("operator_configured_same_project") is True
        and project.get("provider_key_project_binding_verified") is False
    ):
        return False

    billing = record.get("billing_observations")
    billing_specs = (
        ("B01_BEFORE_F06", 1, F06_ID, "BEFORE"),
        ("B02_AFTER_F06", 2, F06_ID, "AFTER"),
        ("B03_BEFORE_F04", 3, F04_ID, "BEFORE"),
        ("B04_AFTER_F04", 4, F04_ID, "AFTER"),
    )
    billing_keys = {
        "observation_id",
        "sequence",
        "workflow_id",
        "boundary",
        "http_status",
        "billing_enabled",
        "project_id_sha256",
        "request_started_at_utc",
        "response_completed_at_utc",
        "provider_response",
        "provider_response_sha256",
        "application_request_count",
    }
    if not isinstance(billing, list) or len(billing) != 4:
        return False
    billing_times: dict[str, tuple[datetime, datetime]] = {}
    for observation, spec in zip(billing, billing_specs, strict=True):
        start = _utc_text(observation.get("request_started_at_utc")) if isinstance(observation, dict) else None
        completed = _utc_text(observation.get("response_completed_at_utc")) if isinstance(observation, dict) else None
        provider_response = observation.get("provider_response") if isinstance(observation, dict) else None
        if not (
            _exact_object(observation, billing_keys)
            and (
                observation.get("observation_id"),
                observation.get("sequence"),
                observation.get("workflow_id"),
                observation.get("boundary"),
            )
            == spec
            and _is_json_int(observation.get("sequence"))
            and _is_json_int(observation.get("http_status"))
            and observation.get("http_status") == 200
            and observation.get("billing_enabled") is False
            and observation.get("project_id_sha256") == project_hash
            and _exact_object(provider_response, {"billingEnabled"})
            and provider_response.get("billingEnabled") is False
            and observation.get("provider_response_sha256")
            == sha256_json(provider_response)
            and _is_json_int(observation.get("application_request_count"))
            and observation.get("application_request_count") == 1
            and start is not None
            and completed is not None
            and start < completed
        ):
            return False
        billing_times[spec[0]] = (start, completed)
    if not all(
        billing_times[left][1] < billing_times[right][0]
        for left, right in zip(
            ("B01_BEFORE_F06", "B02_AFTER_F06", "B03_BEFORE_F04"),
            ("B02_AFTER_F06", "B03_BEFORE_F04", "B04_AFTER_F04"),
            strict=True,
        )
    ):
        return False

    attempt = record.get("attempt_binding")
    attempt_keys = {
        "attempt_id",
        "output_relative_path",
        "output_lock_sha256",
        "persistent_attempt_journal_sha256",
        "journal_state",
        "automatic_retry_count",
        "reservation_created_at_utc",
        "first_external_action_started_at_utc",
        "output_reserved_exclusive",
        "network_started_after_reservation",
        "producer_process_instance_sha256",
    }
    if not _exact_object(attempt, attempt_keys):
        return False
    reservation = _utc_text(attempt.get("reservation_created_at_utc"))
    first_external = _utc_text(attempt.get("first_external_action_started_at_utc"))
    attempt_id = attempt.get("attempt_id")
    output_relative = attempt.get("output_relative_path")
    if not (
        isinstance(attempt_id, str)
        and re.fullmatch(r"[0-9a-f]{32}", attempt_id)
        and isinstance(output_relative, str)
        and output_relative
        == f"evidence/live/integrated_zero_cost-{attempt_id}.json"
        and _is_sha(attempt.get("output_lock_sha256"))
        and attempt.get("persistent_attempt_journal_sha256")
        == sha256_json(
            {
                key: attempt[key]
                for key in attempt_keys
                if key != "persistent_attempt_journal_sha256"
            }
        )
        and attempt.get("journal_state") == "CAPTURE_COMPLETED"
        and _is_json_int(attempt.get("automatic_retry_count"))
        and attempt.get("automatic_retry_count") == 0
        and reservation is not None
        and first_external is not None
        and reservation < first_external
        and first_external == billing_times["B01_BEFORE_F06"][0]
        and attempt.get("output_reserved_exclusive") is True
        and attempt.get("network_started_after_reservation") is True
        and _is_sha(attempt.get("producer_process_instance_sha256"))
    ):
        return False

    human_gate = record.get("pre_network_human_gate")
    gate_record = human_gate.get("gate_record") if isinstance(human_gate, dict) else None
    gate_observed = (
        _utc_text(human_gate.get("observed_at_utc"))
        if isinstance(human_gate, dict)
        else None
    )
    gate_approved = (
        _utc_text(gate_record.get("approved_at_utc"))
        if isinstance(gate_record, dict)
        else None
    )
    if not (
        _exact_object(
            human_gate,
            {"gate_record", "gate_record_sha256", "observed_at_utc"},
        )
        and _exact_object(
            gate_record,
            {
                "schema_version",
                "decision",
                "zero_spend_only",
                "live_attempt_authorized",
                "billing_activation_authorized",
                "approved_at_utc",
                "source_commit",
            },
        )
        and _is_json_int(gate_record.get("schema_version"))
        and gate_record.get("schema_version") == 1
        and gate_record.get("decision") == "APPROVED_ZERO_SPEND_ONLY"
        and gate_record.get("zero_spend_only") is True
        and gate_record.get("live_attempt_authorized") is True
        and gate_record.get("billing_activation_authorized") is False
        and gate_record.get("source_commit") == head
        and human_gate.get("gate_record_sha256") == sha256_json(gate_record)
        and gate_approved is not None
        and gate_observed is not None
        and gate_approved == gate_observed
        and gate_observed < reservation
    ):
        return False

    workflows = record.get("workflows")
    if not _exact_object(workflows, {"f06", "f04"}):
        return False
    f06 = workflows["f06"]
    f04 = workflows["f04"]
    f06_ok, f06_times = _validate_integrated_f06(
        f06,
        project_hash=project_hash,
        model=model,
        test_double_mode=test_double_mode,
    )
    f04_ok, f04_times = _validate_integrated_f04(
        f04,
        project_hash=project_hash,
        model=model,
        test_double_mode=test_double_mode,
    )
    if not (f06_ok and f04_ok):
        return False
    if not (
        billing_times["B01_BEFORE_F06"][1] < f06_times["workflow_started_at_utc"]
        and f06_times["execution_completed_at_utc"] < billing_times["B02_AFTER_F06"][0]
        and billing_times["B03_BEFORE_F04"][1] < f04_times["workflow_started_at_utc"]
        and f04_times["workflow_completed_at_utc"] < billing_times["B04_AFTER_F04"][0]
        and f06.get("backend") == f04.get("backend") == project.get("backend")
        and f06.get("model") == f04.get("model") == model
        and f06.get("provider_model_version")
        == f04.get("provider_model_version")
        == model
        and f06.get("framework") == f04.get("framework") == project.get("framework")
        and f06.get("sdk") == f04.get("sdk") == project.get("sdk")
        and f06.get("sdk_version") == f04.get("sdk_version")
        and f06.get("sdk_lock_entry_sha256")
        == f04.get("sdk_lock_entry_sha256")
        and _validate_integrated_sdk_lock(
            root,
            head,
            sdk_version=f06.get("sdk_version"),
            sdk_lock_entry_sha256=f06.get("sdk_lock_entry_sha256"),
        )
        and _validate_integrated_git_blobs(
            root,
            head,
            f06["canonical_projection"],
            f04["canonical_projection"],
        )
    ):
        return False

    order = record.get("execution_order")
    observed_map = {
        "B01_BEFORE_F06": billing[0]["response_completed_at_utc"],
        "F06_CALL": f06["timestamps"]["call_completed_at_utc"],
        "F06_EXECUTION": f06["timestamps"]["execution_completed_at_utc"],
        "B02_AFTER_F06": billing[1]["response_completed_at_utc"],
        "B03_BEFORE_F04": billing[2]["response_completed_at_utc"],
        "F04_CALL": f04["timestamps"]["call_completed_at_utc"],
        "F04_INTERRUPT": f04["timestamps"]["interrupted_at_utc"],
        "F04_RESUME": f04["timestamps"]["resume_completed_at_utc"],
        "F04_FIRESTORE_READ_1": f04["timestamps"]["provider_read_1_completed_at_utc"],
        "F04_INSPECT": f04["timestamps"]["inspect_completed_at_utc"],
        "F04_FIRESTORE_READ_2": f04["timestamps"]["provider_read_2_completed_at_utc"],
        "B04_AFTER_F04": billing[3]["response_completed_at_utc"],
    }
    if not isinstance(order, list) or len(order) != len(INTEGRATED_EXECUTION_STEPS):
        return False
    order_times: list[datetime] = []
    for sequence, (entry, step_id) in enumerate(zip(order, INTEGRATED_EXECUTION_STEPS, strict=True), start=1):
        parsed = _utc_text(entry.get("observed_at_utc")) if isinstance(entry, dict) else None
        if not (
            _exact_object(entry, {"sequence", "step_id", "observed_at_utc"})
            and _is_json_int(entry.get("sequence"))
            and entry.get("sequence") == sequence
            and entry.get("step_id") == step_id
            and entry.get("observed_at_utc") == observed_map[step_id]
            and parsed is not None
        ):
            return False
        order_times.append(parsed)
    captured = _utc_text(record.get("captured_at_utc"))
    return bool(
        all(left < right for left, right in zip(order_times, order_times[1:]))
        and captured is not None
        and order_times[-1] < captured
    )


def _audit_zero_cost_firestore(
    root: Path,
    head: str | None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Classify v2 projections while keeping every self-asserted form on HOLD."""

    candidates: list[tuple[Path, dict[str, Any], str]] = []
    malformed = 0
    for path in _candidate_files(root, "evidence", "live/zero_cost_cloud*.json"):
        value, file_hash = _read_json(path)
        if value is None:
            malformed += 1
            continue
        if value.get("evidence_type") == "BUILDPROOF_ZERO_COST_FIRESTORE_CAPTURE":
            candidates.append((path, value, file_hash or ""))

    integrated_candidates: list[tuple[Path, dict[str, Any], str]] = []
    integrated_malformed = 0
    for path in _candidate_files(root, "evidence", "live/integrated_zero_cost*.json"):
        value, file_hash = _read_json(path)
        if value is None:
            integrated_malformed += 1
            continue
        if value.get("evidence_type") == INTEGRATED_CAPTURE_TYPE:
            integrated_candidates.append((path, value, file_hash or ""))
    tree: str | None = None
    if head is not None:
        try:
            observed_tree = _git(root, "rev-parse", "HEAD^{tree}")
            candidate_tree = observed_tree.stdout.strip()
            if observed_tree.returncode == 0 and _is_commit(candidate_tree):
                tree = candidate_tree
        except (OSError, subprocess.TimeoutExpired):
            tree = None
    integrated_structurally_recomputed: list[
        tuple[Path, dict[str, Any], str]
    ] = []
    integrated_valid_preflights: list[tuple[Path, dict[str, Any], str]] = []
    integrated_preflight_count = 0
    integrated_test_seams = 0
    integrated_structurally_recomputed_test_seams = 0
    integrated_test_seam_eligibility_flag_violations = 0
    integrated_source_asserted_eligibility_flag_count = 0
    for path, value, file_hash in integrated_candidates:
        source_eligibility_flag_count = _integrated_source_eligibility_flag_count(
            value
        )
        integrated_source_asserted_eligibility_flag_count += (
            source_eligibility_flag_count
        )
        is_test_seam = bool(
            value.get("test_double_used") is True
            or value.get("injected_components_used") is True
        )
        if is_test_seam:
            integrated_test_seams += 1
            if source_eligibility_flag_count:
                integrated_test_seam_eligibility_flag_violations += 1
        record = _hash_bound_record(value)
        if value.get("capture_kind") == "CONTRACT_PREFLIGHT":
            integrated_preflight_count += 1
            try:
                valid_preflight = bool(
                    record is not None
                    and _canonical_input(path, value)
                    and _validate_integrated_contract_preflight(
                        value,
                        record,
                        head,
                        tree,
                    )
                )
            except (
                KeyError,
                TypeError,
                ValueError,
                OverflowError,
                UnicodeEncodeError,
            ):
                valid_preflight = False
            if valid_preflight:
                integrated_valid_preflights.append((path, value, file_hash))
            continue
        relative = path.relative_to(root).as_posix()
        try:
            projection_structurally_recomputed = bool(
                record is not None
                and _canonical_input(path, value)
                and isinstance(record.get("attempt_binding"), dict)
                and record["attempt_binding"].get("output_relative_path") == relative
                and _validate_zero_cost_firestore(
                    value,
                    record,
                    head,
                    tree,
                    root,
                    allow_self_asserted_projection_recomputation=True,
                )
            )
        except (
            KeyError,
            TypeError,
            ValueError,
            OverflowError,
            UnicodeEncodeError,
        ):
            projection_structurally_recomputed = False
        if projection_structurally_recomputed and is_test_seam:
            integrated_structurally_recomputed_test_seams += 1
        if projection_structurally_recomputed:
            integrated_structurally_recomputed.append((path, value, file_hash))

    partial: list[tuple[Path, dict[str, Any], str]] = []
    test_double_count = 0
    self_asserted_pass_count = 0
    for path, value, file_hash in candidates:
        record = _hash_bound_record(value)
        if value.get("test_double_used") is True:
            test_double_count += 1
        if any(
            (
                value.get("submission_qualification_status") == PASS,
                value.get("eligible_zero_cost_cloud_evidence") is True,
                value.get("zero_cost_stack_verified") is True,
                value.get("qualifying_projection_schema_version") is not None,
                value.get("recomputable_workflow_projections_present") is True,
            )
        ):
            self_asserted_pass_count += 1
            continue
        if (
            record is not None
            and _canonical_input(path, value)
            and _validate_legacy_summary_zero_cost_firestore(value, record, head)
        ):
            partial.append((path, value, file_hash))

    common = {
        "candidate_count": len(candidates),
        "malformed_json_count": malformed,
        "partial_firestore_record_count": len(partial),
        "self_asserted_pass_attempt_count": self_asserted_pass_count,
        "test_double_record_count": test_double_count,
        "integrated_candidate_count": len(integrated_candidates),
        "integrated_eligible_record_count": 0,
        "integrated_structurally_recomputed_self_asserted_record_count": len(
            integrated_structurally_recomputed
        ),
        "integrated_malformed_json_count": integrated_malformed,
        "integrated_contract_preflight_count": integrated_preflight_count,
        "integrated_valid_contract_preflight_count": len(
            integrated_valid_preflights
        ),
        "integrated_test_or_injected_seam_count": integrated_test_seams,
        "integrated_structurally_recomputed_test_seam_count": (
            integrated_structurally_recomputed_test_seams
        ),
        "integrated_test_seam_source_eligibility_flag_violation_count": (
            integrated_test_seam_eligibility_flag_violations
        ),
        "integrated_source_asserted_eligibility_flag_count": (
            integrated_source_asserted_eligibility_flag_count
        ),
        "independent_provider_evidence_verified": False,
        "public_eligibility_granted": False,
    }
    if self_asserted_pass_count:
        return _check(
            "zero_cost_firestore_f04",
            "live_evidence",
            HOLD,
            "SELF_ASSERTED_OR_UNSUPPORTED_ZERO_COST_PASS_REJECTED",
            **common,
        ), None
    if integrated_test_seams:
        return _check(
            "zero_cost_firestore_f04",
            "live_evidence",
            HOLD,
            "TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE",
            **common,
        ), None
    if (
        len(integrated_candidates) == 1
        and len(integrated_valid_preflights) == 1
        and integrated_malformed == 0
    ):
        path, _value, file_hash = integrated_valid_preflights[0]
        return _check(
            "zero_cost_firestore_f04",
            "live_evidence",
            HOLD,
            "CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE",
            **common,
            evidence_sha256=file_hash,
            external_actions_performed=0,
            path=path.relative_to(root).as_posix(),
            source_commit=head,
            schema_version=INTEGRATED_CAPTURE_SCHEMA_VERSION,
        ), None
    if (
        len(integrated_candidates) == 1
        and len(integrated_structurally_recomputed) == 1
        and integrated_malformed == 0
    ):
        path, _value, file_hash = integrated_structurally_recomputed[0]
        return _check(
            "zero_cost_firestore_f04",
            "live_evidence",
            HOLD,
            "RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE",
            **common,
            evidence_sha256=file_hash,
            path=path.relative_to(root).as_posix(),
            source_commit=head,
            schema_version=INTEGRATED_CAPTURE_SCHEMA_VERSION,
        ), None
    if integrated_candidates or integrated_malformed:
        return _check(
            "zero_cost_firestore_f04",
            "live_evidence",
            HOLD,
            "UNSUPPORTED_OR_MALFORMED_INTEGRATED_CAPTURE",
            **common,
        ), None
    if len(partial) == 1:
        path, _value, file_hash = partial[0]
        return _check(
            "zero_cost_firestore_f04",
            "live_evidence",
            HOLD,
            ZERO_COST_SUBMISSION_HOLD_REASON,
            **common,
            evidence_sha256=file_hash,
            path=path.relative_to(root).as_posix(),
            source_commit=head,
        ), None
    if test_double_count:
        return _check(
            "zero_cost_firestore_f04",
            "live_evidence",
            HOLD,
            "TEST_DOUBLE_NOT_EVIDENCE",
            **common,
        ), None
    if candidates or malformed:
        return _check(
            "zero_cost_firestore_f04",
            "live_evidence",
            HOLD,
            "UNSUPPORTED_OR_MALFORMED_ZERO_COST_CAPTURE",
            **common,
        ), None
    return _check(
        "zero_cost_firestore_f04",
        "live_evidence",
        HOLD,
        "NO_SUPPORTED_RECOMPUTABLE_ZERO_COST_CAPTURE_SCHEMA",
        **common,
    ), None


HUMAN_ACTIONS = (
    "accounts_terms_identity",
    "billing_budget",
    "live_gemini_call",
    "repository_publication",
    "video_publication",
    "final_devpost_submission",
)


def _validate_human(value: Mapping[str, Any], record: Mapping[str, Any], head: str | None) -> bool:
    actions = record.get("approved_actions")
    creative = record.get("creative_decisions")
    cloud = record.get("cloud_boundary")
    required_creative = {
        "release_friction_story": 80,
        "final_name_and_tagline": 10,
        "gemini_decision_boundary": 40,
        "verdict_semantics": 40,
        "post_receipt_interruption_rationale": 30,
        "fixture_scope_limitation": 30,
        "prior_work_ai_license_confirmation": 30,
    }
    budget = cloud.get("eur_max") if isinstance(cloud, dict) else None
    return bool(
        _base_record(value, record, head, status="HUMAN_GATE_APPROVED")
        and value.get("evidence_type") == "BUILDPROOF_HUMAN_GATE_APPROVAL"
        and value.get("human_gate_verified") is True
        and value.get("explicit_manual_flag") is True
        and value.get("test_double_used") is False
        and value.get("network_requests_performed") == 0
        and value.get("external_actions_performed") == 0
        and _eligible_pair_provenance(record, head)
        and record.get("decision") == "APPROVE"
        and record.get("human_acknowledged") is True
        and isinstance(actions, dict)
        and all(actions.get(name) is True for name in HUMAN_ACTIONS)
        and isinstance(creative, dict)
        and all(_substantive(creative.get(name), length) for name, length in required_creative.items())
        and isinstance(cloud, dict)
        and cloud.get("backend") == "gemini_api"
        and cloud.get("model_location") is None
        and _resolved(cloud.get("project_alias"))
        and _resolved(cloud.get("region"))
        and isinstance(cloud.get("eur_max"), (int, float))
        and not isinstance(cloud.get("eur_max"), bool)
        and math.isfinite(budget)
        and budget >= 0
        and record.get("no_credentials_or_identity_numbers") is True
    )


def _validate_repository(value: Mapping[str, Any], record: Mapping[str, Any], head: str | None) -> bool:
    remote = record.get("remote_observation")
    visibility = record.get("visibility")
    return bool(
        _base_record(value, record, head, status="REPOSITORY_ACCESS_VERIFIED")
        and value.get("evidence_type") == "BUILDPROOF_REPOSITORY_PUBLICATION_CAPTURE"
        and value.get("repository_access_verified") is True
        and value.get("mode") == "LIVE_READ_ONLY"
        and value.get("explicit_live_flag") is True
        and value.get("test_double_used") is False
        and value.get("network_commands_executed") == 1
        and value.get("network_request_count") is None
        and value.get("network_request_count_instrumented") is False
        and value.get("external_mutations_performed") == 0
        and _eligible_public_provenance(record, head)
        and _https_url(record.get("repository_url"))
        and visibility == "public"
        and record.get("observed_commit") == head
        and isinstance(remote, dict)
        and record.get("remote_observation_sha256") == sha256_json(remote)
        and remote.get("repository_url") == record.get("repository_url")
        and remote.get("observed_commit") == head
        and remote.get("access_verified") is True
    )


def _validate_video(value: Mapping[str, Any], record: Mapping[str, Any], head: str | None) -> bool:
    remote = record.get("remote_observation")
    local_video = record.get("local_video")
    duration = record.get("duration_seconds")
    local_duration = local_video.get("duration_seconds") if isinstance(local_video, dict) else None
    return bool(
        _base_record(value, record, head, status="PUBLIC_VIDEO_VERIFIED")
        and value.get("evidence_type") == "BUILDPROOF_VIDEO_PUBLICATION_CAPTURE"
        and value.get("public_video_verified") is True
        and value.get("mode") == "LIVE_READ_ONLY"
        and value.get("explicit_live_flag") is True
        and value.get("test_double_used") is False
        and value.get("network_commands_executed") == 1
        and value.get("network_request_count") is None
        and value.get("network_request_count_instrumented") is False
        and value.get("external_mutations_performed") == 0
        and _eligible_public_provenance(record, head)
        and _https_url(record.get("video_url"), allowed_hosts=("youtube.com", "youtu.be", "vimeo.com"))
        and isinstance(duration, (int, float))
        and not isinstance(duration, bool)
        and 0 < duration <= 230
        and record.get("visibility") == "public"
        and record.get("language_or_subtitles") == "ENGLISH"
        and isinstance(local_video, dict)
        and _is_sha(local_video.get("sha256"))
        and isinstance(local_video.get("bytes"), int)
        and not isinstance(local_video.get("bytes"), bool)
        and local_video.get("bytes") > 0
        and isinstance(local_duration, (int, float))
        and not isinstance(local_duration, bool)
        and 0 < local_duration <= 230
        and local_video.get("stable_during_observation") is True
        and _is_sha(local_video.get("ffprobe_observation_sha256"))
        and record.get("local_video_binding_sha256") == sha256_json(local_video)
        and record.get("remote_byte_identity_verified") is False
        and record.get("remote_local_identity_scope")
        == "PUBLIC_METADATA_AND_DURATION_CONSISTENCY_ONLY_NOT_BYTE_FOR_BYTE_IDENTITY"
        and isinstance(remote, dict)
        and record.get("remote_observation_sha256") == sha256_json(remote)
        and remote.get("video_url") == record.get("video_url")
        and remote.get("duration_seconds") == duration
        and remote.get("publicly_accessible") is True
        and remote.get("local_video_binding_sha256")
        == record.get("local_video_binding_sha256")
        and remote.get("remote_byte_identity_verified") is False
        and remote.get("remote_local_identity_scope")
        == record.get("remote_local_identity_scope")
    )


def _validate_submission(value: Mapping[str, Any], record: Mapping[str, Any], head: str | None) -> bool:
    confirmation = record.get("confirmation")
    submitted_at = _timestamp_utc(record.get("submitted_at_utc"))
    observed_at = _timestamp_utc(record.get("observed_at_utc"))
    confirmation_at = (
        _timestamp_utc(confirmation.get("submitted_at_utc"))
        if isinstance(confirmation, dict)
        else None
    )
    return bool(
        _base_record(value, record, head, status="DEVPOST_SUBMISSION_CONFIRMED")
        and value.get("evidence_type") == "BUILDPROOF_DEVPOST_SUBMISSION_CAPTURE"
        and value.get("submission_confirmed") is True
        and value.get("explicit_manual_flag") is True
        and value.get("test_double_used") is False
        and value.get("network_requests_performed") == 0
        and value.get("external_actions_performed") == 0
        and _eligible_pair_provenance(record, head)
        and record.get("category") == "Taskmaster"
        and _devpost_project_url(record.get("submission_url"))
        and submitted_at is not None
        and observed_at is not None
        and submitted_at <= observed_at
        and submitted_at <= DEVPOST_DEADLINE_UTC
        and _is_sha(record.get("repository_url_sha256"))
        and _is_sha(record.get("video_url_sha256"))
        and _is_sha(record.get("human_gate_record_sha256"))
        and isinstance(confirmation, dict)
        and record.get("confirmation_sha256") == sha256_json(confirmation)
        and confirmation.get("submitted") is True
        and confirmation_at == submitted_at
        and _is_sha(confirmation.get("confirmation_id_sha256"))
    )


def _audit_bindings(
    head: str | None,
    f06: Mapping[str, Any] | None,
    firestore: Mapping[str, Any] | None,
    human: Mapping[str, Any] | None,
    repository: Mapping[str, Any] | None,
    video: Mapping[str, Any] | None,
    submission: Mapping[str, Any] | None,
) -> dict[str, Any]:
    # No producer schema currently provides independently recomputable F06/F04
    # projections inside billing-disabled windows.  Never let a summary record
    # reach the legacy binding logic below.  A future schema must first add a
    # dedicated recomputing validator and an explicit supported-version set.
    integrated_v2 = bool(
        isinstance(firestore, dict)
        and firestore.get("evidence_type") == INTEGRATED_CAPTURE_TYPE
        and firestore.get("schema_version") == INTEGRATED_CAPTURE_SCHEMA_VERSION
    )
    if firestore is not None and not integrated_v2:
        return _check(
            "cross_artifact_binding",
            "submission",
            HOLD,
            "NO_SUPPORTED_RECOMPUTABLE_ZERO_COST_CAPTURE_SCHEMA",
            source_commit=head,
        )
    if integrated_v2:
        return _check(
            "cross_artifact_binding",
            "submission",
            HOLD,
            "RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE",
            source_commit=head,
        )
    values = (f06, firestore, human, repository, video, submission)
    if head is None or any(value is None for value in values):
        return _check(
            "cross_artifact_binding",
            "submission",
            HOLD,
            "ALL_PRIMARY_EVIDENCE_GATES_MUST_PASS_BEFORE_BINDING",
        )
    f06 = f06 or {}
    firestore = firestore or {}
    human = human or {}
    repository = repository or {}
    video = video or {}
    submission = submission or {}
    firestore_record = firestore.get("record")
    human_record = human.get("record")
    repo_record = repository.get("record")
    video_record = video.get("record")
    submission_record = submission.get("record")
    validated_plan = f06.get("validated_plan")
    f06_metadata = (
        validated_plan.get("metadata")
        if isinstance(validated_plan, dict)
        else None
    )
    run = (
        firestore_record.get("run_binding")
        if isinstance(firestore_record, dict)
        else None
    )
    human_boundary = (
        human_record.get("cloud_boundary")
        if isinstance(human_record, dict)
        else None
    )
    if not all(
        isinstance(item, dict)
        for item in (
            firestore_record,
            human_record,
            repo_record,
            video_record,
            submission_record,
            f06_metadata,
            run,
            human_boundary,
        )
    ):
        return _check(
            "cross_artifact_binding",
            "submission",
            HOLD,
            "PRIMARY_EVIDENCE_RECORDS_DO_NOT_BIND",
            source_commit=head,
        )
    repository_url = repo_record.get("repository_url")
    video_url = video_record.get("video_url")
    if not isinstance(repository_url, str) or not isinstance(video_url, str):
        return _check(
            "cross_artifact_binding",
            "submission",
            HOLD,
            "PRIMARY_EVIDENCE_RECORDS_DO_NOT_BIND",
            source_commit=head,
        )
    project_hash = firestore_record.get("project_id_sha256")
    bindings_ok = all(
        (
            f06.get("backend") == "gemini_api",
            f06.get("framework") == "Google GenAI SDK",
            f06.get("sdk") == "google-genai",
            f06.get("eligible_stack_evidence") is True,
            f06.get("eligible_f06_materiality") is True,
            f06.get("test_double_used") is False,
            _eligible_model(f06.get("model")),
            f06_metadata.get("backend") == "gemini_api",
            f06_metadata.get("sdk") == "google-genai",
            f06_metadata.get("eligible_stack_evidence") is True,
            f06_metadata.get("test_double") is False,
            f06_metadata.get("configured_project_id_sha256") == project_hash,
            f06_metadata.get("configured_project_binding")
            == "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
            run.get("backend") == "gemini_api",
            run.get("framework") == "Google GenAI SDK",
            run.get("sdk") == "google-genai",
            _eligible_model(run.get("model")),
            run.get("configured_project_id_sha256") == project_hash,
            run.get("configured_project_binding")
            == "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
            run.get("same_project_operator_confirmed") is True,
            run.get("same_project_provider_verified") is False,
            human_boundary.get("backend") == "gemini_api",
            human_boundary.get("project_alias")
            == firestore_record.get("project_alias"),
            human_boundary.get("eur_max") == 0,
            submission_record.get("repository_url_sha256")
            == sha256_bytes(repository_url.encode("utf-8")),
            submission_record.get("video_url_sha256")
            == sha256_bytes(video_url.encode("utf-8")),
            submission_record.get("human_gate_record_sha256")
            == human.get("record_sha256"),
        )
    )
    if not bindings_ok:
        return _check(
            "cross_artifact_binding",
            "submission",
            HOLD,
            "PRIMARY_EVIDENCE_RECORDS_DO_NOT_BIND",
            source_commit=head,
        )
    return _check(
        "cross_artifact_binding",
        "submission",
        PASS,
        "COMMIT_GEMINI_FIRESTORE_HUMAN_GATE_AND_PUBLIC_URLS_BOUND",
        source_commit=head,
    )


FINAL_PUBLIC_TEXT = (
    "README.md",
    "docs/ARCHITECTURE.md",
    "docs/AUTHORSHIP_AND_DECISIONS.md",
    "docs/PRIOR_WORK_AND_AI_DISCLOSURE.md",
    "docs/THREAT_MODEL.md",
    "submission/DEVPOST_SUBMISSION_DRAFT.md",
    "submission/VIDEO_SCRIPT.md",
    "submission/DEMO_RUNBOOK.md",
    "submission/HUMAN_GATE_CHECKLIST.md",
    "submission/COMPLETION_MATRIX.md",
)


def _audit_final_placeholders(root: Path) -> dict[str, Any]:
    """Reject unresolved final-package fields without echoing their contents."""

    placeholder_count = 0
    unchecked_human_gate_count = 0
    files: list[dict[str, Any]] = []
    for relative in FINAL_PUBLIC_TEXT:
        path = root / relative
        if not path.is_file() or path.is_symlink():
            return _check(
                "unresolved_final_placeholders",
                "submission",
                UNKNOWN,
                "FINAL_PUBLIC_TEXT_UNREADABLE",
                path=relative,
            )
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            return _check(
                "unresolved_final_placeholders",
                "submission",
                UNKNOWN,
                "FINAL_PUBLIC_TEXT_UNREADABLE",
                path=relative,
            )
        # The completion matrix defines the status vocabulary in prose. Its
        # actual overall/state cells are validated separately below so those
        # definitions do not make a genuinely final matrix impossible.
        if relative != "submission/COMPLETION_MATRIX.md":
            placeholder_count += len(PLACEHOLDER.findall(text))
        if relative == "submission/HUMAN_GATE_CHECKLIST.md":
            unchecked_human_gate_count = len(re.findall(r"(?m)^\s*- \[ \]", text))
        files.append(_file_evidence(root, relative))
    if placeholder_count or unchecked_human_gate_count:
        return _check(
            "unresolved_final_placeholders",
            "submission",
            HOLD,
            "FINAL_PACKAGE_HAS_UNRESOLVED_FIELDS_OR_UNCHECKED_GATES",
            file_count=len(files),
            placeholder_count=placeholder_count,
            unchecked_human_gate_count=unchecked_human_gate_count,
        )
    return _check(
        "unresolved_final_placeholders",
        "submission",
        PASS,
        "FINAL_PUBLIC_TEXT_HAS_NO_UNRESOLVED_FIELDS",
        files=files,
    )


def _audit_completion_matrix_final_state(root: Path) -> dict[str, Any]:
    relative = "submission/COMPLETION_MATRIX.md"
    path = root / relative
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return _check(
            "completion_matrix_final_state",
            "submission",
            UNKNOWN,
            "COMPLETION_MATRIX_UNREADABLE",
            path=relative,
        )
    match = re.search(r"(?mi)^\*\*Overall state:\*\*\s*`?([^`\r\n]+)", text)
    if match is None:
        return _check(
            "completion_matrix_final_state",
            "submission",
            HOLD,
            "COMPLETION_MATRIX_OVERALL_STATE_MISSING",
            **_file_evidence(root, relative),
        )
    state = match.group(1).strip().upper()
    unresolved_state_cells = re.findall(
        r"(?mi)^\|[^\r\n]*\|\s*`?"
        r"(?:HOLD_LIVE|PENDING_JAN|NOT_RUN|UNKNOWN)(?:[^|`\r\n]*)`?\s*\|",
        text,
    )
    if state not in {"READY_FOR_SUBMISSION", "SUBMITTED"} or unresolved_state_cells:
        return _check(
            "completion_matrix_final_state",
            "submission",
            HOLD,
            "COMPLETION_MATRIX_STILL_REPORTS_INCOMPLETE",
            matrix_sha256=sha256_bytes(text.encode("utf-8")),
            state_sha256=sha256_bytes(state.encode("utf-8")),
            unresolved_state_cell_count=len(unresolved_state_cells),
        )
    return _check(
        "completion_matrix_final_state",
        "submission",
        PASS,
        "COMPLETION_MATRIX_REPORTS_EXACT_FINAL_STATE_WITHOUT_OPEN_ROWS",
        matrix_sha256=sha256_bytes(text.encode("utf-8")),
        state_sha256=sha256_bytes(state.encode("utf-8")),
    )


LOCAL_TEXT_SPECS = (
    ("readme", "README.md", ("BuildProof", "PASS", "HOLD", "UNKNOWN", "Gemini", "Google GenAI SDK", "Cloud Run"), 4_000),
    ("third_party_notices", "THIRD_PARTY_NOTICES.md", ("requirements.lock", "installed metadata", "MIT", "license"), 2_500),
    ("architecture_md", "docs/ARCHITECTURE.md", ("Gemini 3.5+", "Google GenAI SDK", "Cloud Run", "Workflow engine", "PASS / HOLD / UNKNOWN"), 2_000),
    ("threat_model", "docs/THREAT_MODEL.md", ("Threat model", "Network exfiltration", "false", "Cloud Run"), 3_000),
    ("prior_work_ai_disclosure", "docs/PRIOR_WORK_AND_AI_DISCLOSURE.md", ("Prior work", "AI", "Gemini", "license"), 1_000),
    ("authorship_decisions", "docs/AUTHORSHIP_AND_DECISIONS.md", ("Authorship", "decision", "human", "BuildProof"), 1_000),
    ("devpost_draft", "submission/DEVPOST_SUBMISSION_DRAFT.md", ("Taskmaster", "Gemini", "Cloud Run", "How we built it"), 4_000),
    ("video_script", "submission/VIDEO_SCRIPT.md", ("3:50", "F06", "F04", "Cloud Run", "eligible_f06_materiality=true"), 3_000),
    ("demo_runbook", "submission/DEMO_RUNBOOK.md", ("F06", "F04", "LIVE_PLAN_EXECUTED", "Cloud Run", "human gate"), 8_000),
    ("human_gate_checklist", "submission/HUMAN_GATE_CHECKLIST.md", ("grouped human gate", "Eligibility", "Final Devpost send", "EUR_MAX"), 5_000),
    ("completion_matrix", "submission/COMPLETION_MATRIX.md", ("Overall state", "HOLD_LIVE", "PENDING_JAN", "Falsifiable checkpoints"), 10_000),
)


def audit_repository(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Return a canonicalizable, read-only readiness report for ``repo_root``."""

    root = repo_root.resolve()
    checks = [
        _text_artifact(
            root,
            check_id=check_id,
            relative=relative,
            markers=markers,
            minimum_bytes=minimum_bytes,
        )
        for check_id, relative, markers, minimum_bytes in LOCAL_TEXT_SPECS
    ]
    checks.extend(
        (
            _audit_license(root),
            _audit_dependency_notice_alignment(root),
            _audit_architecture_svg(root),
            _audit_ui_assets(root),
        )
    )
    git_check, head = _audit_git(root)
    checks.append(git_check)

    f06_check, f06 = _audit_f06(root, head)
    firestore_check, firestore = _audit_zero_cost_firestore(root, head)
    firestore_reason = firestore_check.get("reason_code")
    integrated_self_asserted_projection_recomputed = bool(
        firestore_reason
        == "RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE"
    )
    integrated_contract_preflight_observed = bool(
        firestore_reason == "CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE"
    )
    checks.append(f06_check)
    checks.append(firestore_check)
    checks.append(
        _check(
            "integrated_zero_cost_stack",
            "live_evidence",
            HOLD,
            (
                "RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE"
                if integrated_self_asserted_projection_recomputed
                else (
                    "CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE"
                    if integrated_contract_preflight_observed
                    else "NO_SUPPORTED_RECOMPUTABLE_ZERO_COST_CAPTURE_SCHEMA"
                )
            ),
            billing_windows_required=["F06_BEFORE_AND_AFTER", "F04_BEFORE_AND_AFTER"],
            required_projection_count=len(FUTURE_LIVE_REQUIRED_PROJECTIONS),
            supported_structural_recomputation_schema_versions=[
                INTEGRATED_CAPTURE_SCHEMA_VERSION
            ],
            self_asserted_projection_recomputed=(
                integrated_self_asserted_projection_recomputed
            ),
            contract_preflight_observed=integrated_contract_preflight_observed,
            independent_provider_evidence_verified=False,
            public_eligibility_granted=False,
            provider_key_project_binding_verified=False,
        )
    )
    checks.append(
        _check(
            "zero_cost_identity_boundary",
            "human_gate",
            HOLD,
            (
                "SELF_ASSERTED_PROJECTION_AND_PROVIDER_IDENTITY_NOT_INDEPENDENTLY_VERIFIED"
                if integrated_self_asserted_projection_recomputed
                else "HUMAN_PROVIDER_KEY_PROJECT_BINDING_REQUIRED"
            ),
            technical_capture_present=False,
            self_asserted_projection_recomputed=(
                integrated_self_asserted_projection_recomputed
            ),
            contract_preflight_observed=integrated_contract_preflight_observed,
            independent_provider_evidence_verified=False,
            public_eligibility_granted=False,
            operator_configuration_is_provider_evidence=False,
        )
    )
    human_check, human = _single_record(
        root,
        pattern="submission/human_gate_approval*.json",
        evidence_type="BUILDPROOF_HUMAN_GATE_APPROVAL",
        validator=_validate_human,
        head=head,
        check_id="jan_decisions_authorizations",
        group="human_gate",
        pass_reason="GROUPED_HUMAN_DECISIONS_AND_AUTHORIZATIONS_RECORDED",
        hold_reason="JAN_GROUPED_GATE_REMAINS_UNAPPROVED_OR_UNVERIFIED",
    )
    checks.append(human_check)
    repo_check, repository = _single_record(
        root,
        pattern="submission/repository_publication*.json",
        evidence_type="BUILDPROOF_REPOSITORY_PUBLICATION_CAPTURE",
        validator=_validate_repository,
        head=head,
        check_id="repository_url_access",
        group="publication",
        pass_reason="REMOTE_REPOSITORY_URL_COMMIT_AND_ACCESS_VERIFIED",
        hold_reason="HASH_BOUND_REMOTE_REPOSITORY_ACCESS_EVIDENCE_REQUIRED",
    )
    checks.append(repo_check)
    video_check, video = _single_record(
        root,
        pattern="submission/video_publication*.json",
        evidence_type="BUILDPROOF_VIDEO_PUBLICATION_CAPTURE",
        validator=_validate_video,
        head=head,
        check_id="public_video_under_four_minutes",
        group="publication",
        pass_reason="PUBLIC_VIDEO_URL_VISIBILITY_AND_DURATION_VERIFIED",
        hold_reason="HASH_BOUND_PUBLIC_VIDEO_EVIDENCE_AT_OR_UNDER_230_SECONDS_REQUIRED",
    )
    checks.append(video_check)
    submission_check, submission = _single_record(
        root,
        pattern="submission/devpost_submission*.json",
        evidence_type="BUILDPROOF_DEVPOST_SUBMISSION_CAPTURE",
        validator=_validate_submission,
        head=head,
        check_id="devpost_submission",
        group="submission",
        pass_reason="DEVPOST_TASKMASTER_SUBMISSION_CONFIRMATION_VERIFIED",
        hold_reason="HASH_BOUND_DEVPOST_SUBMISSION_CONFIRMATION_REQUIRED",
    )
    checks.append(submission_check)
    checks.append(_audit_final_placeholders(root))
    checks.append(_audit_completion_matrix_final_state(root))
    checks.append(
        _audit_bindings(head, f06, firestore, human, repository, video, submission)
    )

    counts = {status: sum(item["status"] == status for item in checks) for status in (PASS, HOLD, UNKNOWN)}
    overall = HOLD if counts[HOLD] else UNKNOWN if counts[UNKNOWN] else PASS
    return {
        "checks": checks,
        "counts": counts,
        "evidence_type": "BUILDPROOF_SUBMISSION_READINESS_AUDIT",
        "external_actions_performed": 0,
        "git_commit": head,
        "lane": "ZERO_COST_ONLY",
        "non_primary_legacy_gates": {
            "cloud_run_revision_logs": "FORBIDDEN_NOT_USED",
            "container_build_smoke": "FORBIDDEN_NOT_USED",
        },
        "network_requests_performed": 0,
        "overall_status": overall,
        "schema_version": 1,
        "scope": "ZERO_COST_LOCAL_OFFLINE_CAPABILITY_AUDIT_NO_QUALIFYING_STACK_OBSERVATION",
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="repository to inspect; defaults to the BuildProof repository",
    )
    parser.add_argument(
        "--allow-incomplete",
        action="store_true",
        help="return zero for PASS/HOLD/UNKNOWN while preserving the report status",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="optional JSON destination; stdout always receives the same canonical JSON",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    if arguments.output is not None:
        try:
            arguments.output.resolve().relative_to(arguments.repo_root.resolve())
        except ValueError:
            pass
        else:
            sys.stderr.write(
                "readiness audit rejected: --output must be outside the audited "
                "repository so the audit cannot invalidate its own clean-Git result\n"
            )
            return 3
    report = audit_repository(arguments.repo_root)
    rendered = canonical_bytes(report) + b"\n"
    if arguments.output is not None:
        arguments.output.parent.mkdir(parents=True, exist_ok=True)
        try:
            with arguments.output.open("xb") as handle:
                handle.write(rendered)
        except FileExistsError:
            sys.stderr.write("readiness audit rejected: --output already exists\n")
            return 3
    sys.stdout.buffer.write(rendered)
    if arguments.allow_incomplete or report["overall_status"] == PASS:
        return 0
    return 1 if report["overall_status"] == HOLD else 2


if __name__ == "__main__":
    raise SystemExit(main())
