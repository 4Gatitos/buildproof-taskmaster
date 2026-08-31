"""Fail-closed schema-v2 producer for future integrated ZERO_COST evidence.

The reviewed modes are a no-network preflight and a complete local exercise
through all-or-nothing injected seams. Seam output is always HOLD and never
Gemini, GCP, Firestore, zero-cost, or competition evidence. The real adapter is
blocked before output reservation or external action pending separate review.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Mapping, Sequence

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json
from buildproof.models import verify_portable_receipt_projection

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_TYPE = "BUILDPROOF_INTEGRATED_ZERO_COST_CAPTURE"
SCHEMA_VERSION = 2
DEFAULT_OUTPUT = "evidence/live/integrated_zero_cost-preflight.json"
EXACT_LIVE_APPROVAL = "I_APPROVE_ONE_INTEGRATED_ZERO_COST_CAPTURE_WITH_BILLING_DISABLED"
PROCESS_INSTANCE_BINDING = "OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE"
LIVE_REJECTION = "real integrated runner is not reviewed; no external action was attempted"
GLOBAL_LOCK_NAME = ".integrated_zero_cost_capture.lock.json"

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
TREE_RE = re.compile(r"^[0-9a-f]{40}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
ATTEMPT_RE = re.compile(r"^[0-9a-f]{32}$")
PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
NAMESPACE_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
RUN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,179}$")
UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
OUTPUT_RE = re.compile(r"^integrated_zero_cost(?:-[A-Za-z0-9][A-Za-z0-9._-]{0,95})?\.json$")
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
URL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://")
WINDOWS_ABSOLUTE_RE = re.compile(r"(?i)(?:^|[\s\"'])\b[A-Z]:[\\/]")
FORBIDDEN_PUBLIC_KEYS = {
    "argv", "project", "project_id", "url", "error", "error_message",
    "raw", "raw_request", "raw_response", "source_receipts",
}
BILLING_IDS = (
    ("B01_BEFORE_F06", "F06_held_out_planner_ablation", "BEFORE"),
    ("B02_AFTER_F06", "F06_held_out_planner_ablation", "AFTER"),
    ("B03_BEFORE_F04", "F04_stale_readme_command", "BEFORE"),
    ("B04_AFTER_F04", "F04_stale_readme_command", "AFTER"),
)
EXECUTION_STEPS = (
    "B01_BEFORE_F06", "F06_CALL", "F06_EXECUTION", "B02_AFTER_F06",
    "B03_BEFORE_F04", "F04_CALL",
    "F04_INTERRUPT", "F04_RESUME", "F04_FIRESTORE_READ_1", "F04_INSPECT",
    "F04_FIRESTORE_READ_2", "B04_AFTER_F04",
)


class IntegratedEvidenceGateError(ValueError):
    """Unsafe, malformed, or unsupported integrated capture."""


@dataclass(frozen=True)
class IntegratedCaptureSeams:
    """All-or-nothing local seams; their output is unconditionally ineligible."""

    provenance: Callable[[Path, str], Mapping[str, Any]]
    billing: Callable[[str, str], Mapping[str, Any]]
    f06: Callable[[], Mapping[str, Any]]
    f04_start: Callable[[], Mapping[str, Any]]
    f04_resume: Callable[[str], Mapping[str, Any]]
    firestore: Callable[[str, str], Mapping[str, Any]]
    inspect: Callable[[str], Mapping[str, Any]]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_utc(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or UTC_RE.fullmatch(value) is None:
        raise IntegratedEvidenceGateError(f"{label} must be one canonical UTC timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise IntegratedEvidenceGateError(f"{label} is not a valid UTC timestamp") from exc


def _strictly_increasing(values: Sequence[str], label: str) -> None:
    parsed = [_parse_utc(value, label) for value in values]
    if any(left >= right for left, right in zip(parsed, parsed[1:])):
        raise IntegratedEvidenceGateError(f"{label} must be strictly increasing")


def _is_link_or_junction(path: Path) -> bool:
    is_junction = getattr(os.path, "isjunction", lambda _path: False)
    return path.is_symlink() or bool(is_junction(path))


def _require_commit(value: str | None) -> str:
    candidate = (value or "").strip()
    if COMMIT_RE.fullmatch(candidate) is None:
        raise IntegratedEvidenceGateError("expected commit must be exact lowercase 40-hex")
    return candidate


def _resolve_output(repo_root: Path, output: str | Path, *, create: bool) -> Path:
    relative = Path(output)
    if (relative.is_absolute() or ".." in relative.parts or len(relative.parts) != 3
            or relative.parts[:2] != ("evidence", "live")
            or OUTPUT_RE.fullmatch(relative.name) is None):
        raise IntegratedEvidenceGateError("output must match evidence/live/integrated_zero_cost-<name>.json")
    root = repo_root.resolve(strict=True)
    if not root.is_dir() or _is_link_or_junction(repo_root):
        raise IntegratedEvidenceGateError("repository root is not a safe directory")
    evidence, live = root / "evidence", root / "evidence" / "live"
    for directory in (evidence, live):
        if directory.exists() and (_is_link_or_junction(directory) or not directory.is_dir()):
            raise IntegratedEvidenceGateError("evidence output ancestor is unsafe")
        if create and not directory.exists():
            directory.mkdir(exist_ok=False)
    if live.exists():
        resolved_live = live.resolve(strict=True)
        if resolved_live != live or root not in resolved_live.parents:
            raise IntegratedEvidenceGateError("evidence/live escapes repository")
        resolved = (resolved_live / relative.name).resolve(strict=False)
        if resolved.parent != resolved_live:
            raise IntegratedEvidenceGateError("output escapes evidence/live")
    else:
        resolved = live / relative.name
    if resolved.exists() or _is_link_or_junction(resolved):
        raise IntegratedEvidenceGateError("output already exists")
    return resolved


def _write_exclusive(path: Path, value: Mapping[str, Any]) -> None:
    try:
        with path.open("xb") as handle:
            handle.write(canonical_bytes(value) + b"\n")
    except FileExistsError as exc:
        raise IntegratedEvidenceGateError("output already exists") from exc


def _replace_owned(path: Path, value: Mapping[str, Any], *, attempt_id: str) -> None:
    try:
        current = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegratedEvidenceGateError("owned reservation cannot be verified") from exc
    if current.get("attempt_id") != attempt_id or current.get("status") != "INCOMPLETE_HOLD":
        raise IntegratedEvidenceGateError("owned reservation binding mismatch")
    temporary = path.with_name(f".{path.name}.{attempt_id}.tmp")
    _write_exclusive(temporary, value)
    os.replace(temporary, path)


def _git_snapshot(repo_root: Path, expected_commit: str) -> dict[str, Any]:
    root = repo_root.resolve()
    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                              text=True, check=False, shell=False)
    root_r, head_r = git("rev-parse", "--show-toplevel"), git("rev-parse", "--verify", "HEAD")
    tree_r, status_r = git("rev-parse", "--verify", "HEAD^{tree}"), git("status", "--porcelain=v1", "--untracked-files=all")
    try:
        root_matches = root_r.returncode == 0 and Path(root_r.stdout.strip()).resolve() == root
    except OSError:
        root_matches = False
    head = head_r.stdout.strip().lower() if head_r.returncode == 0 else ""
    tree = tree_r.stdout.strip().lower() if tree_r.returncode == 0 else ""
    dirty = [line for line in status_r.stdout.splitlines() if line.strip()]
    clean = status_r.returncode == 0 and not dirty
    eligible = bool(root_matches and COMMIT_RE.fullmatch(head) and TREE_RE.fullmatch(tree)
                    and head == expected_commit and clean)
    return {
        "repository_detected": root_r.returncode == 0,
        "repository_root_matches": root_matches,
        "head_commit": head if COMMIT_RE.fullmatch(head) else None,
        "expected_commit": expected_commit,
        "tree_sha256": tree if TREE_RE.fullmatch(tree) else None,
        "clean": clean,
        "dirty_entry_count": len(dirty) if status_r.returncode == 0 else None,
        "eligible": eligible,
    }


PROVENANCE_KEYS = (
    "repository_detected", "repository_root_matches", "head_commit",
    "expected_commit", "tree_sha256", "clean", "dirty_entry_count", "eligible",
)


def _safe_provenance(value: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value.get(key) for key in PROVENANCE_KEYS}


def _require_provenance(value: Mapping[str, Any], expected_commit: str) -> None:
    if (value.get("eligible") is not True or value.get("expected_commit") != expected_commit
            or value.get("head_commit") != expected_commit
            or TREE_RE.fullmatch(str(value.get("tree_sha256", ""))) is None
            or value.get("clean") is not True or value.get("dirty_entry_count") != 0):
        raise IntegratedEvidenceGateError("exact clean commit/tree provenance is required")


def _preflight_report(commit: str, provenance: Mapping[str, Any]) -> dict[str, Any]:
    record = {
        "source_commit": commit,
        "git_preflight_binding": _safe_provenance(provenance),
        "required_sequence": list(EXECUTION_STEPS),
        "required_billing_observations": [
            {"observation_id": oid, "sequence": index, "workflow_id": workflow,
             "boundary": boundary, "required_http_status": 200,
             "required_billing_enabled": False}
            for index, (oid, workflow, boundary) in enumerate(BILLING_IDS, 1)
        ],
        "required_workflows": ["F06_REAL_GEMINI_EXACT_PLAN_EXECUTION",
                               "F04_REAL_GEMINI_FIRESTORE_PROCESS_RESTART_IDEMPOTENT_RESUME"],
        "real_runner_status": "NOT_REVIEWED_FAIL_CLOSED",
    }
    false_fields = {
        "technical_capture_complete": False,
        "eligible_competition_stack_evidence": False,
        "eligible_integrated_zero_cost_evidence": False,
        "zero_cost_stack_verified": False,
        "four_billing_boundaries_verified": False,
        "provider_key_project_binding_verified": False,
        "eligible_gemini_evidence": False,
        "eligible_firestore_evidence": False,
        "recomputable_workflow_projections_present": False,
        "live_execution_supported": False,
        "live_execution_attempted": False,
        "test_double_execution_attempted": False,
        "test_double_used": False,
        "injected_components_used": False,
    }
    return {
        "schema_version": 2, "evidence_type": EVIDENCE_TYPE,
        "capture_kind": "CONTRACT_PREFLIGHT", "status": "PREFLIGHT_NO_EXTERNAL_ACTION",
        "submission_qualification_status": "HOLD",
        "submission_qualification_reason": "NO_LIVE_INTEGRATED_CAPTURE",
        **false_fields, "technical_projection_schema_version": None,
        "qualifying_projection_schema_version": None,
        "external_actions": {"billing_api_read_invocation_count": 0,
            "gemini_sdk_generate_content_invocation_count": 0,
            "f06_gemini_sdk_invocation_count": 0,
            "f04_gemini_sdk_invocation_count": 0,
            "f04_resume_gemini_sdk_invocation_count": 0,
            "firestore_provider_read_invocation_count": 0,
            "loopback_inspect_request_count": 0, "network_request_count": 0,
            "network_request_count_instrumented": True, "billing_mutation_count": 0,
            "deployment_count": 0, "injected_probe_invocation_count": 0},
        "simulated_actions": None, "record": record, "record_sha256": sha256_json(record),
    }


def _billing_record(raw: Mapping[str, Any], *, observation_id: str, sequence: int,
                    workflow_id: str, boundary: str, project_hash: str) -> dict[str, Any]:
    provider = raw.get("provider_response")
    started, completed = raw.get("request_started_at_utc"), raw.get("response_completed_at_utc")
    if (raw.get("http_status") != 200 or raw.get("billing_enabled") is not False
            or raw.get("project_id_sha256") != project_hash
            or raw.get("application_request_count") != 1
            or not isinstance(provider, dict) or provider.get("billingEnabled") is not False):
        raise IntegratedEvidenceGateError(
            f"{observation_id} must be HTTP 200 with billingEnabled=false")
    _strictly_increasing([str(started), str(completed)], observation_id)
    provider_projection = {"billingEnabled": False}
    return {
        "observation_id": observation_id, "sequence": sequence,
        "workflow_id": workflow_id, "boundary": boundary, "http_status": 200,
        "billing_enabled": False, "project_id_sha256": project_hash,
        "request_started_at_utc": started, "response_completed_at_utc": completed,
        "provider_response": provider_projection,
        "provider_response_sha256": sha256_json(provider_projection),
        "application_request_count": 1,
    }


def _require_sha(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA_RE.fullmatch(value) is None:
        raise IntegratedEvidenceGateError(f"{label} must be lowercase SHA-256")
    return value


def _verify_event_chain(events: Any, *, run_id: str, count: int) -> str:
    if not isinstance(events, list) or len(events) != count:
        raise IntegratedEvidenceGateError(f"event chain must contain exactly {count} events")
    previous = "0" * 64
    for sequence, event in enumerate(events, 1):
        if not isinstance(event, dict):
            raise IntegratedEvidenceGateError("event is malformed")
        unsigned = {"run_id": run_id, "sequence": sequence,
                    "event_type": event.get("event_type"), "payload": event.get("payload"),
                    "previous_sha256": previous}
        if (set(event) != {"sequence", "event_type", "payload", "previous_sha256", "event_sha256"}
                or event.get("sequence") != sequence
                or event.get("previous_sha256") != previous
                or not isinstance(event.get("event_type"), str)
                or not isinstance(event.get("payload"), dict)
                or event.get("event_sha256") != sha256_json(unsigned)):
            raise IntegratedEvidenceGateError("event chain hash binding is invalid")
        previous = event["event_sha256"]
    return previous


def _validate_f06(raw: Mapping[str, Any]) -> dict[str, Any]:
    expected = {"fixture_id", "backend", "model", "provider_model_version", "framework",
        "sdk", "sdk_version", "sdk_lock_entry_sha256", "test_double_used",
        "injected_components_used", "real_gemini_call_count", "simulated_gemini_call_count",
        "planner_reinvocation_count", "process_instance_sha256", "timestamps",
        "canonical_projection", "canonical_projection_sha256"}
    projection_keys = {"fixture_snapshot_sha256", "checklist", "checklist_sha256",
        "evaluator_manifest", "evaluator_manifest_projection_sha256",
        "evaluator_manifest_file_sha256", "request_projection", "request_projection_sha256",
        "provider_request_sha256", "request_hash_scope", "response_projection",
        "response_projection_sha256", "provider_response_sha256", "response_hash_scope",
        "plan", "plan_sha256", "result", "result_file_sha256", "events",
        "event_set_sha256", "final_ledger_head_sha256", "execution", "execution_sha256"}
    projection, times = raw.get("canonical_projection"), raw.get("timestamps")
    if set(raw) != expected or not isinstance(projection, dict) or set(projection) != projection_keys:
        raise IntegratedEvidenceGateError("F06 exact schema mismatch")
    if (raw.get("fixture_id") != "F06_held_out_planner_ablation"
            or raw.get("backend") != "gemini_api" or raw.get("framework") != "Google GenAI SDK"
            or raw.get("sdk") != "google-genai" or raw.get("test_double_used") is not True
            or raw.get("injected_components_used") is not True
            or raw.get("real_gemini_call_count") != 0
            or raw.get("simulated_gemini_call_count") != 1
            or raw.get("planner_reinvocation_count") != 0):
        raise IntegratedEvidenceGateError("F06 seam classification mismatch")
    _require_sha(raw.get("process_instance_sha256"), "F06 process")
    _require_sha(raw.get("sdk_lock_entry_sha256"), "F06 SDK lock")
    if not isinstance(times, dict) or set(times) != {"workflow_started_at_utc",
            "call_started_at_utc", "call_completed_at_utc", "execution_completed_at_utc"}:
        raise IntegratedEvidenceGateError("F06 timestamps mismatch")
    _strictly_increasing(list(times.values()), "F06")
    checklist, request, response = (projection["checklist"], projection["request_projection"],
                                    projection["response_projection"])
    plan, result, execution, events = (projection["plan"], projection["result"],
                                       projection["execution"], projection["events"])
    if not all(isinstance(item, dict) for item in (checklist, request, response, plan, result, execution)):
        raise IntegratedEvidenceGateError("F06 canonical object missing")
    response_text, parsed = response.get("response_text"), response.get("response_json")
    run_id = result.get("run_id")
    if not isinstance(run_id, str) or not isinstance(response_text, str) or not isinstance(parsed, dict):
        raise IntegratedEvidenceGateError("F06 response/run missing")
    head = _verify_event_chain(events, run_id=run_id, count=4)
    portable = execution.get("portable_receipts")
    tasks = plan.get("tasks")
    if not isinstance(portable, list) or len(portable) != 1 or not isinstance(tasks, list) or len(tasks) != 1:
        raise IntegratedEvidenceGateError("F06 task/receipt cardinality mismatch")
    try:
        portable_hash = verify_portable_receipt_projection(portable[0], tasks[0])
    except ValueError as exc:
        raise IntegratedEvidenceGateError("F06 portable receipt invalid") from exc
    if (projection["checklist_sha256"] != sha256_json(checklist)
            or projection["evaluator_manifest_projection_sha256"] != sha256_json(projection["evaluator_manifest"])
            or projection["request_projection_sha256"] != sha256_json(request)
            or projection["provider_request_sha256"] != sha256_json({"args": [], "kwargs": request})
            or projection["response_projection_sha256"] != sha256_json(response)
            or projection["provider_response_sha256"] != sha256_bytes(response_text.encode())
            or parsed.get("tasks") != tasks or plan.get("response_sha256") != projection["provider_response_sha256"]
            or projection["plan_sha256"] != sha256_json(plan)
            or projection["result_file_sha256"] != sha256_bytes(canonical_bytes(result) + b"\n")
            or projection["event_set_sha256"] != sha256_json([item["event_sha256"] for item in events])
            or projection["final_ledger_head_sha256"] != head
            or projection["execution_sha256"] != sha256_json(execution)
            or execution.get("validated_plan_executed_exactly") is not True
            or execution.get("planner_reinvocation_count") != 0
            or execution.get("portable_receipt_set_sha256") != sha256_json([portable_hash])
            or result.get("verdict") != "HOLD"
            or raw.get("canonical_projection_sha256") != sha256_json(projection)):
        raise IntegratedEvidenceGateError("F06 recomputation failed")
    return dict(raw)


def _validate_f04(start: Mapping[str, Any], resume: Mapping[str, Any],
                  first: Mapping[str, Any], inspect: Mapping[str, Any],
                  second: Mapping[str, Any]) -> dict[str, Any]:
    workflow = start.get("workflow")
    expected = {"fixture_id", "backend", "model", "provider_model_version", "framework",
        "sdk", "sdk_version", "sdk_lock_entry_sha256", "test_double_used",
        "injected_components_used", "real_gemini_call_count", "simulated_gemini_call_count",
        "resume_additional_gemini_call_count", "start_process_instance_sha256",
        "resume_process_instance_sha256", "process_instance_binding", "process_observations",
        "timestamps", "canonical_projection", "canonical_projection_sha256"}
    projection_keys = {"run_id", "fixture_snapshot_sha256", "checklist", "checklist_sha256",
        "evaluator_manifest", "evaluator_manifest_projection_sha256",
        "evaluator_manifest_file_sha256", "request_projection", "request_projection_sha256",
        "provider_request_sha256", "request_hash_scope", "response_projection",
        "response_projection_sha256", "provider_response_sha256", "response_hash_scope",
        "response_id_sha256", "plan", "plan_sha256", "result", "result_file_sha256",
        "events", "event_set_sha256", "final_ledger_head_sha256", "portable_receipts",
        "portable_receipt_set_sha256", "firestore_projection", "firestore_projection_sha256"}
    if not isinstance(workflow, dict) or set(workflow) != expected:
        raise IntegratedEvidenceGateError("F04 exact schema mismatch")
    projection, times = workflow.get("canonical_projection"), workflow.get("timestamps")
    if not isinstance(projection, dict) or set(projection) != projection_keys:
        raise IntegratedEvidenceGateError("F04 projection schema mismatch")
    time_keys = {"workflow_started_at_utc", "call_started_at_utc", "call_completed_at_utc",
        "interrupted_at_utc", "resume_started_at_utc", "resume_completed_at_utc",
        "provider_read_1_started_at_utc", "provider_read_1_completed_at_utc",
        "inspect_started_at_utc", "inspect_completed_at_utc",
        "provider_read_2_started_at_utc", "provider_read_2_completed_at_utc",
        "workflow_completed_at_utc"}
    if not isinstance(times, dict) or set(times) != time_keys:
        raise IntegratedEvidenceGateError("F04 timestamp schema mismatch")
    ordered = [times[key] for key in ("workflow_started_at_utc", "call_started_at_utc",
        "call_completed_at_utc", "interrupted_at_utc", "resume_started_at_utc",
        "resume_completed_at_utc", "provider_read_1_started_at_utc",
        "provider_read_1_completed_at_utc", "inspect_started_at_utc", "inspect_completed_at_utc",
        "provider_read_2_started_at_utc", "provider_read_2_completed_at_utc",
        "workflow_completed_at_utc")]
    _strictly_increasing(ordered, "F04")
    run_id = projection.get("run_id")
    start_process, resume_process = (workflow.get("start_process_instance_sha256"),
                                     workflow.get("resume_process_instance_sha256"))
    if (workflow.get("fixture_id") != "F04_stale_readme_command"
            or workflow.get("backend") != "gemini_api" or workflow.get("framework") != "Google GenAI SDK"
            or workflow.get("sdk") != "google-genai" or workflow.get("test_double_used") is not True
            or workflow.get("injected_components_used") is not True
            or workflow.get("real_gemini_call_count") != 0
            or workflow.get("simulated_gemini_call_count") != 1
            or workflow.get("resume_additional_gemini_call_count") != 0
            or workflow.get("process_instance_binding") != PROCESS_INSTANCE_BINDING
            or start_process == resume_process or not isinstance(run_id, str)):
        raise IntegratedEvidenceGateError("F04 seam/restart classification mismatch")
    _require_sha(start_process, "F04 start process"); _require_sha(resume_process, "F04 resume process")
    observations = workflow.get("process_observations")
    if not isinstance(observations, list) or len(observations) != 2:
        raise IntegratedEvidenceGateError("F04 process observations missing")
    checkpoint = observations[0].get("persisted_checkpoint_sha256")
    if (observations[0].get("process_exit_observed") is not True
            or observations[1].get("persisted_checkpoint_sha256") != checkpoint
            or resume.get("persisted_checkpoint_sha256") != checkpoint
            or start.get("status") != "INTERRUPTED_AFTER_DURABLE_CHECKPOINT"
            or resume.get("status") != "COMPLETE" or resume.get("run_id") != run_id):
        raise IntegratedEvidenceGateError("F04 process exit/checkpoint mismatch")
    manifest, request, response = (projection["evaluator_manifest"],
                                   projection["request_projection"],
                                   projection["response_projection"])
    plan, result, events, portable = (projection["plan"], projection["result"],
                                      projection["events"], projection["portable_receipts"])
    if not all(isinstance(item, dict) for item in (manifest, request, response, plan, result)) \
            or not isinstance(portable, list):
        raise IntegratedEvidenceGateError("F04 canonical objects missing")
    response_text, parsed_response = response.get("response_text"), response.get("response_json")
    if not isinstance(response_text, str) or not isinstance(parsed_response, dict):
        raise IntegratedEvidenceGateError("F04 response projection missing")
    head = _verify_event_chain(events, run_id=run_id, count=10)
    event_types = [item["event_type"] for item in events]
    tasks = plan.get("tasks")
    if not isinstance(tasks, list) or len(tasks) != 3 or len(portable) != 3:
        raise IntegratedEvidenceGateError("F04 task/receipt cardinality mismatch")
    by_id = {item.get("task_id"): item for item in tasks if isinstance(item, dict)}
    receipt_hashes: list[str] = []
    try:
        for receipt in portable:
            receipt_hashes.append(verify_portable_receipt_projection(receipt, by_id[receipt["task_id"]]))
    except (KeyError, ValueError) as exc:
        raise IntegratedEvidenceGateError("F04 portable receipt invalid") from exc
    firestore = projection.get("firestore_projection")
    if not isinstance(firestore, dict) or set(firestore) != {"snapshot", "snapshot_sha256",
            "provider_read_before", "loopback_inspect", "provider_read_after"}:
        raise IntegratedEvidenceGateError("F04 Firestore projection mismatch")
    snapshot = firestore.get("snapshot")
    if (first.get("snapshot") != snapshot or first.get("observation") != firestore["provider_read_before"]
            or inspect.get("snapshot") != snapshot or inspect.get("observation") != firestore["loopback_inspect"]
            or second.get("snapshot") != snapshot or second.get("observation") != firestore["provider_read_after"]):
        raise IntegratedEvidenceGateError("F04 provider/inspect/re-read mismatch")
    if (projection["checklist_sha256"] != sha256_json(projection["checklist"])
            or projection["evaluator_manifest_projection_sha256"] != sha256_json(manifest)
            or not isinstance(projection["evaluator_manifest_file_sha256"], str)
            or SHA_RE.fullmatch(projection["evaluator_manifest_file_sha256"]) is None
            or projection["request_projection_sha256"] != sha256_json(request)
            or projection["provider_request_sha256"] != sha256_json({"args": [], "kwargs": request})
            or projection["request_hash_scope"]
                != "GOOGLE_GENAI_GENERATE_CONTENT_ARGS_KWARGS_CANONICAL_JSON"
            or projection["response_projection_sha256"] != sha256_json(response)
            or projection["provider_response_sha256"] != sha256_bytes(response_text.encode())
            or projection["response_hash_scope"]
                != "UTF8_PROVIDER_RESPONSE_TEXT_WITH_PARSED_JSON_BINDING"
            or response.get("response_id_sha256") != projection["response_id_sha256"]
            or parsed_response.get("tasks") != plan.get("tasks")
            or plan.get("response_sha256") != projection["provider_response_sha256"]
            or projection["plan_sha256"] != sha256_json(plan)
            or projection["result_file_sha256"] != sha256_bytes(canonical_bytes(result) + b"\n")
            or projection["event_set_sha256"] != sha256_json([item["event_sha256"] for item in events])
            or projection["final_ledger_head_sha256"] != head
            or projection["portable_receipt_set_sha256"] != sha256_json(sorted(receipt_hashes))
            or firestore["snapshot_sha256"] != sha256_json(snapshot)
            or projection["firestore_projection_sha256"] != sha256_json(firestore)
            or event_types.count("INTERRUPTION_FORCED_AFTER_CHECKPOINT") != 1
            or event_types.count("RESUME_SKIPPED_COMPLETED_TASK") != 1
            or result.get("verdict") != "HOLD"
            or workflow.get("canonical_projection_sha256") != sha256_json(projection)):
        raise IntegratedEvidenceGateError("F04 recomputation failed")
    return dict(workflow)


def _assert_public(value: Any, *, secrets: Sequence[str], raw_project: str) -> None:
    secret_values = tuple(item for item in secrets if item)
    active_containers: set[int] = set()
    def check_text(child: str, path: str) -> None:
        try:
            child.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise IntegratedEvidenceGateError(f"non-UTF-8 string at {path}") from exc
        windows, posix = PureWindowsPath(child), PurePosixPath(child)
        if ((raw_project and raw_project in child)
                or any(secret in child for secret in secret_values)
                or EMAIL_RE.search(child) or URL_RE.search(child)
                or WINDOWS_ABSOLUTE_RE.search(child) or windows.is_absolute()
                or (posix.is_absolute() and child != "/")):
            raise IntegratedEvidenceGateError(f"private or host-bound string at {path}")

    def walk(child: Any, path: str, depth: int = 0) -> None:
        if depth > 100:
            raise IntegratedEvidenceGateError(f"public projection nesting is excessive at {path}")
        if isinstance(child, dict):
            marker = id(child)
            if marker in active_containers:
                raise IntegratedEvidenceGateError(f"cyclic public projection at {path}")
            active_containers.add(marker)
            try:
                for key, grandchild in child.items():
                    key_text = str(key)
                    if key_text.casefold() in FORBIDDEN_PUBLIC_KEYS:
                        raise IntegratedEvidenceGateError(f"forbidden public key at {path}.{key}")
                    check_text(key_text, f"{path}.<key>")
                    walk(grandchild, f"{path}.{key}", depth + 1)
            finally:
                active_containers.remove(marker)
        elif isinstance(child, (list, tuple)):
            marker = id(child)
            if marker in active_containers:
                raise IntegratedEvidenceGateError(f"cyclic public projection at {path}")
            active_containers.add(marker)
            try:
                for index, grandchild in enumerate(child):
                    walk(grandchild, f"{path}[{index}]", depth + 1)
            finally:
                active_containers.remove(marker)
        elif isinstance(child, str):
            check_text(child, path)
    walk(value, "report")


def _reserve_attempt(*, root: Path, output: str, attempt_id: str) -> tuple[Path, Path, dict[str, Any]]:
    expected = f"evidence/live/integrated_zero_cost-{attempt_id}.json"
    if output != expected:
        raise IntegratedEvidenceGateError("live seam output must be bound to attempt_id")
    target = _resolve_output(root, output, create=False)
    _resolve_output(root, output, create=True)
    lock = target.parent / GLOBAL_LOCK_NAME
    if lock.exists() or _is_link_or_junction(lock):
        raise IntegratedEvidenceGateError("persistent capture lock exists; manual recovery required")
    created = _utc_now()
    process_hash = sha256_json({"attempt_id": attempt_id, "nonce": uuid.uuid4().hex,
                                "process_id": os.getpid()})
    lock_value = {
        "schema_version": 1, "lock_type": "BUILDPROOF_INTEGRATED_CAPTURE_GLOBAL_LOCK",
        "status": "INCOMPLETE_HOLD", "attempt_id": attempt_id,
        "output_relative_path": output, "reservation_created_at_utc": created,
        "producer_process_instance_sha256": process_hash, "manual_recovery_required": True,
    }
    _write_exclusive(lock, lock_value)
    reservation = {"schema_version": 2, "evidence_type": EVIDENCE_TYPE,
                   "capture_kind": "ATTEMPT_RESERVATION", "status": "INCOMPLETE_HOLD",
                   "attempt_id": attempt_id, "reservation_created_at_utc": created,
                   "output_lock_sha256": sha256_json(lock_value)}
    _write_exclusive(target, reservation)
    return target, lock, {
        "attempt_id": attempt_id, "output_relative_path": output,
        "output_lock_sha256": sha256_json(lock_value), "reservation_created_at_utc": created,
        "first_external_action_started_at_utc": None, "output_reserved_exclusive": True,
        "network_started_after_reservation": False,
        "producer_process_instance_sha256": process_hash,
        "persistent_attempt_journal_sha256": sha256_json(lock_value),
        "journal_state": "CAPTURE_COMPLETED",
        "automatic_retry_count": 0,
    }


def _finalize_and_verify_sidecar(
    lock: Path,
    *,
    attempt_id: str,
    output_relative_path: str,
    report_core_sha256: str,
) -> dict[str, Any]:
    sidecar_core = {
        "schema_version": 1,
        "lock_type": "BUILDPROOF_INTEGRATED_CAPTURE_GLOBAL_LOCK",
        "status": "COMPLETE_LOCKED_NO_AUTOMATIC_RETRY",
        "attempt_id": attempt_id,
        "output_relative_path": output_relative_path,
        "report_core_sha256": report_core_sha256,
        "automatic_retry_count": 0,
        "manual_recovery_required": True,
    }
    sidecar = {
        **sidecar_core,
        "sidecar_self_sha256": sha256_json(sidecar_core),
    }
    _replace_owned(lock, sidecar, attempt_id=attempt_id)
    try:
        raw = lock.read_bytes()
        observed = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise IntegratedEvidenceGateError("completion sidecar readback failed") from exc
    if (observed != sidecar or raw != canonical_bytes(sidecar) + b"\n"
            or observed.get("sidecar_self_sha256") != sha256_json(sidecar_core)):
        raise IntegratedEvidenceGateError("completion sidecar readback mismatch")
    return {
        "relative_path": f"evidence/live/{GLOBAL_LOCK_NAME}",
        "sidecar_sha256": sha256_bytes(raw),
        "report_core_sha256": report_core_sha256,
        "readback_verified": True,
    }


def _require_real_configuration(environment: Mapping[str, str], project: str,
                                approval: str | None) -> None:
    if approval != EXACT_LIVE_APPROVAL:
        raise IntegratedEvidenceGateError("exact integrated live approval is required")
    if environment is not os.environ:
        raise IntegratedEvidenceGateError("real capture cannot use injected environment")
    required = {"BUILDPROOF_GEMINI_BACKEND": "gemini_api",
                "BUILDPROOF_GEMINI_MODEL": "gemini-3.5-flash",
                "BUILDPROOF_LEDGER_BACKEND": "firestore",
                "GOOGLE_CLOUD_PROJECT": project,
                "BUILDPROOF_ZERO_COST_PROJECT_ID": project}
    if any(environment.get(name, "").strip() != expected for name, expected in required.items()):
        raise IntegratedEvidenceGateError("exact live Gemini/Firestore configuration is absent")
    if not (environment.get("GEMINI_API_KEY", "").strip()
            or environment.get("GOOGLE_API_KEY", "").strip()):
        raise IntegratedEvidenceGateError("an existing Gemini credential is required")


def capture_integrated_zero_cost_evidence(
    *, repo_root: Path = REPO_ROOT, output: str | Path = DEFAULT_OUTPUT,
    expected_commit: str | None = None, execute_live: bool = False,
    approval: str | None = None, project: str | None = None,
    database: str = "(default)", namespace: str = "buildproof_demo_v1",
    attempt_id: str | None = None, environment: Mapping[str, str] | None = None,
    seams: IntegratedCaptureSeams | None = None,
) -> dict[str, Any]:
    """Write preflight or fully exercise schema v2 with ineligible local seams."""
    root, commit = repo_root.resolve(strict=True), _require_commit(expected_commit)
    environment = os.environ if environment is None else environment
    raw_project = (project or "").strip()
    if PROJECT_RE.fullmatch(raw_project) is None:
        raise IntegratedEvidenceGateError("project must be canonical")
    if database != "(default)" or NAMESPACE_RE.fullmatch(namespace) is None:
        raise IntegratedEvidenceGateError("database or namespace is outside frozen contract")
    if not execute_live:
        if seams is not None:
            raise IntegratedEvidenceGateError("preflight cannot accept injected components")
        _resolve_output(root, output, create=False)
        provenance = _git_snapshot(root, commit)
        _require_provenance(provenance, commit)
        report = _preflight_report(commit, provenance)
        _write_exclusive(_resolve_output(root, output, create=True), report)
        return report
    if approval != EXACT_LIVE_APPROVAL:
        raise IntegratedEvidenceGateError("exact integrated live approval is required")
    if seams is None:
        real_provenance = _git_snapshot(root, commit)
        _require_provenance(real_provenance, commit)
        _require_real_configuration(environment, raw_project, approval)
        raise IntegratedEvidenceGateError(LIVE_REJECTION)
    capture_attempt = (attempt_id or "").strip()
    if ATTEMPT_RE.fullmatch(capture_attempt) is None:
        raise IntegratedEvidenceGateError("seam attempt_id must be 32 lowercase hex")
    project_hash = sha256_bytes(raw_project.encode())
    started_raw = dict(seams.provenance(root, commit))
    _require_provenance(started_raw, commit)
    started = _safe_provenance(started_raw)
    gate_time = _utc_now()
    gate_record = {"schema_version": 1, "decision": "APPROVED_ZERO_SPEND_ONLY",
                   "zero_spend_only": True, "live_attempt_authorized": True,
                   "billing_activation_authorized": False,
                   "approved_at_utc": gate_time, "source_commit": commit}
    pre_network_gate = {"gate_record": gate_record,
                        "gate_record_sha256": sha256_json(gate_record),
                        "observed_at_utc": gate_time}
    normalized_output = str(output).replace("\\", "/")
    target, lock, attempt = _reserve_attempt(root=root, output=normalized_output,
                                              attempt_id=capture_attempt)
    if _parse_utc(pre_network_gate["observed_at_utc"], "pre-network gate") >= _parse_utc(
            attempt["reservation_created_at_utc"], "reservation"):
        raise IntegratedEvidenceGateError("pre-network human gate must precede reservation")
    billing: list[dict[str, Any]] = []
    def observe(index: int) -> dict[str, Any]:
        oid, workflow, boundary = BILLING_IDS[index]
        item = _billing_record(seams.billing(raw_project, oid), observation_id=oid,
                               sequence=index + 1, workflow_id=workflow,
                               boundary=boundary, project_hash=project_hash)
        billing.append(item)
        return item
    b01 = observe(0)
    attempt["first_external_action_started_at_utc"] = b01["request_started_at_utc"]
    attempt["network_started_after_reservation"] = (
        _parse_utc(b01["request_started_at_utc"], "B01")
        > _parse_utc(attempt["reservation_created_at_utc"], "reservation"))
    if not attempt["network_started_after_reservation"]:
        raise IntegratedEvidenceGateError("B01 did not start after reservation")
    attempt["persistent_attempt_journal_sha256"] = sha256_json(
        {key: value for key, value in attempt.items()
         if key != "persistent_attempt_journal_sha256"}
    )
    f06 = _validate_f06(dict(seams.f06()))
    b02 = observe(1)  # fail here before B03 or any F04 action
    b03 = observe(2)
    start = dict(seams.f04_start())
    run_id = start.get("run_id")
    if not isinstance(run_id, str):
        raise IntegratedEvidenceGateError("F04 start lacks run_id")
    resume = dict(seams.f04_resume(run_id))
    first = dict(seams.firestore(run_id, "FIRST"))
    inspected = dict(seams.inspect(run_id))
    second = dict(seams.firestore(run_id, "SECOND"))
    f04 = _validate_f04(start, resume, first, inspected, second)
    if not (f06["provider_model_version"] == f04["provider_model_version"]
            and f06["sdk_version"] == f04["sdk_version"]
            and f06["sdk_lock_entry_sha256"] == f04["sdk_lock_entry_sha256"]):
        raise IntegratedEvidenceGateError("F06/F04 provider and SDK bindings differ")
    b04 = observe(3)
    t6, t4 = f06["timestamps"], f04["timestamps"]
    timeline = (
        b01["response_completed_at_utc"], t6["call_completed_at_utc"],
        t6["execution_completed_at_utc"], b02["response_completed_at_utc"],
        b03["response_completed_at_utc"], t4["call_completed_at_utc"],
        t4["interrupted_at_utc"], t4["resume_completed_at_utc"],
        t4["provider_read_1_completed_at_utc"], t4["inspect_completed_at_utc"],
        t4["provider_read_2_completed_at_utc"], b04["response_completed_at_utc"],
    )
    _strictly_increasing(timeline, "integrated execution order")
    _strictly_increasing((
        b01["response_completed_at_utc"], t6["call_started_at_utc"],
        t6["execution_completed_at_utc"], b02["request_started_at_utc"],
        b02["response_completed_at_utc"], b03["request_started_at_utc"],
        b03["response_completed_at_utc"], t4["call_started_at_utc"],
        t4["workflow_completed_at_utc"], b04["request_started_at_utc"],
        b04["response_completed_at_utc"]), "billing workflow enclosure")
    completed_raw = dict(seams.provenance(root, commit))
    _require_provenance(completed_raw, commit)
    completed = _safe_provenance(completed_raw)
    if started != completed:
        raise IntegratedEvidenceGateError("source endpoint observations changed")
    record = {
        "attempt_binding": attempt,
        "pre_network_human_gate": pre_network_gate,
        "source_provenance": {"source_commit": commit, "source_tree": started["tree_sha256"],
            "capture_started": started, "capture_completed": completed,
            "endpoint_observations_match": True},
        "project_binding": {"project_id_sha256": project_hash,
            "project_alias": f"project-sha256-{project_hash[:16]}",
            "database": database, "namespace": namespace, "backend": "gemini_api",
            "model": f06["model"], "framework": "Google GenAI SDK", "sdk": "google-genai",
            "google_cloud_service": "Cloud Firestore",
            "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
            "operator_configured_same_project": True,
            "provider_key_project_binding_verified": False},
        "billing_observations": billing, "workflows": {"f06": f06, "f04": f04},
        "execution_order": [{"sequence": index, "step_id": step,
                             "observed_at_utc": timestamp}
            for index, (step, timestamp) in enumerate(zip(EXECUTION_STEPS, timeline, strict=True), 1)],
        "captured_at_utc": (datetime.fromisoformat(b04["response_completed_at_utc"].replace("Z", "+00:00"))
            + timedelta(microseconds=1)).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "claim_boundary": "TEST_DOUBLE_ONLY_NOT_GEMINI_GCP_FIRESTORE_ZERO_COST_OR_SUBMISSION_EVIDENCE",
    }
    false_fields = {"technical_capture_complete": False,
        "eligible_competition_stack_evidence": False,
        "eligible_integrated_zero_cost_evidence": False, "zero_cost_stack_verified": False,
        "four_billing_boundaries_verified": False,
        "provider_key_project_binding_verified": False, "eligible_gemini_evidence": False,
        "eligible_firestore_evidence": False,
        "recomputable_workflow_projections_present": True,
        "live_execution_supported": False, "live_execution_attempted": False}
    report_core = {
        "schema_version": 2, "evidence_type": EVIDENCE_TYPE,
        "capture_kind": "TEST_DOUBLE_INTEGRATED_CAPTURE", "status": "TEST_DOUBLE_NOT_EVIDENCE",
        "submission_qualification_status": "HOLD",
        "submission_qualification_reason": "INJECTED_COMPONENTS_NOT_EVIDENCE",
        **false_fields, "technical_projection_schema_version": 2,
        "qualifying_projection_schema_version": None,
        "test_double_execution_attempted": True, "test_double_used": True,
        "injected_components_used": True,
        "external_actions": {"billing_api_read_invocation_count": None,
            "gemini_sdk_generate_content_invocation_count": None,
            "f06_gemini_sdk_invocation_count": None, "f04_gemini_sdk_invocation_count": None,
            "f04_resume_gemini_sdk_invocation_count": None,
            "firestore_provider_read_invocation_count": None,
            "loopback_inspect_request_count": None, "network_request_count": None,
            "network_request_count_instrumented": False, "billing_mutation_count": None,
            "deployment_count": None, "injected_probe_invocation_count": None,
            "external_action_counts_instrumented": False},
        "simulated_actions": {"billing_read_observations": 4,
            "gemini_sdk_generate_content_invocations": 2,
            "resume_gemini_sdk_generate_content_invocations": 0,
            "firestore_snapshot_observations": 2,
            "loopback_inspect_observations": 1},
        "record": record, "record_sha256": sha256_json(record),
    }
    secrets = (environment.get("GEMINI_API_KEY", ""), environment.get("GOOGLE_API_KEY", ""),
               environment.get("GOOGLE_APPLICATION_CREDENTIALS", ""))
    _assert_public(report_core, secrets=secrets, raw_project=raw_project)
    report_core_sha256 = sha256_json(report_core)
    sidecar_binding = _finalize_and_verify_sidecar(
        lock,
        attempt_id=capture_attempt,
        output_relative_path=normalized_output,
        report_core_sha256=report_core_sha256,
    )
    report = {**report_core, "sidecar_binding": sidecar_binding}
    _assert_public(report, secrets=secrets, raw_project=raw_project)
    _replace_owned(target, report, attempt_id=capture_attempt)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--output", default=DEFAULT_OUTPUT)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--database", default="(default)")
    parser.add_argument("--namespace", default="buildproof_demo_v1")
    parser.add_argument("--attempt-id")
    parser.add_argument("--approval")
    parser.add_argument("--execute-live", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = capture_integrated_zero_cost_evidence(
            repo_root=args.repo_root, output=args.output, expected_commit=args.expected_commit,
            execute_live=args.execute_live, approval=args.approval, project=args.project,
            database=args.database, namespace=args.namespace, attempt_id=args.attempt_id)
    except IntegratedEvidenceGateError as exc:
        sys.stderr.write(f"integrated ZERO_COST evidence gate rejected: {exc}\n")
        return 2
    except OSError:
        sys.stderr.write("integrated ZERO_COST evidence gate rejected: local operation failed\n")
        return 2
    sys.stdout.buffer.write(canonical_bytes(report) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
