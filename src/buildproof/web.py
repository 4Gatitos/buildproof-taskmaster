"""Bounded, non-chat FastAPI demo for owned BuildProof fixtures.

The web surface is deliberately local-first. It can record a live Gemini plan
when an operator explicitly enables that mode, but it never presents the UI or
its SQLite ledger as Google Cloud evidence.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Callable, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict

from .canonical import (
    canonical_bytes,
    resolve_confined,
    sha256_bytes,
    sha256_file,
    sha256_json,
)
from .engine import IntentionalInterruption, WorkflowEngine
from .firestore_ledger import FirestoreLedger
from .ledger import LedgerIntegrityError, SQLiteLedger
from .models import Checklist, Plan
from .planner import (
    FRAMEWORK,
    DeterministicPlanner,
    GenAIPlanner,
    is_eligible_gemini_model,
)
from .policy import validate_plan


PACKAGE_ROOT = Path(__file__).resolve().parent
PROJECT_ROOT = PACKAGE_ROOT.parents[1]
STATIC_ROOT = PACKAGE_ROOT / "static"
DEFAULT_FIXTURE_ROOT = PROJECT_ROOT / "fixtures"
DEFAULT_MATERIALITY_EVIDENCE_ROOT = PROJECT_ROOT / "evidence" / "live"
DEFAULT_DEMO_FIXTURE = "F04_stale_readme_command"
F06_MATERIALITY_FIXTURE = "F06_held_out_planner_ablation"
F06_DIRECT_COMMAND = ("{python}", "verify_documented_entrypoint.py")
FIXTURE_DISPLAY_NAMES = {
    "F01_clean_python_cli": "Clean Python CLI",
    "F03_broken_unit_test": "Unit-test acceptance",
    "F04_stale_readme_command": "Release handoff",
    "F07_missing_required_artifact": "Artifact handoff",
    "F12_resume_idempotency": "Resume replay control",
}
RUN_ID_PATTERN = re.compile(r"^[a-f0-9]{32}$")
SHA256_PATTERN = re.compile(r"^[a-f0-9]{64}$")
RUNTIME_LABEL_PATTERN = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
PROCESS_INSTANCE_NONCE_PATTERN = re.compile(r"^[a-f0-9]{64}$")
GCP_PROJECT_ID_PATTERN = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
FIRESTORE_DATABASE_ID_PATTERN = re.compile(
    r"^(?:\(default\)|[a-z][a-z0-9-]{2,61}[a-z0-9])$"
)
FIRESTORE_NAMESPACE_PATTERN = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
STRUCTURED_RUN_EVENT = "BUILDPROOF_RUN_OBSERVATION_V1"
MAX_MATERIALITY_CAPTURE_BYTES = 128_000
MAX_MATERIALITY_CAPTURE_FILES = 32
MAX_MATERIALITY_TOTAL_BYTES = 1_000_000
F04_REQUIREMENT_POLICY = {
    "REQ_INVENTORY": {
        "expected_exit_code": 0,
        "required_artifacts": ("artifacts/inventory.json",),
        "allowed_commands": (
            ("{python}", "inspect_repo.py", "--output", "artifacts/inventory.json"),
        ),
    },
    "REQ_DOCUMENTED_COMMAND": {
        "expected_exit_code": 0,
        "required_artifacts": (),
        "allowed_commands": (
            ("{python}", "verify_readme.py"),
            ("{python}", "check_handoff_files.py"),
        ),
    },
    "REQ_RELEASE_SUMMARY": {
        "expected_exit_code": 0,
        "required_artifacts": ("artifacts/summary.json",),
        "allowed_commands": (
            ("{python}", "summarize.py", "--output", "artifacts/summary.json"),
        ),
    },
}


class StartRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fixture_id: str = DEFAULT_DEMO_FIXTURE
    planner_mode: Literal["OFFLINE", "LIVE_GEMINI"] = "OFFLINE"
    failpoint: Literal["AFTER_FIRST_RECEIPT", "NONE"] = "AFTER_FIRST_RECEIPT"


def _operator_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def _ledger_configuration(
    environment: dict[str, str] | os._Environ[str],
) -> tuple[dict[str, Any], str | None]:
    """Validate the selected ledger without treating configuration as evidence."""

    backend = environment.get("BUILDPROOF_LEDGER_BACKEND", "sqlite").strip().lower()
    if backend == "sqlite":
        return (
            {
                "backend": "sqlite",
                "project_alias_sha256": None,
                "database": None,
                "namespace": None,
                "configuration_status": "LOCAL_DEFAULT",
                "configuration_is_evidence": False,
                "gcp_evidence_verified": False,
                "cloud_shell_firestore_status": "NOT_CONFIGURED",
                "zero_cost_guard": "NOT_APPLICABLE",
                "verification_gate": "NOT_APPLICABLE_TO_LOCAL_SQLITE",
            },
            None,
        )
    if backend != "firestore":
        raise ValueError(
            "BUILDPROOF_LEDGER_BACKEND must be exactly sqlite or firestore"
        )

    project = environment.get("GOOGLE_CLOUD_PROJECT", "").strip()
    database = environment.get("BUILDPROOF_FIRESTORE_DATABASE", "").strip()
    namespace = environment.get("BUILDPROOF_FIRESTORE_NAMESPACE", "").strip()
    if GCP_PROJECT_ID_PATTERN.fullmatch(project) is None:
        raise ValueError(
            "firestore ledger requires a canonical GOOGLE_CLOUD_PROJECT"
        )
    if FIRESTORE_DATABASE_ID_PATTERN.fullmatch(database) is None:
        raise ValueError(
            "firestore ledger requires a safe BUILDPROOF_FIRESTORE_DATABASE"
        )
    if FIRESTORE_NAMESPACE_PATTERN.fullmatch(namespace) is None:
        raise ValueError(
            "firestore ledger requires a safe BUILDPROOF_FIRESTORE_NAMESPACE"
        )
    if project in database or project in namespace:
        raise ValueError(
            "firestore database and namespace must not contain the project ID"
        )
    return (
        {
            "backend": "firestore",
            "project_alias_sha256": sha256_bytes(project.encode("utf-8")),
            "database": database,
            "namespace": namespace,
            "configuration_status": "CONFIGURED_NOT_VERIFIED",
            "configuration_is_evidence": False,
            "gcp_evidence_verified": False,
            "cloud_shell_firestore_status": (
                "FIRESTORE_CONFIGURED_CLOUD_SHELL_NOT_VERIFIED"
            ),
            "zero_cost_guard": "REQUIRED_BEFORE_ANY_LEDGER_ACCESS",
            "verification_gate": (
                "REQUIRES_EXTERNAL_FIRESTORE_RESOURCE_AND_CLOUD_SHELL_CAPTURE_"
                "BOUND_TO_RUN_ID"
            ),
        },
        project,
    )


def _runtime_observation(environment: dict[str, str] | os._Environ[str]) -> dict[str, Any]:
    """Report only Cloud Run's marker, never elevate an env var into cloud proof."""

    raw_service = environment.get("K_SERVICE", "").strip()
    raw_revision = environment.get("K_REVISION", "").strip()
    raw_configuration = environment.get("K_CONFIGURATION", "").strip()
    raw_process_nonce = environment.get(
        "BUILDPROOF_PROCESS_INSTANCE_NONCE", ""
    ).strip()
    marker_observed = bool(raw_service)
    process_nonce_valid = (
        PROCESS_INSTANCE_NONCE_PATTERN.fullmatch(raw_process_nonce) is not None
    )

    def safe_label(value: str) -> str | None:
        if not value:
            return None
        return value if RUNTIME_LABEL_PATTERN.fullmatch(value) else "PRESENT_REDACTED"

    return {
        "runtime_kind": (
            "CLOUD_RUN_ENV_MARKER_OBSERVED_NOT_VERIFIED"
            if marker_observed
            else "LOCAL_OR_NON_CLOUD_RUN"
        ),
        "cloud_run_env_marker_observed": marker_observed,
        "service_name": safe_label(raw_service),
        "revision_name": safe_label(raw_revision) if marker_observed else None,
        "configuration_name": safe_label(raw_configuration) if marker_observed else None,
        "process_instance_sha256": (
            sha256_bytes(raw_process_nonce.encode("ascii"))
            if process_nonce_valid
            else None
        ),
        "process_instance_binding": (
            "OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE"
            if process_nonce_valid
            else "NOT_CONFIGURED"
        ),
        "gcp_evidence_verified": False,
        "verified_capture_id": None,
        "verified_run_id": None,
        "claim_boundary": (
            "K_SERVICE_IS_SELF_REPORTED_RUNTIME_CONTEXT_NOT_INDEPENDENT_GCP_EVIDENCE"
            if marker_observed
            else "NO_CLOUD_RUN_RUNTIME_MARKER_OBSERVED"
        ),
    }


def _load_owned_fixtures(fixture_root: Path) -> dict[str, dict[str, Any]]:
    root = fixture_root.resolve()
    fixtures: dict[str, dict[str, Any]] = {}
    if not root.is_dir():
        return fixtures
    for candidate in sorted(root.iterdir(), key=lambda item: item.name):
        if not candidate.is_dir() or candidate.is_symlink():
            continue
        manifest_path = candidate / "manifest.json"
        checklist_path = candidate / "checklist.json"
        if not manifest_path.is_file() or not checklist_path.is_file():
            continue
        if any(path.is_symlink() for path in candidate.rglob("*")):
            continue
        if any(
            path.is_file() and path.suffix.lower() == ".sqlite3"
            for path in candidate.rglob("*")
        ):
            continue
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            checklist = Checklist.load(checklist_path)
        except (OSError, ValueError, json.JSONDecodeError):
            continue
        if (
            not isinstance(manifest, dict)
            or manifest.get("fixture_id") != candidate.name
            or checklist.fixture_id != candidate.name
            or manifest.get("stdlib_only") is not True
            or manifest.get("external_actions") != 0
            or manifest.get("evaluation_role") == "LIVE_GEMINI_ABLATION_HELD_OUT"
        ):
            continue
        fixtures[candidate.name] = {
            "source": candidate.resolve(),
            "checklist": checklist,
        }
    return fixtures


def _copy_planner_visible_fixture(source: Path, destination: Path) -> None:
    """Copy owned inputs while withholding evaluator truth and prior run output."""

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


def _f06_baseline_contract(fixture_root: Path) -> dict[str, Any]:
    """Remain UNKNOWN until a producer binds an executed baseline into evidence."""

    del fixture_root
    return {
        "mode": "OFFLINE",
        "status": "UNKNOWN",
        "plan_sha256": None,
        "sdk_call_count": 0,
        "command_role": "SUPERFICIAL_INTERPRETER_SMOKE_TEST",
        "claim_boundary": (
            "BASELINE_EXECUTION_NOT_HASH_BOUND_IN_AN_AUTHORITATIVE_CAPTURE"
        ),
    }


def _unknown_materiality(
    baseline: dict[str, Any],
    *,
    reason_code: str,
    evidence_tier: str = "OFFLINE",
    capture_sha256: str | None = None,
    capture_status: str | None = None,
    sdk_call_count: int | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "fixture_id": F06_MATERIALITY_FIXTURE,
        "status": "UNKNOWN",
        "evidence_tier": evidence_tier,
        "authoritative_verification": False,
        "comparison_available": False,
        "reason_code": reason_code,
        "capture_status": capture_status,
        "capture_sha256": capture_sha256,
        "baseline": baseline,
        "gemini": {
            "mode": evidence_tier,
            "status": "UNKNOWN",
            "response_sha256": None,
            "validated_plan_sha256": None,
            "sdk_call_count": sdk_call_count,
            "command_role": "DIRECT_DOCUMENTED_ENTRYPOINT_VERIFIER",
            "claim_boundary": "NO_VALIDATED_GEMINI_EXECUTION_EVIDENCE",
        },
    }


def _valid_f06_execution(
    report: dict[str, Any], fixture_root: Path
) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """Re-validate a capture before exposing a materiality comparison."""

    plan_value = report.get("validated_plan")
    execution = report.get("execution")
    if not isinstance(plan_value, dict) or not isinstance(execution, dict):
        return None
    source = fixture_root.resolve() / F06_MATERIALITY_FIXTURE
    try:
        checklist = Checklist.load(source / "checklist.json")
        plan = validate_plan(checklist, Plan.from_dict(plan_value), source)
    except (OSError, ValueError, KeyError, TypeError):
        return None
    plan_sha256 = sha256_json(plan.to_dict())
    receipt_hashes = execution.get("receipt_sha256")
    hashes = (
        report.get("response_sha256"),
        report.get("validated_plan_sha256"),
        execution.get("plan_sha256"),
        execution.get("plan_file_sha256"),
        execution.get("result_sha256"),
        execution.get("ledger_head_sha256"),
        execution.get("receipt_set_sha256"),
        execution.get("evaluator_manifest_sha256"),
    )
    if (
        plan.to_dict() != plan_value
        or len(plan.tasks) != 1
        or plan.tasks[0].command != F06_DIRECT_COMMAND
        or plan.tasks[0].requirement_ids != ("REQ_DOCUMENTED_ENTRYPOINT",)
        or plan.response_sha256 != report.get("response_sha256")
        or report.get("validated_plan_sha256") != plan_sha256
        or execution.get("performed") is not True
        or execution.get("fixture_id") != F06_MATERIALITY_FIXTURE
        or execution.get("plan_source")
        != "EXACT_VALIDATED_SINGLE_RESPONSE_NO_REPLAN"
        or execution.get("planner_reinvocation_count") != 0
        or execution.get("direct_verifier_selected") is not True
        or execution.get("expected_verdict") != "HOLD"
        or execution.get("observed_verdict") != "HOLD"
        or execution.get("verdict_matches_expected") is not True
        or execution.get("validated_plan_executed_exactly") is not True
        or execution.get("result_hash_matches_terminal_event") is not True
        or execution.get("plan_sha256") != plan_sha256
        or execution.get("receipt_count") != 1
        or execution.get("receipt_redaction_count") != 0
        or not isinstance(receipt_hashes, list)
        or len(receipt_hashes) != 1
        or not isinstance(receipt_hashes[0], str)
        or any(
            not isinstance(value, str) or SHA256_PATTERN.fullmatch(value) is None
            for value in hashes
        )
        or SHA256_PATTERN.fullmatch(receipt_hashes[0]) is None
        or report.get("redaction_count") != 0
        or report.get("sdk") != "google-genai"
        or report.get("framework") != FRAMEWORK
        or plan.framework != FRAMEWORK
        or plan.planner_mode != "LIVE_GEMINI"
    ):
        return None
    return plan.to_dict(), execution


def _materiality_candidate(
    report: dict[str, Any],
    *,
    capture_sha256: str,
    fixture_root: Path,
    baseline: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    call_count = report.get("sdk_call_count")
    safe_call_count = (
        call_count if type(call_count) is int and 0 <= call_count <= 1 else None
    )
    if (
        report.get("schema_version") == 1
        and report.get("evidence_type") == "BUILDPROOF_GEMINI_PLANNER_CAPTURE"
        and report.get("fixture_id") == F06_MATERIALITY_FIXTURE
        and report.get("mode") == "PREFLIGHT_NO_NETWORK"
        and report.get("status") == "PREFLIGHT_NO_NETWORK"
        and report.get("explicit_live_flag") is False
        and report.get("sdk_call_attempted") is False
        and safe_call_count == 0
        and report.get("real_call_made") is False
        and report.get("test_double_used") is False
        and report.get("eligible_stack_evidence") is False
        and report.get("eligible_f06_materiality") is False
        and report.get("execution") is None
    ):
        return 1, _unknown_materiality(
            baseline,
            reason_code="PREFLIGHT_ONLY_NO_GEMINI_EXECUTION",
            capture_sha256=capture_sha256,
            capture_status="PREFLIGHT_NO_NETWORK",
            sdk_call_count=0,
        )

    validated = _valid_f06_execution(report, fixture_root)
    if validated is None:
        return 0, _unknown_materiality(
            baseline,
            reason_code="CAPTURE_CONTRACT_INVALID",
            capture_sha256=capture_sha256,
            capture_status=(
                report.get("status") if isinstance(report.get("status"), str) else None
            ),
            sdk_call_count=safe_call_count,
        )
    plan, _execution = validated
    metadata = plan.get("metadata") if isinstance(plan.get("metadata"), dict) else {}
    common = bool(
        report.get("explicit_live_flag") is True
        and report.get("sdk_call_attempted") is True
        and safe_call_count == 1
        and report.get("response_sha256") == plan.get("response_sha256")
    )
    live = bool(
        common
        and report.get("status") == "LIVE_PLAN_EXECUTED"
        and report.get("mode") == "LIVE_GEMINI"
        and report.get("real_call_made") is True
        and report.get("test_double_used") is False
        and report.get("eligible_stack_evidence") is True
        and report.get("eligible_f06_materiality") is True
        and metadata.get("test_double") is False
        and metadata.get("eligible_stack_evidence") is True
        and is_eligible_gemini_model(str(report.get("model", "")))
        and plan.get("model") == report.get("model")
        and report.get("backend") == "gemini_api"
        and metadata.get("backend") == report.get("backend")
        and metadata.get("sdk") == "google-genai"
        and isinstance(report.get("git_provenance"), dict)
        and report["git_provenance"].get("eligible_live_provenance") is True
        and report["git_provenance"].get("stable_during_capture") is True
    )
    test_double = bool(
        common
        and report.get("status") == "TEST_DOUBLE_PLAN_EXECUTED"
        and report.get("mode") == "LIVE_GEMINI"
        and report.get("real_call_made") is False
        and report.get("test_double_used") is True
        and report.get("eligible_stack_evidence") is False
        and report.get("eligible_f06_materiality") is False
        and metadata.get("test_double") is True
        and metadata.get("eligible_stack_evidence") is False
    )
    if test_double:
        return 2, _unknown_materiality(
            baseline,
            reason_code="TEST_DOUBLE_EXECUTION_NOT_LIVE_PROVIDER_EVIDENCE",
            evidence_tier="TEST_DOUBLE",
            capture_sha256=capture_sha256,
            capture_status=str(report["status"]),
            sdk_call_count=1,
        )
    if not live:
        return 0, _unknown_materiality(
            baseline,
            reason_code="CAPTURE_CANNOT_SUPPORT_LIVE_OR_TEST_DOUBLE_TIER",
            capture_sha256=capture_sha256,
            capture_status=(
                report.get("status") if isinstance(report.get("status"), str) else None
            ),
            sdk_call_count=safe_call_count,
        )
    return 3, _unknown_materiality(
        baseline,
        reason_code="SELF_ASSERTED_LIVE_CAPTURE_HAS_NO_AUTHORITATIVE_ATTESTATION",
        evidence_tier="OFFLINE",
        capture_sha256=capture_sha256,
        capture_status=str(report["status"]),
        sdk_call_count=1,
    )


def _gemini_materiality_summary(
    evidence_root: Path, fixture_root: Path
) -> dict[str, Any]:
    """Select the strongest valid F06 record; every missing field closes to UNKNOWN."""

    baseline = _f06_baseline_contract(fixture_root)
    fallback = _unknown_materiality(
        baseline,
        reason_code="NO_F06_CAPTURE_AVAILABLE",
    )
    try:
        root = evidence_root.resolve()
        candidates: list[tuple[Path, int]] = []
        total_bytes = 0
        candidate_count = 0
        prefix = f"{F06_MATERIALITY_FIXTURE}-"
        for path in root.iterdir():
            if not (path.name.startswith(prefix) and path.name.endswith(".json")):
                continue
            candidate_count += 1
            if candidate_count > MAX_MATERIALITY_CAPTURE_FILES:
                return _unknown_materiality(
                    baseline,
                    reason_code="CAPTURE_SET_FILE_LIMIT_EXCEEDED",
                )
            if path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            total_bytes += size
            if (
                size <= 0
                or size > MAX_MATERIALITY_CAPTURE_BYTES
                or total_bytes > MAX_MATERIALITY_TOTAL_BYTES
            ):
                return _unknown_materiality(
                    baseline,
                    reason_code="CAPTURE_SET_BYTE_LIMIT_EXCEEDED",
                )
            candidates.append((path, size))
    except OSError:
        return fallback
    ranked: list[tuple[int, str, dict[str, Any]]] = []
    for path, size in sorted(candidates, key=lambda item: item[0].name):
        try:
            raw = path.read_bytes()
            if len(raw) != size:
                return _unknown_materiality(
                    baseline,
                    reason_code="CAPTURE_CHANGED_DURING_READ",
                )
            report = json.loads(raw)
            if not isinstance(report, dict) or raw != canonical_bytes(report) + b"\n":
                continue
        except (OSError, json.JSONDecodeError, ValueError):
            continue
        capture_sha256 = sha256_bytes(raw)
        rank, summary = _materiality_candidate(
            report,
            capture_sha256=capture_sha256,
            fixture_root=fixture_root,
            baseline=baseline,
        )
        completed = report.get("completed_at_utc")
        ranked.append((rank, completed if isinstance(completed, str) else "", summary))
    if not ranked:
        return fallback
    return max(ranked, key=lambda item: (item[0], item[1]))[2]


def _public_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    """Expose exact evidence hashes, never command host paths or log contents."""

    allowed = (
        "task_id",
        "idempotency_key",
        "receipt_sha256",
        "previous_event_sha256",
        "command_sha256",
        "requirement_ids",
        "exit_code",
        "timed_out",
        "duration_ms",
        "stdout_sha256",
        "stderr_sha256",
        "artifact_hashes",
        "redaction_count",
    )
    return {key: receipt[key] for key in allowed if key in receipt}


def _public_event(event: dict[str, Any]) -> dict[str, Any]:
    payload = event["payload"]
    event_type = event["event_type"]
    if event_type == "PLAN_ACCEPTED":
        payload = {
            key: payload[key]
            for key in (
                "fixture_id",
                "fixture_sha256",
                "checklist_sha256",
                "plan_sha256",
                "planner_mode",
                "model",
                "framework",
            )
            if key in payload
        }
    return {
        "sequence": event["sequence"],
        "event_type": event_type,
        "payload": payload,
        "previous_sha256": event["previous_sha256"],
        "event_sha256": event["event_sha256"],
    }


def _causal_proof_summary(
    status: str,
    reason_code: str,
    *,
    checkpoint_binding_sha256: str | None = None,
    receipt_set_sha256: str | None = None,
    event_chain_head_sha256: str | None = None,
) -> dict[str, Any]:
    if status == "VERIFIED":
        steps = [
            ("first_receipt", "PASS", "1 RECEIPT", "EXACT_CHECKPOINT_BINDING"),
            ("interruption", "PASS", "INTERRUPTED", "INTERRUPTION_AFTER_COMMIT"),
            ("skip", "PASS", "SKIPPED", "SAME_TASK_KEY_AND_RECEIPT"),
            ("three_receipts", "PASS", "3 RECEIPTS", "EXACT_COMMIT_RECEIPT_SET"),
            ("hold", "PASS", "HOLD", "EXACT_TERMINAL_REQUIREMENT_BINDING"),
        ]
    elif status == "PARTIAL":
        steps = [
            ("first_receipt", "PASS", "1 RECEIPT", "EXACT_CHECKPOINT_BINDING"),
            ("interruption", "PASS", "INTERRUPTED", "INTERRUPTION_AFTER_COMMIT"),
            ("skip", "UNKNOWN", "UNKNOWN", "RESUME_NOT_OBSERVED"),
            ("three_receipts", "UNKNOWN", "UNKNOWN", "FINAL_RECEIPT_SET_NOT_OBSERVED"),
            ("hold", "UNKNOWN", "UNKNOWN", "TERMINAL_VERDICT_NOT_OBSERVED"),
        ]
    elif status == "HOLD":
        steps = [
            ("first_receipt", "HOLD", "HOLD", reason_code),
            ("interruption", "HOLD", "HOLD", reason_code),
            ("skip", "HOLD", "HOLD", reason_code),
            ("three_receipts", "HOLD", "HOLD", reason_code),
            ("hold", "HOLD", "HOLD", reason_code),
        ]
    else:
        steps = [
            ("first_receipt", "UNKNOWN", "UNKNOWN", reason_code),
            ("interruption", "UNKNOWN", "UNKNOWN", reason_code),
            ("skip", "UNKNOWN", "UNKNOWN", reason_code),
            ("three_receipts", "UNKNOWN", "UNKNOWN", reason_code),
            ("hold", "UNKNOWN", "UNKNOWN", reason_code),
        ]
    content = {
        "schema_version": 1,
        "status": status,
        "reason_code": reason_code,
        "steps": [
            {
                "step_id": step_id,
                "status": step_status,
                "value": value,
                "detail_code": detail_code,
            }
            for step_id, step_status, value, detail_code in steps
        ],
        "checkpoint_binding_sha256": checkpoint_binding_sha256,
        "receipt_set_sha256": receipt_set_sha256,
        "event_chain_head_sha256": event_chain_head_sha256,
    }
    return {**content, "proof_sha256": sha256_json(content)}


def _public_event_chain_is_linked(events: list[dict[str, Any]]) -> bool:
    previous = "0" * 64
    for expected_sequence, event in enumerate(events, start=1):
        if (
            event.get("sequence") != expected_sequence
            or event.get("previous_sha256") != previous
            or not isinstance(event.get("event_sha256"), str)
            or SHA256_PATTERN.fullmatch(event["event_sha256"]) is None
        ):
            return False
        previous = event["event_sha256"]
    return True


def _receipt_is_bound(
    receipt: dict[str, Any],
    *,
    run_id: str,
    fixture_id: str,
    plan_sha256: str,
    fixture_sha256: str,
    checklist_sha256: str,
    task: dict[str, Any],
    started: dict[str, Any],
    committed: dict[str, Any],
) -> bool:
    receipt_sha256 = receipt.get("receipt_sha256")
    unsigned = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
    return bool(
        isinstance(receipt_sha256, str)
        and SHA256_PATTERN.fullmatch(receipt_sha256) is not None
        and sha256_json(unsigned) == receipt_sha256
        and receipt.get("run_id") == run_id
        and receipt.get("fixture_id") == fixture_id
        and receipt.get("fixture_sha256") == fixture_sha256
        and receipt.get("checklist_sha256") == checklist_sha256
        and receipt.get("plan_sha256") == plan_sha256
        and receipt.get("task_id") == task.get("task_id")
        and receipt.get("requirement_ids") == task.get("requirement_ids")
        and receipt.get("command_sha256") == sha256_json(task.get("command"))
        and receipt.get("previous_event_sha256") == started.get("event_sha256")
        and started.get("payload", {}).get("task_id") == task.get("task_id")
        and started.get("payload", {}).get("idempotency_key")
        == receipt.get("idempotency_key")
        and committed.get("payload", {}).get("task_id") == task.get("task_id")
        and committed.get("payload", {}).get("idempotency_key")
        == receipt.get("idempotency_key")
        and committed.get("payload", {}).get("receipt_sha256") == receipt_sha256
        and committed.get("payload", {}).get("exit_code") == receipt.get("exit_code")
    )


def _f04_bound_result_verdict(
    tasks: list[dict[str, Any]],
    receipts_by_task: dict[str, dict[str, Any]],
    result: dict[str, Any],
    fixture_root: Path,
) -> str | None:
    """Re-derive F04 requirement decisions from their exact bound receipts."""

    requirement_ids = list(F04_REQUIREMENT_POLICY)
    decisions = result.get("requirement_verdicts")
    if (
        not isinstance(decisions, list)
        or len(decisions) != len(requirement_ids)
        or [item.get("requirement_id") for item in decisions if isinstance(item, dict)]
        != requirement_ids
        or len(tasks) != len(requirement_ids)
    ):
        return None

    derived_decisions: list[str] = []
    for requirement_id, task, rendered in zip(
        requirement_ids, tasks, decisions, strict=True
    ):
        policy = F04_REQUIREMENT_POLICY[requirement_id]
        if (
            not isinstance(task, dict)
            or not isinstance(rendered, dict)
            or task.get("requirement_ids") != [requirement_id]
            or not isinstance(task.get("task_id"), str)
            or not isinstance(task.get("command"), list)
            or not task["command"]
            or tuple(task["command"]) not in policy["allowed_commands"]
        ):
            return None
        receipt = receipts_by_task.get(task["task_id"])
        if receipt is None:
            return None
        exit_code = receipt.get("exit_code")
        timed_out = receipt.get("timed_out")
        redaction_count = receipt.get("redaction_count")
        stdout_sha256 = receipt.get("stdout_sha256")
        stderr_sha256 = receipt.get("stderr_sha256")
        artifact_hashes = receipt.get("artifact_hashes")
        required_artifacts = policy["required_artifacts"]
        if (
            type(exit_code) is not int
            or type(timed_out) is not bool
            or type(redaction_count) is not int
            or redaction_count < 0
            or not isinstance(stdout_sha256, str)
            or SHA256_PATTERN.fullmatch(stdout_sha256) is None
            or not isinstance(stderr_sha256, str)
            or SHA256_PATTERN.fullmatch(stderr_sha256) is None
            or not isinstance(artifact_hashes, dict)
            or set(artifact_hashes) != set(required_artifacts)
            or any(
                digest is not None
                and (
                    not isinstance(digest, str)
                    or SHA256_PATTERN.fullmatch(digest) is None
                )
                for digest in artifact_hashes.values()
            )
        ):
            return None

        if timed_out:
            decision, reason_code = "HOLD", "EXECUTION_TIMEOUT"
        elif exit_code != policy["expected_exit_code"]:
            decision, reason_code = "HOLD", "UNEXPECTED_EXIT_CODE"
        elif redaction_count > 0:
            decision, reason_code = "HOLD", "SECRET_SHAPED_OUTPUT_REDACTED"
        elif any(not artifact_hashes[path] for path in required_artifacts):
            decision, reason_code = "UNKNOWN", "REQUIRED_ARTIFACT_EVIDENCE_MISSING"
        elif any(
            not resolve_confined(fixture_root, path).is_file()
            for path in required_artifacts
        ):
            decision, reason_code = "UNKNOWN", "REQUIRED_ARTIFACT_CURRENTLY_MISSING"
        elif any(
            sha256_file(resolve_confined(fixture_root, path))
            != artifact_hashes[path]
            for path in required_artifacts
        ):
            decision, reason_code = "HOLD", "REQUIRED_ARTIFACT_HASH_MISMATCH"
        else:
            decision, reason_code = "PASS", "ALL_REQUIRED_EVIDENCE_BOUND"

        expected_binding = {
            "requirement_id": requirement_id,
            "decision": decision,
            "reason_code": reason_code,
            "task_ids": [task["task_id"]],
            "receipt_sha256": [receipt.get("receipt_sha256")],
            "exit_codes": [exit_code],
            "log_sha256": [
                {"stdout": stdout_sha256, "stderr": stderr_sha256},
            ],
        }
        if any(rendered.get(key) != value for key, value in expected_binding.items()):
            return None
        derived_decisions.append(decision)

    derived_verdict = (
        "HOLD"
        if "HOLD" in derived_decisions
        else "UNKNOWN"
        if "UNKNOWN" in derived_decisions
        else "PASS"
    )
    return derived_verdict if result.get("verdict") == derived_verdict else None


def _f04_causal_proof(
    *,
    run_id: str,
    fixture_id: str,
    plan: dict[str, Any],
    events: list[dict[str, Any]],
    receipts: list[dict[str, Any]],
    result: dict[str, Any] | None,
    fixture_root: Path,
) -> dict[str, Any]:
    """Prove the F04 causal sequence server-side or close to UNKNOWN/HOLD."""

    if fixture_id != DEFAULT_DEMO_FIXTURE:
        return _causal_proof_summary("UNKNOWN", "NOT_F04_CAUSAL_DEMO")
    event_types = [event.get("event_type") for event in events]
    partial_types = [
        "PLAN_ACCEPTED",
        "TASK_STARTED",
        "TASK_RECEIPT_COMMITTED",
        "INTERRUPTION_FORCED_AFTER_CHECKPOINT",
    ]
    complete_types = [
        *partial_types,
        "RESUME_SKIPPED_COMPLETED_TASK",
        "TASK_STARTED",
        "TASK_RECEIPT_COMMITTED",
        "TASK_STARTED",
        "TASK_RECEIPT_COMMITTED",
        "RUN_VERDICT_EMITTED",
    ]
    attempted = bool(
        result is not None
        or "INTERRUPTION_FORCED_AFTER_CHECKPOINT" in event_types
        or "RESUME_SKIPPED_COMPLETED_TASK" in event_types
    )
    failure = _causal_proof_summary(
        "HOLD" if attempted else "UNKNOWN",
        "CAUSAL_ORDER_OR_BINDING_NOT_PROVEN" if attempted else "CAUSAL_SEQUENCE_NOT_OBSERVED",
    )
    try:
        tasks = plan.get("tasks")
        if (
            not isinstance(tasks, list)
            or len(tasks) != 3
            or len({task.get("task_id") for task in tasks if isinstance(task, dict)}) != 3
            or not all(isinstance(task, dict) for task in tasks)
            or not _public_event_chain_is_linked(events)
            or not events
        ):
            return failure
        accepted = events[0].get("payload", {})
        plan_sha256 = sha256_json(plan)
        if (
            accepted.get("fixture_id") != fixture_id
            or accepted.get("plan_sha256") != plan_sha256
            or not isinstance(accepted.get("fixture_sha256"), str)
            or SHA256_PATTERN.fullmatch(accepted["fixture_sha256"]) is None
            or not isinstance(accepted.get("checklist_sha256"), str)
            or SHA256_PATTERN.fullmatch(accepted["checklist_sha256"]) is None
        ):
            return failure
        receipts_by_task = {
            receipt.get("task_id"): receipt
            for receipt in receipts
            if isinstance(receipt, dict) and isinstance(receipt.get("task_id"), str)
        }
        if len(receipts_by_task) != len(receipts):
            return failure
        first_receipt = receipts_by_task.get(tasks[0]["task_id"])
        if first_receipt is None or not _receipt_is_bound(
            first_receipt,
            run_id=run_id,
            fixture_id=fixture_id,
            plan_sha256=plan_sha256,
            fixture_sha256=accepted["fixture_sha256"],
            checklist_sha256=accepted["checklist_sha256"],
            task=tasks[0],
            started=events[1],
            committed=events[2],
        ):
            return failure
        first_key = first_receipt["idempotency_key"]
        first_hash = first_receipt["receipt_sha256"]
        interruption = events[3].get("payload", {})
        if (
            interruption.get("task_id") != tasks[0]["task_id"]
            or interruption.get("receipt_sha256") != first_hash
        ):
            return failure
        checkpoint_binding = sha256_json(
            {
                "task_id": tasks[0]["task_id"],
                "idempotency_key": first_key,
                "receipt_sha256": first_hash,
            }
        )
        if event_types == partial_types and len(receipts) == 1 and result is None:
            return _causal_proof_summary(
                "PARTIAL",
                "CHECKPOINT_AND_INTERRUPTION_EXACT_RESUME_PENDING",
                checkpoint_binding_sha256=checkpoint_binding,
                event_chain_head_sha256=events[-1]["event_sha256"],
            )
        if (
            event_types != complete_types
            or len(receipts) != 3
            or not isinstance(result, dict)
        ):
            return failure
        skip = events[4].get("payload", {})
        if (
            skip.get("task_id") != tasks[0]["task_id"]
            or skip.get("idempotency_key") != first_key
            or skip.get("receipt_sha256") != first_hash
        ):
            return failure
        for task, started_index, committed_index in (
            (tasks[1], 5, 6),
            (tasks[2], 7, 8),
        ):
            receipt = receipts_by_task.get(task["task_id"])
            if receipt is None or not _receipt_is_bound(
                receipt,
                run_id=run_id,
                fixture_id=fixture_id,
                plan_sha256=plan_sha256,
                fixture_sha256=accepted["fixture_sha256"],
                checklist_sha256=accepted["checklist_sha256"],
                task=task,
                started=events[started_index],
                committed=events[committed_index],
            ):
                return failure
        commit_hashes = [events[index]["payload"].get("receipt_sha256") for index in (2, 6, 8)]
        receipt_hashes = sorted(receipt["receipt_sha256"] for receipt in receipts)
        terminal = events[9].get("payload", {})
        derived_verdict = _f04_bound_result_verdict(
            tasks,
            receipts_by_task,
            result,
            fixture_root,
        )
        if (
            len(set(commit_hashes)) != 3
            or sorted(commit_hashes) != receipt_hashes
            or result.get("run_id") != run_id
            or result.get("fixture_id") != fixture_id
            or result.get("plan_sha256") != plan_sha256
            or result.get("receipt_count") != 3
            or derived_verdict != "HOLD"
            or result.get("ledger_head_before_verdict_sha256")
            != events[8]["event_sha256"]
            or terminal.get("verdict") != derived_verdict
            or terminal.get("receipt_count") != 3
            or terminal.get("result_sha256")
            != sha256_bytes(canonical_bytes(result) + b"\n")
        ):
            return failure
        return _causal_proof_summary(
            "VERIFIED",
            "EXACT_F04_INTERRUPTION_RESUME_HOLD_PROVEN",
            checkpoint_binding_sha256=checkpoint_binding,
            receipt_set_sha256=sha256_json(receipt_hashes),
            event_chain_head_sha256=events[-1]["event_sha256"],
        )
    except (KeyError, TypeError, ValueError, IndexError, OSError):
        return failure


def _persisted_plan(events: list[dict[str, Any]]) -> Plan:
    accepted = [event for event in events if event["event_type"] == "PLAN_ACCEPTED"]
    if len(accepted) != 1 or "plan" not in accepted[0]["payload"]:
        raise LedgerIntegrityError("run does not contain one persisted accepted plan")
    return Plan.from_dict(accepted[0]["payload"]["plan"])


def _mode(plan: Plan) -> Literal["OFFLINE", "LIVE_GEMINI"]:
    return "LIVE_GEMINI" if plan.planner_mode == "LIVE_GEMINI" else "OFFLINE"


def _public_rationale(value: Any) -> str:
    if isinstance(value, str) and value.strip():
        return "REDACTED_UNTRUSTED_TEXT"
    return "RATIONALE_UNAVAILABLE"


def _public_plan(plan: Plan) -> dict[str, Any]:
    """Expose bounded provenance; never a raw provider response identifier."""

    rendered = plan.to_dict()
    for task in rendered.get("tasks", []):
        task["rationale"] = _public_rationale(task.get("rationale"))
    metadata = rendered.get("metadata", {})
    allowed_metadata = {
        key: metadata[key]
        for key in (
            "backend",
            "configured_project_binding",
            "configured_project_id_sha256",
            "eligible_stack_evidence",
            "inventory_sha256",
            "response_id_sha256",
            "sdk",
            "test_double",
            "usage",
        )
        if key in metadata
    }
    if (
        not isinstance(allowed_metadata.get("configured_project_id_sha256"), str)
        or SHA256_PATTERN.fullmatch(
            allowed_metadata["configured_project_id_sha256"]
        )
        is None
    ):
        allowed_metadata.pop("configured_project_id_sha256", None)
    if allowed_metadata.get("configured_project_binding") not in {
        "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
    }:
        allowed_metadata.pop("configured_project_binding", None)
    rendered["metadata"] = allowed_metadata
    return rendered


def _structured_run_observation(action: str, view: dict[str, Any]) -> dict[str, Any]:
    """Build one sanitized, self-bound app log for independent Cloud capture."""

    if action not in {
        "START_RUN_RETURNED",
        "INSPECT_RUN_RETURNED",
        "RESUME_RUN_RETURNED",
        "RESUME_ALREADY_COMPLETE_RETURNED",
    }:
        raise ValueError("unsupported structured run action")
    accepted = [
        event for event in view["events"] if event["event_type"] == "PLAN_ACCEPTED"
    ]
    terminal = [
        event
        for event in view["events"]
        if event["event_type"] == "RUN_VERDICT_EMITTED"
    ]
    if len(accepted) != 1 or len(terminal) > 1:
        raise LedgerIntegrityError("structured observation requires one accepted plan")
    plan = view["plan"]
    metadata = plan.get("metadata") if isinstance(plan.get("metadata"), dict) else {}
    receipt_hashes = [receipt["receipt_sha256"] for receipt in view["receipts"]]
    result = view.get("result") if isinstance(view.get("result"), dict) else None
    requirement_decisions = (
        [
            {
                "requirement_id": item["requirement_id"],
                "decision": item["decision"],
                "reason_code": item["reason_code"],
            }
            for item in result.get("requirement_verdicts", [])
        ]
        if result is not None
        else []
    )
    content: dict[str, Any] = {
        "buildproof_event": STRUCTURED_RUN_EVENT,
        "action": action,
        "fixture_id": view["fixture_id"],
        "run_id": view["run_id"],
        "status": view["status"],
        "planner_mode": view["planner_mode"],
        "model": view["model"],
        "framework": view["framework"],
        "backend": metadata.get("backend", "NOT_APPLICABLE"),
        "sdk": metadata.get("sdk", "NOT_APPLICABLE"),
        "test_double": metadata.get("test_double"),
        "eligible_stack_evidence": (
            metadata.get("eligible_stack_evidence") is True
            and metadata.get("test_double") is False
        ),
        "configured_project_id_sha256": metadata.get(
            "configured_project_id_sha256"
        ),
        "configured_project_binding": metadata.get("configured_project_binding"),
        "ledger_backend": view["ledger_configuration"]["backend"],
        "ledger_project_alias_sha256": view["ledger_configuration"].get(
            "project_alias_sha256"
        ),
        "ledger_namespace": view["ledger_configuration"].get("namespace"),
        "ledger_configuration_is_evidence": False,
        "response_sha256": plan["response_sha256"],
        "response_id_sha256": metadata.get("response_id_sha256"),
        "plan_sha256": accepted[0]["payload"]["plan_sha256"],
        "receipt_count": view["receipt_count"],
        "receipt_set_sha256": sha256_json(receipt_hashes),
        "final_ledger_head_sha256": view["final_ledger_head_sha256"],
        "result_sha256": (
            terminal[0]["payload"].get("result_sha256") if terminal else None
        ),
        "verdict": result.get("verdict") if result is not None else None,
        "requirement_decisions": requirement_decisions,
        "requirement_decisions_sha256": sha256_json(requirement_decisions),
    }
    return {**content, "observation_sha256": sha256_json(content)}


def _emit_structured_run_observation(
    action: str, view: dict[str, Any], runtime: dict[str, Any]
) -> None:
    """Emit JSON to stdout only inside a Cloud Run-marked runtime."""

    if runtime.get("cloud_run_env_marker_observed") is not True:
        return
    payload = _structured_run_observation(action, view)
    sys.stdout.write(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        + "\n"
    )
    sys.stdout.flush()


def create_app(
    *,
    fixture_root: Path | None = None,
    state_root: Path | None = None,
    enable_live_gemini: bool | None = None,
    materiality_evidence_root: Path | None = None,
    firestore_ledger_factory: Callable[..., Any] | None = None,
    firestore_access_guard: Callable[..., dict[str, Any]] | None = None,
) -> FastAPI:
    ledger_configuration, firestore_project = _ledger_configuration(os.environ)
    fixtures_path = (
        fixture_root
        or Path(os.environ.get("BUILDPROOF_FIXTURE_ROOT", str(DEFAULT_FIXTURE_ROOT)))
    ).resolve()
    materiality_path = (
        materiality_evidence_root or DEFAULT_MATERIALITY_EVIDENCE_ROOT
    ).resolve()
    state_path = (
        state_root
        or Path(os.environ.get("BUILDPROOF_STATE_ROOT", "/tmp/buildproof"))
    ).resolve()
    state_path.mkdir(parents=True, exist_ok=True)
    # Keep execution evidence in one state-level root. The workflow engine
    # already appends run_id, so nesting this under runs/<run_id>/evidence would
    # duplicate the identifier and exceed legacy Windows MAX_PATH in an
    # otherwise valid deep fresh clone.
    workflow_evidence_path = state_path / "evidence"
    fixtures = _load_owned_fixtures(fixtures_path)
    live_enabled = (
        _operator_flag("BUILDPROOF_ENABLE_LIVE_GEMINI")
        if enable_live_gemini is None
        else enable_live_gemini
    )
    runtime = _runtime_observation(os.environ)
    execution_lock = threading.RLock()

    application = FastAPI(
        title="BuildProof Taskmaster",
        version="0.1.0",
        description="Non-chat workflow demo over owned synthetic fixtures.",
    )

    def require_firestore_access() -> None:
        if firestore_access_guard is None:
            raise HTTPException(
                status_code=503,
                detail={"code": "FIRESTORE_ZERO_COST_GUARD_REQUIRED"},
            )
        try:
            attestation = firestore_access_guard(
                project=firestore_project,
                database=ledger_configuration["database"],
                namespace=ledger_configuration["namespace"],
            )
        except Exception as exc:
            raise HTTPException(
                status_code=503,
                detail={"code": "FIRESTORE_ZERO_COST_GUARD_REJECTED"},
            ) from exc
        if (
            not isinstance(attestation, dict)
            or attestation.get("project_alias_sha256")
            != ledger_configuration["project_alias_sha256"]
            or attestation.get("billing_enabled") is not False
        ):
            raise HTTPException(
                status_code=503,
                detail={"code": "FIRESTORE_ZERO_COST_GUARD_REJECTED"},
            )

    def open_ledger(root: Path) -> Any:
        if ledger_configuration["backend"] == "sqlite":
            return SQLiteLedger(root / "state.sqlite3")
        require_firestore_access()
        factory = firestore_ledger_factory or FirestoreLedger
        return factory(
            project=firestore_project,
            database=ledger_configuration["database"],
            namespace=ledger_configuration["namespace"],
        )

    def fixture_entry(fixture_id: str) -> dict[str, Any]:
        entry = fixtures.get(fixture_id)
        if entry is None:
            raise HTTPException(
                status_code=404,
                detail={"code": "FIXTURE_NOT_ALLOWLISTED"},
            )
        return entry

    def run_root(run_id: str, *, require_existing: bool = True) -> Path:
        if RUN_ID_PATTERN.fullmatch(run_id) is None:
            raise HTTPException(status_code=404, detail={"code": "RUN_NOT_FOUND"})
        candidate = state_path / "runs" / run_id
        if require_existing and not candidate.is_dir():
            raise HTTPException(status_code=404, detail={"code": "RUN_NOT_FOUND"})
        return candidate

    def snapshot(run_id: str) -> dict[str, Any]:
        root = run_root(run_id)
        ledger = open_ledger(root)
        try:
            ledger_head = ledger.verify_chain(run_id)
            events = ledger.events(run_id)
            plan = _persisted_plan(events)
            receipts = ledger.receipts(run_id)
        except (LedgerIntegrityError, ValueError, KeyError) as exc:
            raise HTTPException(
                status_code=409,
                detail={"code": "RUN_INTEGRITY_CHECK_FAILED"},
            ) from exc
        finally:
            ledger.close()

        verdict_events = [
            event for event in events if event["event_type"] == "RUN_VERDICT_EMITTED"
        ]
        interrupted = any(
            event["event_type"] == "INTERRUPTION_FORCED_AFTER_CHECKPOINT"
            for event in events
        )
        result: dict[str, Any] | None = None
        status = "INTERRUPTED_AFTER_DURABLE_CHECKPOINT" if interrupted else "IN_PROGRESS"
        if verdict_events:
            result_path = workflow_evidence_path / run_id / "result.json"
            if not result_path.is_file():
                raise HTTPException(
                    status_code=409,
                    detail={"code": "RUN_RESULT_EVIDENCE_MISSING"},
                )
            result_bytes = result_path.read_bytes()
            expected_hash = verdict_events[-1]["payload"].get("result_sha256")
            if expected_hash != sha256_bytes(result_bytes):
                raise HTTPException(
                    status_code=409,
                    detail={"code": "RUN_RESULT_EVIDENCE_HASH_MISMATCH"},
                )
            result = json.loads(result_bytes)
            status = "COMPLETE"

        normalized_mode = _mode(plan)
        fixture_id = next(
            event["payload"]["fixture_id"]
            for event in events
            if event["event_type"] == "PLAN_ACCEPTED"
        )
        causal_proof = _f04_causal_proof(
            run_id=run_id,
            fixture_id=fixture_id,
            plan=plan.to_dict(),
            events=events,
            receipts=receipts,
            result=result,
            fixture_root=run_root(run_id) / "fixture",
        )
        return {
            "run_id": run_id,
            "fixture_id": fixture_id,
            "status": status,
            "mode": normalized_mode,
            "planner_mode": plan.planner_mode,
            "model": plan.model,
            "framework": plan.framework,
            "evidence_scope": (
                "LIVE_GEMINI_PLAN_WITH_LOCAL_FIXTURE_EXECUTION_NOT_GCP_PROOF"
                if normalized_mode == "LIVE_GEMINI"
                else "OFFLINE_ENGINE_EVIDENCE_ONLY_NOT_GEMINI_OR_GCP_PROOF"
            ),
            "gcp_evidence": False,
            "gcp_claim": "NOT_CLAIMED_OR_VERIFIED_BY_THIS_DEMO",
            "ledger_configuration": dict(ledger_configuration),
            "runtime": runtime,
            "final_ledger_head_sha256": ledger_head,
            "plan": _public_plan(plan),
            "receipt_count": len(receipts),
            "receipts": [_public_receipt(receipt) for receipt in receipts],
            "events": [_public_event(event) for event in events],
            "result": result,
            "causal_proof": causal_proof,
        }

    @application.get("/healthz")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @application.get("/api/meta")
    def meta() -> dict[str, Any]:
        configured_model = os.environ.get(
            "BUILDPROOF_GEMINI_MODEL", "gemini-3.5-flash"
        )
        configured_backend = os.environ.get(
            "BUILDPROOF_GEMINI_BACKEND", "gemini_api"
        )
        return {
            "product": "BuildProof Taskmaster",
            "interface": "NON_CHAT_WORKFLOW_UI",
            "default_fixture": DEFAULT_DEMO_FIXTURE,
            "modes": ["OFFLINE", "LIVE_GEMINI"],
            "live_gemini_enabled": live_enabled,
            "gcp_evidence": False,
            "gcp_claim": "NOT_CLAIMED_OR_VERIFIED_BY_THIS_DEMO",
            "ledger_configuration": dict(ledger_configuration),
            "planner_configuration": {
                "configured_model": configured_model,
                "configured_backend": configured_backend,
                "framework": FRAMEWORK,
                "model_meets_3_5_floor": is_eligible_gemini_model(
                    configured_model
                ),
                "configuration_is_evidence": False,
            },
            "runtime": runtime,
        }

    @application.get("/api/runtime")
    def runtime_meta() -> dict[str, Any]:
        return {
            **runtime,
            "gcp_evidence": False,
            "verification_gate": (
                "REQUIRES_EXTERNAL_RESOURCE_CAPTURE_AND_CLOUD_LOG_ENTRY_BOUND_TO_RUN_ID"
            ),
        }

    @application.get("/api/gemini-materiality")
    def gemini_materiality() -> dict[str, Any]:
        return _gemini_materiality_summary(materiality_path, fixtures_path)

    @application.get("/api/fixtures")
    def list_fixtures() -> dict[str, Any]:
        values = []
        for fixture_id, entry in fixtures.items():
            checklist: Checklist = entry["checklist"]
            values.append(
                {
                    "fixture_id": fixture_id,
                    "display_name": FIXTURE_DISPLAY_NAMES.get(
                        fixture_id, "Owned acceptance fixture"
                    ),
                    "default_demo": fixture_id == DEFAULT_DEMO_FIXTURE,
                    "requirement_count": len(checklist.requirements),
                    "requirements": [
                        {
                            "requirement_id": requirement.requirement_id,
                            "description": requirement.description,
                            "dependencies": list(requirement.dependencies),
                        }
                        for requirement in checklist.requirements
                    ],
                }
            )
        return {"fixtures": values}

    @application.post("/api/runs")
    def start_run(request: StartRunRequest) -> dict[str, Any]:
        entry = fixture_entry(request.fixture_id)
        if ledger_configuration["backend"] == "firestore":
            # Refuse before planning so a live provider cannot run for a
            # workflow whose selected durable ledger is not proven non-billable.
            require_firestore_access()
        if request.planner_mode == "LIVE_GEMINI" and not live_enabled:
            raise HTTPException(
                status_code=409,
                detail={"code": "LIVE_GEMINI_DISABLED_BY_OPERATOR"},
            )

        try:
            planner = (
                DeterministicPlanner()
                if request.planner_mode == "OFFLINE"
                else GenAIPlanner(
                    model=os.environ.get(
                        "BUILDPROOF_GEMINI_MODEL", "gemini-3.5-flash"
                    )
                )
            )
        except (RuntimeError, ValueError) as exc:
            raise HTTPException(
                status_code=503,
                detail={"code": "LIVE_GEMINI_CONFIGURATION_REJECTED"},
            ) from exc

        with execution_lock:
            run_id = uuid.uuid4().hex
            root = run_root(run_id, require_existing=False)
            root.mkdir(parents=True, exist_ok=False)
            workspace = root / "fixture"
            _copy_planner_visible_fixture(entry["source"], workspace)
            checklist = Checklist.load(workspace / "checklist.json")
            try:
                plan = planner.plan(checklist, workspace)
            except (RuntimeError, ValueError) as exc:
                if request.planner_mode == "LIVE_GEMINI":
                    raise HTTPException(
                        status_code=503,
                        detail={"code": "LIVE_GEMINI_PLAN_FAILED"},
                    ) from exc
                raise

            failpoint_task = (
                plan.tasks[0].task_id
                if request.failpoint == "AFTER_FIRST_RECEIPT"
                else None
            )
            ledger = open_ledger(root)
            try:
                engine = WorkflowEngine(
                    planner=planner,
                    ledger=ledger,
                    evidence_root=workflow_evidence_path,
                )
                try:
                    engine.run(
                        run_id=run_id,
                        fixture_root=workspace,
                        checklist=checklist,
                        interrupt_after_task=failpoint_task,
                        plan=plan,
                    )
                except IntentionalInterruption:
                    pass
            finally:
                ledger.close()
        view = snapshot(run_id)
        _emit_structured_run_observation("START_RUN_RETURNED", view, runtime)
        return view

    @application.post("/api/runs/{run_id}/resume")
    def resume_run(run_id: str) -> dict[str, Any]:
        with execution_lock:
            current = snapshot(run_id)
            if current["status"] == "COMPLETE":
                view = {**current, "status": "ALREADY_COMPLETE"}
                _emit_structured_run_observation(
                    "RESUME_ALREADY_COMPLETE_RETURNED", view, runtime
                )
                return view
            root = run_root(run_id)
            workspace = root / "fixture"
            checklist = Checklist.load(workspace / "checklist.json")
            ledger = open_ledger(root)
            try:
                events = ledger.events(run_id)
                ledger.verify_chain(run_id)
                plan = validate_plan(checklist, _persisted_plan(events), workspace)
                engine = WorkflowEngine(
                    planner=DeterministicPlanner(),
                    ledger=ledger,
                    evidence_root=workflow_evidence_path,
                )
                engine.run(
                    run_id=run_id,
                    fixture_root=workspace,
                    checklist=checklist,
                    plan=plan,
                )
            except (LedgerIntegrityError, ValueError) as exc:
                raise HTTPException(
                    status_code=409,
                    detail={"code": "PERSISTED_PLAN_OR_LEDGER_INVALID"},
                ) from exc
            finally:
                ledger.close()
        view = snapshot(run_id)
        _emit_structured_run_observation("RESUME_RUN_RETURNED", view, runtime)
        return view

    @application.get("/api/runs/{run_id}")
    @application.get("/api/runs/{run_id}/inspect")
    def inspect_run(run_id: str) -> dict[str, Any]:
        view = snapshot(run_id)
        _emit_structured_run_observation("INSPECT_RUN_RETURNED", view, runtime)
        return view

    @application.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC_ROOT / "index.html")

    application.mount("/static", StaticFiles(directory=STATIC_ROOT), name="static")
    return application


app = create_app()
