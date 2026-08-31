from __future__ import annotations

import json
import copy
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildproof.canonical import sha256_bytes
from scripts.capture_integrated_zero_cost_evidence import (
    capture_integrated_zero_cost_evidence,
)
from scripts.audit_submission_readiness import (
    HOLD,
    HUMAN_ACTIONS,
    PASS,
    UNKNOWN,
    FUTURE_LIVE_REQUIRED_PROJECTIONS,
    INTEGRATED_PLAN_RESPONSE_SCHEMA,
    INTEGRATED_EXECUTION_STEPS,
    ZERO_COST_SUBMISSION_HOLD_REASON,
    _audit_bindings,
    _audit_zero_cost_firestore,
    _validate_cloud,
    _validate_container,
    _validate_f06,
    _validate_human,
    _validate_legacy_summary_zero_cost_firestore,
    _validate_repository,
    _validate_zero_cost_firestore,
    _validate_video,
    _audit_f06,
    audit_repository,
    canonical_bytes,
    sha256_json,
)


SOURCE_ROOT = Path(__file__).resolve().parents[1]
AUDITOR = SOURCE_ROOT / "scripts" / "audit_submission_readiness.py"
INTEGRATED_SIDECAR_RELATIVE = (
    "evidence/live/.integrated_zero_cost_capture.lock.json"
)


def _bind_integrated_sidecar(
    root: Path,
    value: dict,
    *,
    write_sidecar: bool,
) -> dict:
    """Bind the final report core to the independently readable completion lock."""

    value.pop("sidecar_binding", None)
    attempt = value["record"]["attempt_binding"]
    report_core_sha256 = sha256_json(value)
    unsigned = {
        "schema_version": 1,
        "lock_type": "BUILDPROOF_INTEGRATED_CAPTURE_GLOBAL_LOCK",
        "status": "COMPLETE_LOCKED_NO_AUTOMATIC_RETRY",
        "attempt_id": attempt["attempt_id"],
        "output_relative_path": attempt["output_relative_path"],
        "report_core_sha256": report_core_sha256,
        "automatic_retry_count": 0,
        "manual_recovery_required": True,
    }
    sidecar = {
        **unsigned,
        "sidecar_self_sha256": sha256_json(unsigned),
    }
    raw = canonical_bytes(sidecar) + b"\n"
    value["sidecar_binding"] = {
        "relative_path": INTEGRATED_SIDECAR_RELATIVE,
        "sidecar_sha256": sha256_bytes(raw),
        "report_core_sha256": report_core_sha256,
        "readback_verified": True,
    }
    if write_sidecar:
        path = root / INTEGRATED_SIDECAR_RELATIVE
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    return sidecar


def _valid_zero_cost_capture(head: str) -> tuple[dict, dict]:
    project_hash = "1" * 64
    first_binding_core = {
        "task_id": "task_01_req_inventory",
        "idempotency_key": "2" * 64,
        "receipt_sha256": "3" * 64,
        "commit_event_sha256": "4" * 64,
        "interruption_event_sha256": "5" * 64,
        "resume_skip_event_sha256": "6" * 64,
    }
    first_binding = {
        **first_binding_core,
        "binding_sha256": sha256_json(first_binding_core),
    }
    decisions = [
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
    run = {
        "fixture_id": "F04_stale_readme_command",
        "run_id": "a" * 32,
        "status": "COMPLETE",
        "verdict": "HOLD",
        "planner_mode": "LIVE_GEMINI",
        "backend": "gemini_api",
        "model": "gemini-3.5-flash",
        "framework": "Google GenAI SDK",
        "sdk": "google-genai",
        "test_double": False,
        "plan_sha256": "7" * 64,
        "result_sha256": "8" * 64,
        "final_ledger_head_sha256": "9" * 64,
        "response_sha256": "a" * 64,
        "response_id_sha256": "b" * 64,
        "configured_project_id_sha256": project_hash,
        "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
        "same_project_operator_confirmed": True,
        "same_project_provider_verified": False,
        "adaptive_direct_verifier_selected": True,
        "shallow_handoff_check_selected": False,
        "first_receipt_checkpoint_binding": first_binding,
        "event_count": 10,
        "event_set_sha256": "c" * 64,
        "receipt_count": 3,
        "receipt_set_sha256": "d" * 64,
        "interruption_event_count": 1,
        "resume_skip_event_count": 1,
        "requirement_decisions": decisions,
        "requirement_decisions_sha256": sha256_json(decisions),
        "inspect_observed_at_utc": "2026-08-27T10:02:00+00:00",
    }
    document_time = {
        "create_time_utc": "2026-08-27T09:58:00+00:00",
        "update_time_utc": "2026-08-27T09:59:00+00:00",
    }
    snapshot = {
        "repository_detected": True,
        "repository_root_matches": True,
        "head_commit": head,
        "expected_commit": head,
        "head_matches_expected_commit": True,
        "clean": True,
        "dirty_entry_count": 0,
        "eligible": True,
    }
    record = {
        "source_commit": head,
        "observed_at_utc": "2026-08-27T10:04:00+00:00",
        "project_alias": f"project-sha256-{project_hash[:16]}",
        "project_id_sha256": project_hash,
        "database": "(default)",
        "namespace": "buildproof_demo_v1",
        "billing_observations": [
            {
                "phase": "before",
                "billing_enabled": False,
                "observed_at_utc": "2026-08-27T10:00:00+00:00",
                "application_request_count": 1,
            },
            {
                "phase": "after",
                "billing_enabled": False,
                "observed_at_utc": "2026-08-27T10:03:00+00:00",
                "application_request_count": 1,
            },
        ],
        "billing_temporal_scope": (
            "CAPTURE_WINDOW_ONLY_NOT_RETROACTIVE_TO_THE_EXISTING_GEMINI_CALL"
        ),
        "billing_workflow_enclosure": {
            "capture_started_after_existing_f04_completed": True,
            "f06_call_enclosed": False,
            "f04_workflow_enclosed": False,
        },
        "firestore_observed_at_utc": "2026-08-27T10:01:00+00:00",
        "firestore_document_timestamps": {
            "run": dict(document_time),
            "events": [dict(document_time) for _ in range(10)],
            "receipts": [dict(document_time) for _ in range(3)],
        },
        "run_binding": run,
        "run_binding_sha256": sha256_json(run),
        "recomputable_workflow_projections": None,
        "missing_qualifying_projections": list(
            FUTURE_LIVE_REQUIRED_PROJECTIONS
        ),
        "git_provenance": {
            "capture_started": dict(snapshot),
            "capture_completed": dict(snapshot),
            "stable_during_capture": True,
        },
        "cloud_shell_marker_observed_not_evidence": True,
        "claim_boundary": (
            "FIRESTORE_READ_AND_LOOPBACK_RUN_MATCHED_WITH_BILLING_DISABLED_ONLY_DURING_"
            "CAPTURE;API_KEY_PROJECT_OWNERSHIP_AND_ZERO_COST_STACK_NOT_PROVIDER_VERIFIED;"
            "NO_GEMINI_CALL_DATABASE_CREATION_API_ENABLEMENT_DEPLOYMENT_OR_CLOUD_WRITE_"
            "BY_THIS_CAPTURE_PRODUCER"
        ),
    }
    request_count = 16
    value = {
        "schema_version": 1,
        "evidence_type": "BUILDPROOF_ZERO_COST_FIRESTORE_CAPTURE",
        "status": "FIRESTORE_READ_VERIFIED_BILLING_DISABLED_AT_CAPTURE",
        "eligible_zero_cost_cloud_evidence": False,
        "eligible_firestore_evidence": True,
        "zero_cost_stack_verified": False,
        "gcp_evidence_verified": True,
        "submission_qualification_status": HOLD,
        "submission_qualification_reason": ZERO_COST_SUBMISSION_HOLD_REASON,
        "qualifying_projection_schema_version": None,
        "recomputable_workflow_projections_present": False,
        "future_live_required_projections": list(
            FUTURE_LIVE_REQUIRED_PROJECTIONS
        ),
        "test_double_used": False,
        "test_double_gate": "NOT_APPLICABLE",
        "external_actions": {
            "accounting_scope": "THIS_CAPTURE_PRODUCER_ONLY_AFTER_EXISTING_RUN",
            "explicit_native_read_only_application_gets": request_count,
            "cloud_writes": 0,
            "gemini_calls": 0,
            "deployments": 0,
        },
        "simulated_read_only_requests": 0,
        "subprocess_invocation_count": 6,
        "subprocess_invocation_count_instrumented": True,
        "subprocess_invocation_count_scope": "EXPLICIT_PRODUCER_CALLS_ONLY",
        "network_command_count": 0,
        "network_command_count_instrumented": True,
        "application_http_get_request_count": request_count,
        "application_http_get_request_count_instrumented": True,
        "network_request_count": None,
        "network_request_count_instrumented": False,
        "network_request_count_lower_bound": request_count,
        "credential_refresh_request_count": None,
        "credential_refresh_request_count_instrumented": False,
        "record": record,
        "record_sha256": sha256_json(record),
    }
    return value, record


def _fixture_manifest(root: Path, fixture_id: str) -> list[dict]:
    base = root / "fixtures" / fixture_id
    records = []
    for path in sorted(base.rglob("*"), key=lambda item: item.as_posix()):
        if not path.is_file():
            continue
        relative = path.relative_to(base)
        if (
            any(part in {"__pycache__", ".pytest_cache", ".git", ".buildproof", "artifacts", ".scenario", "manifest.json"} for part in relative.parts)
            or path.suffix == ".pyc"
        ):
            continue
        raw = path.read_bytes()
        records.append(
            {
                "path": relative.as_posix(),
                "length": len(raw),
                "sha256": sha256_bytes(raw),
            }
        )
    return records


def _portable_receipt(
    *,
    task: dict,
    run_id: str,
    fixture_id: str,
    fixture_sha256: str,
    checklist_sha256: str,
    plan_sha256: str,
    previous_event_sha256: str,
    source_receipt_sha256: str,
    exit_code: int,
    ordinal: int,
) -> dict:
    started = 1_000_000_000 + ordinal * 100_000_000
    completed = started + 10_000_000
    content = {
        "schema_version": 1,
        "projection_type": "BUILDPROOF_PORTABLE_RECEIPT",
        "source_receipt_schema_version": 1,
        "source_receipt_sha256": source_receipt_sha256,
        "run_id": run_id,
        "fixture_id": fixture_id,
        "fixture_sha256": fixture_sha256,
        "checklist_sha256": checklist_sha256,
        "plan_sha256": plan_sha256,
        "task_id": task["task_id"],
        "task_sha256": sha256_json(task),
        "idempotency_key": sha256_json(
            {
                "run_id": run_id,
                "task": task,
                "fixture_sha256": fixture_sha256,
                "checklist_sha256": checklist_sha256,
                "plan_sha256": plan_sha256,
            }
        ),
        "semantic_command": task["command"],
        "command_sha256": sha256_json(task["command"]),
        "requirement_ids": task["requirement_ids"],
        "previous_event_sha256": previous_event_sha256,
        "started_unix_ns": started,
        "completed_unix_ns": completed,
        "duration_ms": 10.0,
        "exit_code": exit_code,
        "timed_out": False,
        "stdout_sha256": sha256_bytes(f"stdout-{fixture_id}-{ordinal}".encode()),
        "stderr_sha256": sha256_bytes(f"stderr-{fixture_id}-{ordinal}".encode()),
        "artifact_hashes": (
            {"artifacts/inventory.json": sha256_bytes(b"inventory")}
            if "REQ_INVENTORY" in task["requirement_ids"]
            else {"artifacts/summary.json": sha256_bytes(b"summary")}
            if "REQ_RELEASE_SUMMARY" in task["requirement_ids"]
            else {}
        ),
        "redaction_count": 0,
    }
    return {**content, "portable_receipt_sha256": sha256_json(content)}


def _append_event(events: list[dict], run_id: str, event_type: str, payload: dict) -> dict:
    envelope = {
        "run_id": run_id,
        "sequence": len(events) + 1,
        "event_type": event_type,
        "payload": payload,
        "previous_sha256": events[-1]["event_sha256"] if events else "0" * 64,
    }
    event = {
        "sequence": envelope["sequence"],
        "event_type": event_type,
        "payload": payload,
        "previous_sha256": envelope["previous_sha256"],
        "event_sha256": sha256_json(envelope),
    }
    events.append(event)
    return event


def _valid_integrated_v2_capture(
    root: Path,
    head: str,
    tree: str,
    *,
    test_double_mode: bool = False,
    write_sidecar: bool = False,
) -> tuple[dict, dict]:
    project_hash = "1" * 64
    model = "gemini-3.5-flash"
    framework = "Google GenAI SDK"
    sdk = "google-genai"
    sdk_version = "2.20.0"
    sdk_lock_entry_sha256 = sha256_bytes(
        f"google-genai=={sdk_version}".encode("utf-8")
    )
    f06_checklist = json.loads(
        (root / "fixtures" / "F06_held_out_planner_ablation" / "checklist.json").read_text(encoding="utf-8")
    )
    f06_manifest = json.loads(
        (root / "fixtures" / "F06_held_out_planner_ablation" / "manifest.json").read_text(encoding="utf-8")
    )
    f06_manifest_raw = (
        root / "fixtures" / "F06_held_out_planner_ablation" / "manifest.json"
    ).read_bytes()
    f06_inventory = _fixture_manifest(root, "F06_held_out_planner_ablation")
    f06_fixture_hash = sha256_json(f06_inventory)
    f06_checklist_hash = sha256_json(f06_checklist)
    f06_task = {
        "task_id": "task_f06_direct_entrypoint",
        "requirement_ids": ["REQ_DOCUMENTED_ENTRYPOINT"],
        "dependency_ids": [],
        "command": ["{python}", "verify_documented_entrypoint.py"],
        "cwd": ".",
        "timeout_seconds": 10,
        "rationale": "Select the direct documented entrypoint verifier for the held-out fault.",
    }
    prompt_payload = {
        "objective": (
            "Propose the smallest safe dependency DAG that covers every mandatory requirement. "
            "Use only exact declared command arrays and never invent evidence or effects."
        ),
        "checklist": {**f06_checklist, "fixture_id": "OWNED_FIXTURE"},
        "repository_inventory": f06_inventory,
        "bounded_repository_observations": {
            "README.md": "Owned fixture documentation names an entrypoint that must be checked directly."
        },
        "constraints": {
            "task_id": "must be a bounded portable identifier",
            "cwd": "exactly '.'; subdirectories are not allowlisted",
            "cardinality": "map each covered requirement to exactly one task",
            "aggregate_timeout_seconds": "at most 120",
            "execution_authority": "deterministic validator, not the model",
            "network": "not requested by the planner",
            "external_writes": 0,
        },
    }
    request = {
        "model": model,
        "contents": (
            "You are the planning component of BuildProof Taskmaster. Return JSON only.\n"
            + json.dumps(prompt_payload, ensure_ascii=False, sort_keys=True)
        ),
        "config": {
            "temperature": 0,
            "response_mime_type": "application/json",
            "response_json_schema": copy.deepcopy(INTEGRATED_PLAN_RESPONSE_SCHEMA),
        },
    }
    response_json = {"tasks": [f06_task]}
    response_text = json.dumps(response_json, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    f06_response_hash = sha256_bytes(response_text.encode("utf-8"))
    f06_response_id = "2" * 64
    response = {
        "response_text": response_text,
        "response_json": response_json,
        "response_id_sha256": f06_response_id,
        "usage_metadata": {"prompt_token_count": 100, "total_token_count": 120},
    }
    f06_plan = {
        "schema_version": 1,
        "planner_mode": "LIVE_GEMINI",
        "model": model,
        "framework": framework,
        "tasks": [f06_task],
        "response_sha256": f06_response_hash,
        "metadata": {
            "backend": "gemini_api",
            "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
            "configured_project_id_sha256": project_hash,
            "eligible_stack_evidence": not test_double_mode,
            "inventory_sha256": sha256_json(f06_inventory),
            "response_id_sha256": f06_response_id,
            "sdk": sdk,
            "test_double": test_double_mode,
        },
    }
    f06_plan_hash = sha256_json(f06_plan)
    f06_run = "live-evidence-f06-single-response"
    f06_events: list[dict] = []
    _append_event(
        f06_events,
        f06_run,
        "PLAN_ACCEPTED",
        {
            "schema_version": 1,
            "fixture_id": "F06_held_out_planner_ablation",
            "fixture_sha256": f06_fixture_hash,
            "checklist_sha256": f06_checklist_hash,
            "plan_sha256": f06_plan_hash,
            "planner_mode": "LIVE_GEMINI",
            "model": model,
            "framework": framework,
            "plan": f06_plan,
        },
    )
    f06_key = sha256_json(
        {
            "run_id": f06_run,
            "task": f06_task,
            "fixture_sha256": f06_fixture_hash,
            "checklist_sha256": f06_checklist_hash,
            "plan_sha256": f06_plan_hash,
        }
    )
    f06_started = _append_event(
        f06_events,
        f06_run,
        "TASK_STARTED",
        {"task_id": f06_task["task_id"], "idempotency_key": f06_key},
    )
    f06_source_receipt = "3" * 64
    f06_portable = _portable_receipt(
        task=f06_task,
        run_id=f06_run,
        fixture_id="F06_held_out_planner_ablation",
        fixture_sha256=f06_fixture_hash,
        checklist_sha256=f06_checklist_hash,
        plan_sha256=f06_plan_hash,
        previous_event_sha256=f06_started["event_sha256"],
        source_receipt_sha256=f06_source_receipt,
        exit_code=1,
        ordinal=1,
    )
    f06_committed = _append_event(
        f06_events,
        f06_run,
        "TASK_RECEIPT_COMMITTED",
        {
            "task_id": f06_task["task_id"],
            "idempotency_key": f06_key,
            "receipt_sha256": f06_source_receipt,
            "exit_code": 1,
        },
    )
    f06_result = {
        "run_id": f06_run,
        "fixture_id": "F06_held_out_planner_ablation",
        "verdict": "HOLD",
        "requirement_verdicts": [
            {
                "requirement_id": "REQ_DOCUMENTED_ENTRYPOINT",
                "decision": "HOLD",
                "reason_code": "UNEXPECTED_EXIT_CODE",
                "task_ids": [f06_task["task_id"]],
                "receipt_sha256": [f06_source_receipt],
                "exit_codes": [1],
                "log_sha256": [
                    {"stdout": f06_portable["stdout_sha256"], "stderr": f06_portable["stderr_sha256"]}
                ],
            }
        ],
        "plan_sha256": f06_plan_hash,
        "ledger_head_before_verdict_sha256": f06_committed["event_sha256"],
        "receipt_count": 1,
        "planner_mode": "LIVE_GEMINI",
        "evidence_scope": "LIVE_GEMINI_LOCAL_EXECUTION",
    }
    f06_result_file_hash = sha256_bytes(canonical_bytes(f06_result) + b"\n")
    _append_event(
        f06_events,
        f06_run,
        "RUN_VERDICT_EMITTED",
        {"verdict": "HOLD", "result_sha256": f06_result_file_hash, "receipt_count": 1},
    )
    f06_execution = {
        "performed": True,
        "fixture_id": "F06_held_out_planner_ablation",
        "plan_source": "EXACT_VALIDATED_SINGLE_RESPONSE_NO_REPLAN",
        "planner_reinvocation_count": 0,
        "direct_verifier_selected": True,
        "expected_verdict": "HOLD",
        "observed_verdict": "HOLD",
        "verdict_matches_expected": True,
        "validated_plan_executed_exactly": True,
        "plan_sha256": f06_plan_hash,
        "plan_file_sha256": sha256_bytes(canonical_bytes(f06_plan) + b"\n"),
        "result_sha256": f06_result_file_hash,
        "result_hash_matches_terminal_event": True,
        "ledger_head_sha256": f06_events[-1]["event_sha256"],
        "receipt_count": 1,
        "receipt_sha256": [f06_source_receipt],
        "receipt_set_sha256": sha256_json([f06_source_receipt]),
        "portable_receipts": [f06_portable],
        "portable_receipt_set_sha256": sha256_json([f06_portable["portable_receipt_sha256"]]),
        "receipt_redaction_count": 0,
        "evaluator_manifest_sha256": sha256_bytes(f06_manifest_raw),
    }
    f06_projection = {
        "fixture_snapshot_sha256": f06_fixture_hash,
        "checklist": f06_checklist,
        "checklist_sha256": f06_checklist_hash,
        "evaluator_manifest": f06_manifest,
        "evaluator_manifest_projection_sha256": sha256_json(f06_manifest),
        "evaluator_manifest_file_sha256": sha256_bytes(f06_manifest_raw),
        "request_projection": request,
        "request_projection_sha256": sha256_json(request),
        "provider_request_sha256": sha256_json({"args": [], "kwargs": request}),
        "request_hash_scope": "GOOGLE_GENAI_GENERATE_CONTENT_ARGS_KWARGS_CANONICAL_JSON",
        "response_projection": response,
        "response_projection_sha256": sha256_json(response),
        "provider_response_sha256": f06_response_hash,
        "response_hash_scope": "UTF8_PROVIDER_RESPONSE_TEXT_WITH_PARSED_JSON_BINDING",
        "plan": f06_plan,
        "plan_sha256": f06_plan_hash,
        "result": f06_result,
        "result_file_sha256": f06_result_file_hash,
        "events": f06_events,
        "event_set_sha256": sha256_json([event["event_sha256"] for event in f06_events]),
        "final_ledger_head_sha256": f06_events[-1]["event_sha256"],
        "execution": f06_execution,
        "execution_sha256": sha256_json(f06_execution),
    }
    f06_times = {
        "workflow_started_at_utc": "2026-08-27T10:00:01+00:00",
        "call_started_at_utc": "2026-08-27T10:00:02+00:00",
        "call_completed_at_utc": "2026-08-27T10:00:03+00:00",
        "execution_completed_at_utc": "2026-08-27T10:00:04+00:00",
    }
    f06 = {
        "fixture_id": "F06_held_out_planner_ablation",
        "backend": "gemini_api",
        "model": model,
        "provider_model_version": model,
        "framework": framework,
        "sdk": sdk,
        "sdk_version": sdk_version,
        "sdk_lock_entry_sha256": sdk_lock_entry_sha256,
        "test_double_used": test_double_mode,
        "injected_components_used": test_double_mode,
        "real_gemini_call_count": 0 if test_double_mode else 1,
        "simulated_gemini_call_count": 1 if test_double_mode else 0,
        "planner_reinvocation_count": 0,
        "process_instance_sha256": "4" * 64,
        "timestamps": f06_times,
        "canonical_projection": f06_projection,
        "canonical_projection_sha256": sha256_json(f06_projection),
    }

    f04_checklist = json.loads(
        (root / "fixtures" / "F04_stale_readme_command" / "checklist.json").read_text(encoding="utf-8")
    )
    f04_manifest_path = root / "fixtures" / "F04_stale_readme_command" / "manifest.json"
    f04_manifest_raw = f04_manifest_path.read_bytes()
    f04_manifest = json.loads(f04_manifest_raw)
    f04_inventory = _fixture_manifest(root, "F04_stale_readme_command")
    f04_fixture_hash = sha256_json(f04_inventory)
    f04_checklist_hash = sha256_json(f04_checklist)
    f04_tasks = [
        {
            "task_id": "task_f04_inventory",
            "requirement_ids": ["REQ_INVENTORY"],
            "dependency_ids": [],
            "command": ["{python}", "inspect_repo.py", "--output", "artifacts/inventory.json"],
            "cwd": ".",
            "timeout_seconds": 10,
            "rationale": "Inventory the owned fixture before the documentation check.",
        },
        {
            "task_id": "task_f04_direct_readme",
            "requirement_ids": ["REQ_DOCUMENTED_COMMAND"],
            "dependency_ids": ["task_f04_inventory"],
            "command": ["{python}", "verify_readme.py"],
            "cwd": ".",
            "timeout_seconds": 10,
            "rationale": "Use the adaptive direct README verifier rather than the shallow handoff check.",
        },
        {
            "task_id": "task_f04_summary",
            "requirement_ids": ["REQ_RELEASE_SUMMARY"],
            "dependency_ids": ["task_f04_direct_readme"],
            "command": ["{python}", "summarize.py", "--output", "artifacts/summary.json"],
            "cwd": ".",
            "timeout_seconds": 10,
            "rationale": "Produce the release summary after collecting exact documentation evidence.",
        },
    ]
    f04_prompt_payload = {
        "objective": (
            "Propose the smallest safe dependency DAG that covers every mandatory requirement. "
            "Use only exact declared command arrays and never invent evidence or effects."
        ),
        "checklist": {**f04_checklist, "fixture_id": "OWNED_FIXTURE"},
        "repository_inventory": f04_inventory,
        "bounded_repository_observations": {
            "README.md": "Owned fixture documentation must be checked with direct bounded commands."
        },
        "constraints": {
            "task_id": "must be a bounded portable identifier",
            "cwd": "exactly '.'; subdirectories are not allowlisted",
            "cardinality": "map each covered requirement to exactly one task",
            "aggregate_timeout_seconds": "at most 120",
            "execution_authority": "deterministic validator, not the model",
            "network": "not requested by the planner",
            "external_writes": 0,
        },
    }
    f04_request = {
        "model": model,
        "contents": (
            "You are the planning component of BuildProof Taskmaster. Return JSON only.\n"
            + json.dumps(f04_prompt_payload, ensure_ascii=False, sort_keys=True)
        ),
        "config": {
            "temperature": 0,
            "response_mime_type": "application/json",
            "response_json_schema": copy.deepcopy(INTEGRATED_PLAN_RESPONSE_SCHEMA),
        },
    }
    f04_response_json = {"tasks": f04_tasks}
    f04_response_text = json.dumps(
        f04_response_json,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    )
    f04_response_hash = sha256_bytes(f04_response_text.encode("utf-8"))
    f04_response_id = "5" * 64
    f04_response = {
        "response_text": f04_response_text,
        "response_json": f04_response_json,
        "response_id_sha256": f04_response_id,
        "usage_metadata": {"prompt_token_count": 200, "total_token_count": 250},
    }
    f04_plan = {
        "schema_version": 1,
        "planner_mode": "LIVE_GEMINI",
        "model": model,
        "framework": framework,
        "tasks": f04_tasks,
        "response_sha256": f04_response_hash,
        "metadata": {
            "backend": "gemini_api",
            "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
            "configured_project_id_sha256": project_hash,
            "eligible_stack_evidence": not test_double_mode,
            "inventory_sha256": sha256_json(f04_inventory),
            "response_id_sha256": f04_response_id,
            "sdk": sdk,
            "test_double": test_double_mode,
        },
    }
    f04_plan_hash = sha256_json(f04_plan)
    f04_run = "a" * 32
    f04_events: list[dict] = []
    _append_event(
        f04_events,
        f04_run,
        "PLAN_ACCEPTED",
        {
            "schema_version": 1,
            "fixture_id": "F04_stale_readme_command",
            "fixture_sha256": f04_fixture_hash,
            "checklist_sha256": f04_checklist_hash,
            "plan_sha256": f04_plan_hash,
            "planner_mode": "LIVE_GEMINI",
            "model": model,
            "framework": framework,
            "plan": f04_plan,
        },
    )
    source_hashes = ["6" * 64, "7" * 64, "8" * 64]
    portable_f04: list[dict] = []
    for ordinal, (task, source_hash, exit_code) in enumerate(
        zip(f04_tasks, source_hashes, (0, 1, 0), strict=True), start=1
    ):
        key = sha256_json(
            {
                "run_id": f04_run,
                "task": task,
                "fixture_sha256": f04_fixture_hash,
                "checklist_sha256": f04_checklist_hash,
                "plan_sha256": f04_plan_hash,
            }
        )
        started = _append_event(
            f04_events,
            f04_run,
            "TASK_STARTED",
            {"task_id": task["task_id"], "idempotency_key": key},
        )
        receipt = _portable_receipt(
            task=task,
            run_id=f04_run,
            fixture_id="F04_stale_readme_command",
            fixture_sha256=f04_fixture_hash,
            checklist_sha256=f04_checklist_hash,
            plan_sha256=f04_plan_hash,
            previous_event_sha256=started["event_sha256"],
            source_receipt_sha256=source_hash,
            exit_code=exit_code,
            ordinal=ordinal,
        )
        portable_f04.append(receipt)
        _append_event(
            f04_events,
            f04_run,
            "TASK_RECEIPT_COMMITTED",
            {
                "task_id": task["task_id"],
                "idempotency_key": key,
                "receipt_sha256": source_hash,
                "exit_code": exit_code,
            },
        )
        if ordinal == 1:
            _append_event(
                f04_events,
                f04_run,
                "INTERRUPTION_FORCED_AFTER_CHECKPOINT",
                {"task_id": task["task_id"], "receipt_sha256": source_hash},
            )
            _append_event(
                f04_events,
                f04_run,
                "RESUME_SKIPPED_COMPLETED_TASK",
                {"task_id": task["task_id"], "idempotency_key": key, "receipt_sha256": source_hash},
            )
    f04_decisions = []
    for task, receipt, decision, reason, exit_code in zip(
        f04_tasks,
        portable_f04,
        ("PASS", "HOLD", "PASS"),
        ("ALL_REQUIRED_EVIDENCE_BOUND", "UNEXPECTED_EXIT_CODE", "ALL_REQUIRED_EVIDENCE_BOUND"),
        (0, 1, 0),
        strict=True,
    ):
        f04_decisions.append(
            {
                "requirement_id": task["requirement_ids"][0],
                "decision": decision,
                "reason_code": reason,
                "task_ids": [task["task_id"]],
                "receipt_sha256": [receipt["source_receipt_sha256"]],
                "exit_codes": [exit_code],
                "log_sha256": [
                    {"stdout": receipt["stdout_sha256"], "stderr": receipt["stderr_sha256"]}
                ],
            }
        )
    f04_result = {
        "run_id": f04_run,
        "fixture_id": "F04_stale_readme_command",
        "verdict": "HOLD",
        "requirement_verdicts": f04_decisions,
        "plan_sha256": f04_plan_hash,
        "ledger_head_before_verdict_sha256": f04_events[-1]["event_sha256"],
        "receipt_count": 3,
        "planner_mode": "LIVE_GEMINI",
        "evidence_scope": "LIVE_GEMINI_LOCAL_EXECUTION",
    }
    f04_result_hash = sha256_bytes(canonical_bytes(f04_result) + b"\n")
    _append_event(
        f04_events,
        f04_run,
        "RUN_VERDICT_EMITTED",
        {"verdict": "HOLD", "result_sha256": f04_result_hash, "receipt_count": 3},
    )
    portable_set_hash = sha256_json(sorted(item["portable_receipt_sha256"] for item in portable_f04))
    event_set_hash = sha256_json([event["event_sha256"] for event in f04_events])
    snapshot = {
        "run_id": f04_run,
        "fixture_id": "F04_stale_readme_command",
        "status": "COMPLETE",
        "verdict": "HOLD",
        "plan_sha256": f04_plan_hash,
        "result_file_sha256": f04_result_hash,
        "head_sequence": 10,
        "head_sha256": f04_events[-1]["event_sha256"],
        "event_count": 10,
        "event_set_sha256": event_set_hash,
        "receipt_count": 3,
        "portable_receipt_set_sha256": portable_set_hash,
        "run_update_time_utc": "2026-08-27T10:00:14+00:00",
    }
    snapshot_hash = sha256_json(snapshot)
    f04_times = {
        "workflow_started_at_utc": "2026-08-27T10:00:09+00:00",
        "call_started_at_utc": "2026-08-27T10:00:10+00:00",
        "call_completed_at_utc": "2026-08-27T10:00:11+00:00",
        "interrupted_at_utc": "2026-08-27T10:00:12+00:00",
        "resume_started_at_utc": "2026-08-27T10:00:13+00:00",
        "resume_completed_at_utc": "2026-08-27T10:00:14+00:00",
        "provider_read_1_started_at_utc": "2026-08-27T10:00:15+00:00",
        "provider_read_1_completed_at_utc": "2026-08-27T10:00:16+00:00",
        "inspect_started_at_utc": "2026-08-27T10:00:17+00:00",
        "inspect_completed_at_utc": "2026-08-27T10:00:18+00:00",
        "provider_read_2_started_at_utc": "2026-08-27T10:00:19+00:00",
        "provider_read_2_completed_at_utc": "2026-08-27T10:00:20+00:00",
        "workflow_completed_at_utc": "2026-08-27T10:00:21+00:00",
    }
    firestore_projection = {
        "snapshot": snapshot,
        "snapshot_sha256": snapshot_hash,
        "provider_read_before": {
            "source": "FIRESTORE_REST",
            "request_started_at_utc": f04_times["provider_read_1_started_at_utc"],
            "response_completed_at_utc": f04_times["provider_read_1_completed_at_utc"],
            "observed_snapshot_sha256": snapshot_hash,
        },
        "loopback_inspect": {
            "source": "LOOPBACK_INSPECT",
            "request_started_at_utc": f04_times["inspect_started_at_utc"],
            "response_completed_at_utc": f04_times["inspect_completed_at_utc"],
            "observed_snapshot_sha256": snapshot_hash,
        },
        "provider_read_after": {
            "source": "FIRESTORE_REST",
            "request_started_at_utc": f04_times["provider_read_2_started_at_utc"],
            "response_completed_at_utc": f04_times["provider_read_2_completed_at_utc"],
            "observed_snapshot_sha256": snapshot_hash,
        },
    }
    f04_projection = {
        "run_id": f04_run,
        "fixture_snapshot_sha256": f04_fixture_hash,
        "checklist": f04_checklist,
        "checklist_sha256": f04_checklist_hash,
        "evaluator_manifest": f04_manifest,
        "evaluator_manifest_projection_sha256": sha256_json(f04_manifest),
        "evaluator_manifest_file_sha256": sha256_bytes(f04_manifest_raw),
        "request_projection": f04_request,
        "request_projection_sha256": sha256_json(f04_request),
        "provider_request_sha256": sha256_json({"args": [], "kwargs": f04_request}),
        "request_hash_scope": "GOOGLE_GENAI_GENERATE_CONTENT_ARGS_KWARGS_CANONICAL_JSON",
        "response_projection": f04_response,
        "response_projection_sha256": sha256_json(f04_response),
        "provider_response_sha256": f04_response_hash,
        "response_hash_scope": "UTF8_PROVIDER_RESPONSE_TEXT_WITH_PARSED_JSON_BINDING",
        "response_id_sha256": f04_response_id,
        "plan": f04_plan,
        "plan_sha256": f04_plan_hash,
        "result": f04_result,
        "result_file_sha256": f04_result_hash,
        "events": f04_events,
        "event_set_sha256": event_set_hash,
        "final_ledger_head_sha256": f04_events[-1]["event_sha256"],
        "portable_receipts": portable_f04,
        "portable_receipt_set_sha256": portable_set_hash,
        "firestore_projection": firestore_projection,
        "firestore_projection_sha256": sha256_json(firestore_projection),
    }
    start_process = "9" * 64
    resume_process = "a" * 64
    persisted_checkpoint_sha256 = sha256_json(
        {
            "receipt_sha256": portable_f04[0]["source_receipt_sha256"],
            "interruption_event_sha256": f04_events[3]["event_sha256"],
        }
    )
    f04 = {
        "fixture_id": "F04_stale_readme_command",
        "backend": "gemini_api",
        "model": model,
        "provider_model_version": model,
        "framework": framework,
        "sdk": sdk,
        "sdk_version": sdk_version,
        "sdk_lock_entry_sha256": sdk_lock_entry_sha256,
        "test_double_used": test_double_mode,
        "injected_components_used": test_double_mode,
        "real_gemini_call_count": 0 if test_double_mode else 1,
        "simulated_gemini_call_count": 1 if test_double_mode else 0,
        "resume_additional_gemini_call_count": 0,
        "start_process_instance_sha256": start_process,
        "resume_process_instance_sha256": resume_process,
        "process_instance_binding": "OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE",
        "process_observations": [
            {
                "action": "START_RUN_RETURNED",
                "process_instance_sha256": start_process,
                "observed_at_utc": f04_times["interrupted_at_utc"],
                "process_exit_observed": True,
                "process_exit_observed_at_utc": "2026-08-27T10:00:12.500000+00:00",
                "persisted_checkpoint_sha256": persisted_checkpoint_sha256,
            },
            {
                "action": "RESUME_RUN_RETURNED",
                "process_instance_sha256": resume_process,
                "observed_at_utc": f04_times["resume_completed_at_utc"],
                "persisted_checkpoint_sha256": persisted_checkpoint_sha256,
            },
        ],
        "timestamps": f04_times,
        "canonical_projection": f04_projection,
        "canonical_projection_sha256": sha256_json(f04_projection),
    }

    billing_times = (
        ("B01_BEFORE_F06", 1, "F06_held_out_planner_ablation", "BEFORE", "2026-08-27T09:59:59+00:00", "2026-08-27T10:00:00+00:00"),
        ("B02_AFTER_F06", 2, "F06_held_out_planner_ablation", "AFTER", "2026-08-27T10:00:05+00:00", "2026-08-27T10:00:06+00:00"),
        ("B03_BEFORE_F04", 3, "F04_stale_readme_command", "BEFORE", "2026-08-27T10:00:07+00:00", "2026-08-27T10:00:08+00:00"),
        ("B04_AFTER_F04", 4, "F04_stale_readme_command", "AFTER", "2026-08-27T10:00:22+00:00", "2026-08-27T10:00:23+00:00"),
    )
    billing = [
        {
            "observation_id": observation_id,
            "sequence": sequence,
            "workflow_id": workflow_id,
            "boundary": boundary,
            "http_status": 200,
            "billing_enabled": False,
            "project_id_sha256": project_hash,
            "request_started_at_utc": started,
            "response_completed_at_utc": completed,
            "provider_response": {"billingEnabled": False},
            "provider_response_sha256": sha256_json({"billingEnabled": False}),
            "application_request_count": 1,
        }
        for observation_id, sequence, workflow_id, boundary, started, completed in billing_times
    ]
    observed = {
        "B01_BEFORE_F06": billing[0]["response_completed_at_utc"],
        "F06_CALL": f06_times["call_completed_at_utc"],
        "F06_EXECUTION": f06_times["execution_completed_at_utc"],
        "B02_AFTER_F06": billing[1]["response_completed_at_utc"],
        "B03_BEFORE_F04": billing[2]["response_completed_at_utc"],
        "F04_CALL": f04_times["call_completed_at_utc"],
        "F04_INTERRUPT": f04_times["interrupted_at_utc"],
        "F04_RESUME": f04_times["resume_completed_at_utc"],
        "F04_FIRESTORE_READ_1": f04_times["provider_read_1_completed_at_utc"],
        "F04_INSPECT": f04_times["inspect_completed_at_utc"],
        "F04_FIRESTORE_READ_2": f04_times["provider_read_2_completed_at_utc"],
        "B04_AFTER_F04": billing[3]["response_completed_at_utc"],
    }
    execution_order = [
        {"sequence": sequence, "step_id": step, "observed_at_utc": observed[step]}
        for sequence, step in enumerate(INTEGRATED_EXECUTION_STEPS, start=1)
    ]
    snapshot_provenance = {
        "repository_detected": True,
        "repository_root_matches": True,
        "head_commit": head,
        "expected_commit": head,
        "tree_sha256": tree,
        "clean": True,
        "dirty_entry_count": 0,
        "eligible": True,
    }
    attempt_id = "b" * 32
    output_relative = f"evidence/live/integrated_zero_cost-{attempt_id}.json"
    human_gate_record = {
        "schema_version": 1,
        "decision": "APPROVED_ZERO_SPEND_ONLY",
        "zero_spend_only": True,
        "live_attempt_authorized": True,
        "billing_activation_authorized": False,
        "approved_at_utc": "2026-08-27T09:59:57+00:00",
        "source_commit": head,
    }
    attempt_binding = {
        "attempt_id": attempt_id,
        "output_relative_path": output_relative,
        "output_lock_sha256": "c" * 64,
        "journal_state": "CAPTURE_COMPLETED",
        "automatic_retry_count": 0,
        "reservation_created_at_utc": "2026-08-27T09:59:58+00:00",
        "first_external_action_started_at_utc": billing[0]["request_started_at_utc"],
        "output_reserved_exclusive": True,
        "network_started_after_reservation": True,
        "producer_process_instance_sha256": "d" * 64,
    }
    attempt_binding["persistent_attempt_journal_sha256"] = sha256_json(
        attempt_binding
    )
    record = {
        "source_provenance": {
            "source_commit": head,
            "source_tree": tree,
            "capture_started": dict(snapshot_provenance),
            "capture_completed": dict(snapshot_provenance),
            "endpoint_observations_match": True,
        },
        "pre_network_human_gate": {
            "gate_record": human_gate_record,
            "gate_record_sha256": sha256_json(human_gate_record),
            "observed_at_utc": "2026-08-27T09:59:57+00:00",
        },
        "attempt_binding": attempt_binding,
        "project_binding": {
            "project_id_sha256": project_hash,
            "project_alias": f"project-sha256-{project_hash[:16]}",
            "database": "(default)",
            "namespace": "buildproof_demo_v2",
            "backend": "gemini_api",
            "model": model,
            "framework": framework,
            "sdk": sdk,
            "google_cloud_service": "Cloud Firestore",
            "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
            "operator_configured_same_project": True,
            "provider_key_project_binding_verified": False,
        },
        "billing_observations": billing,
        "workflows": {"f06": f06, "f04": f04},
        "execution_order": execution_order,
        "captured_at_utc": "2026-08-27T10:00:24+00:00",
        "claim_boundary": (
            "TEST_DOUBLE_ONLY_NOT_GEMINI_GCP_FIRESTORE_ZERO_COST_OR_SUBMISSION_EVIDENCE"
            if test_double_mode
            else (
                "TECHNICAL_GEMINI_GENAI_SDK_FIRESTORE_CAPTURE_WITH_BILLING_DISABLED_BOUNDARIES;"
                "API_KEY_PROJECT_OWNERSHIP_REMAINS_OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
            )
        ),
    }
    external_actions = {
        "billing_api_read_invocation_count": None,
        "gemini_sdk_generate_content_invocation_count": None,
        "f06_gemini_sdk_invocation_count": None,
        "f04_gemini_sdk_invocation_count": None,
        "f04_resume_gemini_sdk_invocation_count": None,
        "firestore_provider_read_invocation_count": None,
        "loopback_inspect_request_count": None,
        "network_request_count": None,
        "network_request_count_instrumented": False,
        "billing_mutation_count": None,
        "deployment_count": None,
        "injected_probe_invocation_count": None,
        "external_action_counts_instrumented": False,
    }
    value = {
        "schema_version": 2,
        "evidence_type": "BUILDPROOF_INTEGRATED_ZERO_COST_CAPTURE",
        "capture_kind": (
            "TEST_DOUBLE_INTEGRATED_CAPTURE"
            if test_double_mode
            else "LIVE_INTEGRATED_CAPTURE"
        ),
        "status": (
            "TEST_DOUBLE_NOT_EVIDENCE"
            if test_double_mode
            else "INTEGRATED_TECHNICAL_CAPTURE_COMPLETE_PROVIDER_GATE_OPEN"
        ),
        "submission_qualification_status": HOLD,
        "submission_qualification_reason": (
            "INJECTED_COMPONENTS_NOT_EVIDENCE"
            if test_double_mode
            else "PROVIDER_KEY_PROJECT_BINDING_NOT_VERIFIED"
        ),
        "technical_capture_complete": not test_double_mode,
        "technical_projection_schema_version": 2,
        "qualifying_projection_schema_version": None if test_double_mode else 2,
        "eligible_competition_stack_evidence": not test_double_mode,
        "eligible_gemini_evidence": not test_double_mode,
        "eligible_firestore_evidence": not test_double_mode,
        "recomputable_workflow_projections_present": True,
        "four_billing_boundaries_verified": not test_double_mode,
        "eligible_integrated_zero_cost_evidence": False,
        "zero_cost_stack_verified": False,
        "provider_key_project_binding_verified": False,
        "live_execution_supported": not test_double_mode,
        "live_execution_attempted": not test_double_mode,
        "test_double_execution_attempted": test_double_mode,
        "test_double_used": test_double_mode,
        "injected_components_used": test_double_mode,
        "external_actions": external_actions,
        "simulated_actions": (
            {
                "billing_read_observations": 4,
                "gemini_sdk_generate_content_invocations": 2,
                "resume_gemini_sdk_generate_content_invocations": 0,
                "firestore_snapshot_observations": 2,
                "loopback_inspect_observations": 1,
            }
            if test_double_mode
            else None
        ),
        "record": record,
        "record_sha256": sha256_json(record),
    }
    _bind_integrated_sidecar(root, value, write_sidecar=write_sidecar)
    return value, record


class SubmissionReadinessTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "repo"
        self.root.mkdir()
        for relative in (
            "README.md",
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "requirements.lock",
            "docs/ARCHITECTURE.md",
            "docs/THREAT_MODEL.md",
            "docs/PRIOR_WORK_AND_AI_DISCLOSURE.md",
            "docs/AUTHORSHIP_AND_DECISIONS.md",
            "docs/architecture.svg",
            "docs/ui_interrupted_v15.png",
            "docs/ui_resumed_hold_v15.png",
            "submission/DEVPOST_SUBMISSION_DRAFT.md",
            "submission/VIDEO_SCRIPT.md",
            "submission/DEMO_RUNBOOK.md",
            "submission/HUMAN_GATE_CHECKLIST.md",
            "submission/COMPLETION_MATRIX.md",
            "fixtures/F06_held_out_planner_ablation/manifest.json",
        ):
            destination = self.root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(SOURCE_ROOT / relative, destination)
        self._git("init", "-q")
        self._git("config", "user.name", "BuildProof contract test")
        self._git("config", "user.email", "contract-test@example.invalid")
        self._git("add", ".")
        self._git("commit", "-q", "-m", "local readiness fixture")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _git(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=self.root,
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return completed

    @staticmethod
    def _by_id(report: dict, check_id: str) -> dict:
        return next(item for item in report["checks"] if item["id"] == check_id)

    def _write_json(self, relative: str, value: dict, *, canonical: bool = False) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if canonical:
            path.write_bytes(canonical_bytes(value) + b"\n")
        else:
            path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def test_all_local_deliverables_and_clean_commit_pass_while_external_gates_hold(self) -> None:
        report = audit_repository(self.root)
        local = [item for item in report["checks"] if item["group"] in {"local_deliverables", "local_provenance"}]
        self.assertTrue(local)
        self.assertTrue(all(item["status"] == PASS for item in local), local)
        self.assertEqual(report["overall_status"], HOLD)
        for check_id in (
            "live_gemini_f06",
            "zero_cost_firestore_f04",
            "integrated_zero_cost_stack",
            "jan_decisions_authorizations",
            "repository_url_access",
            "public_video_under_four_minutes",
            "devpost_submission",
        ):
            self.assertEqual(self._by_id(report, check_id)["status"], HOLD)
        self.assertEqual(
            report["non_primary_legacy_gates"],
            {
                "cloud_run_revision_logs": "FORBIDDEN_NOT_USED",
                "container_build_smoke": "FORBIDDEN_NOT_USED",
            },
        )
        self.assertFalse(
            any(
                item["id"] in {"container_build_smoke", "cloud_run_revision_logs"}
                for item in report["checks"]
            )
        )
        self.assertEqual(report["network_requests_performed"], 0)
        self.assertEqual(report["external_actions_performed"], 0)
        self.assertEqual(
            report["scope"],
            "ZERO_COST_LOCAL_OFFLINE_CAPABILITY_AUDIT_NO_QUALIFYING_STACK_OBSERVATION",
        )

    def test_missing_local_artifact_is_unknown_and_truncated_asset_is_hold(self) -> None:
        (self.root / "README.md").unlink()
        (self.root / "docs" / "ui_interrupted_v15.png").write_bytes(b"not-a-png")
        report = audit_repository(self.root)
        self.assertEqual(self._by_id(report, "readme")["status"], UNKNOWN)
        self.assertEqual(self._by_id(report, "ui_demo_assets")["status"], HOLD)

    def test_dirty_git_is_hold_without_leaking_dirty_paths(self) -> None:
        (self.root / "uncommitted-secret-name.txt").write_text("dirty", encoding="utf-8")
        report = audit_repository(self.root)
        check = self._by_id(report, "git_frozen_clean")
        self.assertEqual(check["status"], HOLD)
        self.assertGreater(check["evidence"]["dirty_entry_count"], 0)
        self.assertNotIn("uncommitted-secret-name", json.dumps(report))

    def test_third_party_notice_version_tamper_is_hold(self) -> None:
        path = self.root / "THIRD_PARTY_NOTICES.md"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace("| google-genai | 2.20.0 |", "| google-genai | 0.0.0 |"), encoding="utf-8")
        report = audit_repository(self.root)
        check = self._by_id(report, "third_party_lock_alignment")
        self.assertEqual(check["status"], HOLD)
        self.assertEqual(check["reason_code"], "NOTICE_ROWS_DO_NOT_EXACTLY_MATCH_LOCK")

    def test_preflight_and_self_asserted_live_config_cannot_pass_f06(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()
        forged = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_GEMINI_PLANNER_CAPTURE",
            "fixture_id": "F06_held_out_planner_ablation",
            "mode": "LIVE_GEMINI",
            "status": "LIVE_PLAN_EXECUTED",
            "backend": "vertex",
            "model": "gemini-3.5-flash",
            "framework": "Google GenAI SDK",
            "sdk": "google-genai",
            "explicit_live_flag": True,
            "sdk_call_attempted": False,
            "sdk_call_count": 0,
            "real_call_made": False,
            "eligible_stack_evidence": True,
            "eligible_f06_materiality": True,
            "git_provenance": {
                "head_commit": head,
                "expected_commit": head,
                "clean": True,
                "eligible_live_provenance": True,
            },
            "validated_plan": {"metadata": {"backend": "vertex"}},
            "execution": {"observed_verdict": "HOLD"},
        }
        self._write_json(
            "evidence/live/F06_held_out_planner_ablation-live-forged.json",
            forged,
            canonical=True,
        )
        report = audit_repository(self.root)
        check = self._by_id(report, "live_gemini_f06")
        self.assertEqual(check["status"], HOLD)
        self.assertEqual(check["evidence"]["eligible_record_count"], 0)

    def test_f06_readiness_rejects_vertex_before_artifact_readback(self) -> None:
        value = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_GEMINI_PLANNER_CAPTURE",
            "fixture_id": "F06_held_out_planner_ablation",
            "mode": "LIVE_GEMINI",
            "status": "LIVE_PLAN_EXECUTED",
            "explicit_live_flag": True,
            "sdk_call_attempted": True,
            "sdk_call_count": 1,
            "real_call_made": True,
            "test_double_used": False,
            "eligible_stack_evidence": True,
            "eligible_f06_materiality": True,
            "framework": "Google GenAI SDK",
            "sdk": "google-genai",
            "backend": "vertex",
            "model": "gemini-3.5-flash",
            "backend_binding": {
                "location": "global",
                "project_alias": "project-sha256-0123456789abcdef",
                "project_id_sha256": "a" * 64,
            },
            "execution": {},
            "git_provenance": {},
            "validated_plan": {},
        }
        nonexistent = self.root / "must-not-be-read.json"
        self.assertFalse(_validate_f06(value, nonexistent, "b" * 40, self.root))
        self.assertFalse(nonexistent.exists())

    def test_f06_rejects_cherry_picking_after_any_extra_live_attempt(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()
        base = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_GEMINI_PLANNER_CAPTURE",
            "fixture_id": "F06_held_out_planner_ablation",
            "mode": "LIVE_GEMINI",
            "explicit_live_flag": True,
            "sdk_call_attempted": True,
        }
        first = {**base, "status": "LIVE_CALL_FAILED"}
        second = {**base, "status": "LIVE_PLAN_EXECUTED"}
        self._write_json("evidence/live/f06-first.json", first, canonical=True)
        self._write_json("evidence/live/f06-second.json", second, canonical=True)

        with patch(
            "scripts.audit_submission_readiness._validate_f06",
            side_effect=lambda value, *_: value.get("status") == "LIVE_PLAN_EXECUTED",
        ):
            check, selected = _audit_f06(self.root, head)
        self.assertEqual(check["status"], HOLD)
        self.assertEqual(check["evidence"]["eligible_record_count"], 1)
        self.assertEqual(check["evidence"]["live_attempt_record_count"], 2)
        self.assertIsNone(selected)

    def test_completion_matrix_header_cannot_hide_open_rows(self) -> None:
        matrix = self.root / "submission" / "COMPLETION_MATRIX.md"
        text = matrix.read_text(encoding="utf-8")
        text = text.replace(
            "`GO_NARROW_LOCAL / HOLD_LIVE_GEMINI_GCP / PENDING_JAN_PUBLICATION_SUBMISSION`",
            "`READY_FOR_SUBMISSION`",
        )
        matrix.write_text(text, encoding="utf-8")
        report = audit_repository(self.root)
        check = self._by_id(report, "completion_matrix_final_state")
        self.assertEqual(check["status"], HOLD)
        self.assertGreater(check["evidence"]["unresolved_state_cell_count"], 0)

    def test_placeholder_and_hash_mismatch_records_are_rejected(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()
        records = (
            (
                "evidence/live/zero_cost_cloud-forged.json",
                "BUILDPROOF_ZERO_COST_FIRESTORE_CAPTURE",
                "FIRESTORE_READ_VERIFIED_BILLING_DISABLED_AT_CAPTURE",
                "gcp_evidence_verified",
                {
                    "source_commit": head,
                    "observed_at_utc": "2026-08-26T20:00:00+00:00",
                    "project_alias": "<PROJECT_ID>",
                    "region": "<REGION>",
                    "service_name": "buildproof-taskmaster",
                    "revision": "buildproof-00001",
                    "service_url": "https://example.com",
                },
            ),
            (
                "evidence/submission/video_publication-forged.json",
                "BUILDPROOF_VIDEO_PUBLICATION_CAPTURE",
                "PUBLIC_VIDEO_VERIFIED",
                "public_video_verified",
                {
                    "source_commit": head,
                    "observed_at_utc": "2026-08-26T20:00:00+00:00",
                    "video_url": "https://youtube.com/watch?v=placeholder",
                    "duration_seconds": 231,
                    "visibility": "public",
                    "language_or_subtitles": "ENGLISH",
                    "remote_observation": {},
                    "remote_observation_sha256": "0" * 64,
                },
            ),
        )
        for path, evidence_type, status, flag, record in records:
            self._write_json(
                path,
                {
                    "schema_version": 1,
                    "evidence_type": evidence_type,
                    "status": status,
                    flag: True,
                    "record": record,
                    "record_sha256": sha256_json(record),
                },
            )
        report = audit_repository(self.root)
        self.assertEqual(self._by_id(report, "zero_cost_firestore_f04")["status"], HOLD)
        self.assertEqual(self._by_id(report, "public_video_under_four_minutes")["status"], HOLD)
        self.assertEqual(self._by_id(report, "unresolved_final_placeholders")["status"], HOLD)

    def test_malformed_typed_record_fails_closed_instead_of_crashing(self) -> None:
        record = {
            "source_commit": self._git("rev-parse", "HEAD").stdout.strip(),
            "observed_at_utc": "2026-08-26T20:00:00+00:00",
            "f04_run_id": 42,
            "service_url": ["not", "a", "url"],
        }
        self._write_json(
            "evidence/live/zero_cost_cloud-malformed.json",
            {
                "schema_version": 1,
                "evidence_type": "BUILDPROOF_ZERO_COST_FIRESTORE_CAPTURE",
                "status": "FIRESTORE_READ_VERIFIED_BILLING_DISABLED_AT_CAPTURE",
                "gcp_evidence_verified": True,
                "record": record,
                "record_sha256": sha256_json(record),
            },
        )
        report = audit_repository(self.root)
        self.assertEqual(self._by_id(report, "zero_cost_firestore_f04")["status"], HOLD)

    def test_human_and_video_narrow_bounds_are_exact(self) -> None:
        head = "a" * 40
        common = {
            "source_commit": head,
            "observed_at_utc": "2026-08-26T20:00:00+00:00",
        }
        human_value = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_HUMAN_GATE_APPROVAL",
            "status": "HUMAN_GATE_APPROVED",
            "human_gate_verified": True,
            "explicit_manual_flag": True,
            "test_double_used": False,
            "network_requests_performed": 0,
            "external_actions_performed": 0,
        }
        pair_snapshot = {
            "repository_detected": True,
            "repository_root_matches": True,
            "eligible": True,
            "clean": True,
            "dirty_entry_count": 0,
            "head_commit": head,
            "expected_commit": head,
            "head_matches_expected_commit": True,
        }
        human_record = {
            **common,
            "decision": "APPROVE",
            "human_acknowledged": True,
            "approved_actions": {name: True for name in HUMAN_ACTIONS},
            "creative_decisions": {
                "release_friction_story": "A truthful release handoff failed because the documented command had drifted. The resulting uncertainty made evidence-bound checks operationally important.",
                "final_name_and_tagline": "BuildProof — prove the release",
                "gemini_decision_boundary": "Gemini selects a bounded verifier; deterministic policy alone assigns the final verdict.",
                "verdict_semantics": "PASS is exact evidence, HOLD is known failure, and UNKNOWN is missing evidence.",
                "post_receipt_interruption_rationale": "The failpoint follows a durable receipt so resume can prove a skip.",
                "fixture_scope_limitation": "The current claim covers only owned synthetic fixtures, never arbitrary repositories.",
                "prior_work_ai_license_confirmation": "Prior work and AI help are disclosed; owned assets use the approved MIT license.",
            },
            "cloud_boundary": {
                "backend": "gemini_api",
                "project_alias": "project-sha256-0123456789abcdef",
                "region": "europe-west1",
                "model_location": None,
                "eur_max": 0,
                "max_instances": 1,
                "teardown_approved": True,
            },
            "no_credentials_or_identity_numbers": True,
            "git_provenance": {
                "capture_started": pair_snapshot,
                "capture_completed": pair_snapshot,
                "stable_during_capture": True,
            },
        }
        self.assertTrue(_validate_human(human_value, human_record, head))
        human_record["cloud_boundary"]["backend"] = "vertex"
        human_record["cloud_boundary"]["model_location"] = "us-central1"
        self.assertFalse(_validate_human(human_value, human_record, head))
        human_record["cloud_boundary"]["backend"] = "gemini_api"
        human_record["cloud_boundary"]["model_location"] = None
        human_record["no_credentials_or_identity_numbers"] = False
        self.assertFalse(_validate_human(human_value, human_record, head))

        video_value = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_VIDEO_PUBLICATION_CAPTURE",
            "status": "PUBLIC_VIDEO_VERIFIED",
            "public_video_verified": True,
            "mode": "LIVE_READ_ONLY",
            "explicit_live_flag": True,
            "test_double_used": False,
            "network_commands_executed": 1,
            "network_request_count": None,
            "network_request_count_instrumented": False,
            "external_mutations_performed": 0,
        }
        local_video = {
            "bytes": 1024,
            "sha256": "b" * 64,
            "duration_seconds": 230,
            "ffprobe_observation_sha256": "c" * 64,
            "stable_during_observation": True,
        }
        remote = {
            "video_url": "https://youtu.be/real-demo-id",
            "duration_seconds": 230,
            "publicly_accessible": True,
            "local_video_binding_sha256": sha256_json(local_video),
            "remote_byte_identity_verified": False,
            "remote_local_identity_scope": "PUBLIC_METADATA_AND_DURATION_CONSISTENCY_ONLY_NOT_BYTE_FOR_BYTE_IDENTITY",
        }
        video_record = {
            **common,
            "video_url": remote["video_url"],
            "duration_seconds": 230,
            "visibility": "public",
            "language_or_subtitles": "ENGLISH",
            "local_video": local_video,
            "local_video_binding_sha256": sha256_json(local_video),
            "remote_byte_identity_verified": False,
            "remote_local_identity_scope": "PUBLIC_METADATA_AND_DURATION_CONSISTENCY_ONLY_NOT_BYTE_FOR_BYTE_IDENTITY",
            "remote_observation": remote,
            "remote_observation_sha256": sha256_json(remote),
            "git_provenance": {
                "head_commit": head,
                "expected_commit": head,
                "clean_before": True,
                "clean_after": True,
                "stable_after_observation": True,
            },
        }
        self.assertTrue(_validate_video(video_value, video_record, head))
        missing_local = dict(video_record)
        missing_local.pop("local_video")
        self.assertFalse(_validate_video(video_value, missing_local, head))
        video_record["duration_seconds"] = 231
        self.assertFalse(_validate_video(video_value, video_record, head))

    def test_repository_release_lane_is_public_only(self) -> None:
        head = "a" * 40
        remote = {
            "repository_url": "https://github.com/example/buildproof",
            "observed_commit": head,
            "access_verified": True,
        }
        record = {
            "source_commit": head,
            "observed_at_utc": "2026-08-26T20:00:00+00:00",
            "repository_url": remote["repository_url"],
            "visibility": "public",
            "observed_commit": head,
            "remote_observation": remote,
            "remote_observation_sha256": sha256_json(remote),
            "git_provenance": {
                "head_commit": head,
                "expected_commit": head,
                "clean_before": True,
                "clean_after": True,
                "stable_after_observation": True,
            },
        }
        value = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_REPOSITORY_PUBLICATION_CAPTURE",
            "status": "REPOSITORY_ACCESS_VERIFIED",
            "repository_access_verified": True,
            "mode": "LIVE_READ_ONLY",
            "explicit_live_flag": True,
            "test_double_used": False,
            "network_commands_executed": 1,
            "network_request_count": None,
            "network_request_count_instrumented": False,
            "external_mutations_performed": 0,
        }
        self.assertTrue(_validate_repository(value, record, head))
        record["visibility"] = "private_with_judge_access"
        remote["judge_access_verified"] = True
        record["remote_observation_sha256"] = sha256_json(remote)
        self.assertFalse(_validate_repository(value, record, head))

    def test_summary_only_zero_cost_capture_is_explicit_hold_and_never_passes(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()
        value, record = _valid_zero_cost_capture(head)
        self.assertTrue(
            _validate_legacy_summary_zero_cost_firestore(value, record, head)
        )
        self.assertFalse(_validate_zero_cost_firestore(value, record, head))
        self._write_json(
            "evidence/live/zero_cost_cloud-current-partial.json",
            value,
            canonical=True,
        )
        check = self._by_id(audit_repository(self.root), "zero_cost_firestore_f04")
        self.assertEqual(check["status"], HOLD)
        self.assertEqual(check["reason_code"], ZERO_COST_SUBMISSION_HOLD_REASON)
        self.assertEqual(check["evidence"]["partial_firestore_record_count"], 1)

    def test_malformed_legacy_summaries_are_not_counted_or_attached_as_partial_evidence(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()

        def delete_run_binding(_value: dict, record: dict) -> None:
            record.pop("run_binding")

        def delete_billing_observations(_value: dict, record: dict) -> None:
            record.pop("billing_observations")

        def garbage_timestamp(_value: dict, record: dict) -> None:
            record["firestore_observed_at_utc"] = "not-a-timestamp"

        def empty_namespace(_value: dict, record: dict) -> None:
            record["namespace"] = ""

        def sqlite_database(_value: dict, record: dict) -> None:
            record["database"] = "sqlite"

        def none_backend(_value: dict, record: dict) -> None:
            record["run_binding"]["backend"] = "NONE"

        def none_model(_value: dict, record: dict) -> None:
            record["run_binding"]["model"] = "NONE"

        def none_framework(_value: dict, record: dict) -> None:
            record["run_binding"]["framework"] = "NONE"

        def nested_test_double(_value: dict, record: dict) -> None:
            record["run_binding"]["test_double"] = True

        def missing_started_repository_detected(
            _value: dict,
            record: dict,
        ) -> None:
            record["git_provenance"]["capture_started"].pop(
                "repository_detected"
            )

        def string_completed_root_match(_value: dict, record: dict) -> None:
            record["git_provenance"]["capture_completed"][
                "repository_root_matches"
            ] = "true"

        def relinked_snapshot_heads(_value: dict, record: dict) -> None:
            for phase in ("capture_started", "capture_completed"):
                snapshot = record["git_provenance"][phase]
                snapshot.update(
                    {
                        "head_commit": "b" * 40,
                        "expected_commit": "b" * 40,
                        "head_matches_expected_commit": True,
                    }
                )

        def extra_provenance_field(_value: dict, record: dict) -> None:
            record["git_provenance"]["capture_completed"][
                "self_asserted"
            ] = True

        cases = (
            ("missing_run_binding", delete_run_binding),
            ("missing_billing_observations", delete_billing_observations),
            ("garbage_timestamp", garbage_timestamp),
            ("empty_namespace", empty_namespace),
            ("sqlite_database", sqlite_database),
            ("none_backend", none_backend),
            ("none_model", none_model),
            ("none_framework", none_framework),
            ("nested_test_double", nested_test_double),
            (
                "missing_started_repository_detected",
                missing_started_repository_detected,
            ),
            ("string_completed_root_match", string_completed_root_match),
            ("relinked_snapshot_heads", relinked_snapshot_heads),
            ("extra_provenance_field", extra_provenance_field),
        )
        for name, mutate in cases:
            with self.subTest(name=name):
                value, record = _valid_zero_cost_capture(head)
                mutate(value, record)
                if isinstance(record.get("run_binding"), dict):
                    record["run_binding_sha256"] = sha256_json(
                        record["run_binding"]
                    )
                value["record_sha256"] = sha256_json(record)
                self.assertFalse(
                    _validate_legacy_summary_zero_cost_firestore(
                        value,
                        record,
                        head,
                    )
                )
                self._write_json(
                    "evidence/live/zero_cost_cloud-malformed-summary.json",
                    value,
                    canonical=True,
                )
                check, selected = _audit_zero_cost_firestore(self.root, head)
                self.assertIsNone(selected)
                self.assertEqual(check["status"], HOLD)
                self.assertEqual(
                    check["reason_code"],
                    "UNSUPPORTED_OR_MALFORMED_ZERO_COST_CAPTURE",
                )
                self.assertEqual(
                    check["evidence"]["partial_firestore_record_count"],
                    0,
                )
                self.assertNotIn("path", check["evidence"])
                self.assertNotIn("evidence_sha256", check["evidence"])

    def test_legacy_summary_requires_exact_json_integer_counter_types(self) -> None:
        head = "a" * 40
        cases = (
            (
                "schema_version_float",
                lambda value, _record: value.update({"schema_version": 1.0}),
            ),
            (
                "application_get_count_bool",
                lambda value, _record: value.update(
                    {"application_http_get_request_count": True}
                ),
            ),
            (
                "explicit_application_gets_float",
                lambda value, _record: value["external_actions"].update(
                    {"explicit_native_read_only_application_gets": 16.0}
                ),
            ),
            (
                "cloud_writes_bool",
                lambda value, _record: value["external_actions"].update(
                    {"cloud_writes": False}
                ),
            ),
            (
                "gemini_calls_bool",
                lambda value, _record: value["external_actions"].update(
                    {"gemini_calls": False}
                ),
            ),
            (
                "deployments_float",
                lambda value, _record: value["external_actions"].update(
                    {"deployments": 0.0}
                ),
            ),
            (
                "simulated_requests_bool",
                lambda value, _record: value.update(
                    {"simulated_read_only_requests": False}
                ),
            ),
            (
                "subprocess_count_float",
                lambda value, _record: value.update(
                    {"subprocess_invocation_count": 6.0}
                ),
            ),
            (
                "network_command_count_bool",
                lambda value, _record: value.update(
                    {"network_command_count": False}
                ),
            ),
            (
                "network_lower_bound_float",
                lambda value, _record: value.update(
                    {"network_request_count_lower_bound": 16.0}
                ),
            ),
            (
                "billing_application_request_count_bool",
                lambda _value, record: record["billing_observations"][0].update(
                    {"application_request_count": True}
                ),
            ),
            (
                "event_count_float",
                lambda _value, record: record["run_binding"].update(
                    {"event_count": 10.0}
                ),
            ),
            (
                "receipt_count_float",
                lambda _value, record: record["run_binding"].update(
                    {"receipt_count": 3.0}
                ),
            ),
            (
                "interruption_event_count_bool",
                lambda _value, record: record["run_binding"].update(
                    {"interruption_event_count": True}
                ),
            ),
            (
                "resume_skip_event_count_bool",
                lambda _value, record: record["run_binding"].update(
                    {"resume_skip_event_count": True}
                ),
            ),
            (
                "provenance_dirty_count_bool",
                lambda _value, record: record["git_provenance"][
                    "capture_started"
                ].update({"dirty_entry_count": False}),
            ),
            (
                "enclosure_flag_int",
                lambda _value, record: record[
                    "billing_workflow_enclosure"
                ].update({"f06_call_enclosed": 0}),
            ),
        )
        for name, mutate in cases:
            with self.subTest(name=name):
                value, record = _valid_zero_cost_capture(head)
                mutate(value, record)
                record["run_binding_sha256"] = sha256_json(
                    record["run_binding"]
                )
                value["record_sha256"] = sha256_json(record)
                self.assertFalse(
                    _validate_legacy_summary_zero_cost_firestore(
                        value,
                        record,
                        head,
                    )
                )

    def test_legacy_summary_compares_document_timestamps_in_utc(self) -> None:
        head = "a" * 40
        value, record = _valid_zero_cost_capture(head)
        record["firestore_document_timestamps"]["events"][0].update(
            {
                "create_time_utc": "2026-08-26T23:30:00-12:00",
                "update_time_utc": "2026-08-27T09:59:00+00:00",
            }
        )
        value["record_sha256"] = sha256_json(record)
        self.assertFalse(
            _validate_legacy_summary_zero_cost_firestore(value, record, head)
        )

    def test_extreme_iso_offset_is_malformed_hold_not_an_audit_exception(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()
        value, record = _valid_zero_cost_capture(head)
        record["firestore_observed_at_utc"] = "0001-01-01T00:00:00+23:59"
        value["record_sha256"] = sha256_json(record)
        self._write_json(
            "evidence/live/zero_cost_cloud-extreme-timestamp.json",
            value,
            canonical=True,
        )

        check = self._by_id(audit_repository(self.root), "zero_cost_firestore_f04")
        self.assertEqual(check["status"], HOLD)
        self.assertEqual(
            check["reason_code"],
            "UNSUPPORTED_OR_MALFORMED_ZERO_COST_CAPTURE",
        )
        self.assertEqual(check["evidence"]["partial_firestore_record_count"], 0)
        self.assertNotIn("path", check["evidence"])
        self.assertNotIn("evidence_sha256", check["evidence"])

    def test_self_asserted_or_relinked_zero_cost_summaries_never_qualify(self) -> None:
        head = "a" * 40
        cases = [
            (
                "arbitrary_hashes_relinked",
                lambda value, record: (
                    record["run_binding"].update(
                        {
                            "plan_sha256": "e" * 64,
                            "result_sha256": "f" * 64,
                            "event_set_sha256": "1" * 64,
                            "receipt_set_sha256": "2" * 64,
                        }
                    ),
                    record.update(
                        {"run_binding_sha256": sha256_json(record["run_binding"])}
                    ),
                ),
            ),
            (
                "missing_raw_projections",
                lambda value, record: record.update(
                    {"recomputable_workflow_projections": None}
                ),
            ),
            (
                "billing_outside_workflow",
                lambda value, record: record["billing_workflow_enclosure"].update(
                    {"f04_workflow_enclosed": False}
                ),
            ),
            (
                "billing_unknown",
                lambda value, record: record["billing_observations"][0].update(
                    {"billing_enabled": "UNKNOWN"}
                ),
            ),
            (
                "separate_run",
                lambda value, record: record["run_binding"].update(
                    {"run_id": "b" * 32}
                ),
            ),
            (
                "wrong_project",
                lambda value, record: record["run_binding"].update(
                    {"configured_project_id_sha256": "c" * 64}
                ),
            ),
            (
                "wrong_backend_model_framework",
                lambda value, record: record["run_binding"].update(
                    {
                        "backend": "vertex",
                        "model": "gemini-2.5-flash",
                        "framework": "NONE",
                    }
                ),
            ),
        ]
        for name, mutate in cases:
            with self.subTest(name=name):
                value, record = _valid_zero_cost_capture(head)
                mutate(value, record)
                value["record_sha256"] = sha256_json(record)
                self.assertFalse(_validate_zero_cost_firestore(value, record, head))

    def test_self_asserted_pass_attempt_gets_explicit_rejection_reason(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()
        value, record = _valid_zero_cost_capture(head)
        value["submission_qualification_status"] = PASS
        value["eligible_zero_cost_cloud_evidence"] = True
        value["zero_cost_stack_verified"] = True
        value["qualifying_projection_schema_version"] = 2
        value["recomputable_workflow_projections_present"] = True
        value["record_sha256"] = sha256_json(record)
        self._write_json(
            "evidence/live/zero_cost_cloud-self-asserted-pass.json",
            value,
            canonical=True,
        )
        check = self._by_id(audit_repository(self.root), "zero_cost_firestore_f04")
        self.assertEqual(check["status"], HOLD)
        self.assertEqual(
            check["reason_code"],
            "SELF_ASSERTED_OR_UNSUPPORTED_ZERO_COST_PASS_REJECTED",
        )

    def test_internally_consistent_fake_is_only_test_double_not_evidence(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()
        value, record = _valid_zero_cost_capture(head)
        value.update(
            {
                "status": "TEST_DOUBLE_NOT_EVIDENCE",
                "eligible_firestore_evidence": False,
                "gcp_evidence_verified": False,
                "test_double_used": True,
                "test_double_gate": "TEST_DOUBLE_NOT_EVIDENCE",
                "submission_qualification_reason": "TEST_DOUBLE_NOT_EVIDENCE",
            }
        )
        value["record_sha256"] = sha256_json(record)
        self._write_json(
            "evidence/live/zero_cost_cloud-consistent-test-double.json",
            value,
            canonical=True,
        )
        check = self._by_id(audit_repository(self.root), "zero_cost_firestore_f04")
        self.assertEqual(check["status"], HOLD)
        self.assertEqual(check["reason_code"], "TEST_DOUBLE_NOT_EVIDENCE")
        self.assertEqual(check["evidence"]["test_double_record_count"], 1)

    def test_integrated_contract_preflight_is_explicit_inert_hold(self) -> None:
        head = self._git("rev-parse", "HEAD").stdout.strip()
        value = capture_integrated_zero_cost_evidence(
            repo_root=self.root,
            expected_commit=head,
            project="buildproof-free-12345",
        )
        report = audit_repository(self.root)
        firestore = self._by_id(report, "zero_cost_firestore_f04")
        self.assertEqual(firestore["status"], HOLD)
        self.assertEqual(
            firestore["reason_code"],
            "CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE",
        )
        self.assertEqual(
            firestore["evidence"]["integrated_valid_contract_preflight_count"],
            1,
        )
        self.assertEqual(firestore["evidence"]["external_actions_performed"], 0)
        self.assertEqual(
            firestore["evidence"][
                "integrated_source_asserted_eligibility_flag_count"
            ],
            0,
        )
        self.assertFalse(
            firestore["evidence"]["independent_provider_evidence_verified"]
        )
        self.assertFalse(firestore["evidence"]["public_eligibility_granted"])
        stack = self._by_id(report, "integrated_zero_cost_stack")
        self.assertEqual(stack["status"], HOLD)
        self.assertEqual(
            stack["reason_code"],
            "CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE",
        )
        self.assertTrue(stack["evidence"]["contract_preflight_observed"])
        identity = self._by_id(report, "zero_cost_identity_boundary")
        self.assertFalse(identity["evidence"]["technical_capture_present"])
        self.assertTrue(identity["evidence"]["contract_preflight_observed"])

        value["eligible_gemini_evidence"] = True
        path = self.root / "evidence/live/integrated_zero_cost-preflight.json"
        path.write_bytes(canonical_bytes(value) + b"\n")
        tampered = self._by_id(
            audit_repository(self.root), "zero_cost_firestore_f04"
        )
        self.assertEqual(tampered["status"], HOLD)
        self.assertEqual(
            tampered["reason_code"],
            "UNSUPPORTED_OR_MALFORMED_INTEGRATED_CAPTURE",
        )

    def test_integrated_v2_golden_recomputes_only_with_internal_opt_in(self) -> None:
        for fixture_id in (
            "F06_held_out_planner_ablation",
            "F04_stale_readme_command",
        ):
            shutil.copytree(
                SOURCE_ROOT / "fixtures" / fixture_id,
                self.root / "fixtures" / fixture_id,
                dirs_exist_ok=True,
            )
        self._git("add", "fixtures")
        self._git("commit", "-q", "-m", "add integrated fixture blobs")
        head = self._git("rev-parse", "HEAD").stdout.strip()
        tree = self._git("rev-parse", "HEAD^{tree}").stdout.strip()
        value, record = _valid_integrated_v2_capture(
            self.root,
            head,
            tree,
            write_sidecar=True,
        )
        self.assertFalse(
            _validate_zero_cost_firestore(value, record, head, tree, self.root)
        )
        self.assertTrue(
            _validate_zero_cost_firestore(
                value,
                record,
                head,
                tree,
                self.root,
                allow_self_asserted_projection_recomputation=True,
            )
        )
        relative = record["attempt_binding"]["output_relative_path"]
        self._write_json(relative, value, canonical=True)

        report = audit_repository(self.root)
        self.assertEqual(self._by_id(report, "live_gemini_f06")["status"], HOLD)
        firestore = self._by_id(report, "zero_cost_firestore_f04")
        self.assertEqual(firestore["status"], HOLD)
        self.assertEqual(
            firestore["reason_code"],
            "RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE",
        )
        self.assertEqual(
            firestore["evidence"][
                "integrated_source_asserted_eligibility_flag_count"
            ],
            3,
        )
        self.assertFalse(
            firestore["evidence"]["independent_provider_evidence_verified"]
        )
        self.assertFalse(firestore["evidence"]["public_eligibility_granted"])
        stack = self._by_id(report, "integrated_zero_cost_stack")
        self.assertEqual(stack["status"], HOLD)
        self.assertEqual(
            stack["reason_code"],
            "RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE",
        )
        self.assertTrue(stack["evidence"]["self_asserted_projection_recomputed"])
        self.assertFalse(
            stack["evidence"]["independent_provider_evidence_verified"]
        )
        self.assertFalse(stack["evidence"]["public_eligibility_granted"])
        identity = self._by_id(report, "zero_cost_identity_boundary")
        self.assertEqual(identity["status"], HOLD)
        self.assertEqual(
            identity["reason_code"],
            "SELF_ASSERTED_PROJECTION_AND_PROVIDER_IDENTITY_NOT_INDEPENDENTLY_VERIFIED",
        )
        self.assertFalse(identity["evidence"]["technical_capture_present"])
        self.assertTrue(
            identity["evidence"]["self_asserted_projection_recomputed"]
        )
        self.assertFalse(
            identity["evidence"]["independent_provider_evidence_verified"]
        )
        self.assertFalse(identity["evidence"]["public_eligibility_granted"])
        self.assertEqual(report["overall_status"], HOLD)

        optimized = subprocess.run(
            [
                sys.executable,
                "-O",
                str(AUDITOR),
                "--repo-root",
                str(self.root),
                "--allow-incomplete",
            ],
            cwd=SOURCE_ROOT,
            capture_output=True,
            check=False,
        )
        self.assertEqual(optimized.returncode, 0, optimized.stderr.decode())
        optimized_report = json.loads(optimized.stdout)
        self.assertEqual(
            self._by_id(optimized_report, "integrated_zero_cost_stack")["status"],
            HOLD,
        )
        self.assertEqual(
            self._by_id(optimized_report, "integrated_zero_cost_stack")["reason_code"],
            "RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE",
        )
        self.assertEqual(
            self._by_id(optimized_report, "zero_cost_identity_boundary")["status"],
            HOLD,
        )

        evidence_path = self.root / relative
        evidence_path.write_text(
            json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        noncanonical = self._by_id(
            audit_repository(self.root), "zero_cost_firestore_f04"
        )
        self.assertEqual(noncanonical["status"], HOLD)
        self.assertEqual(
            noncanonical["reason_code"],
            "UNSUPPORTED_OR_MALFORMED_INTEGRATED_CAPTURE",
        )

        raw = canonical_bytes(value) + b"\n"
        evidence_path.write_bytes(b'{"schema_version":2,' + raw[1:])
        duplicate = self._by_id(
            audit_repository(self.root), "zero_cost_firestore_f04"
        )
        self.assertEqual(duplicate["status"], HOLD)
        self.assertEqual(
            duplicate["reason_code"],
            "UNSUPPORTED_OR_MALFORMED_INTEGRATED_CAPTURE",
        )

        malformed_surrogate = copy.deepcopy(value)
        malformed_surrogate["record"]["claim_boundary"] = "\ud800"
        self.assertFalse(
            _validate_zero_cost_firestore(
                malformed_surrogate,
                malformed_surrogate["record"],
                head,
                tree,
                self.root,
                allow_self_asserted_projection_recomputation=True,
            )
        )
        evidence_path.write_bytes(
            b'{"evidence_type":"BUILDPROOF_INTEGRATED_ZERO_COST_CAPTURE",'
            b'"record":{"malformed":"\\ud800"},"record_sha256":"0"}'
        )
        surrogate_report = self._by_id(
            audit_repository(self.root), "zero_cost_firestore_f04"
        )
        self.assertEqual(surrogate_report["status"], HOLD)
        self.assertEqual(
            surrogate_report["reason_code"],
            "UNSUPPORTED_OR_MALFORMED_INTEGRATED_CAPTURE",
        )

    def test_integrated_v2_mutation_matrix_fails_closed(self) -> None:
        for fixture_id in (
            "F06_held_out_planner_ablation",
            "F04_stale_readme_command",
        ):
            shutil.copytree(
                SOURCE_ROOT / "fixtures" / fixture_id,
                self.root / "fixtures" / fixture_id,
                dirs_exist_ok=True,
            )
        self._git("add", "fixtures")
        self._git("commit", "-q", "-m", "add integrated mutation fixtures")
        head = self._git("rev-parse", "HEAD").stdout.strip()
        tree = self._git("rev-parse", "HEAD^{tree}").stdout.strip()

        def nested(value: dict, workflow: str) -> dict:
            return value["record"]["workflows"][workflow]["canonical_projection"]

        def refresh(value: dict) -> None:
            for workflow in ("f06", "f04"):
                item = value["record"]["workflows"][workflow]
                item["canonical_projection_sha256"] = sha256_json(
                    item["canonical_projection"]
                )
            attempt = value["record"]["attempt_binding"]
            attempt["persistent_attempt_journal_sha256"] = sha256_json(
                {
                    key: child
                    for key, child in attempt.items()
                    if key != "persistent_attempt_journal_sha256"
                }
            )
            gate = value["record"]["pre_network_human_gate"]
            gate["gate_record_sha256"] = sha256_json(gate["gate_record"])
            value["record_sha256"] = sha256_json(value["record"])
            _bind_integrated_sidecar(self.root, value, write_sidecar=True)

        cases = (
            ("extra_top_key", lambda value: value.update({"self_verified": True})),
            ("schema_bool", lambda value: value.update({"schema_version": True})),
            ("self_status_pass", lambda value: value.update({"submission_qualification_status": PASS})),
            ("technical_false", lambda value: value.update({"technical_capture_complete": False})),
            ("test_double", lambda value: value.update({"test_double_used": True})),
            ("injected", lambda value: value.update({"injected_components_used": True})),
            (
                "transport_count_laundered",
                lambda value: value["external_actions"].update(
                    {"network_request_count": 2, "network_request_count_instrumented": True}
                ),
            ),
            (
                "billing_true",
                lambda value: value["record"]["billing_observations"][0].update(
                    {"billing_enabled": True}
                ),
            ),
            (
                "billing_provider_response_true",
                lambda value: value["record"]["billing_observations"][0].update(
                    {
                        "provider_response": {"billingEnabled": True},
                        "provider_response_sha256": sha256_json(
                            {"billingEnabled": True}
                        ),
                    }
                ),
            ),
            (
                "billing_window_reversed",
                lambda value: value["record"]["billing_observations"][0].update(
                    {"response_completed_at_utc": "2026-08-27T09:59:58+00:00"}
                ),
            ),
            (
                "billing_project_mismatch",
                lambda value: value["record"]["billing_observations"][2].update(
                    {"project_id_sha256": "e" * 64}
                ),
            ),
            (
                "project_model_downgrade",
                lambda value: value["record"]["project_binding"].update(
                    {"model": "gemini-2.5-flash"}
                ),
            ),
            (
                "f06_two_calls",
                lambda value: value["record"]["workflows"]["f06"].update(
                    {"real_gemini_call_count": 2}
                ),
            ),
            (
                "f06_replan",
                lambda value: value["record"]["workflows"]["f06"].update(
                    {"planner_reinvocation_count": 1}
                ),
            ),
            (
                "f06_parsed_response_diverges",
                lambda value: nested(value, "f06")["response_projection"][
                    "response_json"
                ]["tasks"][0].update({"command": ["{python}", "smoke.py"]}),
            ),
            (
                "f06_result_false_pass",
                lambda value: nested(value, "f06")["result"].update({"verdict": "PASS"}),
            ),
            (
                "f06_event_chain",
                lambda value: nested(value, "f06")["events"][1].update(
                    {"previous_sha256": "f" * 64}
                ),
            ),
            (
                "resume_calls_gemini",
                lambda value: value["record"]["workflows"]["f04"].update(
                    {"resume_additional_gemini_call_count": 1}
                ),
            ),
            (
                "f04_parsed_response_diverges",
                lambda value: nested(value, "f04")["response_projection"][
                    "response_json"
                ]["tasks"][1].update(
                    {"command": ["{python}", "shallow_handoff_check.py"]}
                ),
            ),
            (
                "f04_manifest_semantics_relinked",
                lambda value: nested(value, "f04")["evaluator_manifest"].update(
                    {"expected_verdict": "PASS"}
                ),
            ),
            (
                "same_process",
                lambda value: value["record"]["workflows"]["f04"].update(
                    {
                        "resume_process_instance_sha256": value["record"]["workflows"]["f04"][
                            "start_process_instance_sha256"
                        ]
                    }
                ),
            ),
            (
                "process_binding_promoted",
                lambda value: value["record"]["workflows"]["f04"].update(
                    {"process_instance_binding": "PROVIDER_VERIFIED"}
                ),
            ),
            (
                "f04_receipt_commit_relinked",
                lambda value: nested(value, "f04")["events"][2]["payload"].update(
                    {"receipt_sha256": "f" * 64}
                ),
            ),
            (
                "portable_idempotency",
                lambda value: nested(value, "f04")["portable_receipts"][0].update(
                    {"idempotency_key": "f" * 64}
                ),
            ),
            (
                "firestore_read_changed",
                lambda value: nested(value, "f04")["firestore_projection"][
                    "provider_read_after"
                ].update({"observed_snapshot_sha256": "f" * 64}),
            ),
            (
                "execution_order_forged",
                lambda value: value["record"]["execution_order"][8].update(
                    {"observed_at_utc": "2026-08-27T10:00:15+00:00"}
                ),
            ),
            (
                "provenance_tree_relinked",
                lambda value: (
                    value["record"]["source_provenance"].update(
                        {"source_tree": "f" * 40}
                    ),
                    value["record"]["source_provenance"]["capture_started"].update(
                        {"tree_sha256": "f" * 40}
                    ),
                    value["record"]["source_provenance"]["capture_completed"].update(
                        {"tree_sha256": "f" * 40}
                    ),
                ),
            ),
            (
                "reservation_after_network",
                lambda value: value["record"]["attempt_binding"].update(
                    {"reservation_created_at_utc": "2026-08-27T10:00:00+00:00"}
                ),
            ),
            (
                "automatic_retry",
                lambda value: value["record"]["attempt_binding"].update(
                    {"automatic_retry_count": 1}
                ),
            ),
            (
                "human_gate_authorizes_billing",
                lambda value: value["record"]["pre_network_human_gate"][
                    "gate_record"
                ].update({"billing_activation_authorized": True}),
            ),
            (
                "first_process_exit_not_observed",
                lambda value: value["record"]["workflows"]["f04"][
                    "process_observations"
                ][0].update({"process_exit_observed": False}),
            ),
            (
                "provider_model_version_downgrade",
                lambda value: value["record"]["workflows"]["f06"].update(
                    {"provider_model_version": "gemini-2.5-flash"}
                ),
            ),
            (
                "sdk_lock_entry_relinked",
                lambda value: value["record"]["workflows"]["f06"].update(
                    {"sdk_lock_entry_sha256": "f" * 64}
                ),
            ),
            (
                "raw_argv",
                lambda value: nested(value, "f04")["portable_receipts"][0].update(
                    {"argv": ["python", "inspect_repo.py"]}
                ),
            ),
            (
                "embedded_url",
                lambda value: nested(value, "f06")["plan"]["tasks"][0].update(
                    {"rationale": "See https://invalid.example for evidence"}
                ),
            ),
            (
                "embedded_email",
                lambda value: value["record"].update(
                    {"claim_boundary": "contact person@example.invalid"}
                ),
            ),
            (
                "nonfinite",
                lambda value: nested(value, "f06")["response_projection"].update(
                    {"usage_metadata": {"total_token_count": float("nan")}}
                ),
            ),
        )
        for name, mutate in cases:
            with self.subTest(name=name):
                value, record = _valid_integrated_v2_capture(
                    self.root,
                    head,
                    tree,
                    write_sidecar=True,
                )
                mutate(value)
                if name == "f06_parsed_response_diverges":
                    response = nested(value, "f06")["response_projection"]
                    nested(value, "f06")["response_projection_sha256"] = sha256_json(response)
                if name == "f04_parsed_response_diverges":
                    response = nested(value, "f04")["response_projection"]
                    nested(value, "f04")["response_projection_sha256"] = sha256_json(response)
                if name == "f04_manifest_semantics_relinked":
                    manifest = nested(value, "f04")["evaluator_manifest"]
                    nested(value, "f04")["evaluator_manifest_projection_sha256"] = sha256_json(manifest)
                if name == "firestore_read_changed":
                    firestore = nested(value, "f04")["firestore_projection"]
                    nested(value, "f04")["firestore_projection_sha256"] = sha256_json(firestore)
                refresh(value)
                self.assertFalse(
                    _validate_zero_cost_firestore(
                        value,
                        record,
                        head,
                        tree,
                        self.root,
                        allow_self_asserted_projection_recomputation=True,
                    )
                )

        value, record = _valid_integrated_v2_capture(
            self.root,
            head,
            tree,
            write_sidecar=True,
        )
        (self.root / INTEGRATED_SIDECAR_RELATIVE).unlink()
        self.assertFalse(
            _validate_zero_cost_firestore(
                value,
                record,
                head,
                tree,
                self.root,
                allow_self_asserted_projection_recomputation=True,
            )
        )

    def test_integrated_v2_test_double_recomputes_but_is_never_eligible(self) -> None:
        for fixture_id in (
            "F06_held_out_planner_ablation",
            "F04_stale_readme_command",
        ):
            shutil.copytree(
                SOURCE_ROOT / "fixtures" / fixture_id,
                self.root / "fixtures" / fixture_id,
                dirs_exist_ok=True,
            )
        self._git("add", "fixtures")
        self._git("commit", "-q", "-m", "add integrated seam fixtures")
        head = self._git("rev-parse", "HEAD").stdout.strip()
        tree = self._git("rev-parse", "HEAD^{tree}").stdout.strip()
        value, record = _valid_integrated_v2_capture(
            self.root,
            head,
            tree,
            test_double_mode=True,
            write_sidecar=True,
        )
        self.assertTrue(
            _validate_zero_cost_firestore(
                value,
                record,
                head,
                tree,
                self.root,
                allow_self_asserted_projection_recomputation=True,
            )
        )
        self.assertFalse(
            _validate_zero_cost_firestore(
                value,
                record,
                head,
                tree,
                self.root,
            )
        )
        relative = record["attempt_binding"]["output_relative_path"]
        self._write_json(relative, value, canonical=True)
        report = audit_repository(self.root)
        firestore = self._by_id(report, "zero_cost_firestore_f04")
        self.assertEqual(firestore["status"], HOLD)
        self.assertEqual(
            firestore["reason_code"],
            "TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE",
        )
        self.assertEqual(
            firestore["evidence"][
                "integrated_structurally_recomputed_test_seam_count"
            ],
            1,
        )
        self.assertEqual(
            firestore["evidence"][
                "integrated_test_seam_source_eligibility_flag_violation_count"
            ],
            0,
        )
        self.assertEqual(
            firestore["evidence"][
                "integrated_source_asserted_eligibility_flag_count"
            ],
            0,
        )
        self.assertFalse(
            firestore["evidence"]["independent_provider_evidence_verified"]
        )
        self.assertFalse(firestore["evidence"]["public_eligibility_granted"])
        identity = self._by_id(report, "zero_cost_identity_boundary")
        self.assertEqual(identity["status"], HOLD)
        self.assertEqual(
            identity["reason_code"],
            "HUMAN_PROVIDER_KEY_PROJECT_BINDING_REQUIRED",
        )
        self.assertFalse(identity["evidence"]["technical_capture_present"])
        self.assertFalse(
            identity["evidence"]["self_asserted_projection_recomputed"]
        )

    def test_container_and_cloud_bind_only_sanitized_image_hash_and_digest(self) -> None:
        head = "a" * 40
        digest = "sha256:" + "b" * 64
        image_hash = "c" * 64
        common = {
            "source_commit": head,
            "observed_at_utc": "2026-08-26T20:00:00+00:00",
        }
        health = {"http_status": 200, "body": {"status": "ok"}}
        logs = {"stdout_sha256": "d" * 64}
        container_record = {
            **common,
            "image_uri_sha256": image_hash,
            "image_digest": digest,
            "build_exit_code": 0,
            "container_started": True,
            "non_root_verified": True,
            "cloud_actions_performed": 0,
            "container_engine_command_count": 13,
            "loopback_http_request_count": 2,
            "app_image_pull_performed": False,
            "build_network": {
                "authorized": True,
                "scope": "DOCKERFILE_BASE_IMAGE_PULLS_AND_PINNED_PYTHON_DEPENDENCY_DOWNLOADS",
                "request_count": None,
                "request_count_instrumented": False,
            },
            "container_engine": "docker",
            "health_response": health,
            "logs": logs,
            "logs_sha256": sha256_json(logs),
            "git_provenance_before": {
                "eligible": True,
                "clean": True,
                "dirty_entry_count": 0,
                "head_commit": head,
                "expected_commit": head,
                "head_matches_expected_commit": True,
            },
            "git_provenance_after": {
                "eligible": True,
                "clean": True,
                "dirty_entry_count": 0,
                "head_commit": head,
                "expected_commit": head,
                "head_matches_expected_commit": True,
            },
            "git_provenance_stable": True,
        }
        container_value = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_CONTAINER_SMOKE_CAPTURE",
            "mode": "LOCAL_CONTAINER_SMOKE",
            "status": "CONTAINER_SMOKE_VERIFIED",
            "container_smoke_verified": True,
            "test_double_used": False,
            "external_actions": [
                {
                    "kind": "LOCAL_CONTAINER_BUILD",
                    "network_scope": "DOCKERFILE_BASE_IMAGE_PULLS_AND_PINNED_PYTHON_DEPENDENCY_DOWNLOADS",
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
                    "request_count": 1,
                    "cloud_action": False,
                },
                {
                    "kind": "LOOPBACK_HTTP_STATIC",
                    "request_count": 1,
                    "cloud_action": False,
                },
            ],
        }
        self.assertTrue(_validate_container(container_value, container_record, head))
        container_value["external_actions"][2]["request_count"] = 2
        self.assertFalse(_validate_container(container_value, container_record, head))
        container_value["external_actions"][2]["request_count"] = 1
        container_record["loopback_http_request_count"] = 3
        self.assertFalse(_validate_container(container_value, container_record, head))
        container_record["loopback_http_request_count"] = 2
        container_record["image_uri"] = "registry.invalid/project/app@" + digest
        self.assertFalse(_validate_container(container_value, container_record, head))
        container_record.pop("image_uri")

        revision = "buildproof-00001-abc"
        f04_run_id = "a" * 32

        def structured_log(action: str, timestamp: str, *, backend: str = "vertex") -> dict:
            decisions = (
                [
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
                if action == "RESUME_RUN_RETURNED"
                else []
            )
            observation = {
                "buildproof_event": "BUILDPROOF_RUN_OBSERVATION_V1",
                "action": action,
                "fixture_id": "F04_stale_readme_command",
                "run_id": f04_run_id,
                "status": (
                    "COMPLETE"
                    if action == "RESUME_RUN_RETURNED"
                    else "INTERRUPTED_AFTER_DURABLE_CHECKPOINT"
                ),
                "planner_mode": "LIVE_GEMINI",
                "model": "gemini-3.5-flash",
                "framework": "Google GenAI SDK",
                "backend": backend,
                "sdk": "google-genai",
                "eligible_stack_evidence": True,
                "response_sha256": "1" * 64,
                "response_id_sha256": "2" * 64,
                "plan_sha256": "3" * 64,
                "receipt_count": 3 if action == "RESUME_RUN_RETURNED" else 1,
                "receipt_set_sha256": (
                    "4" * 64 if action == "RESUME_RUN_RETURNED" else "5" * 64
                ),
                "final_ledger_head_sha256": (
                    "6" * 64 if action == "RESUME_RUN_RETURNED" else "7" * 64
                ),
                "result_sha256": "8" * 64 if action == "RESUME_RUN_RETURNED" else None,
                "verdict": "HOLD" if action == "RESUME_RUN_RETURNED" else None,
                "requirement_decisions": decisions,
                "requirement_decisions_sha256": sha256_json(decisions),
            }
            content = {
                **observation,
                "observation_sha256": sha256_json(observation),
                "revision": revision,
                "timestamp_utc": timestamp,
            }
            return {**content, "entry_sha256": sha256_json(content)}

        request_logs = [
            structured_log("START_RUN_RETURNED", "2026-08-26T20:00:01+00:00"),
            structured_log("RESUME_RUN_RETURNED", "2026-08-26T20:00:02+00:00"),
        ]
        service = {
            "service_name": "buildproof-taskmaster",
            "region": "europe-west1",
            "revision": revision,
            "image_uri_sha256": image_hash,
            "image_digest": digest,
            "service_url": "https://buildproof-abc-ew.a.run.app",
            "ready_transition_at_utc": "2026-08-26T19:59:00+00:00",
        }
        f06_hash = "f" * 64
        planner_call = {
            "backend": "vertex",
            "model": "gemini-3.5-flash",
            "response_sha256": "1" * 64,
            "call_started_at_utc": "2026-08-26T19:58:00+00:00",
            "f06_evidence_sha256": f06_hash,
        }
        vertex_call = {
            **planner_call,
            "project_alias": "project-sha256-0123456789abcdef",
            "location": service["region"],
        }
        cloud_record = {
            **common,
            "project_alias": "project-sha256-0123456789abcdef",
            "project_id_sha256": "e" * 64,
            "region": service["region"],
            "service_name": service["service_name"],
            "fixture_id": "F04_stale_readme_command",
            "revision": service["revision"],
            "f04_run_id": f04_run_id,
            "ready_transition_at_utc": service["ready_transition_at_utc"],
            "service_url": service["service_url"],
            "image_uri_sha256": image_hash,
            "image_digest": digest,
            "service_description": service,
            "service_description_sha256": sha256_json(service),
            "request_logs": request_logs,
            "f06_evidence_sha256": f06_hash,
            "planner_call_binding": planner_call,
            "planner_call_binding_sha256": sha256_json(planner_call),
            "vertex_model_call": vertex_call,
            "vertex_model_call_sha256": sha256_json(vertex_call),
            "git_provenance": {
                "capture_started": {
                    "repository_detected": True,
                    "repository_root_matches": True,
                    "eligible": True,
                    "clean": True,
                    "dirty_entry_count": 0,
                    "head_commit": head,
                    "expected_commit": head,
                    "head_matches_expected_commit": True,
                },
                "capture_completed": {
                    "repository_detected": True,
                    "repository_root_matches": True,
                    "eligible": True,
                    "clean": True,
                    "dirty_entry_count": 0,
                    "head_commit": head,
                    "expected_commit": head,
                    "head_matches_expected_commit": True,
                },
                "stable_during_capture": True,
            },
        }
        cloud_record["request_logs_sha256"] = sha256_json(cloud_record["request_logs"])
        cloud_value = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_CLOUD_RUN_CAPTURE",
            "status": "LIVE_CLOUD_RUN_VERIFIED",
            "gcp_evidence_verified": True,
            "eligible_cloud_run_evidence": True,
            "explicit_live_flag": True,
            "test_double_used": False,
            "gcloud_commands_executed": 2,
            "network_request_count": None,
            "network_request_count_instrumented": False,
            "external_actions": {"read_only_queries": 2, "writes": 0},
        }
        self.assertTrue(_validate_cloud(cloud_value, cloud_record, head))
        cloud_record["request_logs"] = [
            structured_log(
                "START_RUN_RETURNED",
                "2026-08-26T20:00:01+00:00",
                backend="gemini_api",
            ),
            structured_log(
                "RESUME_RUN_RETURNED",
                "2026-08-26T20:00:02+00:00",
                backend="gemini_api",
            ),
        ]
        cloud_record["request_logs_sha256"] = sha256_json(cloud_record["request_logs"])
        self.assertFalse(_validate_cloud(cloud_value, cloud_record, head))
        cloud_record["request_logs"] = [
            structured_log("START_RUN_RETURNED", "2026-08-26T20:00:01+00:00"),
            structured_log("RESUME_RUN_RETURNED", "2026-08-26T20:00:02+00:00"),
        ]
        cloud_record["request_logs_sha256"] = sha256_json(cloud_record["request_logs"])
        cloud_record["fixture_id"] = "F01_clean_release"
        self.assertFalse(_validate_cloud(cloud_value, cloud_record, head))
        cloud_record["fixture_id"] = "F04_stale_readme_command"
        cloud_record["request_logs"][0]["fixture_id"] = "F01_clean_release"
        altered_log = {
            key: value
            for key, value in cloud_record["request_logs"][0].items()
            if key != "entry_sha256"
        }
        cloud_record["request_logs"][0]["entry_sha256"] = sha256_json(altered_log)
        cloud_record["request_logs_sha256"] = sha256_json(cloud_record["request_logs"])
        self.assertFalse(_validate_cloud(cloud_value, cloud_record, head))
        cloud_record["request_logs"] = [
            structured_log("START_RUN_RETURNED", "2026-08-26T20:00:01+00:00"),
            structured_log("RESUME_RUN_RETURNED", "2026-08-26T20:00:02+00:00"),
        ]
        cloud_record["request_logs_sha256"] = sha256_json(cloud_record["request_logs"])
        cloud_record["image_digest"] = "sha256:" + "f" * 64
        self.assertFalse(_validate_cloud(cloud_value, cloud_record, head))

    def test_cross_binding_cannot_close_without_supported_recomputable_schema(self) -> None:
        head = "a" * 40
        repository_url = "https://github.com/buildproof/demo"
        video_url = "https://www.youtube.com/watch?v=abc123XYZ_0"
        firestore_value, firestore_record = _valid_zero_cost_capture(head)
        project_hash = firestore_record["project_id_sha256"]
        f06 = {
            "backend": "gemini_api",
            "model": "gemini-3.5-flash",
            "framework": "Google GenAI SDK",
            "sdk": "google-genai",
            "eligible_stack_evidence": True,
            "eligible_f06_materiality": True,
            "test_double_used": False,
            "validated_plan": {
                "metadata": {
                    "backend": "gemini_api",
                    "sdk": "google-genai",
                    "eligible_stack_evidence": True,
                    "test_double": False,
                    "configured_project_id_sha256": project_hash,
                    "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
                }
            }
        }
        firestore = {**firestore_value, "record": firestore_record}
        human = {
            "record_sha256": "d" * 64,
            "record": {
                "cloud_boundary": {
                    "backend": "gemini_api",
                    "project_alias": firestore_record["project_alias"],
                    "eur_max": 0,
                }
            },
        }
        repository = {"record": {"repository_url": repository_url}}
        video = {"record": {"video_url": video_url}}
        submission = {
            "record": {
                "repository_url_sha256": sha256_bytes(repository_url.encode("utf-8")),
                "video_url_sha256": sha256_bytes(video_url.encode("utf-8")),
                "human_gate_record_sha256": human["record_sha256"],
            }
        }
        values = (head, f06, firestore, human, repository, video, submission)
        check = _audit_bindings(*values)
        self.assertEqual(check["status"], HOLD)
        self.assertEqual(
            check["reason_code"],
            "NO_SUPPORTED_RECOMPUTABLE_ZERO_COST_CAPTURE_SCHEMA",
        )

        human["record"]["cloud_boundary"]["backend"] = "vertex"
        self.assertEqual(_audit_bindings(*values)["status"], HOLD)
        human["record"]["cloud_boundary"]["backend"] = "gemini_api"

        f06["validated_plan"]["metadata"]["configured_project_id_sha256"] = "e" * 64
        self.assertEqual(_audit_bindings(*values)["status"], HOLD)
        f06["validated_plan"]["metadata"]["configured_project_id_sha256"] = project_hash

        firestore["record"]["run_binding"]["backend"] = "vertex"
        self.assertEqual(_audit_bindings(*values)["status"], HOLD)

    def test_cli_emits_canonical_json_and_is_fail_closed_by_default(self) -> None:
        command = [sys.executable, str(AUDITOR), "--repo-root", str(self.root)]
        blocked = subprocess.run(command, capture_output=True, check=False)
        self.assertEqual(blocked.returncode, 1, blocked.stderr.decode())
        report = json.loads(blocked.stdout)
        self.assertEqual(blocked.stdout, canonical_bytes(report) + b"\n")
        self.assertEqual(report["overall_status"], HOLD)

        allowed = subprocess.run(
            [*command, "--allow-incomplete"],
            capture_output=True,
            check=False,
        )
        self.assertEqual(allowed.returncode, 0, allowed.stderr.decode())
        self.assertEqual(json.loads(allowed.stdout)["overall_status"], HOLD)

        unsafe_output = subprocess.run(
            [*command, "--allow-incomplete", "--output", str(self.root / "audit.json")],
            capture_output=True,
            check=False,
        )
        self.assertEqual(unsafe_output.returncode, 3)
        self.assertFalse((self.root / "audit.json").exists())

        outside = self.root.parent / f"{self.root.name}-readiness-preserve.json"
        outside.write_bytes(b"preserve")
        preserve = subprocess.run(
            [*command, "--allow-incomplete", "--output", str(outside)],
            capture_output=True,
            check=False,
        )
        self.assertEqual(preserve.returncode, 3)
        self.assertEqual(outside.read_bytes(), b"preserve")
        outside.unlink()


if __name__ == "__main__":
    unittest.main()
