from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json
from buildproof.models import project_portable_receipt
from scripts.capture_integrated_zero_cost_evidence import (
    DEFAULT_OUTPUT,
    EVIDENCE_TYPE,
    EXACT_LIVE_APPROVAL,
    GLOBAL_LOCK_NAME,
    LIVE_REJECTION,
    PROCESS_INSTANCE_BINDING,
    IntegratedCaptureSeams,
    IntegratedEvidenceGateError,
    capture_integrated_zero_cost_evidence,
)

COMMIT = "a" * 40
TREE = "b" * 40
PROJECT = "buildproof-free-12345"
PROJECT_HASH = sha256_bytes(PROJECT.encode())
ATTEMPT = "c" * 32
SECRET = "test-secret-must-never-persist"


class Clock:
    def __init__(self) -> None:
        self.value: datetime | None = None

    def tick(self) -> str:
        if self.value is None:
            self.value = datetime.now(timezone.utc) + timedelta(seconds=1)
        else:
            self.value += timedelta(microseconds=1)
        return self.value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def provenance() -> dict[str, object]:
    return {
        "repository_detected": True,
        "repository_root_matches": True,
        "head_commit": COMMIT,
        "expected_commit": COMMIT,
        "tree_sha256": TREE,
        "clean": True,
        "dirty_entry_count": 0,
        "eligible": True,
    }


def task(task_id: str, requirement_id: str, script: str) -> dict[str, object]:
    return {
        "task_id": task_id,
        "requirement_ids": [requirement_id],
        "dependency_ids": [],
        "command": ["{python}", script],
        "cwd": ".",
        "timeout_seconds": 30,
        "rationale": "Bounded synthetic rationale.",
    }


def portable_receipt(*, run_id: str, fixture_id: str, planned: dict[str, object],
                     fixture_sha: str, checklist_sha: str, plan_sha: str,
                     previous: str, exit_code: int = 0) -> dict[str, object]:
    started = 1_000_000_000
    completed = 1_001_000_000
    command = planned["command"]
    source = {
        "schema_version": 1,
        "run_id": run_id,
        "fixture_id": fixture_id,
        "fixture_sha256": fixture_sha,
        "checklist_sha256": checklist_sha,
        "plan_sha256": plan_sha,
        "task_id": planned["task_id"],
        "idempotency_key": sha256_json({
            "run_id": run_id,
            "task": planned,
            "fixture_sha256": fixture_sha,
            "checklist_sha256": checklist_sha,
            "plan_sha256": plan_sha,
        }),
        "argv": [sys.executable, command[1]],
        "command_sha256": sha256_json(command),
        "requirement_ids": planned["requirement_ids"],
        "previous_event_sha256": previous,
        "started_unix_ns": started,
        "completed_unix_ns": completed,
        "duration_ms": 1.0,
        "exit_code": exit_code,
        "timed_out": False,
        "stdout_sha256": "1" * 64,
        "stderr_sha256": "2" * 64,
        "artifact_hashes": {},
        "redaction_count": 0,
    }
    source["receipt_sha256"] = sha256_json(source)
    return project_portable_receipt(source, planned)


def event_chain(run_id: str, event_types: list[str]) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    previous = "0" * 64
    for sequence, event_type in enumerate(event_types, 1):
        unsigned = {
            "run_id": run_id,
            "sequence": sequence,
            "event_type": event_type,
            "payload": {"marker": f"event-{sequence}"},
            "previous_sha256": previous,
        }
        item = {key: value for key, value in unsigned.items() if key != "run_id"}
        item["event_sha256"] = sha256_json(unsigned)
        events.append(item)
        previous = item["event_sha256"]
    return events


def f06_record(clock: Clock) -> dict[str, object]:
    checklist = {"schema_version": 1, "fixture_id": "F06_held_out_planner_ablation",
                 "requirements": [{"requirement_id": "REQ_DOCUMENTED_ENTRYPOINT",
                    "description": "Verify the documented entrypoint directly.", "mandatory": True,
                    "dependencies": [], "allowed_commands": [["{python}", "verify_entrypoint.py"]],
                    "expected_exit_code": 0, "required_artifacts": [], "timeout_seconds": 30,
                    "evidence_policy": "Exact exit code and receipt required."}]}
    planned = task("task_f06", "REQ_DOCUMENTED_ENTRYPOINT", "verify_entrypoint.py")
    response_json = {"tasks": [planned]}
    response_text = json.dumps(response_json, sort_keys=True, separators=(",", ":"))
    response_sha = sha256_bytes(response_text.encode())
    plan = {"schema_version": 1, "planner_mode": "LIVE_GEMINI",
            "model": "gemini-3.5-flash", "framework": "Google GenAI SDK",
            "tasks": [planned], "response_sha256": response_sha,
            "metadata": {"backend": "gemini_api", "sdk": "google-genai",
                         "test_double": True, "eligible_stack_evidence": False}}
    plan_sha = sha256_json(plan)
    run_id = "f06-integrated-run"
    events = event_chain(run_id, ["PLAN_ACCEPTED", "TASK_STARTED",
                                  "TASK_RECEIPT_COMMITTED", "RUN_VERDICT_EMITTED"])
    fixture_sha, checklist_sha = "3" * 64, sha256_json(checklist)
    receipt = portable_receipt(run_id=run_id, fixture_id="F06_held_out_planner_ablation",
                               planned=planned, fixture_sha=fixture_sha,
                               checklist_sha=checklist_sha, plan_sha=plan_sha,
                               previous=events[1]["event_sha256"], exit_code=1)
    source_hash = receipt["source_receipt_sha256"]
    events[0]["payload"] = {"schema_version": 1, "fixture_id": "F06_held_out_planner_ablation",
        "fixture_sha256": fixture_sha, "checklist_sha256": checklist_sha,
        "plan_sha256": plan_sha, "planner_mode": "LIVE_GEMINI", "model": "gemini-3.5-flash",
        "framework": "Google GenAI SDK", "plan": plan}
    key = receipt["idempotency_key"]
    events[1]["payload"] = {"task_id": planned["task_id"], "idempotency_key": key}
    events[2]["payload"] = {"task_id": planned["task_id"], "idempotency_key": key,
                            "receipt_sha256": source_hash, "exit_code": 1}
    # Re-hash after replacing semantic payloads.
    previous = "0" * 64
    for sequence, item in enumerate(events, 1):
        item["previous_sha256"] = previous
        item["event_sha256"] = sha256_json({"run_id": run_id, "sequence": sequence,
            "event_type": item["event_type"], "payload": item["payload"],
            "previous_sha256": previous})
        previous = item["event_sha256"]
    receipt["previous_event_sha256"] = events[1]["event_sha256"]
    unsigned_receipt = {k: v for k, v in receipt.items() if k != "portable_receipt_sha256"}
    receipt["portable_receipt_sha256"] = sha256_json(unsigned_receipt)
    result = {"run_id": run_id, "fixture_id": "F06_held_out_planner_ablation",
        "verdict": "HOLD", "requirement_verdicts": [{"requirement_id": "REQ_DOCUMENTED_ENTRYPOINT",
            "decision": "HOLD", "reason_code": "UNEXPECTED_EXIT_CODE",
            "task_ids": [planned["task_id"]], "receipt_sha256": [source_hash],
            "exit_codes": [1], "log_sha256": [{"stdout": receipt["stdout_sha256"],
                                                 "stderr": receipt["stderr_sha256"]}]}],
        "plan_sha256": plan_sha, "ledger_head_before_verdict_sha256": events[2]["event_sha256"],
        "receipt_count": 1, "planner_mode": "LIVE_GEMINI",
        "evidence_scope": "LIVE_GEMINI_LOCAL_EXECUTION"}
    result_file_sha = sha256_bytes(canonical_bytes(result) + b"\n")
    events[3]["payload"] = {"verdict": "HOLD", "result_sha256": result_file_sha,
                            "receipt_count": 1}
    events[3]["previous_sha256"] = events[2]["event_sha256"]
    events[3]["event_sha256"] = sha256_json({"run_id": run_id, "sequence": 4,
        "event_type": events[3]["event_type"], "payload": events[3]["payload"],
        "previous_sha256": events[3]["previous_sha256"]})
    manifest = {"schema_version": 1, "fixture_id": "F06_held_out_planner_ablation",
        "truth_visibility": "EVALUATOR_ONLY_NOT_PLANNER_INPUT", "expected_verdict": "HOLD",
        "fault_ids": ["FAULT_STALE_DOCUMENTED_ENTRYPOINT"],
        "evaluation_role": "LIVE_GEMINI_ABLATION_HELD_OUT",
        "ablation_expectation": "Adaptive planner selects direct verification.",
        "required_artifacts": [], "stdlib_only": True, "external_actions": 0}
    manifest_file_sha = "5" * 64
    execution = {"performed": True, "fixture_id": "F06_held_out_planner_ablation",
        "plan_source": "EXACT_VALIDATED_SINGLE_RESPONSE_NO_REPLAN", "planner_reinvocation_count": 0,
        "direct_verifier_selected": True, "expected_verdict": "HOLD", "observed_verdict": "HOLD",
        "verdict_matches_expected": True, "validated_plan_executed_exactly": True,
        "plan_sha256": plan_sha, "plan_file_sha256": "9" * 64,
        "result_sha256": result_file_sha, "result_hash_matches_terminal_event": True,
        "ledger_head_sha256": events[-1]["event_sha256"], "receipt_count": 1,
        "receipt_sha256": [source_hash], "receipt_set_sha256": sha256_json([source_hash]),
        "portable_receipts": [receipt],
        "portable_receipt_set_sha256": sha256_json([receipt["portable_receipt_sha256"]]),
        "receipt_redaction_count": 0, "evaluator_manifest_sha256": manifest_file_sha}
    request = {"model": "gemini-3.5-flash", "contents": "owned fixture inventory",
               "config": {"temperature": 0, "response_mime_type": "application/json",
                          "response_json_schema": {"type": "object"}}}
    response = {"response_text": response_text, "response_json": response_json,
                "response_id_sha256": "4" * 64, "usage_metadata": {"total_token_count": 10}}
    projection = {
        "fixture_snapshot_sha256": fixture_sha,
        "evaluator_manifest": manifest,
        "evaluator_manifest_projection_sha256": sha256_json(manifest),
        "evaluator_manifest_file_sha256": manifest_file_sha,
        "checklist": checklist,
        "checklist_sha256": checklist_sha,
        "request_projection": request,
        "request_projection_sha256": sha256_json(request),
        "provider_request_sha256": sha256_json({"args": [], "kwargs": request}),
        "request_hash_scope": "GOOGLE_GENAI_GENERATE_CONTENT_ARGS_KWARGS_CANONICAL_JSON",
        "response_projection": response,
        "response_projection_sha256": sha256_json(response),
        "provider_response_sha256": response_sha,
        "response_hash_scope": "UTF8_PROVIDER_RESPONSE_TEXT_WITH_PARSED_JSON_BINDING",
        "plan": plan,
        "plan_sha256": plan_sha,
        "result": result,
        "result_file_sha256": result_file_sha,
        "events": events,
        "event_set_sha256": sha256_json([item["event_sha256"] for item in events]),
        "final_ledger_head_sha256": events[-1]["event_sha256"], "execution": execution,
        "execution_sha256": sha256_json(execution),
    }
    return {
        "fixture_id": "F06_held_out_planner_ablation",
        "backend": "gemini_api",
        "model": "gemini-3.5-flash",
        "provider_model_version": "gemini-3.5-flash",
        "framework": "Google GenAI SDK",
        "sdk": "google-genai",
        "sdk_version": "1.73.1",
        "sdk_lock_entry_sha256": "7" * 64,
        "test_double_used": True, "injected_components_used": True,
        "real_gemini_call_count": 0, "simulated_gemini_call_count": 1,
        "planner_reinvocation_count": 0, "process_instance_sha256": "b" * 64,
        "canonical_projection": projection,
        "timestamps": {"workflow_started_at_utc": clock.tick(),
                       "call_started_at_utc": clock.tick(),
                       "call_completed_at_utc": clock.tick(),
                       "execution_completed_at_utc": clock.tick()},
        "canonical_projection_sha256": sha256_json(projection),
    }


def f04_material() -> dict[str, object]:
    run_id = "a" * 32
    tasks = [
        task("task_inventory", "REQ_INVENTORY", "inspect_repo.py"),
        task("task_documented", "REQ_DOCUMENTED_COMMAND", "verify_readme.py"),
        task("task_summary", "REQ_RELEASE_SUMMARY", "summarize.py"),
    ]
    checklist = {"schema_version": 1, "fixture_id": "F04_stale_readme_command",
        "requirements": [
            {"requirement_id": rid, "description": f"Verify owned requirement {rid}.",
             "mandatory": True, "dependencies": [], "allowed_commands": [planned["command"]],
             "expected_exit_code": 0, "required_artifacts": [], "timeout_seconds": 30,
             "evidence_policy": "Exact receipt and exit code required."}
            for rid, planned in zip(("REQ_INVENTORY", "REQ_DOCUMENTED_COMMAND",
                                     "REQ_RELEASE_SUMMARY"), tasks, strict=True)]}
    response_json = {"tasks": tasks}
    response_text = json.dumps(response_json, sort_keys=True, separators=(",", ":"))
    response_sha, response_id = sha256_bytes(response_text.encode()), "6" * 64
    manifest = {"schema_version": 1, "fixture_id": "F04_stale_readme_command",
        "truth_visibility": "EVALUATOR_ONLY_NOT_PLANNER_INPUT", "expected_verdict": "HOLD",
        "fault_ids": ["FAULT_03"], "interruption_demo_after_requirement": "REQ_INVENTORY",
        "expected_terminal_receipts_after_resume": 3,
        "required_artifacts": ["artifacts/inventory.json", "artifacts/summary.json"],
        "stdlib_only": True, "external_actions": 0}
    request = {"model": "gemini-3.5-flash", "contents": "owned fixture inventory",
        "config": {"temperature": 0, "response_mime_type": "application/json",
                   "response_json_schema": {"type": "object"}}}
    response = {"response_text": response_text, "response_json": response_json,
        "response_id_sha256": response_id, "usage_metadata": {"total_token_count": 10}}
    plan = {"schema_version": 1, "planner_mode": "LIVE_GEMINI",
            "model": "gemini-3.5-flash", "framework": "Google GenAI SDK",
            "tasks": tasks, "response_sha256": response_sha,
            "metadata": {"backend": "gemini_api",
                "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
                "configured_project_id_sha256": PROJECT_HASH,
                "eligible_stack_evidence": False, "inventory_sha256": "7" * 64,
                "response_id_sha256": response_id, "sdk": "google-genai",
                "test_double": True}}
    plan_sha = sha256_json(plan)
    fixture_sha, checklist_sha = "9" * 64, "a" * 64
    checklist_sha = sha256_json(checklist)
    events: list[dict[str, object]] = []
    def append(event_type: str, payload: dict[str, object]) -> dict[str, object]:
        sequence, previous = len(events) + 1, events[-1]["event_sha256"] if events else "0" * 64
        unsigned = {"run_id": run_id, "sequence": sequence, "event_type": event_type,
                    "payload": payload, "previous_sha256": previous}
        event = {key: value for key, value in unsigned.items() if key != "run_id"}
        event["event_sha256"] = sha256_json(unsigned)
        events.append(event)
        return event
    append("PLAN_ACCEPTED", {"schema_version": 1, "fixture_id": "F04_stale_readme_command",
        "fixture_sha256": fixture_sha, "checklist_sha256": checklist_sha,
        "plan_sha256": plan_sha, "planner_mode": "LIVE_GEMINI", "model": "gemini-3.5-flash",
        "framework": "Google GenAI SDK", "plan": plan})
    receipts: list[dict[str, object]] = []
    source_hashes = ("1" * 64, "2" * 64, "3" * 64)
    for ordinal, (planned, source_hash, exit_code) in enumerate(
            zip(tasks, source_hashes, (0, 1, 0), strict=True), 1):
        key = sha256_json({"run_id": run_id, "task": planned, "fixture_sha256": fixture_sha,
                           "checklist_sha256": checklist_sha, "plan_sha256": plan_sha})
        started = append("TASK_STARTED", {"task_id": planned["task_id"], "idempotency_key": key})
        receipt = portable_receipt(run_id=run_id, fixture_id="F04_stale_readme_command",
            planned=planned, fixture_sha=fixture_sha, checklist_sha=checklist_sha,
            plan_sha=plan_sha, previous=started["event_sha256"], exit_code=exit_code)
        # Use stable synthetic source hash and rebind the portable projection.
        receipt["source_receipt_sha256"] = source_hash
        receipt["portable_receipt_sha256"] = sha256_json(
            {key_: value for key_, value in receipt.items() if key_ != "portable_receipt_sha256"})
        receipts.append(receipt)
        append("TASK_RECEIPT_COMMITTED", {"task_id": planned["task_id"],
            "idempotency_key": key, "receipt_sha256": source_hash, "exit_code": exit_code})
        if ordinal == 1:
            append("INTERRUPTION_FORCED_AFTER_CHECKPOINT", {"task_id": planned["task_id"],
                                                             "receipt_sha256": source_hash})
            append("RESUME_SKIPPED_COMPLETED_TASK", {"task_id": planned["task_id"],
                "idempotency_key": key, "receipt_sha256": source_hash})
    decisions = []
    for planned, receipt, decision, reason, exit_code in zip(
            tasks, receipts, ("PASS", "HOLD", "PASS"),
            ("ALL_REQUIRED_EVIDENCE_BOUND", "UNEXPECTED_EXIT_CODE", "ALL_REQUIRED_EVIDENCE_BOUND"),
            (0, 1, 0), strict=True):
        decisions.append({"requirement_id": planned["requirement_ids"][0], "decision": decision,
            "reason_code": reason, "task_ids": [planned["task_id"]],
            "receipt_sha256": [receipt["source_receipt_sha256"]], "exit_codes": [exit_code],
            "log_sha256": [{"stdout": receipt["stdout_sha256"], "stderr": receipt["stderr_sha256"]}]})
    result = {"run_id": run_id, "fixture_id": "F04_stale_readme_command", "verdict": "HOLD",
        "requirement_verdicts": decisions, "plan_sha256": plan_sha,
        "ledger_head_before_verdict_sha256": events[-1]["event_sha256"], "receipt_count": 3,
        "planner_mode": "LIVE_GEMINI", "evidence_scope": "LIVE_GEMINI_LOCAL_EXECUTION"}
    result_file_sha = sha256_bytes(canonical_bytes(result) + b"\n")
    append("RUN_VERDICT_EMITTED", {"verdict": "HOLD", "result_sha256": result_file_sha,
                                    "receipt_count": 3})
    event_set = sha256_json([item["event_sha256"] for item in events])
    receipt_set = sha256_json(sorted(item["portable_receipt_sha256"] for item in receipts))
    snapshot = {"run_id": run_id, "fixture_id": "F04_stale_readme_command",
        "status": "COMPLETE", "verdict": "HOLD", "plan_sha256": plan_sha,
        "result_file_sha256": result_file_sha, "head_sequence": 10,
        "head_sha256": events[-1]["event_sha256"], "event_count": 10,
        "event_set_sha256": event_set, "receipt_count": 3,
        "portable_receipt_set_sha256": receipt_set,
        "run_update_time_utc": "2026-08-27T12:00:00.000000Z"}
    checkpoint = sha256_json({"receipt_sha256": receipts[0]["source_receipt_sha256"],
                              "interruption_event_sha256": events[3]["event_sha256"]})
    return {"run_id": run_id, "fixture_sha": fixture_sha, "checklist": checklist,
        "checklist_sha": checklist_sha, "response_sha": response_sha, "response_id": response_id,
        "manifest": manifest, "manifest_file_sha": "4" * 64,
        "request": request, "response": response,
        "plan": plan, "plan_sha": plan_sha, "result": result, "result_file_sha": result_file_sha,
        "events": events, "event_set": event_set, "receipts": receipts,
        "receipt_set": receipt_set, "snapshot": snapshot, "checkpoint": checkpoint}


class FakeCapture:
    def __init__(self, *, fail_billing: str | None = None) -> None:
        self.clock = Clock()
        self.calls: list[str] = []
        self.fail_billing = fail_billing
        self.material = f04_material()
        self.workflow: dict[str, object] | None = None

    def provenance(self, _root: Path, _commit: str) -> dict[str, object]:
        self.calls.append("provenance")
        return provenance()

    def billing(self, project: str, observation_id: str) -> dict[str, object]:
        self.calls.append(observation_id)
        started, completed = self.clock.tick(), self.clock.tick()
        enabled = observation_id == self.fail_billing
        return {"http_status": 200, "billing_enabled": enabled,
                "project_id_sha256": sha256_bytes(project.encode()),
                "application_request_count": 1,
                "request_started_at_utc": started,
                "response_completed_at_utc": completed,
                "provider_response": {"billingEnabled": enabled}}

    def f06(self) -> dict[str, object]:
        self.calls.append("F06")
        return f06_record(self.clock)

    def f04_start(self) -> dict[str, object]:
        self.calls.append("F04_START")
        times = {"workflow_started_at_utc": self.clock.tick(),
                 "call_started_at_utc": self.clock.tick(),
                 "call_completed_at_utc": self.clock.tick(),
                 "interrupted_at_utc": self.clock.tick()}
        exit_time = self.clock.tick()
        times.update({"resume_started_at_utc": self.clock.tick(),
                      "resume_completed_at_utc": self.clock.tick(),
                      "provider_read_1_started_at_utc": self.clock.tick(),
                      "provider_read_1_completed_at_utc": self.clock.tick(),
                      "inspect_started_at_utc": self.clock.tick(),
                      "inspect_completed_at_utc": self.clock.tick(),
                      "provider_read_2_started_at_utc": self.clock.tick(),
                      "provider_read_2_completed_at_utc": self.clock.tick(),
                      "workflow_completed_at_utc": self.clock.tick()})
        snapshot = self.material["snapshot"]
        snapshot_sha = sha256_json(snapshot)
        provider_before = {"source": "FIRESTORE_REST",
            "request_started_at_utc": times["provider_read_1_started_at_utc"],
            "response_completed_at_utc": times["provider_read_1_completed_at_utc"],
            "observed_snapshot_sha256": snapshot_sha}
        loopback = {"source": "LOOPBACK_INSPECT",
            "request_started_at_utc": times["inspect_started_at_utc"],
            "response_completed_at_utc": times["inspect_completed_at_utc"],
            "observed_snapshot_sha256": snapshot_sha}
        provider_after = {"source": "FIRESTORE_REST",
            "request_started_at_utc": times["provider_read_2_started_at_utc"],
            "response_completed_at_utc": times["provider_read_2_completed_at_utc"],
            "observed_snapshot_sha256": snapshot_sha}
        firestore = {"snapshot": snapshot, "snapshot_sha256": snapshot_sha,
                     "provider_read_before": provider_before, "loopback_inspect": loopback,
                     "provider_read_after": provider_after}
        projection = {"run_id": self.material["run_id"],
            "fixture_snapshot_sha256": self.material["fixture_sha"],
            "checklist": self.material["checklist"], "checklist_sha256": self.material["checklist_sha"],
            "evaluator_manifest": self.material["manifest"],
            "evaluator_manifest_projection_sha256": sha256_json(self.material["manifest"]),
            "evaluator_manifest_file_sha256": self.material["manifest_file_sha"],
            "request_projection": self.material["request"],
            "request_projection_sha256": sha256_json(self.material["request"]),
            "provider_request_sha256": sha256_json({"args": [], "kwargs": self.material["request"]}),
            "request_hash_scope": "GOOGLE_GENAI_GENERATE_CONTENT_ARGS_KWARGS_CANONICAL_JSON",
            "response_projection": self.material["response"],
            "response_projection_sha256": sha256_json(self.material["response"]),
            "provider_response_sha256": self.material["response_sha"],
            "response_hash_scope": "UTF8_PROVIDER_RESPONSE_TEXT_WITH_PARSED_JSON_BINDING",
            "response_id_sha256": self.material["response_id"], "plan": self.material["plan"],
            "plan_sha256": self.material["plan_sha"], "result": self.material["result"],
            "result_file_sha256": self.material["result_file_sha"], "events": self.material["events"],
            "event_set_sha256": self.material["event_set"],
            "final_ledger_head_sha256": self.material["events"][-1]["event_sha256"],
            "portable_receipts": self.material["receipts"],
            "portable_receipt_set_sha256": self.material["receipt_set"],
            "firestore_projection": firestore, "firestore_projection_sha256": sha256_json(firestore)}
        start_process, resume_process = "e" * 64, "f" * 64
        observations = [{"action": "START_RUN_RETURNED",
            "process_instance_sha256": start_process, "observed_at_utc": times["interrupted_at_utc"],
            "process_exit_observed": True, "process_exit_observed_at_utc": exit_time,
            "persisted_checkpoint_sha256": self.material["checkpoint"]},
            {"action": "RESUME_RUN_RETURNED", "process_instance_sha256": resume_process,
             "observed_at_utc": times["resume_completed_at_utc"],
             "persisted_checkpoint_sha256": self.material["checkpoint"]}]
        self.workflow = {"fixture_id": "F04_stale_readme_command", "backend": "gemini_api",
            "model": "gemini-3.5-flash", "provider_model_version": "gemini-3.5-flash",
            "framework": "Google GenAI SDK", "sdk": "google-genai", "sdk_version": "1.73.1",
            "sdk_lock_entry_sha256": "7" * 64, "test_double_used": True,
            "injected_components_used": True, "real_gemini_call_count": 0,
            "simulated_gemini_call_count": 1, "resume_additional_gemini_call_count": 0,
            "start_process_instance_sha256": start_process,
            "resume_process_instance_sha256": resume_process,
            "process_instance_binding": PROCESS_INSTANCE_BINDING,
            "process_observations": observations, "timestamps": times,
            "canonical_projection": projection, "canonical_projection_sha256": sha256_json(projection)}
        return {"run_id": self.material["run_id"],
                "status": "INTERRUPTED_AFTER_DURABLE_CHECKPOINT", "workflow": self.workflow}

    def f04_resume(self, run_id: str) -> dict[str, object]:
        self.calls.append("F04_RESUME")
        return {"run_id": run_id, "status": "COMPLETE",
                "persisted_checkpoint_sha256": self.material["checkpoint"]}

    def firestore(self, run_id: str, phase: str) -> dict[str, object]:
        self.calls.append(f"FIRESTORE_{phase}")
        assert self.workflow is not None
        firestore = self.workflow["canonical_projection"]["firestore_projection"]
        observation = firestore["provider_read_before" if phase == "FIRST" else "provider_read_after"]
        return {"run_id": run_id, "snapshot": copy.deepcopy(firestore["snapshot"]),
                "observation": copy.deepcopy(observation)}

    def inspect(self, run_id: str) -> dict[str, object]:
        self.calls.append("INSPECT")
        assert self.workflow is not None
        firestore = self.workflow["canonical_projection"]["firestore_projection"]
        return {"run_id": run_id, "snapshot": copy.deepcopy(firestore["snapshot"]),
                "observation": copy.deepcopy(firestore["loopback_inspect"])}

    def seams(self) -> IntegratedCaptureSeams:
        return IntegratedCaptureSeams(
            provenance=self.provenance, billing=self.billing, f06=self.f06,
            f04_start=self.f04_start, f04_resume=self.f04_resume,
            firestore=self.firestore, inspect=self.inspect)


class AuditorCompatibleCapture:
    """Replay the auditor's full projection through every producer seam.

    This is still an injected test double.  Its purpose is to prove that the
    producer preserves the independently recomputable schema without turning
    the replay into competition evidence.
    """

    def __init__(self, *, head: str, tree: str, record: dict[str, object]) -> None:
        self.head = head
        self.tree = tree
        workflows = record["workflows"]
        self.f06_template = copy.deepcopy(workflows["f06"])
        self.f04_template = copy.deepcopy(workflows["f04"])
        self.workflow: dict[str, object] | None = None
        self.calls: list[str] = []
        self.value: datetime | None = None

    def tick(self) -> str:
        if self.value is None:
            self.value = datetime.now(timezone.utc) + timedelta(seconds=1)
        else:
            self.value += timedelta(seconds=1)
        return self.value.isoformat(timespec="microseconds").replace("+00:00", "Z")

    def provenance(self, _root: Path, _commit: str) -> dict[str, object]:
        self.calls.append("provenance")
        return {
            "repository_detected": True,
            "repository_root_matches": True,
            "head_commit": self.head,
            "expected_commit": self.head,
            "tree_sha256": self.tree,
            "clean": True,
            "dirty_entry_count": 0,
            "eligible": True,
        }

    def billing(self, _project: str, observation_id: str) -> dict[str, object]:
        self.calls.append(observation_id)
        return {
            "http_status": 200,
            "billing_enabled": False,
            "project_id_sha256": "1" * 64,
            "application_request_count": 1,
            "request_started_at_utc": self.tick(),
            "response_completed_at_utc": self.tick(),
            "provider_response": {"billingEnabled": False},
        }

    def f06(self) -> dict[str, object]:
        self.calls.append("F06")
        workflow = copy.deepcopy(self.f06_template)
        workflow["timestamps"] = {
            "workflow_started_at_utc": self.tick(),
            "call_started_at_utc": self.tick(),
            "call_completed_at_utc": self.tick(),
            "execution_completed_at_utc": self.tick(),
        }
        return workflow

    def f04_start(self) -> dict[str, object]:
        self.calls.append("F04_START")
        workflow = copy.deepcopy(self.f04_template)
        times = {
            "workflow_started_at_utc": self.tick(),
            "call_started_at_utc": self.tick(),
            "call_completed_at_utc": self.tick(),
            "interrupted_at_utc": self.tick(),
        }
        exit_observed = self.tick()
        times.update({
            "resume_started_at_utc": self.tick(),
            "resume_completed_at_utc": self.tick(),
            "provider_read_1_started_at_utc": self.tick(),
            "provider_read_1_completed_at_utc": self.tick(),
            "inspect_started_at_utc": self.tick(),
            "inspect_completed_at_utc": self.tick(),
            "provider_read_2_started_at_utc": self.tick(),
            "provider_read_2_completed_at_utc": self.tick(),
            "workflow_completed_at_utc": self.tick(),
        })
        workflow["timestamps"] = times
        start_observation, resume_observation = workflow["process_observations"]
        start_observation["observed_at_utc"] = times["interrupted_at_utc"]
        start_observation["process_exit_observed_at_utc"] = exit_observed
        resume_observation["observed_at_utc"] = times["resume_completed_at_utc"]
        projection = workflow["canonical_projection"]
        firestore = projection["firestore_projection"]
        firestore["snapshot"]["run_update_time_utc"] = times["resume_completed_at_utc"]
        firestore["snapshot_sha256"] = sha256_json(firestore["snapshot"])
        for key, source, start_key, completed_key in (
            ("provider_read_before", "FIRESTORE_REST", "provider_read_1_started_at_utc",
             "provider_read_1_completed_at_utc"),
            ("loopback_inspect", "LOOPBACK_INSPECT", "inspect_started_at_utc",
             "inspect_completed_at_utc"),
            ("provider_read_after", "FIRESTORE_REST", "provider_read_2_started_at_utc",
             "provider_read_2_completed_at_utc"),
        ):
            firestore[key] = {
                "source": source,
                "request_started_at_utc": times[start_key],
                "response_completed_at_utc": times[completed_key],
                "observed_snapshot_sha256": firestore["snapshot_sha256"],
            }
        projection["firestore_projection_sha256"] = sha256_json(firestore)
        workflow["canonical_projection_sha256"] = sha256_json(projection)
        self.workflow = workflow
        return {
            "run_id": projection["run_id"],
            "status": "INTERRUPTED_AFTER_DURABLE_CHECKPOINT",
            "workflow": workflow,
        }

    def f04_resume(self, run_id: str) -> dict[str, object]:
        self.calls.append("F04_RESUME")
        if self.workflow is None:
            raise RuntimeError("F04 resume called before start")
        checkpoint = self.workflow["process_observations"][0]["persisted_checkpoint_sha256"]
        return {"run_id": run_id, "status": "COMPLETE",
                "persisted_checkpoint_sha256": checkpoint}

    def firestore(self, run_id: str, phase: str) -> dict[str, object]:
        self.calls.append(f"FIRESTORE_{phase}")
        if self.workflow is None:
            raise RuntimeError("Firestore read called before F04 start")
        firestore = self.workflow["canonical_projection"]["firestore_projection"]
        key = "provider_read_before" if phase == "FIRST" else "provider_read_after"
        return {"run_id": run_id, "snapshot": copy.deepcopy(firestore["snapshot"]),
                "observation": copy.deepcopy(firestore[key])}

    def inspect(self, run_id: str) -> dict[str, object]:
        self.calls.append("INSPECT")
        if self.workflow is None:
            raise RuntimeError("inspect called before F04 start")
        firestore = self.workflow["canonical_projection"]["firestore_projection"]
        return {"run_id": run_id, "snapshot": copy.deepcopy(firestore["snapshot"]),
                "observation": copy.deepcopy(firestore["loopback_inspect"])}

    def seams(self) -> IntegratedCaptureSeams:
        return IntegratedCaptureSeams(
            provenance=self.provenance,
            billing=self.billing,
            f06=self.f06,
            f04_start=self.f04_start,
            f04_resume=self.f04_resume,
            firestore=self.firestore,
            inspect=self.inspect,
        )


class IntegratedZeroCostEvidenceTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def init_repo(self) -> str:
        def git(*args: str) -> subprocess.CompletedProcess[str]:
            return subprocess.run(["git", "-C", str(self.root), *args],
                                  capture_output=True, text=True, check=True)
        git("init", "--quiet")
        (self.root / ".gitignore").write_text("evidence/\n", encoding="utf-8")
        git("add", ".gitignore")
        git("-c", "user.name=BuildProof test", "-c",
            "user.email=buildproof-test@example.invalid", "commit", "--quiet", "-m", "fixture")
        return git("rev-parse", "HEAD").stdout.strip()

    def init_contract_repo(self) -> tuple[str, str]:
        source = Path(__file__).resolve().parents[1]
        for fixture_id in ("F06_held_out_planner_ablation", "F04_stale_readme_command"):
            shutil.copytree(source / "fixtures" / fixture_id,
                            self.root / "fixtures" / fixture_id)
        shutil.copy2(source / "requirements.lock", self.root / "requirements.lock")
        self.init_repo()
        subprocess.run(
            ["git", "-C", str(self.root), "add", "fixtures", "requirements.lock"],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            ["git", "-C", str(self.root), "-c", "user.name=BuildProof test", "-c",
             "user.email=buildproof-test@example.invalid", "commit", "--quiet", "-m",
             "contract fixtures"],
            capture_output=True,
            text=True,
            check=True,
        )
        commit = subprocess.run(
            ["git", "-C", str(self.root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        tree = subprocess.run(
            ["git", "-C", str(self.root), "rev-parse", "HEAD^{tree}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        return commit, tree

    def run_seam(self, fake: FakeCapture, *, attempt: str = ATTEMPT):
        return capture_integrated_zero_cost_evidence(
            repo_root=self.root,
            output=f"evidence/live/integrated_zero_cost-{attempt}.json",
            expected_commit=COMMIT,
            execute_live=True,
            approval=EXACT_LIVE_APPROVAL,
            project=PROJECT,
            attempt_id=attempt,
            environment={"GEMINI_API_KEY": SECRET},
            seams=fake.seams(),
        )

    def test_preflight_is_canonical_hold_and_performs_no_external_action(self) -> None:
        commit = self.init_repo()
        report = capture_integrated_zero_cost_evidence(
            repo_root=self.root, expected_commit=commit, project=PROJECT)
        self.assertEqual(report["capture_kind"], "CONTRACT_PREFLIGHT")
        self.assertEqual(report["submission_qualification_status"], "HOLD")
        self.assertFalse(report["technical_capture_complete"])
        self.assertFalse(report["live_execution_supported"])
        self.assertEqual(report["external_actions"]["network_request_count"], 0)
        raw = (self.root / DEFAULT_OUTPUT).read_bytes()
        self.assertEqual(raw, canonical_bytes(json.loads(raw)) + b"\n")

    def test_complete_seam_exercises_exact_order_but_all_evidence_gates_hold(self) -> None:
        fake = FakeCapture()
        report = self.run_seam(fake)
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["evidence_type"], EVIDENCE_TYPE)
        self.assertEqual(report["capture_kind"], "TEST_DOUBLE_INTEGRATED_CAPTURE")
        self.assertEqual(report["status"], "TEST_DOUBLE_NOT_EVIDENCE")
        self.assertEqual(report["submission_qualification_status"], "HOLD")
        for field in (
            "technical_capture_complete", "eligible_competition_stack_evidence",
            "eligible_integrated_zero_cost_evidence", "zero_cost_stack_verified",
            "four_billing_boundaries_verified", "provider_key_project_binding_verified",
            "eligible_gemini_evidence", "eligible_firestore_evidence", "live_execution_supported",
            "live_execution_attempted",
        ):
            self.assertFalse(report[field], field)
        self.assertTrue(report["recomputable_workflow_projections_present"])
        self.assertEqual(report["technical_projection_schema_version"], 2)
        self.assertTrue(report["test_double_used"])
        self.assertTrue(report["test_double_execution_attempted"])
        external = report["external_actions"]
        self.assertTrue(all(
            value is None
            for key, value in external.items()
            if key.endswith("_count")
        ))
        self.assertFalse(external["network_request_count_instrumented"])
        self.assertFalse(external["external_action_counts_instrumented"])
        self.assertEqual(report["record_sha256"], sha256_json(report["record"]))
        self.assertEqual(
            fake.calls,
            ["provenance", "B01_BEFORE_F06", "F06", "B02_AFTER_F06",
             "B03_BEFORE_F04", "F04_START", "F04_RESUME", "FIRESTORE_FIRST",
             "INSPECT", "FIRESTORE_SECOND", "B04_AFTER_F04", "provenance"],
        )
        record = report["record"]
        self.assertEqual([item["sequence"] for item in record["execution_order"]], list(range(1, 13)))
        self.assertEqual(len(record["billing_observations"]), 4)
        for observation in record["billing_observations"]:
            self.assertEqual(observation["provider_response"], {"billingEnabled": False})
            self.assertEqual(observation["provider_response_sha256"],
                             sha256_json(observation["provider_response"]))
        self.assertEqual(record["attempt_binding"]["automatic_retry_count"], 0)
        self.assertEqual(record["attempt_binding"]["journal_state"], "CAPTURE_COMPLETED")
        self.assertTrue(record["attempt_binding"]["output_reserved_exclusive"])
        gate = record["pre_network_human_gate"]
        self.assertEqual(gate["gate_record_sha256"], sha256_json(gate["gate_record"]))
        f04 = record["workflows"]["f04"]
        self.assertNotEqual(f04["start_process_instance_sha256"],
                            f04["resume_process_instance_sha256"])
        self.assertTrue(f04["process_observations"][0]["process_exit_observed"])
        self.assertEqual(f04["resume_additional_gemini_call_count"], 0)
        self.assertEqual(report["simulated_actions"]["billing_read_observations"], 4)
        raw = (self.root / f"evidence/live/integrated_zero_cost-{ATTEMPT}.json").read_bytes()
        self.assertEqual(raw, canonical_bytes(report) + b"\n")
        rendered = raw.decode()
        self.assertNotIn(PROJECT, rendered)
        self.assertNotIn(SECRET, rendered)
        self.assertNotIn(sys.executable, rendered)
        sidecar_path = self.root / "evidence/live" / GLOBAL_LOCK_NAME
        sidecar_raw = sidecar_path.read_bytes()
        sidecar = json.loads(sidecar_raw)
        self.assertEqual(sidecar["status"], "COMPLETE_LOCKED_NO_AUTOMATIC_RETRY")
        self.assertEqual(sidecar["automatic_retry_count"], 0)
        self.assertTrue(sidecar["manual_recovery_required"])
        sidecar_core = {key: value for key, value in sidecar.items()
                        if key != "sidecar_self_sha256"}
        self.assertEqual(sidecar["sidecar_self_sha256"], sha256_json(sidecar_core))
        binding = report["sidecar_binding"]
        report_core = {key: value for key, value in report.items() if key != "sidecar_binding"}
        self.assertEqual(binding["report_core_sha256"], sha256_json(report_core))
        self.assertEqual(binding["sidecar_sha256"], sha256_bytes(sidecar_raw))
        self.assertTrue(binding["readback_verified"])

    def test_seam_output_recomputes_in_auditor_but_default_eligibility_rejects_it(self) -> None:
        import scripts.capture_integrated_zero_cost_evidence as producer
        from scripts.audit_submission_readiness import _validate_zero_cost_firestore
        from tests.test_submission_readiness import _valid_integrated_v2_capture

        head, tree = self.init_contract_repo()
        _golden, golden_record = _valid_integrated_v2_capture(
            self.root,
            head,
            tree,
            test_double_mode=True,
        )
        fake = AuditorCompatibleCapture(head=head, tree=tree, record=golden_record)
        original_sha256_bytes = producer.sha256_bytes

        def seam_sha256_bytes(raw: bytes) -> str:
            if raw == PROJECT.encode("utf-8"):
                return "1" * 64
            return original_sha256_bytes(raw)

        with patch.object(producer, "sha256_bytes", side_effect=seam_sha256_bytes):
            report = capture_integrated_zero_cost_evidence(
                repo_root=self.root,
                output=f"evidence/live/integrated_zero_cost-{ATTEMPT}.json",
                expected_commit=head,
                execute_live=True,
                approval=EXACT_LIVE_APPROVAL,
                project=PROJECT,
                namespace="buildproof_demo_v2",
                attempt_id=ATTEMPT,
                environment={"GEMINI_API_KEY": SECRET},
                seams=fake.seams(),
            )
        self.assertTrue(
            _validate_zero_cost_firestore(
                report,
                report["record"],
                head,
                tree,
                self.root,
                allow_self_asserted_technical_projection=True,
            )
        )
        self.assertFalse(
            _validate_zero_cost_firestore(
                report,
                report["record"],
                head,
                tree,
                self.root,
            )
        )

    def test_b02_nonfalse_fails_before_b03_or_f04_and_leaves_persistent_hold(self) -> None:
        fake = FakeCapture(fail_billing="B02_AFTER_F06")
        with self.assertRaisesRegex(IntegratedEvidenceGateError, "B02_AFTER_F06"):
            self.run_seam(fake)
        self.assertEqual(fake.calls,
                         ["provenance", "B01_BEFORE_F06", "F06", "B02_AFTER_F06"])
        target = self.root / f"evidence/live/integrated_zero_cost-{ATTEMPT}.json"
        self.assertEqual(json.loads(target.read_text())["status"], "INCOMPLETE_HOLD")
        lock = self.root / "evidence/live" / GLOBAL_LOCK_NAME
        self.assertEqual(json.loads(lock.read_text())["status"], "INCOMPLETE_HOLD")
        other = "d" * 32
        with self.assertRaisesRegex(IntegratedEvidenceGateError, "persistent capture lock"):
            self.run_seam(FakeCapture(), attempt=other)

    def test_final_report_is_not_published_if_sidecar_verification_does_not_return(self) -> None:
        import scripts.capture_integrated_zero_cost_evidence as producer

        original = producer._finalize_and_verify_sidecar

        def finalize_then_fail(*args, **kwargs):
            original(*args, **kwargs)
            raise IntegratedEvidenceGateError("forced post-sidecar pre-publication failure")

        with patch.object(producer, "_finalize_and_verify_sidecar",
                          side_effect=finalize_then_fail):
            with self.assertRaisesRegex(IntegratedEvidenceGateError, "pre-publication"):
                self.run_seam(FakeCapture())
        target = self.root / f"evidence/live/integrated_zero_cost-{ATTEMPT}.json"
        self.assertEqual(json.loads(target.read_text())["status"], "INCOMPLETE_HOLD")
        sidecar = json.loads((self.root / "evidence/live" / GLOBAL_LOCK_NAME).read_text())
        self.assertEqual(sidecar["status"], "COMPLETE_LOCKED_NO_AUTOMATIC_RETRY")

    def test_real_mode_is_rejected_after_clean_commit_and_credentials_before_reservation(self) -> None:
        commit = self.init_repo()
        environment = {
            "BUILDPROOF_GEMINI_BACKEND": "gemini_api",
            "BUILDPROOF_GEMINI_MODEL": "gemini-3.5-flash",
            "BUILDPROOF_LEDGER_BACKEND": "firestore",
            "GOOGLE_CLOUD_PROJECT": PROJECT,
            "BUILDPROOF_ZERO_COST_PROJECT_ID": PROJECT,
            "GEMINI_API_KEY": SECRET,
        }
        with patch.dict(os.environ, environment, clear=False):
            with self.assertRaisesRegex(IntegratedEvidenceGateError, "not reviewed") as rejected:
                capture_integrated_zero_cost_evidence(
                    repo_root=self.root, expected_commit=commit, project=PROJECT,
                    execute_live=True, approval=EXACT_LIVE_APPROVAL)
        self.assertIn(LIVE_REJECTION, str(rejected.exception))
        self.assertFalse((self.root / "evidence").exists())

    def test_wrong_approval_or_attempt_fails_before_reservation_and_seams(self) -> None:
        fake = FakeCapture()
        for approval, attempt in (("", ATTEMPT), (EXACT_LIVE_APPROVAL, "A" * 32)):
            with self.subTest(approval=approval, attempt=attempt):
                with self.assertRaises(IntegratedEvidenceGateError):
                    capture_integrated_zero_cost_evidence(
                        repo_root=self.root,
                        output=f"evidence/live/integrated_zero_cost-{attempt}.json",
                        expected_commit=COMMIT, execute_live=True, approval=approval,
                        project=PROJECT, attempt_id=attempt,
                        environment={"GEMINI_API_KEY": SECRET}, seams=fake.seams())
                self.assertFalse((self.root / "evidence").exists())

    def test_privacy_walker_rejects_nested_url_email_path_project_and_secret(self) -> None:
        from scripts.capture_integrated_zero_cost_evidence import _assert_public
        cases = [
            {"safe": {"nested": "https://example.invalid"}},
            {"safe": "person@example.invalid"},
            {"safe": r"C:\private\file.json"},
            {"safe": "/etc/passwd"},
            {"safe": "ftp://example.invalid/private"},
            {"safe": PROJECT},
            {"safe": SECRET},
            {"argv": ["python"]},
            {"Error": "redacted"},
            {"https://example.invalid": "safe"},
            {"person@example.invalid": "safe"},
            {r"C:\private\file.json": "safe"},
            {PROJECT: "safe"},
            {SECRET: "safe"},
            {"\ud800": "safe"},
        ]
        for value in cases:
            with self.subTest(value=value):
                with self.assertRaises(IntegratedEvidenceGateError):
                    _assert_public(value, secrets=(SECRET,), raw_project=PROJECT)
        cyclic: dict[str, object] = {}
        cyclic["safe"] = cyclic
        with self.assertRaisesRegex(IntegratedEvidenceGateError, "cyclic"):
            _assert_public(cyclic, secrets=(SECRET,), raw_project=PROJECT)


if __name__ == "__main__":
    unittest.main()
