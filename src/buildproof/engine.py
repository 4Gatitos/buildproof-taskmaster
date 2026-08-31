"""Checkpointed autonomous workflow with idempotent resume and exact evidence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .canonical import (
    canonical_bytes,
    resolve_confined,
    sha256_bytes,
    sha256_file,
    sha256_json,
    tree_sha256,
    validate_run_id,
)
from .executor import execute_task
from .ledger import LedgerIntegrityError, SQLiteLedger
from .models import Checklist, Plan, Requirement, RunResult
from .planner import Planner
from .policy import validate_plan


class IntentionalInterruption(RuntimeError):
    """A test/demo failpoint after a durable receipt and before next dispatch."""


def _receipt_locator(task_id: str) -> str:
    """Return a stable bounded filename that avoids legacy Windows MAX_PATH."""

    task_id_sha256 = sha256_bytes(task_id.encode("utf-8"))
    return f"receipt_{task_id_sha256[:20]}.json"


def _task_idempotency_key(
    run_id: str,
    task: dict[str, Any],
    fixture_sha256: str,
    checklist_sha256: str,
    plan_sha256: str,
) -> str:
    return sha256_json(
        {
            "run_id": run_id,
            "task": task,
            "fixture_sha256": fixture_sha256,
            "checklist_sha256": checklist_sha256,
            "plan_sha256": plan_sha256,
        }
    )


class WorkflowEngine:
    def __init__(
        self,
        *,
        planner: Planner,
        ledger: SQLiteLedger,
        evidence_root: Path,
    ) -> None:
        self.planner = planner
        self.ledger = ledger
        self.evidence_root = evidence_root

    def run(
        self,
        *,
        run_id: str,
        fixture_root: Path,
        checklist: Checklist,
        interrupt_after_task: str | None = None,
        plan: Plan | None = None,
    ) -> RunResult:
        run_id = validate_run_id(run_id)
        fixture_root = fixture_root.resolve()
        fixture_sha256 = tree_sha256(
            fixture_root,
            extra_ignored={"artifacts", ".scenario"},
        )
        checklist_sha256 = sha256_json(checklist.to_dict())
        existing_events = self.ledger.events(run_id)
        accepted_events = [
            event for event in existing_events if event["event_type"] == "PLAN_ACCEPTED"
        ]
        persisted_plan: Plan | None = None
        if existing_events:
            if len(accepted_events) != 1 or "plan" not in accepted_events[0]["payload"]:
                raise LedgerIntegrityError("existing run has no single persisted accepted plan")
            try:
                persisted_plan = Plan.from_dict(accepted_events[0]["payload"]["plan"])
            except (TypeError, ValueError) as exc:
                raise LedgerIntegrityError("persisted accepted plan is invalid") from exc
        proposed_plan = validate_plan(
            checklist,
            plan or persisted_plan or self.planner.plan(checklist, fixture_root),
            fixture_root,
        )
        plan_dict = proposed_plan.to_dict()
        plan_sha256 = sha256_json(plan_dict)
        context = {
            "schema_version": 1,
            "fixture_id": checklist.fixture_id,
            "fixture_sha256": fixture_sha256,
            "checklist_sha256": checklist_sha256,
            "plan_sha256": plan_sha256,
            "planner_mode": proposed_plan.planner_mode,
            "model": proposed_plan.model,
            "framework": proposed_plan.framework,
        }
        self.ledger.ensure_run(run_id, checklist.fixture_id, context)
        terminal_events = [
            event for event in existing_events if event["event_type"] == "RUN_VERDICT_EMITTED"
        ]
        run_evidence = self.evidence_root.resolve() / run_id
        if terminal_events:
            if len(terminal_events) != 1:
                raise LedgerIntegrityError("run contains multiple terminal verdict events")
            result_path = run_evidence / "result.json"
            if not result_path.is_file():
                raise LedgerIntegrityError("terminal run result file is missing")
            result_bytes = result_path.read_bytes()
            if terminal_events[0]["payload"].get("result_sha256") != sha256_bytes(result_bytes):
                raise LedgerIntegrityError("terminal run result file failed hash verification")
            try:
                stored = json.loads(result_bytes)
                stored_result = RunResult(**stored)
            except (json.JSONDecodeError, TypeError, ValueError) as exc:
                raise LedgerIntegrityError("terminal run result is invalid") from exc
            current_result = self._verdict(
                run_id,
                checklist,
                proposed_plan,
                plan_sha256,
                fixture_root,
            )
            if (
                current_result.verdict != stored_result.verdict
                or current_result.to_dict()["requirement_verdicts"]
                != stored_result.to_dict()["requirement_verdicts"]
            ):
                raise LedgerIntegrityError(
                    "terminal run required artifact evidence is missing or changed"
                )
            self.ledger.verify_chain(run_id)
            return stored_result

        if not existing_events:
            self.ledger.append_event(
                run_id,
                "PLAN_ACCEPTED",
                {**context, "plan": plan_dict},
            )

        requirements_by_id = {
            requirement.requirement_id: requirement for requirement in checklist.requirements
        }
        log_root = run_evidence / "logs"
        run_evidence.mkdir(parents=True, exist_ok=True)
        (run_evidence / "plan.json").write_bytes(canonical_bytes(plan_dict) + b"\n")

        for task in proposed_plan.tasks:
            existing = self.ledger.get_receipt(run_id, task.task_id)
            if existing is not None:
                self.ledger.append_event(
                    run_id,
                    "RESUME_SKIPPED_COMPLETED_TASK",
                    {
                        "task_id": task.task_id,
                        "idempotency_key": existing["idempotency_key"],
                        "receipt_sha256": existing["receipt_sha256"],
                    },
                )
                continue
            task_requirements = tuple(
                requirements_by_id[requirement_id]
                for requirement_id in task.requirement_ids
            )
            key = _task_idempotency_key(
                run_id,
                task.to_dict(),
                fixture_sha256,
                checklist_sha256,
                plan_sha256,
            )
            self.ledger.append_event(
                run_id,
                "TASK_STARTED",
                {"task_id": task.task_id, "idempotency_key": key},
            )
            observed = execute_task(task, task_requirements, fixture_root, log_root)
            previous_event_sha256 = self.ledger.head(run_id)[1]
            unsigned_receipt: dict[str, Any] = {
                "schema_version": 1,
                "run_id": run_id,
                "fixture_id": checklist.fixture_id,
                "fixture_sha256": fixture_sha256,
                "checklist_sha256": checklist_sha256,
                "plan_sha256": plan_sha256,
                "task_id": task.task_id,
                "idempotency_key": key,
                "command_sha256": sha256_json(list(task.command)),
                "requirement_ids": list(task.requirement_ids),
                "previous_event_sha256": previous_event_sha256,
                **observed,
            }
            receipt = {**unsigned_receipt, "receipt_sha256": sha256_json(unsigned_receipt)}
            created = self.ledger.record_receipt(run_id, receipt)
            if not created:
                raise RuntimeError("unexpected duplicate receipt during single-worker execution")
            receipt_path = run_evidence / _receipt_locator(task.task_id)
            receipt_bytes = canonical_bytes(receipt) + b"\n"
            if receipt_path.exists() and receipt_path.read_bytes() != receipt_bytes:
                raise RuntimeError("bounded receipt locator collision with different content")
            receipt_path.write_bytes(receipt_bytes)
            self.ledger.append_event(
                run_id,
                "TASK_RECEIPT_COMMITTED",
                {
                    "task_id": task.task_id,
                    "idempotency_key": key,
                    "receipt_sha256": receipt["receipt_sha256"],
                    "exit_code": observed["exit_code"],
                },
            )
            if interrupt_after_task == task.task_id:
                self.ledger.append_event(
                    run_id,
                    "INTERRUPTION_FORCED_AFTER_CHECKPOINT",
                    {"task_id": task.task_id, "receipt_sha256": receipt["receipt_sha256"]},
                )
                raise IntentionalInterruption(
                    f"forced interruption after durable receipt for {task.task_id}"
                )

        result = self._verdict(
            run_id,
            checklist,
            proposed_plan,
            plan_sha256,
            fixture_root,
        )
        result_path = run_evidence / "result.json"
        result_path.write_bytes(canonical_bytes(result.to_dict()) + b"\n")
        self.ledger.append_event(
            run_id,
            "RUN_VERDICT_EMITTED",
            {
                "verdict": result.verdict,
                "result_sha256": sha256_bytes(result_path.read_bytes()),
                "receipt_count": result.receipt_count,
            },
        )
        self.ledger.verify_chain(run_id)
        return result

    def _verdict(
        self,
        run_id: str,
        checklist: Checklist,
        plan: Plan,
        plan_sha256: str,
        fixture_root: Path,
    ) -> RunResult:
        receipts_by_task = {
            receipt["task_id"]: receipt for receipt in self.ledger.receipts(run_id)
        }
        tasks_by_requirement: dict[str, list[str]] = {
            requirement.requirement_id: [] for requirement in checklist.requirements
        }
        for task in plan.tasks:
            for requirement_id in task.requirement_ids:
                tasks_by_requirement[requirement_id].append(task.task_id)
        requirement_verdicts: list[dict[str, Any]] = []
        for requirement in checklist.requirements:
            task_ids = tasks_by_requirement[requirement.requirement_id]
            receipts = [receipts_by_task[item] for item in task_ids if item in receipts_by_task]
            decision, reason = _requirement_verdict(
                requirement,
                task_ids,
                receipts,
                fixture_root,
            )
            requirement_verdicts.append(
                {
                    "requirement_id": requirement.requirement_id,
                    "decision": decision,
                    "reason_code": reason,
                    "task_ids": task_ids,
                    "receipt_sha256": [item["receipt_sha256"] for item in receipts],
                    "exit_codes": [item["exit_code"] for item in receipts],
                    "log_sha256": [
                        {
                            "stdout": item["stdout_sha256"],
                            "stderr": item["stderr_sha256"],
                        }
                        for item in receipts
                    ],
                }
            )
        mandatory_ids = {
            requirement.requirement_id
            for requirement in checklist.requirements
            if requirement.mandatory
        }
        decisions = {
            item["decision"]
            for item in requirement_verdicts
            if item["requirement_id"] in mandatory_ids
        }
        verdict = "HOLD" if "HOLD" in decisions else "UNKNOWN" if "UNKNOWN" in decisions else "PASS"
        return RunResult(
            run_id=run_id,
            fixture_id=checklist.fixture_id,
            verdict=verdict,
            requirement_verdicts=tuple(requirement_verdicts),
            plan_sha256=plan_sha256,
            ledger_head_before_verdict_sha256=self.ledger.verify_chain(run_id),
            receipt_count=len(receipts_by_task),
            planner_mode=plan.planner_mode,
            evidence_scope=(
                "LIVE_GEMINI_LOCAL_EXECUTION"
                if plan.planner_mode == "LIVE_GEMINI"
                else "OFFLINE_ENGINE_EVIDENCE_ONLY_NOT_ELIGIBLE_STACK_PROOF"
            ),
        )


def _requirement_verdict(
    requirement: Requirement,
    task_ids: list[str],
    receipts: list[dict[str, Any]],
    fixture_root: Path,
) -> tuple[str, str]:
    if not task_ids or len(receipts) != len(task_ids):
        return (
            "UNKNOWN",
            "MANDATORY_TASK_OR_RECEIPT_MISSING"
            if requirement.mandatory
            else "OPTIONAL_TASK_OR_RECEIPT_MISSING",
        )
    if any(receipt["timed_out"] for receipt in receipts):
        return "HOLD", "EXECUTION_TIMEOUT"
    if any(receipt["exit_code"] != requirement.expected_exit_code for receipt in receipts):
        return "HOLD", "UNEXPECTED_EXIT_CODE"
    if any(receipt["redaction_count"] > 0 for receipt in receipts):
        return "HOLD", "SECRET_SHAPED_OUTPUT_REDACTED"
    artifact_hashes = {
        path: digest
        for receipt in receipts
        for path, digest in receipt["artifact_hashes"].items()
    }
    if any(not artifact_hashes.get(path) for path in requirement.required_artifacts):
        return "UNKNOWN", "REQUIRED_ARTIFACT_EVIDENCE_MISSING"
    for raw_path in requirement.required_artifacts:
        current_path = resolve_confined(fixture_root, raw_path)
        if not current_path.is_file():
            return "UNKNOWN", "REQUIRED_ARTIFACT_CURRENTLY_MISSING"
        if sha256_file(current_path) != artifact_hashes[raw_path]:
            return "HOLD", "REQUIRED_ARTIFACT_HASH_MISMATCH"
    return "PASS", "ALL_REQUIRED_EVIDENCE_BOUND"
