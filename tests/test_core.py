from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


BUILDPROOF_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BUILDPROOF_ROOT / "src"))

from buildproof.canonical import sha256_bytes, sha256_json  # noqa: E402
from buildproof.engine import IntentionalInterruption, WorkflowEngine  # noqa: E402
from buildproof.ledger import LedgerIntegrityError, SQLiteLedger  # noqa: E402
from buildproof.models import Checklist, Plan, Task  # noqa: E402
from buildproof.planner import DeterministicPlanner, GenAIPlanner  # noqa: E402
from buildproof.policy import PolicyError, validate_plan  # noqa: E402


FIXTURES = BUILDPROOF_ROOT / "fixtures"


class FakeModels:
    def __init__(self, text: str) -> None:
        self.text = text
        self.calls: list[dict] = []

    def generate_content(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(
            text=self.text,
            response_id="fake-response-for-contract-test",
            usage_metadata=None,
        )


class CoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def copy_fixture(self, fixture_id: str) -> Path:
        destination = self.root / fixture_id
        shutil.copytree(
            FIXTURES / fixture_id,
            destination,
            ignore=shutil.ignore_patterns("manifest.json"),
        )
        return destination

    def execute(self, fixture_id: str, run_id: str):
        fixture = self.copy_fixture(fixture_id)
        ledger = SQLiteLedger(self.root / f"{run_id}.sqlite3")
        engine = WorkflowEngine(
            planner=DeterministicPlanner(),
            ledger=ledger,
            evidence_root=self.root / "evidence",
        )
        try:
            result = engine.run(
                run_id=run_id,
                fixture_root=fixture,
                checklist=Checklist.load(fixture / "checklist.json"),
            )
            head = ledger.verify_chain(run_id)
            events = ledger.events(run_id)
            receipts = ledger.receipts(run_id)
            return result, head, events, receipts
        finally:
            ledger.close()

    def test_four_fixture_verdicts_and_zero_false_pass(self) -> None:
        expected = {
            "F01_clean_python_cli": "PASS",
            "F03_broken_unit_test": "HOLD",
            "F07_missing_required_artifact": "UNKNOWN",
            "F12_resume_idempotency": "HOLD",
        }
        observed: dict[str, str] = {}
        for index, (fixture_id, verdict) in enumerate(expected.items(), start=1):
            result, head, events, receipts = self.execute(fixture_id, f"suite-{index}")
            observed[fixture_id] = result.verdict
            self.assertEqual(result.verdict, verdict)
            self.assertEqual(
                result.ledger_head_before_verdict_sha256,
                events[-2]["event_sha256"],
            )
            self.assertEqual(head, events[-1]["event_sha256"])
            result_bytes = (
                self.root / "evidence" / f"suite-{index}" / "result.json"
            ).read_bytes()
            self.assertEqual(
                events[-1]["payload"]["result_sha256"],
                sha256_bytes(result_bytes),
            )
            self.assertEqual(json.loads(result_bytes), result.to_dict())
            self.assertEqual(len(receipts), 1)
            self.assertEqual(events[-1]["event_type"], "RUN_VERDICT_EMITTED")
        false_passes = sum(
            observed[fixture_id] == "PASS"
            for fixture_id in expected
            if expected[fixture_id] != "PASS"
        )
        self.assertEqual(false_passes, 0)

    def test_interruption_resumes_without_second_terminal_receipt(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        state_path = self.root / "resume.sqlite3"
        ledger = SQLiteLedger(state_path)
        try:
            engine = WorkflowEngine(
                planner=DeterministicPlanner(),
                ledger=ledger,
                evidence_root=self.root / "evidence",
            )
            with self.assertRaises(IntentionalInterruption):
                engine.run(
                    run_id="resume-run",
                    fixture_root=fixture,
                    checklist=checklist,
                    interrupt_after_task="task_01_req_build_artifact",
                )
            first_receipts = ledger.receipts("resume-run")
            self.assertEqual(len(first_receipts), 1)
            first_hash = first_receipts[0]["receipt_sha256"]

            result = engine.run(
                run_id="resume-run",
                fixture_root=fixture,
                checklist=checklist,
            )
            second_receipts = ledger.receipts("resume-run")
            self.assertEqual(result.verdict, "PASS")
            self.assertEqual(len(second_receipts), 1)
            self.assertEqual(second_receipts[0]["receipt_sha256"], first_hash)
            event_types = [event["event_type"] for event in ledger.events("resume-run")]
            self.assertIn("INTERRUPTION_FORCED_AFTER_CHECKPOINT", event_types)
            self.assertIn("RESUME_SKIPPED_COMPLETED_TASK", event_types)
            self.assertEqual(event_types.count("TASK_RECEIPT_COMMITTED"), 1)
        finally:
            ledger.close()

    def test_resume_revalidates_required_artifact_presence_and_hash(self) -> None:
        cases = (
            ("missing", "UNKNOWN", "REQUIRED_ARTIFACT_CURRENTLY_MISSING"),
            ("changed", "HOLD", "REQUIRED_ARTIFACT_HASH_MISMATCH"),
        )
        for label, expected_verdict, expected_reason in cases:
            with self.subTest(label=label):
                fixture = self.root / f"F01-{label}"
                shutil.copytree(
                    FIXTURES / "F01_clean_python_cli",
                    fixture,
                    ignore=shutil.ignore_patterns("manifest.json"),
                )
                checklist = Checklist.load(fixture / "checklist.json")
                ledger = SQLiteLedger(self.root / f"artifact-{label}.sqlite3")
                engine = WorkflowEngine(
                    planner=DeterministicPlanner(),
                    ledger=ledger,
                    evidence_root=self.root / f"artifact-{label}-evidence",
                )
                run_id = f"artifact-{label}"
                try:
                    with self.assertRaises(IntentionalInterruption):
                        engine.run(
                            run_id=run_id,
                            fixture_root=fixture,
                            checklist=checklist,
                            interrupt_after_task="task_01_req_build_artifact",
                        )
                    artifact = fixture / "artifacts" / "build.json"
                    self.assertTrue(artifact.is_file())
                    if label == "missing":
                        artifact.unlink()
                    else:
                        artifact.write_text('{"tampered":true}\n', encoding="utf-8")
                    result = engine.run(
                        run_id=run_id,
                        fixture_root=fixture,
                        checklist=checklist,
                    )
                finally:
                    ledger.close()
                self.assertEqual(result.verdict, expected_verdict)
                self.assertEqual(
                    result.requirement_verdicts[0]["reason_code"],
                    expected_reason,
                )

    def test_completed_pass_rejects_changed_required_artifact(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        ledger = SQLiteLedger(self.root / "completed-artifact.sqlite3")
        engine = WorkflowEngine(
            planner=DeterministicPlanner(),
            ledger=ledger,
            evidence_root=self.root / "completed-artifact-evidence",
        )
        try:
            result = engine.run(
                run_id="completed-artifact",
                fixture_root=fixture,
                checklist=checklist,
            )
            self.assertEqual(result.verdict, "PASS")
            (fixture / "artifacts" / "build.json").unlink()
            with self.assertRaisesRegex(
                LedgerIntegrityError,
                "required artifact evidence is missing or changed",
            ):
                engine.run(
                    run_id="completed-artifact",
                    fixture_root=fixture,
                    checklist=checklist,
                )
        finally:
            ledger.close()

    def test_completed_run_is_read_only_and_does_not_replan(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        ledger = SQLiteLedger(self.root / "completed.sqlite3")
        evidence_root = self.root / "completed-evidence"
        engine = WorkflowEngine(
            planner=DeterministicPlanner(),
            ledger=ledger,
            evidence_root=evidence_root,
        )
        try:
            first = engine.run(
                run_id="completed-run",
                fixture_root=fixture,
                checklist=checklist,
            )
            events_before = ledger.events("completed-run")
            result_path = evidence_root / "completed-run" / "result.json"
            result_before = result_path.read_bytes()

            class ExplodingPlanner:
                def plan(self, checklist, fixture_root):
                    raise AssertionError("completed rerun must not call the planner")

            engine.planner = ExplodingPlanner()
            second = engine.run(
                run_id="completed-run",
                fixture_root=fixture,
                checklist=checklist,
            )
            events_after = ledger.events("completed-run")
        finally:
            ledger.close()
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(events_after, events_before)
        self.assertEqual(result_path.read_bytes(), result_before)
        self.assertEqual(
            sum(event["event_type"] == "RUN_VERDICT_EMITTED" for event in events_after),
            1,
        )

    def test_run_id_cannot_escape_evidence_root(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        contained = self.root / "contained"
        evidence_root = contained / "evidence"
        ledger = SQLiteLedger(contained / "state.sqlite3")
        try:
            with self.assertRaisesRegex(ValueError, "unsafe run_id"):
                WorkflowEngine(
                    planner=DeterministicPlanner(),
                    ledger=ledger,
                    evidence_root=evidence_root,
                ).run(
                    run_id="../escaped-proof",
                    fixture_root=fixture,
                    checklist=checklist,
                )
        finally:
            ledger.close()
        self.assertFalse((contained / "escaped-proof").exists())

    def test_multistep_hidden_failure_interrupts_and_resumes_to_hold(self) -> None:
        fixture = self.copy_fixture("F04_stale_readme_command")
        checklist = Checklist.load(fixture / "checklist.json")
        ledger = SQLiteLedger(self.root / "multistep.sqlite3")
        engine = WorkflowEngine(
            planner=DeterministicPlanner(),
            ledger=ledger,
            evidence_root=self.root / "evidence",
        )
        try:
            with self.assertRaises(IntentionalInterruption):
                engine.run(
                    run_id="multistep-run",
                    fixture_root=fixture,
                    checklist=checklist,
                    interrupt_after_task="task_01_req_inventory",
                )
            self.assertEqual(len(ledger.receipts("multistep-run")), 1)
            result = engine.run(
                run_id="multistep-run",
                fixture_root=fixture,
                checklist=checklist,
            )
            self.assertEqual(result.verdict, "HOLD")
            self.assertEqual(result.receipt_count, 3)
            decisions = {
                item["requirement_id"]: item["decision"]
                for item in result.requirement_verdicts
            }
            self.assertEqual(decisions["REQ_INVENTORY"], "PASS")
            self.assertEqual(decisions["REQ_DOCUMENTED_COMMAND"], "HOLD")
            self.assertEqual(decisions["REQ_RELEASE_SUMMARY"], "PASS")
            event_types = [event["event_type"] for event in ledger.events("multistep-run")]
            self.assertEqual(event_types.count("TASK_RECEIPT_COMMITTED"), 3)
            self.assertEqual(event_types.count("RESUME_SKIPPED_COMPLETED_TASK"), 1)
        finally:
            ledger.close()

    def test_policy_rejects_shell_and_path_traversal(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        baseline = DeterministicPlanner().plan(checklist, fixture)
        task = baseline.tasks[0]
        unsafe_shell = Task(
            **{
                **task.to_dict(),
                "command": ("powershell", "-Command", "Write-Output unsafe"),
            }
        )
        with self.assertRaisesRegex(PolicyError, "globally allowed"):
            validate_plan(
                checklist,
                Plan(**{**baseline.to_dict(), "tasks": (unsafe_shell,)}),
                fixture,
            )

        traversal = Task(**{**task.to_dict(), "cwd": "../outside"})
        with self.assertRaisesRegex(PolicyError, "cwd escapes"):
            validate_plan(
                checklist,
                Plan(**{**baseline.to_dict(), "tasks": (traversal,)}),
                fixture,
            )

        (fixture / "sub").mkdir()
        alternate_cwd = Task(**{**task.to_dict(), "cwd": "sub"})
        with self.assertRaisesRegex(PolicyError, "cwd is not allowlisted"):
            validate_plan(
                checklist,
                Plan(**{**baseline.to_dict(), "tasks": (alternate_cwd,)}),
                fixture,
            )

    def test_policy_rejects_uncovered_mandatory_requirement(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        baseline = DeterministicPlanner().plan(checklist, fixture)
        with self.assertRaisesRegex(PolicyError, "between 1 and"):
            validate_plan(
                checklist,
                Plan(**{**baseline.to_dict(), "tasks": ()}),
                fixture,
            )

    def test_policy_requires_real_requirement_dependency_paths(self) -> None:
        fixture = self.copy_fixture("F04_stale_readme_command")
        checklist = Checklist.load(fixture / "checklist.json")
        baseline = DeterministicPlanner().plan(checklist, fixture)
        disconnected = Plan.from_dict(
            {
                **baseline.to_dict(),
                "tasks": [
                    {**task.to_dict(), "dependency_ids": []}
                    for task in baseline.tasks
                ],
            }
        )
        with self.assertRaisesRegex(PolicyError, "has no DAG path"):
            validate_plan(checklist, disconnected, fixture)

    def test_policy_rejects_unsafe_or_unbounded_model_task_ids(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        baseline = DeterministicPlanner().plan(checklist, fixture)
        for unsafe_id in ("../receipt", "a" * 65, "UPPERCASE"):
            with self.subTest(task_id=unsafe_id):
                unsafe = Plan.from_dict(
                    {
                        **baseline.to_dict(),
                        "tasks": [
                            {**baseline.tasks[0].to_dict(), "task_id": unsafe_id}
                        ],
                    }
                )
                with self.assertRaisesRegex(PolicyError, "task ID must match"):
                    validate_plan(checklist, unsafe, fixture)

    def test_policy_rejects_repeated_requirement_coverage_and_execution(self) -> None:
        fixture = self.copy_fixture("F06_held_out_planner_ablation")
        checklist = Checklist.load(fixture / "checklist.json")
        baseline = DeterministicPlanner().plan(checklist, fixture)
        first = baseline.tasks[0]
        direct = Task(
            task_id="direct_verifier",
            requirement_ids=first.requirement_ids,
            dependency_ids=(),
            command=checklist.requirements[0].allowed_commands[1],
            cwd=".",
            timeout_seconds=10,
            rationale="Attempt both alternatives instead of choosing one.",
        )
        both_options = Plan(**{**baseline.to_dict(), "tasks": (first, direct)})
        with self.assertRaisesRegex(PolicyError, "exactly one task"):
            validate_plan(checklist, both_options, fixture)

        duplicate_execution = Task(
            **{**first.to_dict(), "task_id": "repeat_smoke"}
        )
        with self.assertRaisesRegex(PolicyError, "repeats an already planned command"):
            validate_plan(
                checklist,
                Plan(
                    **{
                        **baseline.to_dict(),
                        "tasks": (first, duplicate_execution),
                    }
                ),
                fixture,
            )

        repeated_requirement = Task(
            **{
                **first.to_dict(),
                "requirement_ids": (
                    first.requirement_ids[0],
                    first.requirement_ids[0],
                ),
            }
        )
        with self.assertRaisesRegex(PolicyError, "repeats a requirement ID"):
            validate_plan(
                checklist,
                Plan(**{**baseline.to_dict(), "tasks": (repeated_requirement,)}),
                fixture,
            )

    def test_policy_caps_aggregate_timeout(self) -> None:
        fixture = self.root / "aggregate-timeout-fixture"
        fixture.mkdir()
        requirements = []
        tasks = []
        for index in range(5):
            requirement_id = f"REQ_{index}"
            command = ("{python}", "-c", f"print({index})")
            requirements.append(
                {
                    "requirement_id": requirement_id,
                    "description": f"Bounded check {index}.",
                    "mandatory": True,
                    "dependencies": [],
                    "allowed_commands": [list(command)],
                    "expected_exit_code": 0,
                    "required_artifacts": [],
                    "timeout_seconds": 30,
                    "evidence_policy": "EXIT_CODE_AND_COMPLETE_LOG",
                }
            )
            tasks.append(
                Task(
                    task_id=f"task_{index}",
                    requirement_ids=(requirement_id,),
                    dependency_ids=(),
                    command=command,
                    cwd=".",
                    timeout_seconds=30,
                    rationale="Aggregate-timeout adversarial plan.",
                )
            )
        checklist = Checklist.from_dict(
            {
                "schema_version": 1,
                "fixture_id": "aggregate-timeout-fixture",
                "requirements": requirements,
            }
        )
        plan = Plan(
            schema_version=1,
            planner_mode="TEST",
            model="NONE",
            framework="NONE",
            tasks=tuple(tasks),
            response_sha256="0" * 64,
            metadata={},
        )
        with self.assertRaisesRegex(PolicyError, "aggregate timeout"):
            validate_plan(checklist, plan, fixture)

    def test_timeout_is_fail_closed_hold(self) -> None:
        fixture = self.root / "timeout-fixture"
        fixture.mkdir()
        command = ("{python}", "-c", "import time; time.sleep(2)")
        checklist = Checklist.from_dict(
            {
                "schema_version": 1,
                "fixture_id": "timeout-fixture",
                "requirements": [
                    {
                        "requirement_id": "REQ_BOUNDED_RUNTIME",
                        "description": "The bounded command must finish before timeout.",
                        "mandatory": True,
                        "dependencies": [],
                        "allowed_commands": [list(command)],
                        "expected_exit_code": 0,
                        "required_artifacts": [],
                        "timeout_seconds": 1,
                        "evidence_policy": "EXIT_CODE_AND_COMPLETE_LOG",
                    }
                ],
            }
        )
        ledger = SQLiteLedger(self.root / "timeout.sqlite3")
        try:
            result = WorkflowEngine(
                planner=DeterministicPlanner(),
                ledger=ledger,
                evidence_root=self.root / "timeout-evidence",
            ).run(
                run_id="timeout-run",
                fixture_root=fixture,
                checklist=checklist,
            )
        finally:
            ledger.close()
        self.assertEqual(result.verdict, "HOLD")
        self.assertEqual(
            result.requirement_verdicts[0]["reason_code"], "EXECUTION_TIMEOUT"
        )

    def test_secret_shaped_output_is_redacted_and_held(self) -> None:
        fixture = self.root / "redaction-fixture"
        fixture.mkdir()
        command = ("{python}", "-c", "print('password=synthetic-fixture-value')")
        checklist = Checklist.from_dict(
            {
                "schema_version": 1,
                "fixture_id": "redaction-fixture",
                "requirements": [
                    {
                        "requirement_id": "REQ_NO_SECRET_SHAPED_OUTPUT",
                        "description": "Secret-shaped output must be redacted and held.",
                        "mandatory": True,
                        "dependencies": [],
                        "allowed_commands": [list(command)],
                        "expected_exit_code": 0,
                        "required_artifacts": [],
                        "timeout_seconds": 5,
                        "evidence_policy": "REDACT_AND_HOLD",
                    }
                ],
            }
        )
        ledger = SQLiteLedger(self.root / "redaction.sqlite3")
        try:
            result = WorkflowEngine(
                planner=DeterministicPlanner(),
                ledger=ledger,
                evidence_root=self.root / "redaction-evidence",
            ).run(
                run_id="redaction-run",
                fixture_root=fixture,
                checklist=checklist,
            )
            receipt = ledger.receipts("redaction-run")[0]
        finally:
            ledger.close()
        self.assertEqual(result.verdict, "HOLD")
        self.assertEqual(
            result.requirement_verdicts[0]["reason_code"],
            "SECRET_SHAPED_OUTPUT_REDACTED",
        )
        self.assertEqual(receipt["redaction_count"], 1)
        log_path = self.root / "redaction-evidence" / "redaction-run" / receipt["stdout_log"]
        content = log_path.read_text(encoding="utf-8")
        self.assertEqual(content, "[REDACTED_SECRET_SHAPED_OUTPUT]\n")
        self.assertNotIn("synthetic-fixture-value", content)

    def test_unplanned_optional_requirement_does_not_block_global_pass(self) -> None:
        fixture = self.root / "optional-fixture"
        fixture.mkdir()
        mandatory_command = ("{python}", "-c", "print('mandatory-ok')")
        optional_command = ("{python}", "-c", "print('optional-ok')")
        checklist = Checklist.from_dict(
            {
                "schema_version": 1,
                "fixture_id": "optional-fixture",
                "requirements": [
                    {
                        "requirement_id": "REQ_MANDATORY",
                        "description": "Mandatory acceptance check.",
                        "mandatory": True,
                        "dependencies": [],
                        "allowed_commands": [list(mandatory_command)],
                        "expected_exit_code": 0,
                        "required_artifacts": [],
                        "timeout_seconds": 5,
                        "evidence_policy": "EXIT_CODE_AND_COMPLETE_LOG",
                    },
                    {
                        "requirement_id": "REQ_OPTIONAL",
                        "description": "Optional informational check.",
                        "mandatory": False,
                        "dependencies": [],
                        "allowed_commands": [list(optional_command)],
                        "expected_exit_code": 0,
                        "required_artifacts": [],
                        "timeout_seconds": 5,
                        "evidence_policy": "OPTIONAL",
                    },
                ],
            }
        )
        ledger = SQLiteLedger(self.root / "optional.sqlite3")
        try:
            result = WorkflowEngine(
                planner=DeterministicPlanner(),
                ledger=ledger,
                evidence_root=self.root / "optional-evidence",
            ).run(
                run_id="optional-run",
                fixture_root=fixture,
                checklist=checklist,
            )
        finally:
            ledger.close()
        decisions = {
            item["requirement_id"]: item for item in result.requirement_verdicts
        }
        self.assertEqual(result.verdict, "PASS")
        self.assertEqual(decisions["REQ_MANDATORY"]["decision"], "PASS")
        self.assertEqual(decisions["REQ_OPTIONAL"]["decision"], "UNKNOWN")
        self.assertEqual(
            decisions["REQ_OPTIONAL"]["reason_code"],
            "OPTIONAL_TASK_OR_RECEIPT_MISSING",
        )

    def test_covered_requirement_cannot_omit_its_optional_prerequisite(self) -> None:
        fixture = self.root / "optional-prerequisite-fixture"
        fixture.mkdir()
        optional_command = ("{python}", "-c", "print('optional')")
        mandatory_command = ("{python}", "-c", "print('mandatory')")
        checklist = Checklist.from_dict(
            {
                "schema_version": 1,
                "fixture_id": "optional-prerequisite-fixture",
                "requirements": [
                    {
                        "requirement_id": "REQ_OPTIONAL_PREREQUISITE",
                        "description": "Prerequisite evidence.",
                        "mandatory": False,
                        "dependencies": [],
                        "allowed_commands": [list(optional_command)],
                        "expected_exit_code": 0,
                        "required_artifacts": [],
                        "timeout_seconds": 5,
                        "evidence_policy": "OPTIONAL",
                    },
                    {
                        "requirement_id": "REQ_MANDATORY",
                        "description": "Mandatory check that relies on prerequisite evidence.",
                        "mandatory": True,
                        "dependencies": ["REQ_OPTIONAL_PREREQUISITE"],
                        "allowed_commands": [list(mandatory_command)],
                        "expected_exit_code": 0,
                        "required_artifacts": [],
                        "timeout_seconds": 5,
                        "evidence_policy": "EXIT_CODE_AND_COMPLETE_LOG",
                    },
                ],
            }
        )
        unsafe_plan = Plan(
            schema_version=1,
            planner_mode="TEST",
            model="NONE",
            framework="NONE",
            tasks=(
                Task(
                    task_id="mandatory_only",
                    requirement_ids=("REQ_MANDATORY",),
                    dependency_ids=(),
                    command=mandatory_command,
                    cwd=".",
                    timeout_seconds=5,
                    rationale="Attempt to skip prerequisite.",
                ),
            ),
            response_sha256="0" * 64,
            metadata={},
        )
        with self.assertRaisesRegex(PolicyError, "depends on optional"):
            validate_plan(checklist, unsafe_plan, fixture)

    def test_live_genai_path_uses_model_sdk_and_strict_schema(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        response = {
            "tasks": [
                {
                    "task_id": "task_01_req_build_artifact",
                    "requirement_ids": ["REQ_BUILD_ARTIFACT"],
                    "dependency_ids": [],
                    "command": ["{python}", "build.py", "--output", "artifacts/build.json"],
                    "cwd": ".",
                    "timeout_seconds": 10,
                    "rationale": "The only allowlisted build creates the mandatory artifact.",
                }
            ]
        }
        models = FakeModels(json.dumps(response))
        client = SimpleNamespace(models=models)
        project = "buildproof-free-12345"
        with patch.dict(
            os.environ,
            {
                "BUILDPROOF_ZERO_COST_PROJECT_ID": project,
                "GOOGLE_CLOUD_PROJECT": project,
            },
        ):
            plan = GenAIPlanner(
                model="gemini-3.5-flash",
                backend="gemini_api",
                client=client,
            ).plan(checklist, fixture)
        self.assertEqual(plan.planner_mode, "LIVE_GEMINI")
        self.assertEqual(plan.model, "gemini-3.5-flash")
        self.assertEqual(plan.framework, "Google GenAI SDK")
        self.assertFalse(plan.metadata["eligible_stack_evidence"])
        self.assertTrue(plan.metadata["test_double"])
        self.assertEqual(
            plan.metadata["configured_project_id_sha256"],
            sha256_bytes(project.encode("utf-8")),
        )
        self.assertEqual(
            plan.metadata["configured_project_binding"],
            "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
        )
        self.assertNotIn("response_id", plan.metadata)
        self.assertEqual(
            plan.metadata["response_id_sha256"],
            sha256_bytes(b"fake-response-for-contract-test"),
        )
        self.assertEqual(len(models.calls), 1)
        self.assertEqual(models.calls[0]["model"], "gemini-3.5-flash")
        self.assertEqual(models.calls[0]["config"]["response_mime_type"], "application/json")
        self.assertIn("response_json_schema", models.calls[0]["config"])
        task_schema = models.calls[0]["config"]["response_json_schema"]["properties"][
            "tasks"
        ]["items"]["properties"]
        tasks_schema = models.calls[0]["config"]["response_json_schema"]["properties"][
            "tasks"
        ]
        self.assertEqual(tasks_schema["minItems"], 1)
        self.assertEqual(tasks_schema["maxItems"], 1)
        self.assertEqual(task_schema["task_id"]["enum"], ["task_01_req_build_artifact"])
        self.assertEqual(task_schema["requirement_ids"]["minItems"], 1)
        self.assertEqual(task_schema["requirement_ids"]["maxItems"], 1)
        self.assertEqual(
            task_schema["requirement_ids"]["items"]["enum"],
            ["REQ_BUILD_ARTIFACT"],
        )
        self.assertEqual(task_schema["dependency_ids"]["maxItems"], 0)
        self.assertEqual(task_schema["command"]["minItems"], 4)
        self.assertEqual(task_schema["command"]["maxItems"], 4)
        self.assertEqual(task_schema["cwd"]["enum"], ["."])
        unsupported_schema_keywords = {"pattern", "maxLength", "const"}

        def schema_keys(value):
            if isinstance(value, dict):
                return set(value).union(
                    *(schema_keys(item) for item in value.values())
                )
            if isinstance(value, list):
                return set().union(*(schema_keys(item) for item in value))
            return set()

        self.assertTrue(
            unsupported_schema_keywords.isdisjoint(
                schema_keys(models.calls[0]["config"]["response_json_schema"])
            )
        )
        self.assertNotIn("manifest.json", models.calls[0]["contents"])
        self.assertNotIn("expected_verdict", models.calls[0]["contents"])
        self.assertNotIn("F01_clean_python_cli", models.calls[0]["contents"])
        self.assertNotIn("disabled by product policy", models.calls[0]["contents"])

    def test_live_genai_rejects_ineligible_model_or_backend_before_call(self) -> None:
        for model, backend in (
            ("gemini-2.5-pro", "gemini_api"),
            ("gemini-3.4-pro", "vertex"),
            ("gemini-3.5-flash", "vertex"),
            ("gemini-3.5-flash", "unsupported"),
        ):
            with self.subTest(model=model, backend=backend), self.assertRaises(ValueError):
                GenAIPlanner(
                    model=model,
                    backend=backend,
                    client=SimpleNamespace(models=FakeModels("{}")),
                )

        retired_models = FakeModels("{}")
        with self.assertRaisesRegex(ValueError, "unsupported Gemini backend: vertex"):
            GenAIPlanner(
                model="gemini-3.5-flash",
                backend="vertex",
                client=SimpleNamespace(models=retired_models),
            )
        self.assertEqual(retired_models.calls, [])

        models = FakeModels("{}")
        with patch.dict(
            os.environ,
            {
                "BUILDPROOF_ZERO_COST_PROJECT_ID": "buildproof-free-12345",
                "GOOGLE_CLOUD_PROJECT": "different-free-67890",
            },
        ), self.assertRaises(ValueError):
            GenAIPlanner(
                model="gemini-3.5-flash",
                backend="gemini_api",
                client=SimpleNamespace(models=models),
            )
        self.assertEqual(models.calls, [])

    def test_vertex_backend_cannot_reach_an_adversarial_sdk_module(self) -> None:
        class AdversarialGenAI:
            def __init__(self) -> None:
                self.client_creation_count = 0

            def Client(self, *args, **kwargs):  # noqa: N802 - mirrors SDK API
                self.client_creation_count += 1
                raise AssertionError("retired Vertex backend reached genai.Client")

        fake_genai = AdversarialGenAI()
        fake_google = SimpleNamespace(genai=fake_genai)
        with patch.dict(
            sys.modules,
            {"google": fake_google, "google.genai": fake_genai},
        ), patch.dict(
            os.environ,
            {
                "BUILDPROOF_GEMINI_BACKEND": "vertex",
                "GOOGLE_CLOUD_PROJECT": "buildproof-free-12345",
                "GOOGLE_CLOUD_LOCATION": "global",
            },
        ), self.assertRaisesRegex(ValueError, "unsupported Gemini backend: vertex"):
            GenAIPlanner(model="gemini-3.5-flash")
        self.assertEqual(fake_genai.client_creation_count, 0)

        # Defence in depth if an attacker bypasses ``__init__`` and mutates an
        # instance: the lazy client factory still rejects before the SDK import.
        mutated = object.__new__(GenAIPlanner)
        mutated.backend = "vertex"
        with patch.dict(
            sys.modules,
            {"google": fake_google, "google.genai": fake_genai},
        ), self.assertRaisesRegex(RuntimeError, "unsupported Gemini backend: vertex"):
            mutated._new_client()
        self.assertEqual(fake_genai.client_creation_count, 0)

    def test_f04_planner_visible_readme_does_not_disclose_evaluator_truth(self) -> None:
        fixture = self.copy_fixture("F04_stale_readme_command")
        text = (fixture / "README.md").read_text(encoding="utf-8").lower()
        for forbidden in ("intentionally stale", "hidden fault", "expected verdict"):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, text)
        checklist = Checklist.load(fixture / "checklist.json")
        baseline = DeterministicPlanner().plan(checklist, fixture)
        models = FakeModels(
            json.dumps({"tasks": [task.to_dict() for task in baseline.tasks]})
        )
        GenAIPlanner(
            model="gemini-3.5-flash",
            backend="gemini_api",
            client=SimpleNamespace(models=models),
        ).plan(checklist, fixture)
        prompt = models.calls[0]["contents"].lower()
        for forbidden in (
            "f04_stale_readme_command",
            "intentionally stale",
            "hidden fault",
            "expected_verdict",
            "manifest.json",
        ):
            with self.subTest(prompt_forbidden=forbidden):
                self.assertNotIn(forbidden, prompt)

    def test_held_out_planner_ablation_requires_evidence_aware_choice(self) -> None:
        fixture = self.copy_fixture("F06_held_out_planner_ablation")
        checklist = Checklist.load(fixture / "checklist.json")

        offline_ledger = SQLiteLedger(self.root / "ablation-offline.sqlite3")
        try:
            offline = WorkflowEngine(
                planner=DeterministicPlanner(),
                ledger=offline_ledger,
                evidence_root=self.root / "ablation-offline-evidence",
            ).run(
                run_id="ablation-offline",
                fixture_root=fixture,
                checklist=checklist,
            )
        finally:
            offline_ledger.close()
        self.assertEqual(offline.verdict, "PASS")

        response = {
            "tasks": [
                {
                    "task_id": "task_01_req_documented_entrypoint",
                    "requirement_ids": ["REQ_DOCUMENTED_ENTRYPOINT"],
                    "dependency_ids": [],
                    "command": ["{python}", "verify_documented_entrypoint.py"],
                    "cwd": ".",
                    "timeout_seconds": 10,
                    "rationale": (
                        "The README names launch.py and the inventory does not contain it; "
                        "the direct verifier tests the acceptance claim while smoke.py does not."
                    ),
                }
            ]
        }
        models = FakeModels(json.dumps(response))
        planner = GenAIPlanner(
            model="gemini-3.5-flash",
            backend="gemini_api",
            client=SimpleNamespace(models=models),
        )
        live_contract_ledger = SQLiteLedger(self.root / "ablation-live-contract.sqlite3")
        try:
            live_contract = WorkflowEngine(
                planner=planner,
                ledger=live_contract_ledger,
                evidence_root=self.root / "ablation-live-contract-evidence",
            ).run(
                run_id="ablation-live-contract",
                fixture_root=fixture,
                checklist=checklist,
            )
        finally:
            live_contract_ledger.close()
        self.assertEqual(live_contract.verdict, "HOLD")
        prompt = models.calls[0]["contents"]
        prompt_payload = json.loads(prompt.split("\n", 1)[1])
        output_contract = prompt_payload["output_contract"]
        self.assertEqual(output_contract["task_count"], 1)
        self.assertEqual(
            output_contract["task_id"],
            "task_01_req_documented_entrypoint",
        )
        self.assertEqual(
            output_contract["requirement_ids"],
            ["REQ_DOCUMENTED_ENTRYPOINT"],
        )
        self.assertEqual(output_contract["dependency_ids"], [])
        self.assertEqual(output_contract["timeout_seconds"], 10)
        self.assertIn("mutually exclusive alternatives", output_contract["command_rule"])
        self.assertIn("generic health or smoke check", output_contract["selection_rule"])
        response_schema = models.calls[0]["config"]["response_json_schema"]
        task_schema = response_schema["properties"]["tasks"]["items"]["properties"]
        self.assertNotIn("enum", task_schema["command"])
        self.assertEqual(task_schema["command"]["minItems"], 2)
        self.assertEqual(task_schema["command"]["maxItems"], 2)
        self.assertIn("python launch.py", prompt)
        self.assertIn("verify_documented_entrypoint.py", prompt)
        self.assertNotIn("expected_verdict", prompt)
        self.assertNotIn("FAULT_STALE_DOCUMENTED_ENTRYPOINT", prompt)

    def test_hardened_single_requirement_prompt_does_not_repair_invalid_plans(self) -> None:
        fixture = self.copy_fixture("F06_held_out_planner_ablation")
        checklist = Checklist.load(fixture / "checklist.json")
        valid_task = {
            "task_id": "task_01_req_documented_entrypoint",
            "requirement_ids": ["REQ_DOCUMENTED_ENTRYPOINT"],
            "dependency_ids": [],
            "command": ["{python}", "verify_documented_entrypoint.py"],
            "cwd": ".",
            "timeout_seconds": 10,
            "rationale": "Directly verify the documented entry point.",
        }
        cases = (
            (
                "timeout",
                [{**valid_task, "timeout_seconds": 11}],
                "exceeds requirement timeout",
            ),
            (
                "invented_command",
                [{**valid_task, "command": ["{python}", "invented.py"]}],
                "command is not allowlisted",
            ),
            (
                "two_tasks",
                [
                    valid_task,
                    {
                        **valid_task,
                        "task_id": "second_task",
                        "command": ["{python}", "smoke.py"],
                    },
                ],
                "exactly one task",
            ),
        )
        for label, tasks, expected_error in cases:
            with self.subTest(label=label):
                models = FakeModels(json.dumps({"tasks": tasks}))
                planner = GenAIPlanner(
                    model="gemini-3.5-flash",
                    backend="gemini_api",
                    client=SimpleNamespace(models=models),
                )
                with self.assertRaisesRegex(PolicyError, expected_error):
                    planner.plan(checklist, fixture)
                self.assertEqual(len(models.calls), 1)

    def test_tampered_receipt_fails_verification(self) -> None:
        result, _, _, receipts = self.execute("F01_clean_python_cli", "tamper-run")
        self.assertEqual(result.verdict, "PASS")
        state_path = self.root / "tamper-run.sqlite3"
        ledger = SQLiteLedger(state_path)
        try:
            receipt = copy.deepcopy(receipts[0])
            receipt["exit_code"] = 99
            ledger.connection.execute(
                "UPDATE receipts SET receipt_json = ? WHERE run_id = ?",
                (json.dumps(receipt, sort_keys=True), "tamper-run"),
            )
            with self.assertRaises(LedgerIntegrityError):
                ledger.get_receipt("tamper-run", receipt["task_id"])
        finally:
            ledger.close()

    def test_run_id_cannot_be_rebound_to_different_inputs(self) -> None:
        fixture = self.copy_fixture("F01_clean_python_cli")
        checklist = Checklist.load(fixture / "checklist.json")
        ledger = SQLiteLedger(self.root / "binding.sqlite3")
        engine = WorkflowEngine(
            planner=DeterministicPlanner(),
            ledger=ledger,
            evidence_root=self.root / "evidence",
        )
        try:
            result = engine.run(
                run_id="bound-run", fixture_root=fixture, checklist=checklist
            )
            self.assertEqual(result.verdict, "PASS")
            (fixture / "input.txt").write_text("changed input\n", encoding="utf-8")
            with self.assertRaisesRegex(LedgerIntegrityError, "different immutable inputs"):
                engine.run(run_id="bound-run", fixture_root=fixture, checklist=checklist)
        finally:
            ledger.close()


if __name__ == "__main__":
    unittest.main()
