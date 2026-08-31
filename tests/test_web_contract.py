from __future__ import annotations

import copy
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


BUILDPROOF_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BUILDPROOF_ROOT / "src"))

try:
    from fastapi.testclient import TestClient

    from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json
    from buildproof.engine import _receipt_locator
    from buildproof.ledger import SQLiteLedger
    from buildproof.models import Checklist, Plan
    from buildproof.planner import DeterministicPlanner
    from buildproof.web import (
        STRUCTURED_RUN_EVENT,
        _f04_causal_proof,
        _public_plan,
        create_app,
    )
except ImportError as exc:  # pragma: no cover - explicit dependency diagnostic
    raise unittest.SkipTest(f"web test dependencies are not installed: {exc}") from exc


class WebContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.state_root = Path(self.temporary.name) / "state"
        self.materiality_root = Path(self.temporary.name) / "materiality"
        self.materiality_root.mkdir()
        self.app = create_app(
            fixture_root=BUILDPROOF_ROOT / "fixtures",
            state_root=self.state_root,
            enable_live_gemini=False,
            materiality_evidence_root=self.materiality_root,
        )
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.client.close()
        self.temporary.cleanup()

    def start_default_demo(self) -> dict:
        response = self.client.post("/api/runs", json={})
        self.assertEqual(response.status_code, 200, response.text)
        return response.json()

    def materiality_report(self, *, test_double: bool) -> dict:
        fixture_id = "F06_held_out_planner_ablation"
        baseline = DeterministicPlanner().plan(
            Checklist.load(BUILDPROOF_ROOT / "fixtures" / fixture_id / "checklist.json"),
            BUILDPROOF_ROOT / "fixtures" / fixture_id,
        ).to_dict()
        baseline["planner_mode"] = "LIVE_GEMINI"
        baseline["model"] = "gemini-3.5-flash"
        baseline["framework"] = "Google GenAI SDK"
        baseline["response_sha256"] = "a" * 64
        baseline["metadata"] = {
            "backend": "gemini_api",
            "eligible_stack_evidence": not test_double,
            "inventory_sha256": "b" * 64,
            "sdk": "google-genai",
            "test_double": test_double,
        }
        baseline["tasks"][0]["command"] = [
            "{python}",
            "verify_documented_entrypoint.py",
        ]
        baseline["tasks"][0]["rationale"] = (
            "Verify the exact documented entry point before accepting the release."
        )
        plan_sha256 = sha256_json(baseline)
        execution = {
            "performed": True,
            "fixture_id": fixture_id,
            "plan_source": "EXACT_VALIDATED_SINGLE_RESPONSE_NO_REPLAN",
            "planner_reinvocation_count": 0,
            "direct_verifier_selected": True,
            "expected_verdict": "HOLD",
            "observed_verdict": "HOLD",
            "verdict_matches_expected": True,
            "validated_plan_executed_exactly": True,
            "plan_sha256": plan_sha256,
            "plan_file_sha256": "c" * 64,
            "result_sha256": "d" * 64,
            "result_hash_matches_terminal_event": True,
            "ledger_head_sha256": "e" * 64,
            "receipt_count": 1,
            "receipt_sha256": ["f" * 64],
            "receipt_set_sha256": "1" * 64,
            "receipt_redaction_count": 0,
            "evaluator_manifest_sha256": "2" * 64,
        }
        return {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_GEMINI_PLANNER_CAPTURE",
            "fixture_id": fixture_id,
            "mode": "LIVE_GEMINI",
            "status": (
                "TEST_DOUBLE_PLAN_EXECUTED" if test_double else "LIVE_PLAN_EXECUTED"
            ),
            "completed_at_utc": "2026-08-27T12:00:00Z",
            "backend": "gemini_api",
            "model": "gemini-3.5-flash",
            "framework": "Google GenAI SDK",
            "sdk": "google-genai",
            "explicit_live_flag": True,
            "sdk_call_attempted": True,
            "sdk_call_count": 1,
            "real_call_made": not test_double,
            "test_double_used": test_double,
            "eligible_stack_evidence": not test_double,
            "eligible_f06_materiality": not test_double,
            "git_provenance": {
                "eligible_live_provenance": not test_double,
                "stable_during_capture": True,
            },
            "response_sha256": "a" * 64,
            "validated_plan_sha256": plan_sha256,
            "validated_plan": baseline,
            "execution": execution,
            "redaction_count": 0,
        }

    def materiality_client(self, report: dict) -> TestClient:
        evidence_root = Path(self.temporary.name) / f"capture-{len(list(Path(self.temporary.name).iterdir()))}"
        evidence_root.mkdir()
        target = evidence_root / "F06_held_out_planner_ablation-contract.json"
        target.write_bytes(canonical_bytes(report) + b"\n")
        app = create_app(
            fixture_root=BUILDPROOF_ROOT / "fixtures",
            state_root=Path(self.temporary.name) / f"state-{evidence_root.name}",
            enable_live_gemini=False,
            materiality_evidence_root=evidence_root,
        )
        return TestClient(app)

    def persisted_causal_inputs(self, run_id: str, result: dict) -> dict:
        ledger = SQLiteLedger(self.state_root / "runs" / run_id / "state.sqlite3")
        try:
            events = ledger.events(run_id)
            receipts = ledger.receipts(run_id)
        finally:
            ledger.close()
        plan = json.loads(
            (self.state_root / "evidence" / run_id / "plan.json").read_text(
                encoding="utf-8"
            )
        )
        return {
            "run_id": run_id,
            "fixture_id": "F04_stale_readme_command",
            "plan": plan,
            "events": events,
            "receipts": receipts,
            "result": result,
            "fixture_root": self.state_root / "runs" / run_id / "fixture",
        }

    def test_meta_and_fixture_list_disclose_limits_without_truth(self) -> None:
        meta = self.client.get("/api/meta")
        self.assertEqual(meta.status_code, 200)
        self.assertEqual(meta.json()["interface"], "NON_CHAT_WORKFLOW_UI")
        self.assertEqual(meta.json()["default_fixture"], "F04_stale_readme_command")
        self.assertFalse(meta.json()["live_gemini_enabled"])
        self.assertFalse(meta.json()["gcp_evidence"])
        self.assertEqual(
            meta.json()["planner_configuration"]["framework"],
            "Google GenAI SDK",
        )
        self.assertTrue(
            meta.json()["planner_configuration"]["model_meets_3_5_floor"]
        )
        self.assertFalse(
            meta.json()["planner_configuration"]["configuration_is_evidence"]
        )
        self.assertEqual(meta.json()["ledger_configuration"]["backend"], "sqlite")
        self.assertEqual(
            meta.json()["ledger_configuration"]["configuration_status"],
            "LOCAL_DEFAULT",
        )
        self.assertFalse(
            meta.json()["ledger_configuration"]["configuration_is_evidence"]
        )
        self.assertEqual(meta.json()["runtime"]["runtime_kind"], "LOCAL_OR_NON_CLOUD_RUN")
        self.assertFalse(meta.json()["runtime"]["gcp_evidence_verified"])

        listing = self.client.get("/api/fixtures")
        self.assertEqual(listing.status_code, 200)
        release_handoff = next(
            fixture
            for fixture in listing.json()["fixtures"]
            if fixture["fixture_id"] == "F04_stale_readme_command"
        )
        self.assertEqual(release_handoff["display_name"], "Release handoff")
        serialized = listing.text
        self.assertIn("F04_stale_readme_command", serialized)
        self.assertNotIn("F06_held_out_planner_ablation", serialized)
        self.assertNotIn("expected_verdict", serialized)
        self.assertNotIn("fault_ids", serialized)
        self.assertNotIn(str(BUILDPROOF_ROOT), serialized)

    def test_materiality_without_live_capture_is_fail_closed_unknown(self) -> None:
        response = self.client.get("/api/gemini-materiality")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["fixture_id"], "F06_held_out_planner_ablation")
        self.assertEqual(body["status"], "UNKNOWN")
        self.assertEqual(body["evidence_tier"], "OFFLINE")
        self.assertFalse(body["authoritative_verification"])
        self.assertFalse(body["comparison_available"])
        self.assertEqual(body["reason_code"], "NO_F06_CAPTURE_AVAILABLE")
        self.assertEqual(body["baseline"]["status"], "UNKNOWN")
        self.assertIsNone(body["baseline"]["plan_sha256"])
        self.assertEqual(body["baseline"]["sdk_call_count"], 0)
        self.assertEqual(body["gemini"]["status"], "UNKNOWN")
        self.assertIsNone(body["gemini"]["response_sha256"])

    def test_materiality_test_double_is_labelled_and_kept_pending_live(self) -> None:
        with self.materiality_client(self.materiality_report(test_double=True)) as client:
            response = client.get("/api/gemini-materiality")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "UNKNOWN")
        self.assertEqual(body["evidence_tier"], "TEST_DOUBLE")
        self.assertFalse(body["comparison_available"])
        self.assertEqual(
            body["reason_code"],
            "TEST_DOUBLE_EXECUTION_NOT_LIVE_PROVIDER_EVIDENCE",
        )
        self.assertEqual(body["gemini"]["mode"], "TEST_DOUBLE")
        self.assertEqual(body["gemini"]["sdk_call_count"], 1)
        self.assertRegex(body["capture_sha256"], r"^[a-f0-9]{64}$")

    def test_self_asserted_live_capture_cannot_elevate_materiality(self) -> None:
        report = self.materiality_report(test_double=False)
        report["authoritative_verification"] = True
        report["comparison_available"] = True
        with self.materiality_client(report) as client:
            response = client.get("/api/gemini-materiality")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "UNKNOWN")
        self.assertEqual(body["evidence_tier"], "OFFLINE")
        self.assertFalse(body["authoritative_verification"])
        self.assertFalse(body["comparison_available"])
        self.assertEqual(body["baseline"]["status"], "UNKNOWN")
        self.assertEqual(body["baseline"]["sdk_call_count"], 0)
        self.assertEqual(body["gemini"]["status"], "UNKNOWN")
        self.assertEqual(body["gemini"]["sdk_call_count"], 1)
        self.assertIsNone(body["gemini"]["response_sha256"])
        self.assertEqual(
            body["reason_code"],
            "SELF_ASSERTED_LIVE_CAPTURE_HAS_NO_AUTHORITATIVE_ATTESTATION",
        )
        self.assertNotIn("verify_documented_entrypoint.py", response.text)
        self.assertNotIn("rationale", response.text)

    def test_vertex_shaped_capture_cannot_enter_live_materiality_tier(self) -> None:
        report = self.materiality_report(test_double=False)
        report["backend"] = "vertex"
        report["validated_plan"]["metadata"]["backend"] = "vertex"
        report["validated_plan_sha256"] = sha256_json(report["validated_plan"])
        report["execution"]["plan_sha256"] = report["validated_plan_sha256"]
        with self.materiality_client(report) as client:
            response = client.get("/api/gemini-materiality")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["status"], "UNKNOWN")
        self.assertEqual(body["evidence_tier"], "OFFLINE")
        self.assertFalse(body["comparison_available"])
        self.assertEqual(
            body["reason_code"],
            "CAPTURE_CANNOT_SUPPORT_LIVE_OR_TEST_DOUBLE_TIER",
        )

    def test_materiality_forged_live_flags_fail_closed(self) -> None:
        report = self.materiality_report(test_double=False)
        report["execution"]["result_hash_matches_terminal_event"] = False
        with self.materiality_client(report) as client:
            body = client.get("/api/gemini-materiality").json()
        self.assertEqual(body["status"], "UNKNOWN")
        self.assertEqual(body["evidence_tier"], "OFFLINE")
        self.assertFalse(body["comparison_available"])
        self.assertEqual(
            body["reason_code"],
            "CAPTURE_CONTRACT_INVALID",
        )

        malformed = self.materiality_report(test_double=False)
        malformed["execution"]["receipt_sha256"] = [7]
        with self.materiality_client(malformed) as client:
            malformed_response = client.get("/api/gemini-materiality")
        self.assertEqual(malformed_response.status_code, 200)
        self.assertEqual(malformed_response.json()["status"], "UNKNOWN")
        self.assertFalse(malformed_response.json()["comparison_available"])

    def test_materiality_capture_set_count_and_total_bytes_are_bounded(self) -> None:
        count_root = Path(self.temporary.name) / "capture-count-limit"
        count_root.mkdir()
        for index in range(33):
            path = count_root / f"F06_held_out_planner_ablation-{index:02d}.json"
            path.write_bytes(canonical_bytes({"index": index}) + b"\n")
        count_app = create_app(
            fixture_root=BUILDPROOF_ROOT / "fixtures",
            state_root=Path(self.temporary.name) / "state-count-limit",
            materiality_evidence_root=count_root,
        )
        original_iterdir = Path.iterdir
        count_entries = list(original_iterdir(count_root))
        count_seen: list[Path] = []

        def count_limited_iterdir(path: Path):
            if path.resolve() == count_root.resolve():
                for entry in count_entries:
                    count_seen.append(entry)
                    yield entry
                raise AssertionError("capture scan continued after candidate 33")
            yield from original_iterdir(path)

        with patch("buildproof.web.Path.iterdir", new=count_limited_iterdir):
            with TestClient(count_app) as client:
                count_body = client.get("/api/gemini-materiality").json()
        self.assertEqual(count_body["status"], "UNKNOWN")
        self.assertEqual(count_body["reason_code"], "CAPTURE_SET_FILE_LIMIT_EXCEEDED")
        self.assertEqual(len(count_seen), 33)

        byte_root = Path(self.temporary.name) / "capture-byte-limit"
        byte_root.mkdir()
        for index in range(9):
            path = byte_root / f"F06_held_out_planner_ablation-{index:02d}.json"
            path.write_bytes(canonical_bytes({"padding": "x" * 119_000}) + b"\n")
        byte_app = create_app(
            fixture_root=BUILDPROOF_ROOT / "fixtures",
            state_root=Path(self.temporary.name) / "state-byte-limit",
            materiality_evidence_root=byte_root,
        )
        byte_entries = list(original_iterdir(byte_root))
        byte_seen: list[Path] = []

        def byte_limited_iterdir(path: Path):
            if path.resolve() == byte_root.resolve():
                for entry in byte_entries:
                    byte_seen.append(entry)
                    yield entry
                raise AssertionError("capture scan continued after total-byte limit")
            yield from original_iterdir(path)

        with patch("buildproof.web.Path.iterdir", new=byte_limited_iterdir):
            with TestClient(byte_app) as client:
                byte_body = client.get("/api/gemini-materiality").json()
        self.assertEqual(byte_body["status"], "UNKNOWN")
        self.assertEqual(byte_body["reason_code"], "CAPTURE_SET_BYTE_LIMIT_EXCEEDED")
        self.assertEqual(len(byte_seen), 9)

    def test_default_f04_interrupts_after_first_hash_bound_receipt(self) -> None:
        started = self.start_default_demo()
        self.assertEqual(started["fixture_id"], "F04_stale_readme_command")
        self.assertEqual(started["mode"], "OFFLINE")
        self.assertFalse(started["gcp_evidence"])
        self.assertFalse(started["runtime"]["gcp_evidence_verified"])
        self.assertEqual(started["status"], "INTERRUPTED_AFTER_DURABLE_CHECKPOINT")
        self.assertEqual(started["receipt_count"], 1)
        self.assertIsNone(started["result"])
        self.assertEqual(len(started["plan"]["tasks"]), 3)
        event_types = [event["event_type"] for event in started["events"]]
        self.assertEqual(event_types[0], "PLAN_ACCEPTED")
        self.assertIn("TASK_RECEIPT_COMMITTED", event_types)
        self.assertEqual(event_types[-1], "INTERRUPTION_FORCED_AFTER_CHECKPOINT")
        causal = started["causal_proof"]
        self.assertEqual(causal["status"], "PARTIAL")
        self.assertEqual(
            [step["status"] for step in causal["steps"]],
            ["PASS", "PASS", "UNKNOWN", "UNKNOWN", "UNKNOWN"],
        )
        self.assertRegex(causal["checkpoint_binding_sha256"], r"^[a-f0-9]{64}$")
        self.assertIsNone(causal["receipt_set_sha256"])
        causal_content = {key: value for key, value in causal.items() if key != "proof_sha256"}
        self.assertEqual(causal["proof_sha256"], sha256_json(causal_content))
        receipt = started["receipts"][0]
        self.assertEqual(len(receipt["receipt_sha256"]), 64)
        self.assertNotIn("argv", receipt)
        self.assertNotIn("stdout_log", receipt)
        self.assertNotIn("stderr_log", receipt)
        run_id = started["run_id"]
        self.assertTrue((self.state_root / "evidence" / run_id / "plan.json").is_file())
        self.assertFalse(
            (self.state_root / "runs" / run_id / "evidence").exists(),
            "web evidence must not duplicate run_id in a deep state path",
        )

    def test_resume_reuses_persisted_plan_and_reaches_exact_hold(self) -> None:
        started = self.start_default_demo()
        run_id = started["run_id"]
        plan_hash = started["events"][0]["payload"]["plan_sha256"]
        with patch(
            "buildproof.web.DeterministicPlanner.plan",
            side_effect=AssertionError("resume must not replan"),
        ):
            response = self.client.post(f"/api/runs/{run_id}/resume")
        self.assertEqual(response.status_code, 200, response.text)
        resumed = response.json()
        self.assertEqual(resumed["status"], "COMPLETE")
        self.assertEqual(resumed["result"]["verdict"], "HOLD")
        self.assertEqual(resumed["result"]["plan_sha256"], plan_hash)
        self.assertEqual(resumed["receipt_count"], 3)
        decisions = {
            item["requirement_id"]: (item["decision"], item["reason_code"])
            for item in resumed["result"]["requirement_verdicts"]
        }
        self.assertEqual(decisions["REQ_INVENTORY"], ("PASS", "ALL_REQUIRED_EVIDENCE_BOUND"))
        self.assertEqual(decisions["REQ_DOCUMENTED_COMMAND"], ("HOLD", "UNEXPECTED_EXIT_CODE"))
        self.assertEqual(decisions["REQ_RELEASE_SUMMARY"], ("PASS", "ALL_REQUIRED_EVIDENCE_BOUND"))
        event_types = [event["event_type"] for event in resumed["events"]]
        self.assertEqual(event_types.count("TASK_RECEIPT_COMMITTED"), 3)
        self.assertEqual(event_types.count("RESUME_SKIPPED_COMPLETED_TASK"), 1)
        causal = resumed["causal_proof"]
        self.assertEqual(causal["status"], "VERIFIED")
        self.assertEqual(
            [step["value"] for step in causal["steps"]],
            ["1 RECEIPT", "INTERRUPTED", "SKIPPED", "3 RECEIPTS", "HOLD"],
        )
        self.assertTrue(all(step["status"] == "PASS" for step in causal["steps"]))
        self.assertRegex(causal["checkpoint_binding_sha256"], r"^[a-f0-9]{64}$")
        self.assertRegex(causal["receipt_set_sha256"], r"^[a-f0-9]{64}$")
        self.assertEqual(causal["event_chain_head_sha256"], resumed["final_ledger_head_sha256"])

        before_count = len(resumed["events"])
        repeated = self.client.post(f"/api/runs/{run_id}/resume")
        self.assertEqual(repeated.status_code, 200)
        self.assertEqual(repeated.json()["status"], "ALREADY_COMPLETE")
        self.assertEqual(len(repeated.json()["events"]), before_count)

    def test_f04_causal_proof_rejects_order_binding_and_terminal_mutations(self) -> None:
        started = self.start_default_demo()
        run_id = started["run_id"]
        completed = self.client.post(f"/api/runs/{run_id}/resume").json()
        pristine = self.persisted_causal_inputs(run_id, completed["result"])
        self.assertEqual(_f04_causal_proof(**pristine)["status"], "VERIFIED")

        mutations: list[tuple[str, dict]] = []

        swapped = copy.deepcopy(pristine)
        swapped["events"][2], swapped["events"][3] = (
            swapped["events"][3],
            swapped["events"][2],
        )
        mutations.append(("event_order", swapped))

        wrong_skip_key = copy.deepcopy(pristine)
        wrong_skip_key["events"][4]["payload"]["idempotency_key"] = "0" * 64
        mutations.append(("skip_idempotency_key", wrong_skip_key))

        wrong_skip_receipt = copy.deepcopy(pristine)
        wrong_skip_receipt["events"][4]["payload"]["receipt_sha256"] = "0" * 64
        mutations.append(("skip_receipt", wrong_skip_receipt))

        missing_receipt = copy.deepcopy(pristine)
        missing_receipt["receipts"].pop()
        mutations.append(("missing_receipt", missing_receipt))

        duplicate_terminal = copy.deepcopy(pristine)
        duplicate_terminal["events"].append(copy.deepcopy(duplicate_terminal["events"][-1]))
        mutations.append(("duplicate_terminal", duplicate_terminal))

        non_object_result = copy.deepcopy(pristine)
        non_object_result["result"] = []
        mutations.append(("non_object_result", non_object_result))

        wrong_requirement = copy.deepcopy(pristine)
        documented = next(
            item
            for item in wrong_requirement["result"]["requirement_verdicts"]
            if item["requirement_id"] == "REQ_DOCUMENTED_COMMAND"
        )
        documented["reason_code"] = "ALL_REQUIRED_EVIDENCE_BOUND"
        mutations.append(("requirement_reason", wrong_requirement))

        receipt_result_mismatch = copy.deepcopy(pristine)
        documented_task = next(
            task
            for task in receipt_result_mismatch["plan"]["tasks"]
            if task["requirement_ids"] == ["REQ_DOCUMENTED_COMMAND"]
        )
        documented_receipt = next(
            receipt
            for receipt in receipt_result_mismatch["receipts"]
            if receipt["task_id"] == documented_task["task_id"]
        )
        documented_receipt["exit_code"] = 0
        unsigned_receipt = {
            key: value
            for key, value in documented_receipt.items()
            if key != "receipt_sha256"
        }
        documented_receipt["receipt_sha256"] = sha256_json(unsigned_receipt)
        documented_commit = next(
            event
            for event in receipt_result_mismatch["events"]
            if event["event_type"] == "TASK_RECEIPT_COMMITTED"
            and event["payload"]["task_id"] == documented_task["task_id"]
        )
        documented_commit["payload"]["exit_code"] = 0
        documented_commit["payload"]["receipt_sha256"] = documented_receipt[
            "receipt_sha256"
        ]
        mutations.append(("receipt_exit_vs_result_binding", receipt_result_mismatch))

        missing_artifact_binding = copy.deepcopy(pristine)
        inventory_task = next(
            task
            for task in missing_artifact_binding["plan"]["tasks"]
            if task["requirement_ids"] == ["REQ_INVENTORY"]
        )
        inventory_receipt = next(
            receipt
            for receipt in missing_artifact_binding["receipts"]
            if receipt["task_id"] == inventory_task["task_id"]
        )
        inventory_receipt["artifact_hashes"]["artifacts/inventory.json"] = "0" * 64
        unsigned_inventory = {
            key: value
            for key, value in inventory_receipt.items()
            if key != "receipt_sha256"
        }
        inventory_receipt["receipt_sha256"] = sha256_json(unsigned_inventory)
        inventory_commit = next(
            event
            for event in missing_artifact_binding["events"]
            if event["event_type"] == "TASK_RECEIPT_COMMITTED"
            and event["payload"]["task_id"] == inventory_task["task_id"]
        )
        inventory_commit["payload"]["receipt_sha256"] = inventory_receipt[
            "receipt_sha256"
        ]
        inventory_result = next(
            item
            for item in missing_artifact_binding["result"]["requirement_verdicts"]
            if item["requirement_id"] == "REQ_INVENTORY"
        )
        inventory_result["receipt_sha256"] = [inventory_receipt["receipt_sha256"]]
        missing_artifact_binding["events"][-1]["payload"]["result_sha256"] = (
            sha256_bytes(canonical_bytes(missing_artifact_binding["result"]) + b"\n")
        )
        mutations.append(("artifact_hash_vs_result_binding", missing_artifact_binding))

        wrong_log_binding = copy.deepcopy(pristine)
        summary_task = next(
            task
            for task in wrong_log_binding["plan"]["tasks"]
            if task["requirement_ids"] == ["REQ_RELEASE_SUMMARY"]
        )
        summary_receipt = next(
            receipt
            for receipt in wrong_log_binding["receipts"]
            if receipt["task_id"] == summary_task["task_id"]
        )
        summary_receipt["stdout_sha256"] = "0" * 64
        unsigned_summary = {
            key: value
            for key, value in summary_receipt.items()
            if key != "receipt_sha256"
        }
        summary_receipt["receipt_sha256"] = sha256_json(unsigned_summary)
        summary_commit = next(
            event
            for event in wrong_log_binding["events"]
            if event["event_type"] == "TASK_RECEIPT_COMMITTED"
            and event["payload"]["task_id"] == summary_task["task_id"]
        )
        summary_commit["payload"]["receipt_sha256"] = summary_receipt[
            "receipt_sha256"
        ]
        summary_result = next(
            item
            for item in wrong_log_binding["result"]["requirement_verdicts"]
            if item["requirement_id"] == "REQ_RELEASE_SUMMARY"
        )
        summary_result["receipt_sha256"] = [summary_receipt["receipt_sha256"]]
        wrong_log_binding["events"][-1]["payload"]["result_sha256"] = sha256_bytes(
            canonical_bytes(wrong_log_binding["result"]) + b"\n"
        )
        mutations.append(("log_hash_vs_result_binding", wrong_log_binding))

        wrong_preterminal_head = copy.deepcopy(pristine)
        wrong_preterminal_head["result"]["ledger_head_before_verdict_sha256"] = "0" * 64
        mutations.append(("preterminal_head", wrong_preterminal_head))

        for label, mutated in mutations:
            with self.subTest(label=label):
                proof = _f04_causal_proof(**mutated)
                self.assertEqual(proof["status"], "HOLD")
                self.assertEqual(
                    proof["reason_code"],
                    "CAUSAL_ORDER_OR_BINDING_NOT_PROVEN",
                )
                self.assertTrue(all(step["status"] == "HOLD" for step in proof["steps"]))

    def test_deep_external_state_preserves_bounded_receipts_across_app_restart(
        self,
    ) -> None:
        dummy_run_id = "a" * 32
        legacy_task_1 = (
            Path("evidence")
            / dummy_run_id
            / "receipt_task_01_req_inventory.json"
        )
        legacy_task_2 = (
            Path("evidence")
            / dummy_run_id
            / "receipt_task_02_req_documented_command.json"
        )
        with tempfile.TemporaryDirectory() as temporary:
            external_root = Path(temporary).resolve()
            target_legacy_task_2_length = 262
            padding_length = (
                target_legacy_task_2_length
                - len(str(external_root))
                - len(str(legacy_task_2))
                - 2
            )
            if not 1 <= padding_length <= 200:
                self.skipTest("temporary root cannot model the Windows MAX_PATH boundary")
            state_root = external_root / ("s" * padding_length)
            with self.assertRaises(ValueError):
                state_root.relative_to(BUILDPROOF_ROOT.resolve())

            self.assertEqual(
                len(str(state_root / legacy_task_1)),
                253,
                "the legacy first receipt must remain below the reproduced failure",
            )
            self.assertEqual(len(str(state_root / legacy_task_2)), 262)

            first_app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=state_root,
                enable_live_gemini=False,
            )
            with TestClient(first_app) as first_client:
                started_response = first_client.post("/api/runs", json={})
                self.assertEqual(started_response.status_code, 200, started_response.text)
                started = started_response.json()
            run_id = started["run_id"]
            self.assertEqual(started["status"], "INTERRUPTED_AFTER_DURABLE_CHECKPOINT")
            run_evidence = state_root / "evidence" / run_id
            first_receipt = run_evidence / _receipt_locator("task_01_req_inventory")
            self.assertTrue(first_receipt.is_file())
            first_receipt_bytes = first_receipt.read_bytes()

            second_app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=state_root,
                enable_live_gemini=False,
            )
            with TestClient(second_app) as second_client:
                resumed_response = second_client.post(f"/api/runs/{run_id}/resume")
                self.assertEqual(resumed_response.status_code, 200, resumed_response.text)
                resumed = resumed_response.json()

            self.assertEqual(resumed["status"], "COMPLETE")
            self.assertEqual(resumed["result"]["verdict"], "HOLD")
            self.assertEqual(resumed["receipt_count"], 3)
            self.assertEqual(first_receipt.read_bytes(), first_receipt_bytes)
            expected_receipts = {
                _receipt_locator(task["task_id"]) for task in resumed["plan"]["tasks"]
            }
            observed_receipts = {path.name for path in run_evidence.glob("receipt_*.json")}
            self.assertEqual(observed_receipts, expected_receipts)
            self.assertTrue(
                all(len(str(run_evidence / name)) < 260 for name in observed_receipts)
            )
            self.assertFalse(any("task_" in name for name in observed_receipts))

    def test_inspect_is_hash_checked_and_contains_no_host_command_path(self) -> None:
        started = self.start_default_demo()
        run_id = started["run_id"]
        completed = self.client.post(f"/api/runs/{run_id}/resume")
        self.assertEqual(completed.status_code, 200, completed.text)
        inspected = self.client.get(f"/api/runs/{run_id}/inspect")
        self.assertEqual(inspected.status_code, 200, inspected.text)
        body = inspected.json()
        self.assertEqual(
            body["final_ledger_head_sha256"],
            body["events"][-1]["event_sha256"],
        )
        terminal = body["events"][-1]
        self.assertEqual(terminal["event_type"], "RUN_VERDICT_EMITTED")
        self.assertEqual(
            terminal["payload"]["result_sha256"],
            sha256_bytes(canonical_bytes(body["result"]) + b"\n"),
        )
        self.assertEqual(
            body["result"]["ledger_head_before_verdict_sha256"],
            body["events"][-2]["event_sha256"],
        )
        self.assertNotIn(sys.executable, inspected.text)

    def test_cloud_runtime_emits_sanitized_start_inspect_resume_observations(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            "os.environ",
            {
                "K_SERVICE": "buildproof-taskmaster",
                "K_REVISION": "buildproof-taskmaster-00001-abc",
                "K_CONFIGURATION": "buildproof-taskmaster",
            },
            clear=False,
        ), patch("sys.stdout", new_callable=io.StringIO) as output:
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                enable_live_gemini=False,
            )
            with TestClient(app) as client:
                started = client.post("/api/runs", json={}).json()
                run_id = started["run_id"]
                inspected = client.get(f"/api/runs/{run_id}/inspect")
                self.assertEqual(inspected.status_code, 200, inspected.text)
                resumed = client.post(f"/api/runs/{run_id}/resume")
                self.assertEqual(resumed.status_code, 200, resumed.text)

        observations = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(
            [item["action"] for item in observations],
            [
                "START_RUN_RETURNED",
                "INSPECT_RUN_RETURNED",
                "RESUME_RUN_RETURNED",
            ],
        )
        self.assertTrue(
            all(item["buildproof_event"] == STRUCTURED_RUN_EVENT for item in observations)
        )
        self.assertTrue(all(item["fixture_id"] == "F04_stale_readme_command" for item in observations))
        self.assertTrue(all(item["run_id"] == run_id for item in observations))
        for item in observations:
            content = {key: value for key, value in item.items() if key != "observation_sha256"}
            self.assertEqual(item["observation_sha256"], sha256_json(content))
        self.assertEqual(observations[0]["receipt_count"], 1)
        self.assertEqual(observations[0]["status"], "INTERRUPTED_AFTER_DURABLE_CHECKPOINT")
        self.assertIsNone(observations[0]["verdict"])
        final = observations[-1]
        self.assertEqual(final["status"], "COMPLETE")
        self.assertEqual(final["receipt_count"], 3)
        self.assertEqual(final["verdict"], "HOLD")
        self.assertEqual(
            [(item["requirement_id"], item["decision"]) for item in final["requirement_decisions"]],
            [
                ("REQ_INVENTORY", "PASS"),
                ("REQ_DOCUMENTED_COMMAND", "HOLD"),
                ("REQ_RELEASE_SUMMARY", "PASS"),
            ],
        )
        serialized = output.getvalue()
        self.assertNotIn(str(Path(temporary)), serialized)
        self.assertNotIn("argv", serialized)

    def test_unknown_fixture_and_extra_fields_fail_closed(self) -> None:
        traversal = self.client.post(
            "/api/runs",
            json={"fixture_id": "../../outside"},
        )
        self.assertEqual(traversal.status_code, 404)
        self.assertEqual(traversal.json()["detail"]["code"], "FIXTURE_NOT_ALLOWLISTED")
        self.assertFalse((self.state_root.parent / "outside").exists())

        extra = self.client.post("/api/runs", json={"arbitrary_path": "fixtures/F01"})
        self.assertEqual(extra.status_code, 422)
        self.assertEqual(self.client.get("/api/runs/not-a-run/inspect").status_code, 404)

    def test_live_gemini_requires_explicit_operator_enablement(self) -> None:
        response = self.client.post(
            "/api/runs",
            json={"planner_mode": "LIVE_GEMINI"},
        )
        self.assertEqual(response.status_code, 409)
        self.assertEqual(
            response.json()["detail"]["code"],
            "LIVE_GEMINI_DISABLED_BY_OPERATOR",
        )

    def test_live_mode_uses_canonical_model_env_and_held_out_fixture_is_not_web_runnable(self) -> None:
        held_out = self.client.post(
            "/api/runs",
            json={"fixture_id": "F06_held_out_planner_ablation"},
        )
        self.assertEqual(held_out.status_code, 404)
        self.assertEqual(held_out.json()["detail"]["code"], "FIXTURE_NOT_ALLOWLISTED")

        expected_model = "gemini-3.5-contract-test"
        expected_project = "buildproof-contract-12345"
        expected_project_alias = sha256_bytes(expected_project.encode("utf-8"))

        def fake_live_plan(checklist, fixture_root):
            baseline = DeterministicPlanner().plan(checklist, fixture_root)
            value = baseline.to_dict()
            value.update(
                {
                    "planner_mode": "LIVE_GEMINI",
                    "model": expected_model,
                    "framework": "Google GenAI SDK",
                    "metadata": {
                        "configured_project_binding": (
                            "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
                        ),
                        "configured_project_id_sha256": expected_project_alias,
                        "eligible_stack_evidence": False,
                        "test_double": True,
                    },
                }
            )
            return Plan.from_dict(value)

        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            "os.environ",
            {
                "BUILDPROOF_GEMINI_MODEL": expected_model,
                "GOOGLE_CLOUD_PROJECT": expected_project,
            },
            clear=False,
        ), patch("buildproof.web.GenAIPlanner") as planner_class:
            planner_class.return_value.plan.side_effect = fake_live_plan
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                enable_live_gemini=True,
            )
            with TestClient(app) as client:
                response = client.post(
                    "/api/runs",
                    json={
                        "fixture_id": "F01_clean_python_cli",
                        "planner_mode": "LIVE_GEMINI",
                        "failpoint": "NONE",
                    },
                )
            self.assertEqual(response.status_code, 200, response.text)
            planner_class.assert_called_once_with(model=expected_model)
            self.assertEqual(response.json()["mode"], "LIVE_GEMINI")
            self.assertFalse(response.json()["gcp_evidence"])
            self.assertTrue(response.json()["plan"]["metadata"]["test_double"])
            self.assertFalse(
                response.json()["plan"]["metadata"]["eligible_stack_evidence"]
            )
            self.assertEqual(
                response.json()["plan"]["metadata"]["configured_project_id_sha256"],
                expected_project_alias,
            )
            self.assertEqual(
                response.json()["plan"]["metadata"]["configured_project_binding"],
                "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
            )
            self.assertNotIn(expected_project, response.text)

    def test_public_plan_drops_raw_or_malformed_project_binding(self) -> None:
        fixture_root = BUILDPROOF_ROOT / "fixtures" / "F01_clean_python_cli"
        checklist = Checklist.load(fixture_root / "checklist.json")
        value = DeterministicPlanner().plan(checklist, fixture_root).to_dict()
        value["metadata"] = {
            **value["metadata"],
            "configured_project_id_sha256": "raw-project-id-not-a-hash",
            "configured_project_binding": "UNTRUSTED_BINDING",
        }
        rendered = _public_plan(Plan.from_dict(value))
        self.assertNotIn("configured_project_id_sha256", rendered["metadata"])
        self.assertNotIn("configured_project_binding", rendered["metadata"])
        self.assertNotIn("raw-project-id-not-a-hash", json.dumps(rendered))

    def test_public_plan_never_publishes_model_rationale_text(self) -> None:
        fixture_root = BUILDPROOF_ROOT / "fixtures" / "F01_clean_python_cli"
        checklist = Checklist.load(fixture_root / "checklist.json")
        value = DeterministicPlanner().plan(checklist, fixture_root).to_dict()

        untrusted_values = (
            "ordinary model-authored explanation",
            "authorization: " + "Bear" + "er should-never-reach-the-DOM",
            "gh" + "p_" + "1234567890abcdefghijklmnopqrstuvwxyz",
            "access" + "_token=should-never-reach-the-DOM",
            "line one\n" + "x" * 400,
        )
        for untrusted in untrusted_values:
            with self.subTest(untrusted=untrusted[:24]):
                candidate = copy.deepcopy(value)
                candidate["tasks"][0]["rationale"] = untrusted
                rendered = _public_plan(Plan.from_dict(candidate))
                self.assertEqual(
                    rendered["tasks"][0]["rationale"],
                    "REDACTED_UNTRUSTED_TEXT",
                )
                self.assertNotIn(untrusted, json.dumps(rendered))

    def test_live_mode_rejects_ineligible_config_before_provider_call(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            "os.environ",
            {
                "BUILDPROOF_GEMINI_MODEL": "gemini-2.5-pro",
                "BUILDPROOF_GEMINI_BACKEND": "gemini_api",
            },
            clear=False,
        ):
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                enable_live_gemini=True,
            )
            with TestClient(app) as client:
                response = client.post(
                    "/api/runs",
                    json={
                        "fixture_id": "F01_clean_python_cli",
                        "planner_mode": "LIVE_GEMINI",
                    },
                )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json()["detail"]["code"],
            "LIVE_GEMINI_CONFIGURATION_REJECTED",
        )

    def test_ui_is_non_chat_and_uses_safe_dom_rendering(self) -> None:
        index = self.client.get("/")
        self.assertEqual(index.status_code, 200)
        lowered = index.text.lower()
        self.assertNotIn("<textarea", lowered)
        self.assertNotIn("contenteditable", lowered)
        self.assertNotIn('type="text"', lowered)
        self.assertIn("Why Gemini mattered", index.text)
        self.assertIn('id="materiality-capture-status"', index.text)
        self.assertIn('id="materiality-call-count"', index.text)
        self.assertNotIn("PASS · FALSE POSITIVE", index.text)
        self.assertIn('id="f04-causal-strip"', index.text)
        self.assertIn('data-causal="first-receipt"', index.text)
        self.assertIn('data-causal="skip"', index.text)
        self.assertIn("Receipt → interrupt → resume → HOLD", index.text)
        self.assertIn('aria-live="polite"', index.text)
        self.assertNotIn('class="flow"', index.text)
        script = self.client.get("/static/app.js")
        self.assertEqual(script.status_code, 200)
        self.assertNotIn("innerHTML", script.text)
        self.assertIn("task.rationale", script.text)
        self.assertIn("slice(0, 240)", script.text)
        self.assertIn("renderGeminiMateriality", script.text)
        self.assertIn("renderCausalStrip", script.text)
        self.assertIn("data?.causal_proof", script.text)
        self.assertNotIn("receiptsBeforeInterruption", script.text)
        self.assertNotIn("skipCount", script.text)
        self.assertNotIn(".flow-step", script.text)
        self.assertIn("ZERO_COST_ONLY provider gate", script.text)
        self.assertNotIn("enables credentials and cost", script.text)
        styles = self.client.get("/static/styles.css")
        self.assertEqual(styles.status_code, 200)
        self.assertIn(":focus-visible", styles.text)


if __name__ == "__main__":
    unittest.main()
