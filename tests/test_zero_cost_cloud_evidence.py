from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json
from scripts.capture_zero_cost_cloud_evidence import (
    EXACT_LIVE_APPROVAL,
    EXPECTED_DECISIONS,
    PUBLIC_PLAN_ACCEPTED_KEYS,
    PUBLIC_RECEIPT_KEYS,
    ZeroCostEvidenceGateError,
    _AuthorizedReadClient,
    _classify_evidence,
    _normalize_firestore,
    _verify_receipts,
    _verify_task_receipt_bindings,
    capture_zero_cost_cloud_evidence,
    main as capture_main,
)


COMMIT = "a" * 40
PROJECT = "jan-buildproof-free-123"
RUN_ID = "b" * 32
DATABASE = "(default)"
NAMESPACE = "buildproof_demo_v1"
BASE_URL = "http://127.0.0.1:8765"
SECRET = "AIza" + "UnitTestSecretNeverPersist0123456789"
HOST_PATH = "C:\\Users\\jan\\private\\credentials.json"
STAMP = "2026-08-27T08:00:00Z"


def _fs_value(value):
    if value is None:
        return {"nullValue": None}
    if type(value) is bool:
        return {"booleanValue": value}
    if type(value) is int:
        return {"integerValue": str(value)}
    if type(value) is float:
        return {"doubleValue": value}
    if isinstance(value, str):
        return {"stringValue": value}
    if isinstance(value, list):
        return {"arrayValue": {"values": [_fs_value(item) for item in value]}}
    if isinstance(value, dict):
        return {
            "mapValue": {
                "fields": {key: _fs_value(item) for key, item in value.items()}
            }
        }
    raise TypeError(value)


def _document(path: str, fields: dict) -> dict:
    return {
        "name": (
            f"projects/{PROJECT}/databases/{DATABASE}/documents/{path}"
        ),
        "fields": {key: _fs_value(value) for key, value in fields.items()},
        "createTime": STAMP,
        "updateTime": STAMP,
        "secret_server_extra": SECRET,
    }


def _receipt(
    task: dict,
    *,
    exit_code: int,
    plan_sha256: str,
    previous_event_sha256: str,
) -> dict:
    fixture_sha256 = "8" * 64
    checklist_sha256 = "9" * 64
    key = sha256_json(
        {
            "run_id": RUN_ID,
            "task": task,
            "fixture_sha256": fixture_sha256,
            "checklist_sha256": checklist_sha256,
            "plan_sha256": plan_sha256,
        }
    )
    unsigned = {
        "schema_version": 1,
        "run_id": RUN_ID,
        "fixture_id": "F04_stale_readme_command",
        "fixture_sha256": fixture_sha256,
        "checklist_sha256": checklist_sha256,
        "plan_sha256": plan_sha256,
        "task_id": task["task_id"],
        "idempotency_key": key,
        "previous_event_sha256": previous_event_sha256,
        "command_sha256": sha256_json(task["command"]),
        "requirement_ids": task["requirement_ids"],
        "started_unix_ns": 1_000_000,
        "completed_unix_ns": 2_000_000,
        "exit_code": exit_code,
        "timed_out": False,
        "duration_ms": 12,
        "stdout_sha256": "3" * 64,
        "stderr_sha256": "4" * 64,
        "artifact_hashes": {"owned.txt": "5" * 64},
        "redaction_count": 0,
        "argv": ["do-not-persist", HOST_PATH],
        "provider_extra_v5": SECRET,
    }
    return {**unsigned, "receipt_sha256": sha256_json(unsigned)}


def _append_event(events: list[dict], event_type: str, payload: dict) -> dict:
    sequence = len(events) + 1
    previous = events[-1]["event_sha256"] if events else "0" * 64
    envelope = {
        "run_id": RUN_ID,
        "sequence": sequence,
        "event_type": event_type,
        "payload": payload,
        "previous_sha256": previous,
    }
    event = {**envelope, "event_sha256": sha256_json(envelope)}
    events.append(event)
    return event


def _public_event(event: dict) -> dict:
    payload = event["payload"]
    if event["event_type"] == "PLAN_ACCEPTED":
        payload = {key: payload[key] for key in PUBLIC_PLAN_ACCEPTED_KEYS if key in payload}
    return {
        "sequence": event["sequence"],
        "event_type": event["event_type"],
        "payload": payload,
        "previous_sha256": event["previous_sha256"],
        "event_sha256": event["event_sha256"],
        "future_top_level_v5": "ignored",
    }


def _public_receipt(receipt: dict) -> dict:
    return {
        **{key: receipt[key] for key in PUBLIC_RECEIPT_KEYS if key in receipt},
        "future_public_v5": "ignored",
    }


def _fixture(
    *,
    test_double: bool = False,
    documented_command: list[str] | None = None,
) -> tuple[dict, dict]:
    tasks = [
        {
            "task_id": "task_01_req_inventory",
            "requirement_ids": ["REQ_INVENTORY"],
            "command": [
                "{python}",
                "inspect_repo.py",
                "--output",
                "artifacts/inventory.json",
            ],
            "future_task_v5": True,
        },
        {
            "task_id": "task_02_req_documented_command",
            "requirement_ids": ["REQ_DOCUMENTED_COMMAND"],
            "command": documented_command or ["{python}", "verify_readme.py"],
            "future_task_v5": True,
        },
        {
            "task_id": "task_03_req_release_summary",
            "requirement_ids": ["REQ_RELEASE_SUMMARY"],
            "command": [
                "{python}",
                "summarize.py",
                "--output",
                "artifacts/summary.json",
            ],
            "future_task_v5": True,
        },
    ]
    plan = {
        "schema_version": 1,
        "planner_mode": "LIVE_GEMINI",
        "model": "gemini-3.5-flash",
        "framework": "Google GenAI SDK",
        "tasks": tasks,
        "response_sha256": "6" * 64,
        "metadata": {
            "backend": "gemini_api",
            "sdk": "google-genai",
            "eligible_stack_evidence": True,
            "test_double": test_double,
            "configured_project_id_sha256": sha256_bytes(PROJECT.encode()),
            "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
            "response_id_sha256": "7" * 64,
            "future_metadata_v5": True,
        },
    }
    plan_sha = sha256_json(plan)
    events: list[dict] = []
    _append_event(
        events,
        "PLAN_ACCEPTED",
        {
            "fixture_id": "F04_stale_readme_command",
            "fixture_sha256": "8" * 64,
            "checklist_sha256": "9" * 64,
            "plan_sha256": plan_sha,
            "planner_mode": "LIVE_GEMINI",
            "model": "gemini-3.5-flash",
            "framework": "Google GenAI SDK",
            "plan": plan,
        },
    )
    receipts: list[dict] = []
    for index, (task, exit_code) in enumerate(zip(tasks, (0, 1, 0), strict=True)):
        key = sha256_json(
            {
                "run_id": RUN_ID,
                "task": task,
                "fixture_sha256": "8" * 64,
                "checklist_sha256": "9" * 64,
                "plan_sha256": plan_sha,
            }
        )
        started = _append_event(
            events,
            "TASK_STARTED",
            {"task_id": task["task_id"], "idempotency_key": key},
        )
        receipt = _receipt(
            task,
            exit_code=exit_code,
            plan_sha256=plan_sha,
            previous_event_sha256=started["event_sha256"],
        )
        receipts.append(receipt)
        _append_event(
            events,
            "TASK_RECEIPT_COMMITTED",
            {
                "task_id": receipt["task_id"],
                "idempotency_key": receipt["idempotency_key"],
                "receipt_sha256": receipt["receipt_sha256"],
                "exit_code": receipt["exit_code"],
            },
        )
        if index == 0:
            _append_event(
                events,
                "INTERRUPTION_FORCED_AFTER_CHECKPOINT",
                {
                    "task_id": receipt["task_id"],
                    "receipt_sha256": receipt["receipt_sha256"],
                },
            )
            _append_event(
                events,
                "RESUME_SKIPPED_COMPLETED_TASK",
                {
                    "task_id": receipt["task_id"],
                    "idempotency_key": receipt["idempotency_key"],
                    "receipt_sha256": receipt["receipt_sha256"],
                },
            )
    detailed_decisions = [
        {
            **decision,
            "task_ids": [receipts[index]["task_id"]],
            "receipt_sha256": [receipts[index]["receipt_sha256"]],
            "exit_codes": [receipts[index]["exit_code"]],
            "log_sha256": [
                {"stdout": receipts[index]["stdout_sha256"], "stderr": receipts[index]["stderr_sha256"]}
            ],
        }
        for index, decision in enumerate(EXPECTED_DECISIONS)
    ]
    result = {
        "run_id": RUN_ID,
        "fixture_id": "F04_stale_readme_command",
        "verdict": "HOLD",
        "requirement_verdicts": detailed_decisions,
        "plan_sha256": plan_sha,
        "ledger_head_before_verdict_sha256": events[-1]["event_sha256"],
        "receipt_count": 3,
        "planner_mode": "LIVE_GEMINI",
        "evidence_scope": "LIVE_GEMINI_FIRESTORE_EXECUTION",
    }
    result_sha = sha256_bytes(canonical_bytes(result) + b"\n")
    _append_event(events, "RUN_VERDICT_EMITTED", {"result_sha256": result_sha})
    run_path = f"{NAMESPACE}_runs/{RUN_ID}"
    firestore = {
        "run_document": _document(
            run_path,
            {
                "run_id": RUN_ID,
                "fixture_id": "F04_stale_readme_command",
                "head_sequence": len(events),
                "head_sha256": events[-1]["event_sha256"],
                "context_json": json.dumps({"secret": SECRET}),
            },
        ),
        "event_documents": [
            _document(
                f"{run_path}/events/{event['sequence']:08d}",
                {
                    "run_id": RUN_ID,
                    "sequence": event["sequence"],
                    "event_type": event["event_type"],
                    "payload_json": canonical_bytes(event["payload"]).decode(),
                    "previous_sha256": event["previous_sha256"],
                    "event_sha256": event["event_sha256"],
                    "raw_secret_extra": SECRET,
                },
            )
            for event in events
        ],
        "receipt_documents": [
            _document(
                f"{run_path}/receipts/{receipt['task_id']}",
                {
                    "task_id": receipt["task_id"],
                    "idempotency_key": receipt["idempotency_key"],
                    "receipt_json": canonical_bytes(receipt).decode(),
                    "receipt_sha256": receipt["receipt_sha256"],
                    "raw_secret_extra": SECRET,
                },
            )
            for receipt in receipts
        ],
        "observed_at_utc": STAMP,
        "application_request_count": 3,
        "raw_secret_extra": SECRET,
    }
    public_metadata = {
        key: plan["metadata"][key]
        for key in (
            "backend",
            "configured_project_binding",
            "configured_project_id_sha256",
            "eligible_stack_evidence",
            "response_id_sha256",
            "sdk",
            "test_double",
        )
    }
    inspect = {
        "snapshot": {
            "run_id": RUN_ID,
            "fixture_id": "F04_stale_readme_command",
            "status": "COMPLETE",
            "mode": "LIVE_GEMINI",
            "planner_mode": "LIVE_GEMINI",
            "model": "gemini-3.5-flash",
            "framework": "Google GenAI SDK",
            "final_ledger_head_sha256": events[-1]["event_sha256"],
            "plan": {**plan, "metadata": public_metadata},
            "receipt_count": 3,
            "ledger_configuration": {
                "backend": "firestore",
                "project_alias_sha256": sha256_bytes(PROJECT.encode()),
                "database": DATABASE,
                "namespace": NAMESPACE,
                "configuration_is_evidence": False,
                "gcp_evidence_verified": False,
                "future_ledger_v5": "ignored",
            },
            "receipts": [_public_receipt(receipt) for receipt in receipts],
            "events": [_public_event(event) for event in events],
            "result": result,
            "future_snapshot_v5": {"secret": SECRET},
        },
        "observed_at_utc": STAMP,
        "application_request_count": 1,
        "raw_secret_extra": SECRET,
    }
    return firestore, inspect


def _provenance(*, clean: bool = True):
    def probe(_root: Path, expected: str):
        return {
            "repository_detected": True,
            "repository_root_matches": True,
            "head_commit": COMMIT,
            "expected_commit": expected,
            "head_matches_expected_commit": expected == COMMIT,
            "clean": clean,
            "dirty_entry_count": 0 if clean else 1,
            "eligible": clean and expected == COMMIT,
            "host_path": HOST_PATH,
            "secret": SECRET,
        }

    return probe


class FakeProbes:
    def __init__(
        self,
        *,
        billing_before: object = False,
        billing_after: object = False,
        firestore: dict | None = None,
        inspect: dict | None = None,
    ) -> None:
        default_firestore, default_inspect = _fixture()
        self.firestore_value = firestore or default_firestore
        self.inspect_value = inspect or default_inspect
        self.billing_values = {"before": billing_before, "after": billing_after}
        self.calls: list[tuple] = []

    def billing(self, project: str, phase: str):
        self.calls.append(("billing", project, phase))
        enabled = self.billing_values[phase]
        body = {
            "name": f"projects/{project}/billingInfo",
            "projectId": project,
            "billingEnabled": enabled,
            "secret": SECRET,
            "host_path": HOST_PATH,
        }
        if enabled == "UNKNOWN":
            body.pop("billingEnabled")
        return {
            "raw": body,
            "observed_at_utc": STAMP,
            "application_request_count": 1,
        }

    def firestore(self, project: str, database: str, namespace: str, run_id: str):
        self.calls.append(("firestore", project, database, namespace, run_id))
        return copy.deepcopy(self.firestore_value)

    def inspect(self, base_url: str, run_id: str):
        self.calls.append(("inspect", base_url, run_id))
        return copy.deepcopy(self.inspect_value)


class ZeroCostCloudEvidenceTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _capture(self, probes: FakeProbes | None = None, **overrides):
        fake = probes or FakeProbes()
        values = {
            "repo_root": self.root,
            "output": "evidence/live/zero_cost_cloud-test.json",
            "execute_live_reads": True,
            "expected_commit": COMMIT,
            "project": PROJECT,
            "database": DATABASE,
            "namespace": NAMESPACE,
            "run_id": RUN_ID,
            "base_url": BASE_URL,
            "approval": EXACT_LIVE_APPROVAL,
            "provenance_probe": _provenance(),
            "billing_probe": fake.billing,
            "firestore_probe": fake.firestore,
            "inspect_probe": fake.inspect,
        }
        values.update(overrides)
        return capture_zero_cost_cloud_evidence(**values)

    def test_preflight_is_canonical_without_network_or_subprocess(self) -> None:
        with (
            patch("scripts.capture_zero_cost_cloud_evidence.subprocess.run") as process,
            patch("scripts.capture_zero_cost_cloud_evidence._AuthorizedReadClient") as network,
            patch("scripts.capture_zero_cost_cloud_evidence._loopback_inspect") as loopback,
            patch("scripts.capture_zero_cost_cloud_evidence._git_snapshot") as git,
        ):
            report = capture_zero_cost_cloud_evidence(repo_root=self.root)
        process.assert_not_called()
        network.assert_not_called()
        loopback.assert_not_called()
        git.assert_not_called()
        self.assertEqual(report["status"], "PREFLIGHT_NO_NETWORK_OR_SUBPROCESS")
        self.assertEqual(report["network_request_count"], 0)
        self.assertTrue(report["network_request_count_instrumented"])
        self.assertEqual(report["application_http_get_request_count"], 0)
        self.assertEqual(report["subprocess_invocation_count"], 0)
        self.assertFalse(report["eligible_zero_cost_cloud_evidence"])
        self.assertFalse(report["eligible_firestore_evidence"])
        self.assertFalse(report["zero_cost_stack_verified"])
        self.assertEqual(report["submission_qualification_status"], "HOLD")
        self.assertEqual(
            report["submission_qualification_reason"],
            "PREFLIGHT_HAS_NO_LIVE_EVIDENCE",
        )
        self.assertFalse(report["recomputable_workflow_projections_present"])
        raw = (self.root / "evidence/live/zero_cost_cloud-preflight.json").read_bytes()
        self.assertEqual(raw, canonical_bytes(json.loads(raw)) + b"\n")

    def test_real_reads_can_only_classify_firestore_not_zero_cost_stack(self) -> None:
        classification = _classify_evidence(
            stable=True, seam_used=False, test_double=False
        )
        self.assertEqual(
            classification["status"],
            "FIRESTORE_READ_VERIFIED_BILLING_DISABLED_AT_CAPTURE",
        )
        self.assertTrue(classification["eligible_firestore_evidence"])
        self.assertTrue(classification["gcp_evidence_verified"])
        self.assertFalse(classification["eligible_zero_cost_cloud_evidence"])
        self.assertFalse(classification["zero_cost_stack_verified"])
        self.assertEqual(classification["submission_qualification_status"], "HOLD")
        self.assertIn(
            "BILLING_WINDOW_DOES_NOT_ENCLOSE_F06_AND_F04",
            classification["submission_qualification_reason"],
        )

    def test_partial_live_capture_returns_nonzero_to_shell_automation(self) -> None:
        partial = {
            "status": "FIRESTORE_READ_VERIFIED_BILLING_DISABLED_AT_CAPTURE",
            "submission_qualification_status": "HOLD",
        }
        with (
            patch(
                "scripts.capture_zero_cost_cloud_evidence.capture_zero_cost_cloud_evidence",
                return_value=partial,
            ),
            patch("scripts.capture_zero_cost_cloud_evidence.sys.stdout") as stdout,
        ):
            self.assertEqual(capture_main([]), 1)
        stdout.buffer.write.assert_called_once()

    def test_cloud_billing_uses_exact_project_billing_info_get(self) -> None:
        client = object.__new__(_AuthorizedReadClient)
        client.external_get_count = 0
        observed_urls: list[str] = []

        def fake_get(url: str, *, label: str):
            observed_urls.append(url)
            client.external_get_count += 1
            self.assertIn("Cloud Billing before", label)
            return {"billingEnabled": False}

        client.get_json = fake_get
        value = client.billing(PROJECT, "before")
        self.assertEqual(
            observed_urls,
            [
                "https://cloudbilling.googleapis.com/v1/projects/"
                f"{PROJECT}/billingInfo"
            ],
        )
        self.assertEqual(value["application_request_count"], 1)

    def test_cloud_billing_403_is_unknown_and_fails_closed(self) -> None:
        class ForbiddenResponse:
            status_code = 403
            content = b'{"error":{"message":"private"}}'

        class ForbiddenSession:
            def get(self, _url: str, *, timeout: int, allow_redirects: bool):
                self.timeout = timeout
                self.allow_redirects = allow_redirects
                return ForbiddenResponse()

        client = object.__new__(_AuthorizedReadClient)
        client.external_get_count = 0
        client._session = ForbiddenSession()
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "non-200"):
            client.billing(PROJECT, "before")
        self.assertEqual(client.external_get_count, 1)
        self.assertFalse(client._session.allow_redirects)

    def test_firestore_collection_never_paginates_beyond_one_bounded_read(self) -> None:
        client = object.__new__(_AuthorizedReadClient)
        calls = 0

        def fake_get(_url: str, *, label: str):
            nonlocal calls
            calls += 1
            self.assertIn("events", label)
            return {"documents": [], "nextPageToken": "would-cost-another-read"}

        client.get_json = fake_get
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "one-read ZERO_COST"):
            client._list_documents("https://example.invalid", "run/events", "events")
        self.assertEqual(calls, 1)

    def test_valid_fake_checks_every_binding_but_is_never_evidence(self) -> None:
        probes = FakeProbes()
        report = self._capture(probes)
        self.assertEqual(
            [call[0] for call in probes.calls],
            ["billing", "firestore", "inspect", "billing"],
        )
        self.assertEqual(report["status"], "TEST_DOUBLE_NOT_EVIDENCE")
        self.assertTrue(report["test_double_used"])
        self.assertFalse(report["eligible_zero_cost_cloud_evidence"])
        self.assertFalse(report["eligible_firestore_evidence"])
        self.assertFalse(report["zero_cost_stack_verified"])
        self.assertFalse(report["gcp_evidence_verified"])
        self.assertEqual(report["submission_qualification_status"], "HOLD")
        self.assertEqual(
            report["submission_qualification_reason"],
            "TEST_DOUBLE_NOT_EVIDENCE",
        )
        self.assertFalse(report["recomputable_workflow_projections_present"])
        self.assertIsNone(report["qualifying_projection_schema_version"])
        self.assertIsNone(report["external_actions"]["cloud_writes"])
        self.assertEqual(report["simulated_read_only_requests"], 6)
        self.assertIsNone(report["application_http_get_request_count"])
        self.assertFalse(report["application_http_get_request_count_instrumented"])
        self.assertIsNone(report["network_request_count"])
        self.assertFalse(report["network_request_count_instrumented"])
        self.assertEqual(report["record_sha256"], sha256_json(report["record"]))
        binding = report["record"]["run_binding"]
        self.assertEqual(binding["status"], "COMPLETE")
        self.assertEqual(binding["verdict"], "HOLD")
        self.assertEqual(binding["receipt_count"], 3)
        self.assertEqual(binding["interruption_event_count"], 1)
        self.assertEqual(binding["resume_skip_event_count"], 1)
        self.assertTrue(binding["adaptive_direct_verifier_selected"])
        self.assertFalse(binding["shallow_handoff_check_selected"])
        first = binding["first_receipt_checkpoint_binding"]
        self.assertEqual(first["task_id"], "task_01_req_inventory")
        self.assertEqual(len(first["idempotency_key"]), 64)
        self.assertEqual(len(first["receipt_sha256"]), 64)
        unsigned = {key: value for key, value in first.items() if key != "binding_sha256"}
        self.assertEqual(first["binding_sha256"], sha256_json(unsigned))
        self.assertEqual(
            report["record"]["billing_workflow_enclosure"],
            {
                "capture_started_after_existing_f04_completed": True,
                "f06_call_enclosed": False,
                "f04_workflow_enclosed": False,
            },
        )
        self.assertIsNone(
            report["record"]["recomputable_workflow_projections"]
        )

    def test_first_receipt_idempotency_must_match_commit_interrupt_and_skip(self) -> None:
        firestore_raw, _inspect = _fixture()
        normalized = _normalize_firestore(
            firestore_raw, namespace=NAMESPACE, run_id=RUN_ID
        )
        events = normalized["events"]
        receipts = normalized["receipts"]
        plan = events[0]["payload"]["plan"]
        first = _verify_task_receipt_bindings(
            events=events,
            receipts=receipts,
            tasks=plan["tasks"],
            run_id=RUN_ID,
            fixture_sha256="8" * 64,
            checklist_sha256="9" * 64,
            plan_sha256=events[0]["payload"]["plan_sha256"],
        )
        self.assertEqual(first["idempotency_key"], receipts[0]["idempotency_key"])
        skip = next(
            event
            for event in events
            if event["event_type"] == "RESUME_SKIPPED_COMPLETED_TASK"
        )
        skip["payload"]["idempotency_key"] = "f" * 64
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "resume-skip"):
            _verify_task_receipt_bindings(
                events=events,
                receipts=receipts,
                tasks=plan["tasks"],
                run_id=RUN_ID,
                fixture_sha256="8" * 64,
                checklist_sha256="9" * 64,
                plan_sha256=events[0]["payload"]["plan_sha256"],
            )

    def test_receipt_internal_hashes_timestamps_and_redactions_fail_closed(self) -> None:
        firestore_raw, _inspect = _fixture()
        normalized = _normalize_firestore(
            firestore_raw, namespace=NAMESPACE, run_id=RUN_ID
        )
        receipts = normalized["receipts"]
        _verify_receipts(receipts)
        cases = (
            ("stdout_sha256", "not-a-hash"),
            ("redaction_count", 1),
            ("completed_unix_ns", 0),
        )
        for field, value in cases:
            with self.subTest(field=field):
                changed = copy.deepcopy(receipts)
                unsigned = {
                    key: child
                    for key, child in changed[0].items()
                    if key != "receipt_sha256"
                }
                unsigned[field] = value
                changed[0] = {**unsigned, "receipt_sha256": sha256_json(unsigned)}
                with self.assertRaises(ZeroCostEvidenceGateError):
                    _verify_receipts(changed)

    def test_billing_true_or_unknown_fails_before_firestore(self) -> None:
        for observed in (True, "UNKNOWN", None):
            with self.subTest(observed=observed):
                probes = FakeProbes(billing_before=observed)
                with self.assertRaisesRegex(
                    ZeroCostEvidenceGateError, "billingEnabled=false"
                ):
                    self._capture(probes)
                self.assertEqual([call[0] for call in probes.calls], ["billing"])

    def test_billing_must_still_be_disabled_after_all_reads(self) -> None:
        probes = FakeProbes(billing_after=True)
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "billingEnabled=false"):
            self._capture(probes)
        self.assertEqual(
            [call[0] for call in probes.calls],
            ["billing", "firestore", "inspect", "billing"],
        )
        self.assertFalse((self.root / "evidence/live/zero_cost_cloud-test.json").exists())

    def test_firestore_or_inspect_mismatch_fails_closed(self) -> None:
        firestore, inspect = _fixture()
        cases = []
        wrong_head = copy.deepcopy(inspect)
        wrong_head["snapshot"]["final_ledger_head_sha256"] = "f" * 64
        cases.append((firestore, wrong_head, "head mismatch"))
        wrong_event = copy.deepcopy(firestore)
        wrong_event["event_documents"][2]["fields"]["event_sha256"] = _fs_value("e" * 64)
        cases.append((wrong_event, inspect, "hash chain"))
        wrong_receipt = copy.deepcopy(inspect)
        wrong_receipt["snapshot"]["receipts"][0]["receipt_sha256"] = "d" * 64
        cases.append((firestore, wrong_receipt, "receipts do not exactly match"))
        for index, (firestore_value, inspect_value, message) in enumerate(cases):
            with self.subTest(index=index):
                probes = FakeProbes(firestore=firestore_value, inspect=inspect_value)
                with self.assertRaisesRegex(ZeroCostEvidenceGateError, message):
                    self._capture(
                        probes,
                        output=f"evidence/live/zero_cost_cloud-mismatch-{index}.json",
                    )

    def test_incomplete_hold_without_terminal_completion_is_rejected(self) -> None:
        firestore, inspect = _fixture()
        inspect["snapshot"]["status"] = "INTERRUPTED_AFTER_DURABLE_CHECKPOINT"
        inspect["snapshot"]["result"] = None
        with self.assertRaises(ZeroCostEvidenceGateError):
            self._capture(FakeProbes(firestore=firestore, inspect=inspect))

    def test_plan_marked_as_test_double_is_rejected(self) -> None:
        firestore, inspect = _fixture(test_double=True)
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "real Gemini"):
            self._capture(FakeProbes(firestore=firestore, inspect=inspect))

    def test_shallow_handoff_plan_cannot_prove_adaptive_f04_materiality(self) -> None:
        firestore, inspect = _fixture(
            documented_command=["{python}", "check_handoff_files.py"]
        )
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "direct-verifier"):
            self._capture(FakeProbes(firestore=firestore, inspect=inspect))

    def test_output_is_never_clobbered_and_ancestors_must_be_safe(self) -> None:
        target = self.root / "evidence/live/zero_cost_cloud-preserve.json"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"preserve")
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "already exists"):
            capture_zero_cost_cloud_evidence(
                repo_root=self.root,
                output="evidence/live/zero_cost_cloud-preserve.json",
            )
        self.assertEqual(target.read_bytes(), b"preserve")
        unsafe_root = self.root / "unsafe"
        unsafe_root.mkdir()
        (unsafe_root / "evidence").write_text("not-a-directory", encoding="utf-8")
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "ancestor"):
            capture_zero_cost_cloud_evidence(repo_root=unsafe_root)

    def test_output_appearing_during_capture_is_preserved(self) -> None:
        probes = FakeProbes()
        target = self.root / "evidence/live/zero_cost_cloud-race.json"
        original_billing = probes.billing

        def racing_billing(project: str, phase: str):
            value = original_billing(project, phase)
            if phase == "after":
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"concurrent-owner")
            return value

        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "already exists"):
            self._capture(
                probes,
                output="evidence/live/zero_cost_cloud-race.json",
                billing_probe=racing_billing,
            )
        self.assertEqual(target.read_bytes(), b"concurrent-owner")

    def test_raw_secrets_project_base_url_and_host_paths_never_persist(self) -> None:
        report = self._capture()
        raw = (self.root / "evidence/live/zero_cost_cloud-test.json").read_text(
            encoding="utf-8"
        )
        self.assertNotIn(SECRET, raw)
        self.assertNotIn(PROJECT, raw)
        self.assertNotIn(BASE_URL, raw)
        self.assertNotIn(HOST_PATH, raw)
        self.assertNotIn(str(self.root), raw)
        self.assertEqual(
            report["record"]["project_id_sha256"], sha256_bytes(PROJECT.encode())
        )
        self.assertTrue(report["record"]["project_alias"].startswith("project-sha256-"))

    def test_wrong_approval_non_loopback_and_partial_seams_fail_before_reads(self) -> None:
        probes = FakeProbes()
        for override in (
            {"approval": "yes"},
            {"base_url": "https://example.com"},
            {"base_url": "http://localhost:8765"},
        ):
            with self.subTest(override=override):
                with self.assertRaises(ZeroCostEvidenceGateError):
                    self._capture(
                        probes,
                        output=(
                            "evidence/live/zero_cost_cloud-reject-"
                            + str(len(probes.calls))
                            + ".json"
                        ),
                        **override,
                    )
        self.assertEqual(probes.calls, [])
        with self.assertRaisesRegex(ZeroCostEvidenceGateError, "all provenance"):
            capture_zero_cost_cloud_evidence(
                repo_root=self.root,
                output="evidence/live/zero_cost_cloud-partial.json",
                execute_live_reads=True,
                expected_commit=COMMIT,
                project=PROJECT,
                run_id=RUN_ID,
                base_url=BASE_URL,
                approval=EXACT_LIVE_APPROVAL,
                billing_probe=probes.billing,
            )


if __name__ == "__main__":
    unittest.main()
