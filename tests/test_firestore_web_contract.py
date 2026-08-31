from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


BUILDPROOF_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BUILDPROOF_ROOT / "src"))

try:
    from fastapi.testclient import TestClient

    from buildproof.canonical import sha256_bytes
    from buildproof.ledger import SQLiteLedger
    from buildproof.web import create_app
except ImportError as exc:  # pragma: no cover - explicit dependency diagnostic
    raise unittest.SkipTest(f"web test dependencies are not installed: {exc}") from exc


class _RecordingLedger:
    """Firestore-shaped test double backed by one private SQLite database."""

    def __init__(self, path: Path, operations: list[tuple[str, str]]) -> None:
        self._ledger = SQLiteLedger(path)
        self._operations = operations

    def close(self) -> None:
        self._operations.append(("close", ""))
        self._ledger.close()

    def ensure_run(self, run_id: str, fixture_id: str, context: dict) -> None:
        self._operations.append(("ensure_run", run_id))
        self._ledger.ensure_run(run_id, fixture_id, context)

    def head(self, run_id: str) -> tuple[int, str]:
        self._operations.append(("head", run_id))
        return self._ledger.head(run_id)

    def append_event(self, run_id: str, event_type: str, payload: dict) -> str:
        self._operations.append((f"append_event:{event_type}", run_id))
        return self._ledger.append_event(run_id, event_type, payload)

    def get_receipt(self, run_id: str, task_id: str) -> dict | None:
        self._operations.append((f"get_receipt:{task_id}", run_id))
        return self._ledger.get_receipt(run_id, task_id)

    def record_receipt(self, run_id: str, receipt: dict) -> bool:
        self._operations.append((f"record_receipt:{receipt['task_id']}", run_id))
        return self._ledger.record_receipt(run_id, receipt)

    def receipts(self, run_id: str) -> list[dict]:
        self._operations.append(("receipts", run_id))
        return self._ledger.receipts(run_id)

    def events(self, run_id: str) -> list[dict]:
        self._operations.append(("events", run_id))
        return self._ledger.events(run_id)

    def verify_chain(self, run_id: str) -> str:
        self._operations.append(("verify_chain", run_id))
        return self._ledger.verify_chain(run_id)


class FirestoreWebContractTests(unittest.TestCase):
    def test_firestore_configuration_fails_closed_before_factory_or_state(self) -> None:
        valid = {
            "BUILDPROOF_LEDGER_BACKEND": "firestore",
            "GOOGLE_CLOUD_PROJECT": "buildproof-demo-12345",
            "BUILDPROOF_FIRESTORE_DATABASE": "(default)",
            "BUILDPROOF_FIRESTORE_NAMESPACE": "buildproof_demo_v1",
        }
        invalid_environments = [
            {"BUILDPROOF_LEDGER_BACKEND": "memory"},
            {**valid, "GOOGLE_CLOUD_PROJECT": ""},
            {**valid, "GOOGLE_CLOUD_PROJECT": "Unsafe/Project"},
            {**valid, "BUILDPROOF_FIRESTORE_DATABASE": ""},
            {**valid, "BUILDPROOF_FIRESTORE_DATABASE": "../database"},
            {**valid, "BUILDPROOF_FIRESTORE_NAMESPACE": ""},
            {**valid, "BUILDPROOF_FIRESTORE_NAMESPACE": "../namespace"},
            {**valid, "BUILDPROOF_FIRESTORE_DATABASE": "buildproof-demo-12345"},
        ]
        for index, environment in enumerate(invalid_environments):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as temporary:
                state_root = Path(temporary) / "must-not-be-created"
                factory_called = False

                def forbidden_factory(**_kwargs):
                    nonlocal factory_called
                    factory_called = True
                    raise AssertionError("factory must not be opened for invalid config")

                with patch.dict(os.environ, environment, clear=True):
                    with self.assertRaises(ValueError) as raised:
                        create_app(
                            fixture_root=BUILDPROOF_ROOT / "fixtures",
                            state_root=state_root,
                            firestore_ledger_factory=forbidden_factory,
                        )
                self.assertFalse(factory_called)
                self.assertFalse(state_root.exists())
                self.assertNotIn("Unsafe/Project", str(raised.exception))
                self.assertNotIn("../database", str(raised.exception))
                self.assertNotIn("../namespace", str(raised.exception))

    def test_f04_firestore_lane_interrupts_resumes_and_stays_not_verified(self) -> None:
        project = "buildproof-demo-12345"
        namespace = "buildproof_demo_v1"
        environment = {
            "BUILDPROOF_LEDGER_BACKEND": "firestore",
            "GOOGLE_CLOUD_PROJECT": project,
            "BUILDPROOF_FIRESTORE_DATABASE": "(default)",
            "BUILDPROOF_FIRESTORE_NAMESPACE": namespace,
        }
        operations: list[tuple[str, str]] = []
        factory_calls: list[dict[str, str]] = []
        guard_calls: list[dict[str, str]] = []

        with tempfile.TemporaryDirectory() as temporary:
            state_root = Path(temporary) / "state"
            fake_firestore_state = Path(temporary) / "fake-firestore.sqlite3"

            def ledger_factory(**kwargs):
                factory_calls.append(dict(kwargs))
                return _RecordingLedger(fake_firestore_state, operations)

            def zero_cost_guard(**kwargs):
                guard_calls.append(dict(kwargs))
                return {
                    "project_alias_sha256": sha256_bytes(project.encode("utf-8")),
                    "billing_enabled": False,
                    "test_double": True,
                }

            with patch.dict(os.environ, environment, clear=True):
                app = create_app(
                    fixture_root=BUILDPROOF_ROOT / "fixtures",
                    state_root=state_root,
                    enable_live_gemini=False,
                    firestore_ledger_factory=ledger_factory,
                    firestore_access_guard=zero_cost_guard,
                )
                self.assertEqual(factory_calls, [], "configuration must not open a client")
                self.assertEqual(guard_calls, [], "configuration must not call the guard")
                with TestClient(app) as client:
                    meta_response = client.get("/api/meta")
                    self.assertEqual(meta_response.status_code, 200)
                    meta = meta_response.json()
                    ledger_meta = meta["ledger_configuration"]
                    self.assertEqual(ledger_meta["backend"], "firestore")
                    self.assertEqual(
                        ledger_meta["project_alias_sha256"],
                        sha256_bytes(project.encode("utf-8")),
                    )
                    self.assertEqual(ledger_meta["database"], "(default)")
                    self.assertEqual(ledger_meta["namespace"], namespace)
                    self.assertEqual(
                        ledger_meta["configuration_status"],
                        "CONFIGURED_NOT_VERIFIED",
                    )
                    self.assertFalse(ledger_meta["configuration_is_evidence"])
                    self.assertFalse(ledger_meta["gcp_evidence_verified"])
                    self.assertEqual(factory_calls, [])
                    self.assertEqual(guard_calls, [])
                    self.assertNotIn(project, meta_response.text)

                    started_response = client.post("/api/runs", json={})
                    self.assertEqual(started_response.status_code, 200, started_response.text)
                    started = started_response.json()
                    run_id = started["run_id"]
                    self.assertEqual(started["fixture_id"], "F04_stale_readme_command")
                    self.assertEqual(
                        started["status"], "INTERRUPTED_AFTER_DURABLE_CHECKPOINT"
                    )
                    self.assertEqual(started["receipt_count"], 1)
                    self.assertFalse(started["gcp_evidence"])
                    self.assertFalse(
                        started["ledger_configuration"]["configuration_is_evidence"]
                    )
                    self.assertNotIn(project, started_response.text)
                    self.assertFalse(
                        (state_root / "runs" / run_id / "state.sqlite3").exists(),
                        "the selected lane must not silently fall back to per-run SQLite",
                    )

                    start_operation_names = [name for name, _ in operations]
                    self.assertIn("ensure_run", start_operation_names)
                    self.assertIn("record_receipt:task_01_req_inventory", start_operation_names)
                    self.assertIn("receipts", start_operation_names)
                    self.assertIn("verify_chain", start_operation_names)

                    resume_marker = len(operations)
                    resumed_response = client.post(f"/api/runs/{run_id}/resume")
                    self.assertEqual(resumed_response.status_code, 200, resumed_response.text)
                    resumed = resumed_response.json()
                    self.assertEqual(resumed["status"], "COMPLETE")
                    self.assertEqual(resumed["result"]["verdict"], "HOLD")
                    self.assertEqual(resumed["receipt_count"], 3)
                    self.assertFalse(resumed["gcp_evidence"])
                    event_types = [event["event_type"] for event in resumed["events"]]
                    self.assertEqual(event_types.count("TASK_RECEIPT_COMMITTED"), 3)
                    self.assertEqual(event_types.count("RESUME_SKIPPED_COMPLETED_TASK"), 1)

                    resume_operation_names = [
                        name for name, _ in operations[resume_marker:]
                    ]
                    self.assertIn("events", resume_operation_names)
                    self.assertIn("get_receipt:task_01_req_inventory", resume_operation_names)
                    self.assertIn("record_receipt:task_02_req_documented_command", resume_operation_names)
                    self.assertIn("record_receipt:task_03_req_release_summary", resume_operation_names)
                    self.assertIn("receipts", resume_operation_names)
                    self.assertIn("verify_chain", resume_operation_names)

                    before_event_count = len(resumed["events"])
                    repeated = client.post(f"/api/runs/{run_id}/resume")
                    self.assertEqual(repeated.status_code, 200, repeated.text)
                    self.assertEqual(repeated.json()["status"], "ALREADY_COMPLETE")
                    self.assertEqual(len(repeated.json()["events"]), before_event_count)
                    self.assertNotIn(project, repeated.text)

                    index = client.get("/")
                    script = client.get("/static/app.js")
                    self.assertIn("Cloud Shell / Firestore posture", index.text)
                    self.assertIn("CONFIGURED NOT VERIFIED", script.text)
                    self.assertIn("zero-cost guard required", script.text)

        self.assertGreaterEqual(len(factory_calls), 6)
        self.assertGreater(len(guard_calls), len(factory_calls))
        self.assertTrue(all(call in guard_calls for call in factory_calls))
        self.assertTrue(
            all(
                call == {
                    "project": project,
                    "database": "(default)",
                    "namespace": namespace,
                }
                for call in factory_calls
            )
        )
        self.assertFalse(
            any(name == "append_event:RUN_VERDICT_EMITTED" for name, _ in operations[:resume_marker])
        )
        self.assertTrue(
            any(name == "append_event:RUN_VERDICT_EMITTED" for name, _ in operations[resume_marker:])
        )

    def test_firestore_run_is_inert_without_zero_cost_guard(self) -> None:
        project = "buildproof-demo-12345"
        environment = {
            "BUILDPROOF_LEDGER_BACKEND": "firestore",
            "GOOGLE_CLOUD_PROJECT": project,
            "BUILDPROOF_FIRESTORE_DATABASE": "(default)",
            "BUILDPROOF_FIRESTORE_NAMESPACE": "buildproof_demo_v1",
        }
        factory_calls = 0

        def forbidden_factory(**_kwargs):
            nonlocal factory_calls
            factory_calls += 1
            raise AssertionError("ledger factory must remain inert without the guard")

        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            os.environ, environment, clear=True
        ):
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                enable_live_gemini=False,
                firestore_ledger_factory=forbidden_factory,
            )
            with TestClient(app) as client:
                meta = client.get("/api/meta")
                rejected = client.post("/api/runs", json={})
        self.assertEqual(meta.status_code, 200)
        self.assertEqual(
            meta.json()["ledger_configuration"]["zero_cost_guard"],
            "REQUIRED_BEFORE_ANY_LEDGER_ACCESS",
        )
        self.assertEqual(rejected.status_code, 503)
        self.assertEqual(
            rejected.json()["detail"]["code"],
            "FIRESTORE_ZERO_COST_GUARD_REQUIRED",
        )
        self.assertEqual(factory_calls, 0)
        self.assertNotIn(project, rejected.text)

    def test_firestore_run_rejects_unbound_or_billable_guard_attestations(self) -> None:
        project = "buildproof-demo-12345"
        project_alias = sha256_bytes(project.encode("utf-8"))
        environment = {
            "BUILDPROOF_LEDGER_BACKEND": "firestore",
            "GOOGLE_CLOUD_PROJECT": project,
            "BUILDPROOF_FIRESTORE_DATABASE": "(default)",
            "BUILDPROOF_FIRESTORE_NAMESPACE": "buildproof_demo_v1",
        }
        invalid_attestations = (
            None,
            {"project_alias_sha256": project_alias, "billing_enabled": True},
            {"project_alias_sha256": "0" * 64, "billing_enabled": False},
            {"project_alias_sha256": project_alias},
        )
        for index, attestation in enumerate(invalid_attestations):
            with self.subTest(index=index), tempfile.TemporaryDirectory() as temporary:
                factory_calls = 0

                def forbidden_factory(**_kwargs):
                    nonlocal factory_calls
                    factory_calls += 1
                    raise AssertionError("rejected guard must precede the ledger factory")

                with patch.dict(os.environ, environment, clear=True):
                    app = create_app(
                        fixture_root=BUILDPROOF_ROOT / "fixtures",
                        state_root=Path(temporary) / "state",
                        enable_live_gemini=False,
                        firestore_ledger_factory=forbidden_factory,
                        firestore_access_guard=lambda **_kwargs: attestation,
                    )
                    with TestClient(app) as client:
                        rejected = client.post("/api/runs", json={})
                self.assertEqual(rejected.status_code, 503)
                self.assertEqual(
                    rejected.json()["detail"]["code"],
                    "FIRESTORE_ZERO_COST_GUARD_REJECTED",
                )
                self.assertEqual(factory_calls, 0)
                self.assertNotIn(project, rejected.text)

    def test_public_firestore_metadata_never_contains_raw_project_id(self) -> None:
        project = "buildproof-private-98765"
        environment = {
            "BUILDPROOF_LEDGER_BACKEND": "firestore",
            "GOOGLE_CLOUD_PROJECT": project,
            "BUILDPROOF_FIRESTORE_DATABASE": "evidence-db",
            "BUILDPROOF_FIRESTORE_NAMESPACE": "evidence_v1",
        }
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            os.environ, environment, clear=True
        ):
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                firestore_ledger_factory=lambda **_kwargs: None,
            )
            with TestClient(app) as client:
                responses = [client.get("/api/meta"), client.get("/api/runtime")]
        serialized = json.dumps([response.json() for response in responses])
        self.assertNotIn(project, serialized)
        self.assertIn(sha256_bytes(project.encode("utf-8")), serialized)


if __name__ == "__main__":
    unittest.main()
