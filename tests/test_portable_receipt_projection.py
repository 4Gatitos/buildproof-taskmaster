from __future__ import annotations

import copy
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from buildproof.canonical import canonical_bytes, sha256_json
from buildproof.engine import WorkflowEngine
from buildproof.ledger import SQLiteLedger
from buildproof.models import (
    Checklist,
    project_portable_receipt,
    verify_portable_receipt_projection,
)
from buildproof.planner import DeterministicPlanner


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "fixtures" / "F01_clean_python_cli"
FAKE_WINDOWS_ABSOLUTE_SENTINEL = r"X:\BUILDPROOF_SENTINEL\python.exe"


class PortableReceiptProjectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.fixture = self.root / FIXTURE.name
        shutil.copytree(FIXTURE, self.fixture)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _source(self) -> tuple[dict, dict]:
        ledger = SQLiteLedger(self.root / "state.sqlite3")
        try:
            WorkflowEngine(
                planner=DeterministicPlanner(),
                ledger=ledger,
                evidence_root=self.root / "evidence",
            ).run(
                run_id="portable-receipt-run",
                fixture_root=self.fixture,
                checklist=Checklist.load(self.fixture / "checklist.json"),
            )
            receipt = ledger.receipts("portable-receipt-run")[0]
            accepted = [
                event
                for event in ledger.events("portable-receipt-run")
                if event["event_type"] == "PLAN_ACCEPTED"
            ]
            task = accepted[0]["payload"]["plan"]["tasks"][0]
            return receipt, task
        finally:
            ledger.close()

    def test_projection_is_portable_and_recomputable_without_mutating_source(self) -> None:
        receipt, task = self._source()
        original = copy.deepcopy(receipt)
        self.assertEqual(receipt["argv"][0], sys.executable)

        projection = project_portable_receipt(receipt, task)

        self.assertEqual(receipt, original)
        self.assertNotIn("argv", projection)
        self.assertNotIn("stdout_log", projection)
        self.assertNotIn("stderr_log", projection)
        self.assertEqual(projection["semantic_command"], task["command"])
        self.assertEqual(
            projection["source_receipt_sha256"],
            receipt["receipt_sha256"],
        )
        self.assertEqual(
            verify_portable_receipt_projection(projection, task),
            projection["portable_receipt_sha256"],
        )
        serialized = canonical_bytes(projection).decode("utf-8")
        self.assertNotIn(sys.executable, serialized)
        self.assertNotIn(str(Path(sys.executable).parent), serialized)

    def test_source_hash_and_observed_argv_are_verified_before_projection(self) -> None:
        receipt, task = self._source()
        tampered = copy.deepcopy(receipt)
        tampered["exit_code"] = 99
        with self.assertRaisesRegex(ValueError, "source receipt is not correctly hash-bound"):
            project_portable_receipt(tampered, task)

        laundered = copy.deepcopy(receipt)
        laundered["argv"][-1] = FAKE_WINDOWS_ABSOLUTE_SENTINEL
        unsigned = {
            key: value
            for key, value in laundered.items()
            if key != "receipt_sha256"
        }
        laundered["receipt_sha256"] = sha256_json(unsigned)
        with self.assertRaisesRegex(ValueError, "semantic task command"):
            project_portable_receipt(laundered, task)

    def test_projection_fails_closed_on_path_injection_hash_or_semantic_tampering(self) -> None:
        receipt, task = self._source()
        projection = project_portable_receipt(receipt, task)

        hash_tampered = copy.deepcopy(projection)
        hash_tampered["exit_code"] = 99
        with self.assertRaisesRegex(ValueError, "projection hash is invalid"):
            verify_portable_receipt_projection(hash_tampered, task)

        semantic_tampered = copy.deepcopy(projection)
        semantic_tampered["semantic_command"][-1] = "different-output.json"
        unsigned = {
            key: value
            for key, value in semantic_tampered.items()
            if key != "portable_receipt_sha256"
        }
        semantic_tampered["portable_receipt_sha256"] = sha256_json(unsigned)
        with self.assertRaisesRegex(ValueError, "semantic binding is invalid"):
            verify_portable_receipt_projection(semantic_tampered, task)

        path_injected = copy.deepcopy(projection)
        path_injected["argv"] = [FAKE_WINDOWS_ABSOLUTE_SENTINEL]
        with self.assertRaisesRegex(ValueError, "keys mismatch"):
            verify_portable_receipt_projection(path_injected, task)

        absolute_command = copy.deepcopy(projection)
        absolute_command["semantic_command"][-1] = FAKE_WINDOWS_ABSOLUTE_SENTINEL
        unsigned = {
            key: value
            for key, value in absolute_command.items()
            if key != "portable_receipt_sha256"
        }
        absolute_command["portable_receipt_sha256"] = sha256_json(unsigned)
        with self.assertRaisesRegex(ValueError, "absolute host path"):
            verify_portable_receipt_projection(absolute_command, task)

    def test_idempotency_binding_is_recomputed_not_trusted(self) -> None:
        receipt, task = self._source()
        projection = project_portable_receipt(receipt, task)
        projection["idempotency_key"] = "f" * 64
        unsigned = {
            key: value
            for key, value in projection.items()
            if key != "portable_receipt_sha256"
        }
        projection["portable_receipt_sha256"] = sha256_json(unsigned)
        with self.assertRaisesRegex(ValueError, "idempotency binding is invalid"):
            verify_portable_receipt_projection(projection, task)

    def test_schema_versions_require_json_integers_not_booleans(self) -> None:
        receipt, task = self._source()
        source = copy.deepcopy(receipt)
        source["schema_version"] = True
        unsigned_source = {
            key: value for key, value in source.items() if key != "receipt_sha256"
        }
        source["receipt_sha256"] = sha256_json(unsigned_source)
        with self.assertRaisesRegex(ValueError, "source receipt"):
            project_portable_receipt(source, task)

        for field in ("schema_version", "source_receipt_schema_version"):
            with self.subTest(field=field):
                projection = project_portable_receipt(receipt, task)
                projection[field] = True
                unsigned = {
                    key: value
                    for key, value in projection.items()
                    if key != "portable_receipt_sha256"
                }
                projection["portable_receipt_sha256"] = sha256_json(unsigned)
                with self.assertRaisesRegex(ValueError, "semantic binding"):
                    verify_portable_receipt_projection(projection, task)

    def test_portable_fields_reject_rooted_drive_relative_and_identifier_paths(self) -> None:
        receipt, task = self._source()
        cases = (
            ("semantic_command", r"\BUILDPROOF_SENTINEL\secret.py"),
            ("semantic_command", r"X:BUILDPROOF_SENTINEL\secret.py"),
            ("semantic_command", "../../buildproof-sentinel/secret.py"),
            ("semantic_command", "--output=X:/buildproof-sentinel/secret.json"),
            ("artifact_hashes", r"\BUILDPROOF_SENTINEL\secret.json"),
            ("artifact_hashes", r"X:BUILDPROOF_SENTINEL\secret.json"),
            ("artifact_hashes", "prefix=X:/buildproof-sentinel/secret.json"),
            ("fixture_id", r"X:buildproof-sentinel"),
            ("run_id", r"..\buildproof-sentinel"),
            ("requirement_ids", r"X:\BUILDPROOF_SENTINEL\secret"),
        )
        for field, injected in cases:
            with self.subTest(field=field, injected=injected):
                projection = project_portable_receipt(receipt, task)
                if field == "semantic_command":
                    projection[field][-1] = injected
                elif field == "artifact_hashes":
                    projection[field] = {injected: "f" * 64}
                elif field == "requirement_ids":
                    projection[field] = [injected]
                else:
                    projection[field] = injected
                unsigned = {
                    key: value
                    for key, value in projection.items()
                    if key != "portable_receipt_sha256"
                }
                projection["portable_receipt_sha256"] = sha256_json(unsigned)
                with self.assertRaises(ValueError):
                    verify_portable_receipt_projection(projection, task)

    def test_timing_projection_is_nonnegative_and_recomputed(self) -> None:
        receipt, task = self._source()
        mutations = (
            {"started_unix_ns": -1},
            {"duration_ms": 1_234_567.89},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                projection = project_portable_receipt(receipt, task)
                projection.update(mutation)
                unsigned = {
                    key: value
                    for key, value in projection.items()
                    if key != "portable_receipt_sha256"
                }
                projection["portable_receipt_sha256"] = sha256_json(unsigned)
                with self.assertRaisesRegex(ValueError, "semantic binding"):
                    verify_portable_receipt_projection(projection, task)


if __name__ == "__main__":
    unittest.main()
