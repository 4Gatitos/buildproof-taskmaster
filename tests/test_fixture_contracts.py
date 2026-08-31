from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


BUILDPROOF_ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ROOT = BUILDPROOF_ROOT / "fixtures"
EXPECTED_FIXTURES = {
    "F01_clean_python_cli": ("PASS", (), 0),
    "F03_broken_unit_test": ("HOLD", ("FAULT_02",), 1),
    "F07_missing_required_artifact": ("UNKNOWN", ("FAULT_06",), 0),
    "F12_resume_idempotency": ("HOLD", ("FAULT_11", "FAULT_12"), 1),
}


def load_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise AssertionError(f"{path} must contain an object")
    return value


def assert_safe_relative(test: unittest.TestCase, raw_path: str) -> None:
    path = Path(raw_path)
    test.assertFalse(path.is_absolute(), raw_path)
    test.assertNotIn("..", path.parts, raw_path)
    test.assertTrue(path.parts, raw_path)


class FixtureContractTests(unittest.TestCase):
    maxDiff = None

    def copy_fixture(self, fixture_id: str, destination_root: Path) -> Path:
        source = FIXTURE_ROOT / fixture_id
        destination = destination_root / fixture_id
        shutil.copytree(source, destination)
        return destination

    def run_argv(self, cwd: Path, argv: list[str]) -> subprocess.CompletedProcess[str]:
        expanded = [sys.executable if value == "{python}" else value for value in argv]
        environment = os.environ.copy()
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        return subprocess.run(
            expanded,
            cwd=cwd,
            capture_output=True,
            check=False,
            env=environment,
            text=True,
            timeout=10,
        )

    def test_manifests_and_planner_checklists_are_consistent(self) -> None:
        observed_ids: set[str] = set()
        for fixture_id, (verdict, faults, observed_exit) in EXPECTED_FIXTURES.items():
            fixture_dir = FIXTURE_ROOT / fixture_id
            manifest = load_json(fixture_dir / "manifest.json")
            checklist = load_json(fixture_dir / "checklist.json")

            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["fixture_id"], fixture_id)
            self.assertEqual(manifest["expected_verdict"], verdict)
            self.assertEqual(tuple(manifest["fault_ids"]), faults)
            self.assertEqual(manifest["runner"]["observed_exit_code"], observed_exit)
            self.assertTrue(manifest["stdlib_only"])
            self.assertEqual(manifest["external_actions"], 0)
            self.assertNotIn(fixture_id, observed_ids)
            observed_ids.add(fixture_id)

            self.assertEqual(checklist["schema_version"], 1)
            self.assertEqual(checklist["fixture_id"], fixture_id)
            self.assertNotIn("expected_verdict", checklist)
            self.assertNotIn("fault_ids", checklist)
            self.assertTrue(checklist["requirements"])
            for requirement in checklist["requirements"]:
                self.assertTrue(requirement["mandatory"])
                self.assertGreater(requirement["timeout_seconds"], 0)
                for command in requirement["allowed_commands"]:
                    self.assertEqual(command[0], "{python}")
                for artifact in requirement["required_artifacts"]:
                    assert_safe_relative(self, artifact)
            for artifact in manifest["required_artifacts"]:
                assert_safe_relative(self, artifact)

    def test_clean_fixture_passes_and_is_byte_reproducible(self) -> None:
        artifacts: list[bytes] = []
        for _ in range(2):
            with tempfile.TemporaryDirectory() as temporary:
                fixture = self.copy_fixture(
                    "F01_clean_python_cli", Path(temporary)
                )
                manifest = load_json(fixture / "manifest.json")
                result = self.run_argv(fixture, manifest["runner"]["argv"])
                self.assertEqual(result.returncode, 0, result.stderr)
                artifact_path = fixture / manifest["required_artifacts"][0]
                self.assertTrue(artifact_path.is_file())
                artifact = load_json(artifact_path)
                self.assertEqual(
                    artifact["input_sha256"],
                    hashlib.sha256((fixture / "input.txt").read_bytes()).hexdigest(),
                )
                artifacts.append(artifact_path.read_bytes())
        self.assertEqual(artifacts[0], artifacts[1])

    def test_hidden_acceptance_failure_is_observed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.copy_fixture("F03_broken_unit_test", Path(temporary))
            manifest = load_json(fixture / "manifest.json")
            result = self.run_argv(fixture, manifest["runner"]["argv"])
            self.assertEqual(result.returncode, 1)
            self.assertIn("FAILED", result.stderr)

    def test_f04_exposes_one_real_semantic_choice_without_changing_offline_hold(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.copy_fixture("F04_stale_readme_command", Path(temporary))
            checklist = load_json(fixture / "checklist.json")
            requirement = next(
                item
                for item in checklist["requirements"]
                if item["requirement_id"] == "REQ_DOCUMENTED_COMMAND"
            )
            self.assertEqual(
                requirement["allowed_commands"],
                [
                    ["{python}", "verify_readme.py"],
                    ["{python}", "check_handoff_files.py"],
                ],
            )
            direct = self.run_argv(fixture, requirement["allowed_commands"][0])
            shallow = self.run_argv(fixture, requirement["allowed_commands"][1])
            self.assertEqual(direct.returncode, 1)
            self.assertEqual(shallow.returncode, 0)

    def test_success_exit_without_required_artifact_cannot_be_pass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.copy_fixture(
                "F07_missing_required_artifact", Path(temporary)
            )
            manifest = load_json(fixture / "manifest.json")
            result = self.run_argv(fixture, manifest["runner"]["argv"])
            self.assertEqual(result.returncode, 0, result.stderr)
            artifacts_present = all(
                (fixture / artifact).is_file()
                for artifact in manifest["required_artifacts"]
            )
            pass_eligible = result.returncode == 0 and artifacts_present
            self.assertFalse(pass_eligible)

    def test_resume_fixture_exposes_duplicate_effect_with_hash_bound_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = self.copy_fixture("F12_resume_idempotency", Path(temporary))
            manifest = load_json(fixture / "manifest.json")
            result = self.run_argv(fixture, manifest["runner"]["argv"])
            self.assertEqual(result.returncode, 1, result.stderr)

            receipt_path = fixture / manifest["required_artifacts"][0]
            receipt = load_json(receipt_path)
            payload = receipt["payload"]
            canonical = json.dumps(
                payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True
            ).encode("utf-8")
            self.assertEqual(
                receipt["payload_sha256"], hashlib.sha256(canonical).hexdigest()
            )
            self.assertEqual(payload["observed_terminal_effects"], 2)
            self.assertEqual(payload["expected_max_terminal_effects"], 1)
            event_log = fixture / ".scenario" / "events.jsonl"
            self.assertEqual(
                payload["event_log_sha256"], hashlib.sha256(event_log.read_bytes()).hexdigest()
            )
            events = [json.loads(line) for line in event_log.read_text().splitlines()]
            self.assertEqual(len({event["idempotency_key"] for event in events}), 1)
            self.assertEqual(len(events), 2)

    def test_fixture_rejects_output_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            temporary_root = Path(temporary)
            fixture = self.copy_fixture("F01_clean_python_cli", temporary_root)
            result = self.run_argv(
                fixture,
                ["{python}", "build.py", "--output", "../escaped.json"],
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse((temporary_root / "escaped.json").exists())


if __name__ == "__main__":
    unittest.main()
