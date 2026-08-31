from __future__ import annotations

import io
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from buildproof.cli import build_parser, main
from buildproof.ledger import SQLiteLedger
from buildproof.models import Checklist
from buildproof.planner import DeterministicPlanner


ROOT = Path(__file__).resolve().parents[1]


class CliContractTests(unittest.TestCase):
    def test_owned_fixture_rejects_runtime_sqlite_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = ROOT / "fixtures" / "F01_clean_python_cli"
            fixture = root / source.name
            shutil.copytree(source, fixture)
            (fixture / "rogue.sqlite3").write_bytes(b"not planner input")

            with self.assertRaisesRegex(RuntimeError, "runtime SQLite state"):
                main(
                    [
                        "run",
                        "--fixture",
                        str(fixture),
                        "--run-id",
                        "reject-runtime-state",
                        "--state",
                        str(root / "state.sqlite3"),
                        "--evidence",
                        str(root / "evidence"),
                        "--workspace-root",
                        str(root / "workspaces"),
                    ]
                )

    def test_model_default_uses_documented_environment_name(self) -> None:
        with patch.dict("os.environ", {"BUILDPROOF_GEMINI_MODEL": "gemini-3.5-test"}):
            arguments = build_parser().parse_args(
                ["run", "--fixture", "fixture", "--run-id", "model-default"]
            )
        self.assertEqual(arguments.model, "gemini-3.5-test")

    def test_gemini_cli_rejects_vertex_before_sdk_client_creation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = ROOT / "fixtures" / "F06_held_out_planner_ablation"

            class AdversarialGenAI:
                def __init__(self) -> None:
                    self.client_creation_count = 0

                def Client(self, *args, **kwargs):  # noqa: N802 - SDK surface
                    self.client_creation_count += 1
                    raise AssertionError("CLI reached genai.Client for Vertex")

            fake_genai = AdversarialGenAI()
            with patch.dict(
                sys.modules,
                {
                    "google": SimpleNamespace(genai=fake_genai),
                    "google.genai": fake_genai,
                },
            ), patch.dict(
                os.environ,
                {
                    "BUILDPROOF_GEMINI_BACKEND": "vertex",
                    "BUILDPROOF_GEMINI_MODEL": "gemini-3.5-flash",
                    "GOOGLE_CLOUD_PROJECT": "buildproof-free-12345",
                    "GOOGLE_CLOUD_LOCATION": "global",
                },
            ), self.assertRaisesRegex(ValueError, "unsupported Gemini backend: vertex"):
                main(
                    [
                        "run",
                        "--fixture",
                        str(source),
                        "--run-id",
                        "vertex-must-stop-before-sdk",
                        "--state",
                        str(root / "state.sqlite3"),
                        "--evidence",
                        str(root / "evidence"),
                        "--workspace-root",
                        str(root / "workspaces"),
                        "--planner",
                        "gemini",
                    ]
                )
            self.assertEqual(fake_genai.client_creation_count, 0)
            self.assertFalse((root / "state.sqlite3").exists())

    def test_interrupted_cli_resume_reuses_persisted_plan(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = ROOT / "fixtures" / "F04_stale_readme_command"
            fixture = root / "F04_stale_readme_command"
            shutil.copytree(source, fixture)
            checklist = Checklist.load(fixture / "checklist.json")
            first_task = DeterministicPlanner().plan(checklist, fixture).tasks[0].task_id
            state = root / "state.sqlite3"
            evidence = root / "evidence"
            common = [
                "run",
                "--fixture",
                str(fixture),
                "--run-id",
                "cli-resume-contract",
                "--state",
                str(state),
                "--evidence",
                str(evidence),
                "--workspace-root",
                str(root / "workspaces"),
                "--planner",
                "offline",
            ]
            with redirect_stdout(io.StringIO()):
                first_exit = main([*common, "--interrupt-after-task", first_task])
            self.assertEqual(first_exit, 75)
            persisted_workspaces = list((root / "workspaces").iterdir())
            self.assertEqual(len(persisted_workspaces), 1)
            self.assertFalse((persisted_workspaces[0] / "manifest.json").exists())

            with patch(
                "buildproof.cli.DeterministicPlanner.plan",
                side_effect=AssertionError("resume must not replan"),
            ), redirect_stdout(io.StringIO()):
                resumed_exit = main(common)
            self.assertEqual(resumed_exit, 3)

            ledger = SQLiteLedger(state)
            try:
                receipts = ledger.receipts("cli-resume-contract")
                event_types = [
                    event["event_type"]
                    for event in ledger.events("cli-resume-contract")
                ]
                ledger.verify_chain("cli-resume-contract")
            finally:
                ledger.close()
            self.assertEqual(len(receipts), 3)
            self.assertEqual(len({item["task_id"] for item in receipts}), 3)
            self.assertEqual(event_types.count("RESUME_SKIPPED_COMPLETED_TASK"), 1)

            event_count = len(event_types)
            with patch(
                "buildproof.cli.DeterministicPlanner.plan",
                side_effect=AssertionError("complete rerun must not replan"),
            ), redirect_stdout(io.StringIO()):
                repeated_exit = main(common)
            self.assertEqual(repeated_exit, 3)
            ledger = SQLiteLedger(state)
            try:
                repeated_events = ledger.events("cli-resume-contract")
            finally:
                ledger.close()
            self.assertEqual(len(repeated_events), event_count)
            self.assertEqual(
                sum(
                    event["event_type"] == "RUN_VERDICT_EMITTED"
                    for event in repeated_events
                ),
                1,
            )


if __name__ == "__main__":
    unittest.main()
