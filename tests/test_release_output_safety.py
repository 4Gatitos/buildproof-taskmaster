from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scripts.verify_release import ReleaseOutputError, _validate_output_path, _write_new_report


class ReleaseOutputSafetyTests(unittest.TestCase):
    def test_ci_writes_release_report_only_under_ignored_evidence(self) -> None:
        root = Path(__file__).resolve().parents[1]
        workflow = (root / ".github" / "workflows" / "verify.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("--output evidence/local_release_report.json", workflow)
        self.assertIn("path: evidence/local_release_report.json", workflow)
        self.assertNotIn("--output local_release_report.json", workflow)

    def test_existing_destination_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / "README.md"
            target.write_bytes(b"preserve")
            with self.assertRaisesRegex(ReleaseOutputError, "overwrite"):
                _write_new_report(target, "replacement\n")
            self.assertEqual(target.read_bytes(), b"preserve")

    def test_unignored_repository_output_is_rejected(self) -> None:
        with self.assertRaisesRegex(ReleaseOutputError, "confined"):
            _validate_output_path(Path(__file__).resolve().parents[1] / "new-report.json")


if __name__ == "__main__":
    unittest.main()
