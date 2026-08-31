from __future__ import annotations

import sys
import unittest
from pathlib import Path


BUILDPROOF_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BUILDPROOF_ROOT / "src"))

from buildproof.firestore_ledger import _safe_id  # noqa: E402


class FirestoreContractTests(unittest.TestCase):
    def test_document_identifiers_are_bounded(self) -> None:
        self.assertEqual(_safe_id("demo-run:01", "run"), "demo-run:01")
        for unsafe in ("", ".", "..", "slash/value", "space value", "x" * 181):
            with self.subTest(unsafe=unsafe):
                with self.assertRaises(ValueError):
                    _safe_id(unsafe, "run")

    def test_module_does_not_require_cloud_library_at_import_time(self) -> None:
        # Fresh-clone offline tests must not be blocked by absent GCP credentials.
        from buildproof.firestore_ledger import FirestoreLedger

        self.assertTrue(callable(FirestoreLedger))


if __name__ == "__main__":
    unittest.main()
