from __future__ import annotations

import unittest
import xml.etree.ElementTree as ET
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class ArchitectureAssetTests(unittest.TestCase):
    def test_svg_is_self_contained_and_labels_claim_boundary(self) -> None:
        path = ROOT / "docs" / "architecture.svg"
        root = ET.parse(path).getroot()
        self.assertEqual(root.tag, "{http://www.w3.org/2000/svg}svg")
        self.assertEqual(root.attrib["viewBox"], "0 0 1600 900")
        serialized = path.read_text(encoding="utf-8")
        for required in (
            "Gemini 3.5 Flash",
            "Google GenAI SDK",
            "Deterministic policy",
            "Workflow engine",
            "Bounded executor",
            "Hash-chain ledger",
            "PASS / HOLD / UNKNOWN",
            "Real F04 write/read observed",
            "PARTIAL OBSERVED",
            "INTEGRATED LANE PENDING",
            "ZERO_COST_ONLY gates",
            "Local rehearsal is not GCP evidence",
        ):
            self.assertIn(required, serialized)
        self.assertNotIn("<script", serialized.lower())
        self.assertNotIn("http://", serialized.replace("http://www.w3.org/2000/svg", ""))
        self.assertNotIn("https://", serialized.lower())
        self.assertNotIn("Vertex AI", serialized)
        self.assertNotIn("CLOUD RUN HOSTING TARGET", serialized)

    def test_local_visual_evidence_assets_are_real_png_files(self) -> None:
        for name in ("ui_interrupted_v15.png", "ui_resumed_hold_v15.png"):
            path = ROOT / "docs" / name
            content = path.read_bytes()
            self.assertTrue(content.startswith(b"\x89PNG\r\n\x1a\n"), name)
            self.assertTrue(content.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82"), name)
            self.assertGreaterEqual(int.from_bytes(content[16:20], "big"), 1_200, name)
            self.assertGreaterEqual(int.from_bytes(content[20:24], "big"), 650, name)
            self.assertGreater(len(content), 50_000, name)

    def test_architecture_png_is_a_full_size_export(self) -> None:
        content = (ROOT / "docs" / "architecture.png").read_bytes()
        self.assertTrue(content.startswith(b"\x89PNG\r\n\x1a\n"))
        self.assertTrue(content.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82"))
        self.assertEqual(int.from_bytes(content[16:20], "big"), 1_600)
        self.assertEqual(int.from_bytes(content[20:24], "big"), 900)
        self.assertGreater(len(content), 150_000)


if __name__ == "__main__":
    unittest.main()
