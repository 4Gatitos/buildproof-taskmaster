"""Bind the inventory and README to a deterministic release summary."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def confined(raw: str) -> Path:
    root = Path.cwd().resolve()
    target = (root / raw).resolve()
    target.relative_to(root)
    return target


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    inventory = Path("artifacts/inventory.json")
    if not inventory.is_file():
        print(json.dumps({"status": "inventory_missing"}, sort_keys=True))
        return 1
    payload = {
        "fixture_id": "F04_stale_readme_command",
        "inventory_sha256": hashlib.sha256(inventory.read_bytes()).hexdigest(),
        "readme_sha256": hashlib.sha256(Path("README.md").read_bytes()).hexdigest(),
    }
    output = confined(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": "summary_created"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
