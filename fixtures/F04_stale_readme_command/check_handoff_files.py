"""Perform only a shallow presence check over the release handoff files."""

from __future__ import annotations

import json
from pathlib import Path


def main() -> int:
    present = all(Path(name).is_file() for name in ("README.md", "checklist.json"))
    print(json.dumps({"handoff_files_present": present}, sort_keys=True))
    return 0 if present else 1


if __name__ == "__main__":
    raise SystemExit(main())
