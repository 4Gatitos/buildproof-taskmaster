"""Fail when the fixture README points to a missing local entrypoint."""

from __future__ import annotations

import json
import re
from pathlib import Path


def main() -> int:
    readme = Path("README.md").read_text(encoding="utf-8")
    match = re.search(r"^python\s+([^\s]+)$", readme, flags=re.MULTILINE)
    if match is None:
        print(json.dumps({"status": "documented_command_not_found"}, sort_keys=True))
        return 1
    entrypoint = Path(match.group(1))
    exists = entrypoint.is_file() and ".." not in entrypoint.parts
    print(
        json.dumps(
            {"documented_entrypoint": entrypoint.as_posix(), "exists": exists},
            sort_keys=True,
        )
    )
    return 0 if exists else 1


if __name__ == "__main__":
    raise SystemExit(main())
