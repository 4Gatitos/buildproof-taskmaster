"""Write a deterministic inventory without exposing evaluator truth."""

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
    output = confined(args.output)
    files = []
    for path in sorted(Path.cwd().glob("*")):
        if path.is_file() and path.name not in {"manifest.json"}:
            files.append(
                {
                    "path": path.name,
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                }
            )
    payload = {"fixture_id": "F04_stale_readme_command", "files": files}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"files_inventoried": len(files), "status": "ok"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
