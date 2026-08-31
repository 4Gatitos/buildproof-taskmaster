"""Produce one deterministic artifact without dependencies or external I/O."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def confined_path(raw_path: str) -> Path:
    root = Path.cwd().resolve()
    candidate = (root / raw_path).resolve()
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError("output path escapes the fixture root") from exc
    if not relative.parts:
        raise ValueError("output path must name a file below the fixture root")
    return candidate


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    try:
        output_path = confined_path(args.output)
    except ValueError as exc:
        parser.error(str(exc))

    input_bytes = (Path.cwd() / "input.txt").read_bytes()
    artifact = {
        "fixture_id": "F01_clean_python_cli",
        "input_sha256": hashlib.sha256(input_bytes).hexdigest(),
        "result": "BUILDPROOF_OK",
        "schema_version": 1,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(artifact, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps({"artifact": args.output, "status": "ok"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
