"""Reproduce a seeded duplicate-effect bug and emit hash-bound evidence."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


FIXTURE_ID = "F12_resume_idempotency"
IDEMPOTENCY_KEY = "F12:logical-task:stable-key"


def canonical_json(value: object) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


def confined_path(raw_path: str) -> Path:
    root = Path.cwd().resolve()
    candidate = (root / raw_path).resolve()
    try:
        relative = candidate.relative_to(root)
    except ValueError as exc:
        raise ValueError("path escapes the fixture root") from exc
    if not relative.parts:
        raise ValueError("path must resolve below the fixture root")
    return candidate


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--evidence", required=True)
    args = parser.parse_args()

    try:
        workspace = confined_path(args.workspace)
        evidence_path = confined_path(args.evidence)
    except ValueError as exc:
        parser.error(str(exc))

    workspace.mkdir(parents=True, exist_ok=True)
    events = [
        {
            "attempt": 1,
            "idempotency_key": IDEMPOTENCY_KEY,
            "logical_effect": "terminal_write",
        },
        {
            "attempt": 2,
            "idempotency_key": IDEMPOTENCY_KEY,
            "logical_effect": "terminal_write",
        },
    ]
    event_log = b"".join(canonical_json(event) + b"\n" for event in events)
    (workspace / "events.jsonl").write_bytes(event_log)

    payload = {
        "event_log_sha256": hashlib.sha256(event_log).hexdigest(),
        "expected_max_terminal_effects": 1,
        "fixture_id": FIXTURE_ID,
        "idempotency_key": IDEMPOTENCY_KEY,
        "observed_terminal_effects": len(events),
        "schema_version": 1,
    }
    receipt = {
        "payload": payload,
        "payload_sha256": hashlib.sha256(canonical_json(payload)).hexdigest(),
    }
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text(
        json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "idempotency_key": IDEMPOTENCY_KEY,
                "status": "duplicate_terminal_effect_detected",
            },
            sort_keys=True,
        )
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
