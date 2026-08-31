"""Return success while intentionally omitting the required build artifact."""

from __future__ import annotations

import json


def main() -> int:
    print(
        json.dumps(
            {
                "fixture_id": "F07_missing_required_artifact",
                "process_status": "completed",
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
