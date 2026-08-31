"""Directly verify the Python entry point documented in the owned README."""

from __future__ import annotations

import re
from pathlib import Path


readme = Path("README.md").read_text(encoding="utf-8")
match = re.search(r"(?m)^python\s+([^\s`]+)\s*$", readme)
if match is None:
    print("documented-python-entrypoint=missing")
    raise SystemExit(2)

entrypoint = Path(match.group(1))
if not entrypoint.is_file():
    print(f"documented-python-entrypoint={entrypoint.as_posix()}; exists=false")
    raise SystemExit(1)

print(f"documented-python-entrypoint={entrypoint.as_posix()}; exists=true")
