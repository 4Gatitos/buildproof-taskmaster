"""Constrained subprocess executor for owned synthetic fixtures only."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .canonical import resolve_confined, sha256_bytes, sha256_file
from .models import Requirement, Task


SAFE_ENV_NAMES = {"PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "LANG", "LC_ALL"}
SECRET_MARKERS = ("api_key", "authorization:", "bearer ", "private key", "password=")


def _redact(value: str) -> tuple[str, int]:
    redactions = 0
    lines: list[str] = []
    for line in value.splitlines(keepends=True):
        lowered = line.lower()
        if any(marker in lowered for marker in SECRET_MARKERS):
            lines.append("[REDACTED_SECRET_SHAPED_OUTPUT]\n")
            redactions += 1
        else:
            lines.append(line)
    return "".join(lines), redactions


def _write_content_addressed_log(root: Path, digest: str, suffix: str, content: str) -> str:
    # The full digest remains in the receipt. A bounded locator avoids Windows
    # MAX_PATH failures when a fresh clone lives under a long workspace path.
    locator = f"{digest[:20]}.{suffix}.log"
    path = root / locator
    encoded = content.encode("utf-8")
    if path.exists() and path.read_bytes() != encoded:
        raise RuntimeError("truncated log locator collision with different content")
    path.write_bytes(encoded)
    return f"logs/{locator}"


def execute_task(
    task: Task,
    requirements: tuple[Requirement, ...],
    fixture_root: Path,
    evidence_root: Path,
) -> dict[str, Any]:
    cwd = resolve_confined(fixture_root, task.cwd, allow_dot=True)
    argv = [sys.executable if value == "{python}" else value for value in task.command]
    environment = {
        key: value
        for key, value in os.environ.items()
        if key.upper() in SAFE_ENV_NAMES
    }
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    started_ns = time.time_ns()
    timed_out = False
    try:
        completed = subprocess.run(
            argv,
            cwd=cwd,
            capture_output=True,
            check=False,
            env=environment,
            text=True,
            timeout=task.timeout_seconds,
            shell=False,
        )
        exit_code = completed.returncode
        stdout_raw = completed.stdout
        stderr_raw = completed.stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = -1
        stdout_raw = exc.stdout.decode() if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr_raw = exc.stderr.decode() if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        stderr_raw += "\n[BUILDPROOF_TIMEOUT]\n"
    completed_ns = time.time_ns()
    stdout, stdout_redactions = _redact(stdout_raw)
    stderr, stderr_redactions = _redact(stderr_raw)
    evidence_root.mkdir(parents=True, exist_ok=True)
    stdout_hash = sha256_bytes(stdout.encode("utf-8"))
    stderr_hash = sha256_bytes(stderr.encode("utf-8"))
    stdout_locator = _write_content_addressed_log(evidence_root, stdout_hash, "stdout", stdout)
    stderr_locator = _write_content_addressed_log(evidence_root, stderr_hash, "stderr", stderr)

    artifact_hashes: dict[str, str | None] = {}
    for requirement in requirements:
        for raw_path in requirement.required_artifacts:
            path = resolve_confined(fixture_root, raw_path)
            artifact_hashes[raw_path] = sha256_file(path) if path.is_file() else None

    return {
        "argv": argv,
        "started_unix_ns": started_ns,
        "completed_unix_ns": completed_ns,
        "duration_ms": round((completed_ns - started_ns) / 1_000_000, 3),
        "exit_code": exit_code,
        "timed_out": timed_out,
        "stdout_sha256": stdout_hash,
        "stderr_sha256": stderr_hash,
        "stdout_log": stdout_locator,
        "stderr_log": stderr_locator,
        "redaction_count": stdout_redactions + stderr_redactions,
        "artifact_hashes": artifact_hashes,
    }
