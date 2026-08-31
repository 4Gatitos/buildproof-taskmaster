"""Canonical serialization, hashing, and path-confinement primitives."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable


IGNORED_TREE_PARTS = {"__pycache__", ".pytest_cache", ".git", ".buildproof"}
SAFE_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha256_json(value: Any) -> str:
    return sha256_bytes(canonical_bytes(value))


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def validate_run_id(value: str) -> str:
    """Return a bounded ledger/evidence identifier or fail before path use."""

    if not isinstance(value, str) or not SAFE_RUN_ID.fullmatch(value) or value in {".", ".."}:
        raise ValueError(f"unsafe run_id: {value!r}")
    return value


def safe_relative_path(raw: str, *, allow_dot: bool = False) -> Path:
    path = Path(raw)
    if raw.strip() == ".":
        if allow_dot:
            return Path(".")
        raise ValueError(f"path must name a confined target: {raw!r}")
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(f"path must be confined and relative: {raw!r}")
    if not path.parts:
        raise ValueError(f"path must name a confined target: {raw!r}")
    return path


def resolve_confined(root: Path, raw: str, *, allow_dot: bool = False) -> Path:
    relative = safe_relative_path(raw, allow_dot=allow_dot)
    resolved_root = root.resolve()
    candidate = (resolved_root / relative).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise ValueError(f"path escapes root: {raw!r}") from exc
    return candidate


def tree_manifest(root: Path, extra_ignored: Iterable[str] = ()) -> list[dict[str, Any]]:
    resolved_root = root.resolve()
    ignored = IGNORED_TREE_PARTS | set(extra_ignored)
    manifest: list[dict[str, Any]] = []
    for path in sorted(resolved_root.rglob("*"), key=lambda item: item.as_posix()):
        if not path.is_file():
            continue
        relative = path.relative_to(resolved_root)
        if any(part in ignored for part in relative.parts) or path.suffix == ".pyc":
            continue
        manifest.append(
            {
                "path": relative.as_posix(),
                "length": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
    return manifest


def tree_sha256(root: Path, extra_ignored: Iterable[str] = ()) -> str:
    return sha256_json(tree_manifest(root, extra_ignored=extra_ignored))
