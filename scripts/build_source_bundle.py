"""Build and verify a deterministic, local source archive from an exact Git commit.

The archive is intentionally made from committed blobs rather than working-tree
files.  Building is refused unless ``HEAD`` is the requested full commit and the
repository is clean (including non-ignored untracked files).  The implementation
uses only the Python standard library and the Git executable.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import unicodedata
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Sequence


SCHEMA_VERSION = 1
ARCHIVE_FORMAT = "ZIP_STORED_CANONICAL_V1"
FIXED_ZIP_TIMESTAMP = (1980, 1, 1, 0, 0, 0)
FULL_COMMIT_RE = re.compile(r"[0-9a-f]{40}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
MAX_FILES = 100_000
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024

_EXCLUDED_COMPONENTS = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "evidence",
        "venv",
        "virtualenv",
    }
)
_SECRET_EXACT_NAMES = frozenset(
    {
        ".env",
        "adc.json",
        "application_default_credentials.json",
        "credentials.json",
        "service-account.json",
        "service_account.json",
        "token.json",
    }
)
_SECRET_SUFFIXES = (".jks", ".key", ".keystore", ".p12", ".pem", ".pfx")
_SAFE_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})
_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul", "clock$"}
    | {f"com{number}" for number in range(1, 10)}
    | {f"lpt{number}" for number in range(1, 10)}
)
_FORBIDDEN_WINDOWS_CHARS = frozenset('<>:"|?*')

_SENSITIVE_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    (
        "private-key material",
        re.compile(
            rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
    ("Google API key", re.compile(rb"AIza[0-9A-Za-z_-]{35}")),
    ("AWS access key", re.compile(rb"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    (
        "GitHub access token",
        re.compile(rb"gh(?:p|o|u|s|r)_[0-9A-Za-z]{36,255}"),
    ),
    ("Slack access token", re.compile(rb"xox[baprs]-[0-9A-Za-z-]{10,}")),
    (
        "Windows user-home path",
        re.compile(
            rb"[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/]"
            rb"[^\\/\x00\r\n]+[\\/]",
            re.IGNORECASE,
        ),
    ),
    (
        "POSIX user-home path",
        re.compile(rb"/(?:home|Users)/[^/\x00\r\n]+/"),
    ),
)


class SourceBundleError(RuntimeError):
    """Raised when source provenance or archive safety cannot be established."""


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _git(repo_root: Path, *arguments: str, stdin: bytes | None = None) -> bytes:
    environment = os.environ.copy()
    environment.setdefault("LC_ALL", "C")
    try:
        completed = subprocess.run(
            ["git", *arguments],
            cwd=repo_root,
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env=environment,
        )
    except OSError as exc:
        raise SourceBundleError("Git could not be executed") from exc
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise SourceBundleError(
            f"Git command failed ({' '.join(arguments)}): {detail or 'no detail'}"
        )
    return completed.stdout


def _decode_git_text(value: bytes, label: str) -> str:
    try:
        return value.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SourceBundleError(f"Git returned a non-UTF-8 {label}") from exc


def _validate_commit(commit: str) -> str:
    if commit == "UNCOMMITTED":
        raise SourceBundleError("UNCOMMITTED is not an acceptable source commit")
    if not FULL_COMMIT_RE.fullmatch(commit):
        raise SourceBundleError("expected commit must be exactly 40 lowercase hex characters")
    return commit


def _assert_exact_clean_commit(repo_root: Path, expected_commit: str) -> None:
    expected_commit = _validate_commit(expected_commit)
    root_output = _decode_git_text(
        _git(repo_root, "rev-parse", "--show-toplevel"), "repository path"
    ).strip()
    try:
        observed_root = Path(root_output).resolve(strict=True)
        requested_root = repo_root.resolve(strict=True)
    except OSError as exc:
        raise SourceBundleError("repository root could not be resolved") from exc
    if observed_root != requested_root:
        raise SourceBundleError("requested path is not the exact Git repository root")

    try:
        head = _decode_git_text(
            _git(repo_root, "rev-parse", "--verify", "HEAD^{commit}"), "commit"
        ).strip()
    except SourceBundleError as exc:
        raise SourceBundleError("repository is UNCOMMITTED (HEAD is unborn)") from exc
    if not FULL_COMMIT_RE.fullmatch(head):
        raise SourceBundleError("Git HEAD did not resolve to a full commit hash")
    if head != expected_commit:
        raise SourceBundleError("Git HEAD does not equal the expected exact commit")

    status_output = _git(
        repo_root,
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
    )
    if status_output:
        raise SourceBundleError("repository is dirty; commit or remove all pending changes")


def _canonical_archive_path(path: str) -> str:
    if not path or "\x00" in path or "\\" in path:
        raise SourceBundleError("archive path is empty or contains a forbidden character")
    if unicodedata.normalize("NFC", path) != path:
        raise SourceBundleError("archive path is not Unicode NFC canonical")
    candidate = PurePosixPath(path)
    if candidate.is_absolute() or candidate.as_posix() != path:
        raise SourceBundleError("archive path is absolute or non-canonical")
    parts = candidate.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise SourceBundleError("archive path contains traversal or an empty component")
    for component in parts:
        if any(ord(character) < 32 or ord(character) == 127 for character in component):
            raise SourceBundleError("archive path contains a control character")
        if any(character in _FORBIDDEN_WINDOWS_CHARS for character in component):
            raise SourceBundleError("archive path is not portable to Windows")
        if component[-1] in {".", " "}:
            raise SourceBundleError("archive path has a non-portable trailing character")
        if component.split(".", 1)[0].casefold() in _WINDOWS_RESERVED:
            raise SourceBundleError("archive path uses a reserved Windows name")
        if len(component.encode("utf-8")) > 255:
            raise SourceBundleError("archive path component exceeds 255 UTF-8 bytes")
    if len(path.encode("utf-8")) > 4096:
        raise SourceBundleError("archive path exceeds 4096 UTF-8 bytes")
    return path


def _validate_path_set(paths: Iterable[str]) -> list[str]:
    canonical_paths: list[str] = []
    portability_keys: dict[str, str] = {}
    for raw_path in paths:
        path = _canonical_archive_path(raw_path)
        key = unicodedata.normalize("NFC", path).casefold()
        if key in portability_keys:
            raise SourceBundleError("archive paths collide on a case-insensitive filesystem")
        portability_keys[key] = path
        canonical_paths.append(path)
    expected_order = sorted(canonical_paths, key=lambda value: value.encode("utf-8"))
    if canonical_paths != expected_order:
        raise SourceBundleError("archive paths are not in canonical UTF-8 byte order")
    portability_path_set = set(portability_keys)
    for path in canonical_paths:
        parent = PurePosixPath(path).parent
        while parent != PurePosixPath("."):
            if unicodedata.normalize("NFC", parent.as_posix()).casefold() in portability_path_set:
                raise SourceBundleError("archive contains a file/directory prefix collision")
            parent = parent.parent
    return canonical_paths


def _is_excluded_source_path(path: str) -> bool:
    components = tuple(component.casefold() for component in PurePosixPath(path).parts)
    return any(component in _EXCLUDED_COMPONENTS for component in components) or path.casefold().endswith(
        (".pyc", ".pyo")
    )


def _is_secret_path(path: str) -> bool:
    name = PurePosixPath(path).name.casefold()
    if name in _SAFE_ENV_TEMPLATES:
        return False
    if name in _SECRET_EXACT_NAMES or name.startswith("client_secret"):
        return True
    if name.startswith(".env."):
        return True
    if name.startswith("service-account") or name.startswith("service_account"):
        return True
    return name.endswith(_SECRET_SUFFIXES)


def _assert_no_sensitive_content(path: str, content: bytes, repo_root: Path) -> None:
    root_variants = {
        str(repo_root.resolve()).encode("utf-8", errors="strict"),
        repo_root.resolve().as_posix().encode("utf-8", errors="strict"),
    }
    if any(root_variant and root_variant in content for root_variant in root_variants):
        raise SourceBundleError(f"tracked file embeds the local repository path: {path}")
    for label, pattern in _SENSITIVE_CONTENT_PATTERNS:
        if pattern.search(content):
            raise SourceBundleError(f"tracked file appears to contain {label}: {path}")


def _read_committed_files(
    repo_root: Path, expected_commit: str
) -> list[tuple[dict[str, Any], bytes]]:
    tree = _git(repo_root, "ls-tree", "-r", "-z", "--full-tree", expected_commit)
    records = [record for record in tree.split(b"\x00") if record]
    if len(records) > MAX_FILES:
        raise SourceBundleError(f"source tree exceeds the {MAX_FILES}-file safety limit")
    selected: list[tuple[str, str, str]] = []
    for record in records:
        try:
            metadata, raw_path = record.split(b"\t", 1)
            raw_mode, raw_type, raw_object_id = metadata.split(b" ", 2)
            mode = raw_mode.decode("ascii", errors="strict")
            object_type = raw_type.decode("ascii", errors="strict")
            object_id = raw_object_id.decode("ascii", errors="strict")
            path = raw_path.decode("utf-8", errors="strict")
        except (ValueError, UnicodeDecodeError) as exc:
            raise SourceBundleError("Git tree contains a malformed entry") from exc
        path = _canonical_archive_path(path)
        if mode == "120000":
            raise SourceBundleError(f"tracked symlink is forbidden: {path}")
        if mode == "160000" or object_type == "commit":
            raise SourceBundleError(f"tracked submodule is forbidden: {path}")
        if mode not in {"100644", "100755"} or object_type != "blob":
            raise SourceBundleError(f"unsupported tracked entry type: {path}")
        if not re.fullmatch(r"[0-9a-f]{40,64}", object_id):
            raise SourceBundleError("Git tree contains a malformed object id")
        if _is_excluded_source_path(path):
            continue
        if _is_secret_path(path):
            raise SourceBundleError(f"tracked secret-bearing filename is forbidden: {path}")
        selected.append((path, mode, object_id))

    selected.sort(key=lambda item: item[0].encode("utf-8"))
    _validate_path_set(path for path, _, _ in selected)
    total_size = 0
    result: list[tuple[dict[str, Any], bytes]] = []
    for path, mode, object_id in selected:
        content = _git(repo_root, "cat-file", "blob", object_id)
        if len(content) > MAX_FILE_BYTES:
            raise SourceBundleError(f"tracked file exceeds the per-file safety limit: {path}")
        total_size += len(content)
        if total_size > MAX_TOTAL_BYTES:
            raise SourceBundleError("source tree exceeds the total-size safety limit")
        _assert_no_sensitive_content(path, content, repo_root)
        result.append(
            (
                {
                    "mode": mode,
                    "path": path,
                    "sha256": _sha256(content),
                    "size": len(content),
                },
                content,
            )
        )
    return result


def _zip_info(path: str, mode: str) -> zipfile.ZipInfo:
    permissions = 0o755 if mode == "100755" else 0o644
    info = zipfile.ZipInfo(filename=path, date_time=FIXED_ZIP_TIMESTAMP)
    info.compress_type = zipfile.ZIP_STORED
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | permissions) << 16
    info.internal_attr = 0
    info.extra = b""
    info.comment = b""
    return info


def _render_zip(files: Sequence[tuple[dict[str, Any], bytes]]) -> bytes:
    destination = io.BytesIO()
    with zipfile.ZipFile(destination, mode="w", allowZip64=True) as archive:
        archive.comment = b""
        for metadata, content in files:
            archive.writestr(_zip_info(metadata["path"], metadata["mode"]), content)
    return destination.getvalue()


def _canonical_manifest_bytes(manifest: dict[str, Any]) -> bytes:
    return (
        json.dumps(
            manifest,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")


def _write_new_file(path: Path, content: bytes) -> None:
    """Write a new artifact without ever replacing an existing filesystem entry."""

    path = path.resolve(strict=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError as exc:
        raise SourceBundleError("refusing to overwrite an existing bundle artifact") from exc


def _assert_safe_output_paths(
    repository: Path, archive: Path, manifest_file: Path
) -> None:
    repository = repository.resolve(strict=True)
    tracked_paths: set[Path] = set()
    for raw_path in _git(repository, "ls-files", "-z").split(b"\x00"):
        if not raw_path:
            continue
        try:
            path = _canonical_archive_path(raw_path.decode("utf-8", errors="strict"))
        except UnicodeDecodeError as exc:
            raise SourceBundleError("Git index contains a non-UTF-8 path") from exc
        tracked_paths.add(
            (repository / Path(*PurePosixPath(path).parts)).resolve(strict=False)
        )
    for output in (archive, manifest_file):
        resolved = output.resolve(strict=False)
        if resolved in tracked_paths:
            raise SourceBundleError("output would overwrite a tracked file")
        try:
            relative = resolved.relative_to(repository)
        except ValueError:
            continue
        if not relative.parts:
            raise SourceBundleError("output cannot replace the repository root")
        if relative.parts[0].casefold() == ".git":
            raise SourceBundleError("output inside Git metadata is forbidden")


def build_source_bundle(
    repo_root: Path | str,
    archive_path: Path | str,
    manifest_path: Path | str,
    *,
    expected_commit: str,
) -> dict[str, Any]:
    """Build a canonical ZIP and separate canonical manifest.

    ``expected_commit`` must be the full lowercase hash of the repository's
    current ``HEAD``.  Output paths may be local but must be distinct and may
    not overwrite a tracked source file.
    """

    repository = Path(repo_root)
    archive = Path(archive_path)
    manifest_file = Path(manifest_path)
    expected_commit = _validate_commit(expected_commit)
    if archive.resolve(strict=False) == manifest_file.resolve(strict=False):
        raise SourceBundleError("archive and manifest outputs must be distinct")

    _assert_exact_clean_commit(repository, expected_commit)
    _assert_safe_output_paths(repository, archive, manifest_file)
    committed_files = _read_committed_files(repository, expected_commit)
    # Detect a concurrent index/worktree/HEAD change before emitting evidence.
    _assert_exact_clean_commit(repository, expected_commit)

    archive_bytes = _render_zip(committed_files)
    manifest: dict[str, Any] = {
        "archive_format": ARCHIVE_FORMAT,
        "file_count": len(committed_files),
        "files": [metadata for metadata, _ in committed_files],
        "git_commit": expected_commit,
        "schema_version": SCHEMA_VERSION,
        "zip_sha256": _sha256(archive_bytes),
    }
    _write_new_file(archive, archive_bytes)
    _write_new_file(manifest_file, _canonical_manifest_bytes(manifest))
    return manifest


def _load_and_validate_manifest(
    manifest_path: Path, expected_commit: str | None
) -> dict[str, Any]:
    try:
        raw = manifest_path.read_bytes()
        manifest = json.loads(raw.decode("utf-8", errors="strict"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SourceBundleError("manifest is not readable canonical UTF-8 JSON") from exc
    if not isinstance(manifest, dict):
        raise SourceBundleError("manifest root must be an object")
    required_keys = {
        "archive_format",
        "file_count",
        "files",
        "git_commit",
        "schema_version",
        "zip_sha256",
    }
    if set(manifest) != required_keys:
        raise SourceBundleError("manifest fields do not match the supported schema")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise SourceBundleError("unsupported manifest schema version")
    if manifest.get("archive_format") != ARCHIVE_FORMAT:
        raise SourceBundleError("unsupported archive format")
    commit = manifest.get("git_commit")
    if not isinstance(commit, str):
        raise SourceBundleError("manifest git_commit must be a string")
    _validate_commit(commit)
    if expected_commit is not None:
        if commit != _validate_commit(expected_commit):
            raise SourceBundleError("manifest commit does not equal the expected exact commit")
    zip_sha256 = manifest.get("zip_sha256")
    if not isinstance(zip_sha256, str) or not SHA256_RE.fullmatch(zip_sha256):
        raise SourceBundleError("manifest zip_sha256 is not canonical")
    files = manifest.get("files")
    if not isinstance(files, list) or len(files) > MAX_FILES:
        raise SourceBundleError("manifest files must be a bounded list")
    if manifest.get("file_count") != len(files):
        raise SourceBundleError("manifest file_count does not match files")

    total_size = 0
    paths: list[str] = []
    for item in files:
        if not isinstance(item, dict) or set(item) != {"mode", "path", "sha256", "size"}:
            raise SourceBundleError("manifest contains a malformed file record")
        path = item.get("path")
        mode = item.get("mode")
        digest = item.get("sha256")
        size = item.get("size")
        if not isinstance(path, str):
            raise SourceBundleError("manifest file path must be a string")
        _canonical_archive_path(path)
        if _is_excluded_source_path(path) or _is_secret_path(path):
            raise SourceBundleError("manifest includes a forbidden source path")
        if mode not in {"100644", "100755"}:
            raise SourceBundleError("manifest contains a non-regular file mode")
        if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
            raise SourceBundleError("manifest contains a malformed file hash")
        if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_FILE_BYTES:
            raise SourceBundleError("manifest contains an invalid file size")
        total_size += size
        if total_size > MAX_TOTAL_BYTES:
            raise SourceBundleError("manifest exceeds the total-size safety limit")
        paths.append(path)
    _validate_path_set(paths)
    if raw != _canonical_manifest_bytes(manifest):
        raise SourceBundleError("manifest JSON serialization is not canonical")
    return manifest


def _validated_archive_files(
    archive_bytes: bytes, manifest: dict[str, Any]
) -> list[tuple[dict[str, Any], bytes]]:
    if _sha256(archive_bytes) != manifest["zip_sha256"]:
        raise SourceBundleError("archive SHA-256 does not match the manifest")
    expected_files: list[dict[str, Any]] = manifest["files"]
    result: list[tuple[dict[str, Any], bytes]] = []
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes), mode="r") as archive:
            if archive.comment:
                raise SourceBundleError("archive comment is forbidden")
            members = archive.infolist()
            if len(members) != len(expected_files):
                raise SourceBundleError("archive member count does not match manifest")
            for member, metadata in zip(members, expected_files, strict=True):
                path = _canonical_archive_path(member.filename)
                if path != metadata["path"]:
                    raise SourceBundleError("archive order or path does not match manifest")
                if member.is_dir():
                    raise SourceBundleError("directory entries are forbidden")
                if member.flag_bits & 0x1:
                    raise SourceBundleError("encrypted archive entries are forbidden")
                expected_info = _zip_info(path, metadata["mode"])
                if (
                    member.date_time != FIXED_ZIP_TIMESTAMP
                    or member.compress_type != zipfile.ZIP_STORED
                    or member.create_system != 3
                    or member.external_attr != expected_info.external_attr
                    or member.internal_attr != 0
                    or member.extra
                    or member.comment
                ):
                    raise SourceBundleError("archive entry metadata is not canonical")
                if member.file_size != metadata["size"] or member.compress_size != metadata["size"]:
                    raise SourceBundleError("archive entry size does not match manifest")
                content = archive.read(member)
                if len(content) != metadata["size"] or _sha256(content) != metadata["sha256"]:
                    raise SourceBundleError("archive entry content does not match manifest")
                result.append((metadata, content))
    except (zipfile.BadZipFile, EOFError) as exc:
        raise SourceBundleError("archive is not a readable safe ZIP") from exc
    if _render_zip(result) != archive_bytes:
        raise SourceBundleError("archive bytes are not the canonical deterministic encoding")
    return result


def _extract_verified_files(
    files: Sequence[tuple[dict[str, Any], bytes]], destination: Path
) -> None:
    if destination.exists() or destination.is_symlink():
        raise SourceBundleError("extraction destination must not already exist")
    destination_parent = destination.parent.resolve(strict=False)
    destination_parent.mkdir(parents=True, exist_ok=True)
    final_destination = destination_parent / destination.name
    try:
        final_destination.mkdir(mode=0o755, exist_ok=False)
    except FileExistsError as exc:
        raise SourceBundleError("extraction destination must not already exist") from exc

    extraction_root = final_destination.resolve(strict=True)
    for metadata, content in files:
        relative = PurePosixPath(metadata["path"])
        target = final_destination.joinpath(*relative.parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        resolved_parent = target.parent.resolve(strict=True)
        if extraction_root != resolved_parent and extraction_root not in resolved_parent.parents:
            raise SourceBundleError("archive path escaped the extraction root")
        try:
            with target.open("xb") as stream:
                stream.write(content)
        except FileExistsError as exc:
            raise SourceBundleError("refusing to overwrite an extraction entry") from exc
        target.chmod(0o755 if metadata["mode"] == "100755" else 0o644)


def verify_source_bundle(
    archive_path: Path | str,
    manifest_path: Path | str,
    *,
    repo_root: Path | str,
    expected_commit: str,
    extract_to: Path | str | None = None,
) -> dict[str, Any]:
    """Verify a bundle against the exact clean Git commit that it claims.

    A self-consistent ZIP/manifest pair is not provenance.  Verification also
    requires the requested repository to be clean at ``expected_commit`` and
    compares every member byte-for-byte with the committed Git blobs.  This
    reuses the build-time secret/path scan and closes the arbitrary-manifest
    substitution gap.
    """

    repository = Path(repo_root)
    expected_commit = _validate_commit(expected_commit)
    _assert_exact_clean_commit(repository, expected_commit)
    manifest = _load_and_validate_manifest(Path(manifest_path), expected_commit)
    try:
        archive_bytes = Path(archive_path).read_bytes()
    except OSError as exc:
        raise SourceBundleError("archive could not be read") from exc
    files = _validated_archive_files(archive_bytes, manifest)
    for metadata, content in files:
        _assert_no_sensitive_content(metadata["path"], content, repository)
    committed_files = _read_committed_files(repository, expected_commit)
    if files != committed_files:
        raise SourceBundleError(
            "archive contents do not exactly match the committed Git source tree"
        )
    # Detect changes during verification before installing extracted bytes.
    _assert_exact_clean_commit(repository, expected_commit)
    if extract_to is not None:
        _extract_verified_files(files, Path(extract_to))
    return {
        "extracted": extract_to is not None,
        "file_count": manifest["file_count"],
        "git_commit": manifest["git_commit"],
        "valid": True,
        "zip_sha256": manifest["zip_sha256"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    build = subparsers.add_parser("build", help="build a deterministic source bundle")
    build.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    build.add_argument("--expected-commit", required=True)
    build.add_argument("--archive", type=Path, required=True)
    build.add_argument("--manifest", type=Path, required=True)

    verify = subparsers.add_parser("verify", help="verify and optionally safely extract a bundle")
    verify.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    verify.add_argument("--expected-commit", required=True)
    verify.add_argument("--archive", type=Path, required=True)
    verify.add_argument("--manifest", type=Path, required=True)
    verify.add_argument("--extract-to", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    try:
        if arguments.command == "build":
            result = build_source_bundle(
                arguments.repo,
                arguments.archive,
                arguments.manifest,
                expected_commit=arguments.expected_commit,
            )
        else:
            result = verify_source_bundle(
                arguments.archive,
                arguments.manifest,
                repo_root=arguments.repo,
                expected_commit=arguments.expected_commit,
                extract_to=arguments.extract_to,
            )
    except SourceBundleError as exc:
        sys.stderr.write(f"SOURCE_BUNDLE_ERROR: {exc}\n")
        return 2
    sys.stdout.buffer.write(_canonical_manifest_bytes(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
