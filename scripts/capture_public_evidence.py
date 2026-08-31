"""Produce fail-closed, hash-bound public repository and video evidence.

Both subcommands are inert by default.  A read-only live observation requires
an explicit flag, an exact confirmation phrase, a clean Git worktree, and an
exact expected commit.  The producer deliberately persists only narrow,
allowlisted observations: command output, credentials, environment variables,
host filesystem paths, and raw provider metadata are never written.
Video evidence binds the measured local file facts into the remote-metadata
observation, but it does not fetch or claim byte-for-byte identity with the
remote media object.

The resulting PASS records match the contracts consumed by
``audit_submission_readiness._validate_repository`` and
``audit_submission_readiness._validate_video``.  Private repository judge
access cannot be proved by this anonymous observer and therefore remains a
manual HOLD.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import parse_qs, urlsplit

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json


REPO_ROOT = Path(__file__).resolve().parents[1]
LIVE_CONFIRMATION_PHRASE = "I AUTHORIZE READ-ONLY PUBLIC EVIDENCE CAPTURE"
COMMIT_PATTERN = re.compile(r"^[0-9a-f]{40}$")
SAFE_OUTPUT_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$")
SAFE_REPOSITORY_SEGMENT = re.compile(r"^[A-Za-z0-9_.-]+$")
SAFE_VIDEO_ID = re.compile(r"^[A-Za-z0-9_-]{6,32}$")
REPOSITORY_HOSTS = {"github.com", "gitlab.com", "bitbucket.org"}
VIDEO_HOSTS = {"youtube.com", "youtu.be", "vimeo.com"}
MAX_COMMAND_OUTPUT_BYTES = 2 * 1024 * 1024
VIDEO_DURATION_LIMIT_SECONDS = 230.0
VIDEO_DURATION_TOLERANCE_SECONDS = 0.5
REMOTE_LOCAL_IDENTITY_SCOPE = (
    "PUBLIC_METADATA_AND_DURATION_CONSISTENCY_ONLY_NOT_BYTE_FOR_BYTE_IDENTITY"
)

Runner = Callable[..., subprocess.CompletedProcess[str]]


class PublicEvidenceGateError(ValueError):
    """Reject an unsafe or unverifiable capture before making a public claim."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _minimal_environment(*, git: bool = False) -> dict[str, str]:
    """Exclude credential-shaped application variables from child processes."""

    allowed = (
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "LANG",
        "LC_ALL",
    )
    environment = {name: os.environ[name] for name in allowed if name in os.environ}
    if git:
        environment.update(
            {
                "GIT_TERMINAL_PROMPT": "0",
                "GCM_INTERACTIVE": "Never",
                "GIT_CONFIG_NOSYSTEM": "1",
            }
        )
    return environment


def _invoke(
    runner: Runner,
    argv: Sequence[str],
    *,
    cwd: Path,
    timeout: float,
    git: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Run one fixed argv without a shell and without persisting its output."""

    try:
        return runner(
            list(argv),
            cwd=str(cwd),
            env=_minimal_environment(git=git),
            capture_output=True,
            text=True,
            check=False,
            shell=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return subprocess.CompletedProcess(list(argv), 127, stdout="", stderr="")


def _normalize_expected_commit(expected_commit: str | None) -> str:
    normalized = (expected_commit or "").strip().lower()
    if not COMMIT_PATTERN.fullmatch(normalized):
        raise PublicEvidenceGateError(
            "live capture requires --expected-commit with exactly 40 hexadecimal characters"
        )
    return normalized


def _require_live_gate(execute_live_read_only: bool, confirmation_phrase: str | None) -> None:
    if not execute_live_read_only:
        raise PublicEvidenceGateError("the explicit read-only live flag is required")
    if confirmation_phrase != LIVE_CONFIRMATION_PHRASE:
        raise PublicEvidenceGateError("the exact read-only confirmation phrase is required")


def _safe_port(parsed: Any) -> int | None:
    try:
        return parsed.port
    except ValueError as exc:
        raise PublicEvidenceGateError("URL has an invalid port") from exc


def _base_host(parsed: Any) -> str:
    host = (parsed.hostname or "").lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def _require_safe_https(parsed: Any) -> None:
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise PublicEvidenceGateError("URL must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise PublicEvidenceGateError("credential-bearing URLs are forbidden")
    if _safe_port(parsed) not in {None, 443}:
        raise PublicEvidenceGateError("only the default HTTPS port is allowed")
    if any(ord(character) < 32 or character.isspace() for character in parsed.geturl()):
        raise PublicEvidenceGateError("URL contains forbidden whitespace or control characters")


def _normalize_repository_url(raw_url: str | None) -> tuple[str, str]:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise PublicEvidenceGateError("a repository URL is required for live capture")
    parsed = urlsplit(raw_url.strip())
    _require_safe_https(parsed)
    host = _base_host(parsed)
    if host not in REPOSITORY_HOSTS:
        raise PublicEvidenceGateError("repository host must be GitHub, GitLab, or Bitbucket")
    if parsed.query or parsed.fragment or "\\" in parsed.path or "%" in parsed.path:
        raise PublicEvidenceGateError("repository URL may not contain query, fragment, or escapes")
    segments = [segment for segment in parsed.path.strip("/").split("/") if segment]
    minimum_segments = 2
    if len(segments) < minimum_segments or any(
        segment in {".", ".."} or not SAFE_REPOSITORY_SEGMENT.fullmatch(segment)
        for segment in segments
    ):
        raise PublicEvidenceGateError("repository URL path is not a public clone path")
    if host == "github.com" and len(segments) != 2:
        raise PublicEvidenceGateError("GitHub repository URLs require owner/repository")
    canonical_host = host
    canonical = f"https://{canonical_host}/{'/'.join(segments)}"
    return canonical, host


def _normalize_video_url(raw_url: str | None) -> tuple[str, str]:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise PublicEvidenceGateError("a video URL is required for live capture")
    parsed = urlsplit(raw_url.strip())
    _require_safe_https(parsed)
    host = _base_host(parsed)
    if host not in VIDEO_HOSTS and host not in {"m.youtube.com", "player.vimeo.com"}:
        raise PublicEvidenceGateError("video host must be YouTube or Vimeo")
    if parsed.fragment or "\\" in parsed.path:
        raise PublicEvidenceGateError("video URL contains a forbidden fragment or path")

    if host in {"youtube.com", "m.youtube.com"}:
        identifier: str | None = None
        if parsed.path.rstrip("/") == "/watch":
            query = parse_qs(parsed.query, keep_blank_values=True)
            values = query.get("v", [])
            identifier = values[0] if len(values) == 1 else None
        else:
            segments = [segment for segment in parsed.path.split("/") if segment]
            if len(segments) == 2 and segments[0] in {"shorts", "live", "embed"}:
                identifier = segments[1]
        if identifier is None or not SAFE_VIDEO_ID.fullmatch(identifier):
            raise PublicEvidenceGateError("YouTube URL does not contain one safe video identifier")
        return f"https://www.youtube.com/watch?v={identifier}", "youtube.com"

    if host == "youtu.be":
        segments = [segment for segment in parsed.path.split("/") if segment]
        if len(segments) != 1 or not SAFE_VIDEO_ID.fullmatch(segments[0]):
            raise PublicEvidenceGateError("short YouTube URL is not a single video URL")
        return f"https://www.youtube.com/watch?v={segments[0]}", "youtube.com"

    segments = [segment for segment in parsed.path.split("/") if segment]
    if host == "player.vimeo.com" and len(segments) == 2 and segments[0] == "video":
        identifier = segments[1]
    elif host == "vimeo.com" and len(segments) == 1:
        identifier = segments[0]
    else:
        identifier = ""
    if parsed.query or not identifier.isdigit():
        raise PublicEvidenceGateError("Vimeo URL is not one public numeric video URL")
    return f"https://vimeo.com/{identifier}", "vimeo.com"


def _resolve_output_path(repo_root: Path, raw: str | Path, *, prefix: str) -> Path:
    relative = Path(raw)
    if relative.is_absolute() or ".." in relative.parts:
        raise PublicEvidenceGateError("output must be a confined relative JSON path")
    if len(relative.parts) != 3 or relative.parts[:2] != ("evidence", "submission"):
        raise PublicEvidenceGateError("output must be evidence/submission/<safe-name>.json")
    if not SAFE_OUTPUT_NAME.fullmatch(relative.name) or not relative.name.startswith(prefix):
        raise PublicEvidenceGateError("output filename is not valid for this evidence lane")
    root = repo_root.resolve()
    is_junction = getattr(os.path, "isjunction", lambda _path: False)
    evidence = root / "evidence"
    submission = evidence / "submission"
    for directory in (evidence, submission):
        if directory.exists() and (
            directory.is_symlink() or is_junction(directory) or not directory.is_dir()
        ):
            raise PublicEvidenceGateError("submission evidence directory is not safe")
        directory.mkdir(exist_ok=True)
    resolved_submission = submission.resolve(strict=True)
    if root != resolved_submission and root not in resolved_submission.parents:
        raise PublicEvidenceGateError("submission evidence directory escapes repository")
    candidate = (submission / relative.name).resolve(strict=False)
    if candidate.parent != resolved_submission:
        raise PublicEvidenceGateError("output escapes the submission evidence directory")
    if candidate.exists() or candidate.is_symlink() or is_junction(candidate):
        raise PublicEvidenceGateError("output already exists; choose a new evidence filename")
    return candidate


def _write_report(
    repo_root: Path,
    output: str | Path | None,
    report: Mapping[str, Any],
    *,
    prefix: str,
) -> None:
    if output is None:
        return
    target = _resolve_output_path(repo_root, output, prefix=prefix)
    # The report is allowlist-built.  This final assertion catches accidental
    # future persistence of the two host paths involved in a capture.
    forbidden_paths = {str(repo_root.resolve()).lower(), str(Path.home().resolve()).lower()}
    pending: list[Any] = [report]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            lowered = value.lower()
            if any(path and path in lowered for path in forbidden_paths):
                raise PublicEvidenceGateError("sanitized evidence unexpectedly contains a host path")
        elif isinstance(value, Mapping):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, (list, tuple)):
            pending.extend(value)
    payload = canonical_bytes(dict(report)) + b"\n"
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as handle:
        handle.write(payload)


def _finish_report(
    repo_root: Path,
    output: str | Path | None,
    report: Mapping[str, Any],
    *,
    prefix: str,
    verified_flag: str,
    test_double: bool,
) -> dict[str, Any]:
    """Persist one report while keeping injected observations ineligible."""

    final = dict(report)
    final["test_double_used"] = test_double
    if test_double:
        final["simulated_status"] = final.get("status")
        final["simulated_verified"] = final.get(verified_flag) is True
        final["simulated_network_commands_executed"] = int(
            final.get("network_commands_executed", 0)
        )
        final["status"] = "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE"
        final[verified_flag] = False
        final["network_commands_executed"] = 0
        final["external_mutations_performed"] = 0
    _write_report(repo_root, output, final, prefix=prefix)
    return final


def _require_test_double_gate(runner: Runner | None, test_double: bool) -> None:
    if runner is not None and not test_double:
        raise PublicEvidenceGateError("an injected runner requires test_double=True")
    if test_double and runner is None:
        raise PublicEvidenceGateError("test_double=True requires an injected runner")


def _preflight_report(evidence_type: str, flag_name: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "evidence_type": evidence_type,
        "mode": "PREFLIGHT_NO_NETWORK",
        "status": "PREFLIGHT_NO_NETWORK",
        flag_name: False,
        "explicit_live_flag": False,
        "network_commands_executed": 0,
        "network_request_count": None,
        "network_request_count_instrumented": False,
        "external_mutations_performed": 0,
        "observed_at_utc": _utc_now(),
    }


def _hold_report(
    evidence_type: str,
    flag_name: str,
    reason_code: str,
    *,
    safe_observation: Mapping[str, Any],
    network_commands_executed: int,
) -> dict[str, Any]:
    observation = dict(safe_observation)
    return {
        "schema_version": 1,
        "evidence_type": evidence_type,
        "mode": "LIVE_READ_ONLY",
        "status": "HOLD",
        flag_name: False,
        "explicit_live_flag": True,
        "reason_code": reason_code,
        "network_commands_executed": network_commands_executed,
        "network_request_count": None,
        "network_request_count_instrumented": False,
        "external_mutations_performed": 0,
        "observed_at_utc": _utc_now(),
        "safe_observation": observation,
        "safe_observation_sha256": sha256_json(observation),
    }


def _probe_git(repo_root: Path, runner: Runner) -> dict[str, Any]:
    root = repo_root.resolve()
    root_result = _invoke(
        runner,
        ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
        cwd=root,
        timeout=15,
        git=True,
    )
    head_result = _invoke(
        runner,
        ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"],
        cwd=root,
        timeout=15,
        git=True,
    )
    status_result = _invoke(
        runner,
        [
            "git",
            "-C",
            str(root),
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
        ],
        cwd=root,
        timeout=15,
        git=True,
    )
    root_matches = False
    if root_result.returncode == 0 and root_result.stdout.strip():
        try:
            root_matches = Path(root_result.stdout.strip()).resolve() == root
        except OSError:
            root_matches = False
    head = head_result.stdout.strip().lower()
    if head_result.returncode != 0 or not COMMIT_PATTERN.fullmatch(head):
        head = None
    dirty_lines = (
        [line for line in status_result.stdout.splitlines() if line.strip()]
        if status_result.returncode == 0
        else []
    )
    clean = bool(status_result.returncode == 0 and root_matches and not dirty_lines)
    return {
        "repository_root_matches": root_matches,
        "head_commit": head,
        "clean": clean,
        "dirty_entry_count": len(dirty_lines) if status_result.returncode == 0 else None,
    }


def _require_git_provenance(provenance: Mapping[str, Any], expected_commit: str) -> None:
    if not provenance.get("repository_root_matches"):
        raise PublicEvidenceGateError("capture root is not the resolved Git repository root")
    if provenance.get("head_commit") != expected_commit:
        raise PublicEvidenceGateError("Git HEAD does not match --expected-commit")
    if provenance.get("clean") is not True:
        raise PublicEvidenceGateError("Git worktree must be clean before live observation")


def _finish_git_provenance(
    repo_root: Path,
    runner: Runner,
    expected_commit: str,
    before: Mapping[str, Any],
) -> dict[str, Any]:
    after = _probe_git(repo_root, runner)
    _require_git_provenance(after, expected_commit)
    if after.get("head_commit") != before.get("head_commit"):
        raise PublicEvidenceGateError("Git HEAD changed during read-only observation")
    return {
        "head_commit": expected_commit,
        "expected_commit": expected_commit,
        "clean_before": True,
        "clean_after": True,
        "stable_after_observation": True,
    }


def _parse_ls_remote(stdout: str, expected_commit: str) -> int:
    if len(stdout.encode("utf-8", errors="replace")) > MAX_COMMAND_OUTPUT_BYTES:
        return 0
    matching = 0
    for line in stdout.splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0].lower() == expected_commit and fields[1] == "HEAD":
            matching += 1
    return matching


def capture_repository_evidence(
    *,
    repo_root: Path = REPO_ROOT,
    repository_url: str | None = None,
    visibility: str = "public",
    output: str | Path | None = None,
    execute_live_read_only: bool = False,
    confirmation_phrase: str | None = None,
    expected_commit: str | None = None,
    runner: Runner | None = None,
    test_double: bool = False,
) -> dict[str, Any]:
    """Capture anonymous public Git accessibility for the exact local HEAD."""

    root = Path(repo_root).resolve()
    _require_test_double_gate(runner, test_double)
    command_runner = runner or subprocess.run
    evidence_type = "BUILDPROOF_REPOSITORY_PUBLICATION_CAPTURE"
    flag_name = "repository_access_verified"
    if not execute_live_read_only:
        report = _preflight_report(evidence_type, flag_name)
        return _finish_report(
            root,
            output,
            report,
            prefix="repository_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )

    _require_live_gate(execute_live_read_only, confirmation_phrase)
    expected = _normalize_expected_commit(expected_commit)
    canonical_url, host = _normalize_repository_url(repository_url)
    if visibility not in {"public", "private"}:
        raise PublicEvidenceGateError("visibility must be public or private")
    before = _probe_git(root, command_runner)
    _require_git_provenance(before, expected)

    if visibility == "private":
        provenance = _finish_git_provenance(root, command_runner, expected, before)
        report = _hold_report(
            evidence_type,
            flag_name,
            "PRIVATE_REPOSITORY_REQUIRES_MANUAL_JUDGE_ACCESS_EVIDENCE",
            safe_observation={
                "source_commit": expected,
                "repository_host": host,
                "repository_url_sha256": sha256_bytes(canonical_url.encode("utf-8")),
                "judge_access_verified": False,
                "manual_external_evidence_required": True,
                "git_provenance": provenance,
            },
            network_commands_executed=0,
        )
        return _finish_report(
            root,
            output,
            report,
            prefix="repository_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )

    remote_result = _invoke(
        command_runner,
        [
            "git",
            "-c",
            "credential.helper=",
            "-c",
            "core.askPass=",
            "ls-remote",
            "--exit-code",
            canonical_url,
            "HEAD",
        ],
        cwd=root,
        timeout=45,
        git=True,
    )
    matching_refs = (
        _parse_ls_remote(remote_result.stdout, expected)
        if remote_result.returncode == 0
        else 0
    )
    provenance = _finish_git_provenance(root, command_runner, expected, before)
    response_hash = sha256_bytes(remote_result.stdout.encode("utf-8", errors="replace"))
    if remote_result.returncode != 0 or matching_refs != 1:
        report = _hold_report(
            evidence_type,
            flag_name,
            "PUBLIC_REPOSITORY_EXACT_HEAD_NOT_OBSERVED",
            safe_observation={
                "source_commit": expected,
                "repository_host": host,
                "repository_url_sha256": sha256_bytes(canonical_url.encode("utf-8")),
                "ls_remote_exit_code": int(remote_result.returncode),
                "ls_remote_response_sha256": response_hash,
                "matching_head_ref_count": matching_refs,
                "git_provenance": provenance,
            },
            network_commands_executed=1,
        )
        return _finish_report(
            root,
            output,
            report,
            prefix="repository_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )

    remote_observation = {
        "repository_url": canonical_url,
        "observed_commit": expected,
        "access_verified": True,
        "anonymous_read_only_probe": "git ls-remote HEAD",
        "ls_remote_response_sha256": response_hash,
    }
    record = {
        "source_commit": expected,
        "observed_at_utc": _utc_now(),
        "repository_url": canonical_url,
        "visibility": "public",
        "observed_commit": expected,
        "git_provenance": provenance,
        "remote_observation": remote_observation,
        "remote_observation_sha256": sha256_json(remote_observation),
    }
    report = {
        "schema_version": 1,
        "evidence_type": evidence_type,
        "mode": "LIVE_READ_ONLY",
        "status": "REPOSITORY_ACCESS_VERIFIED",
        flag_name: True,
        "explicit_live_flag": True,
        "network_commands_executed": 1,
        "network_request_count": None,
        "network_request_count_instrumented": False,
        "external_mutations_performed": 0,
        "record": record,
        "record_sha256": sha256_json(record),
    }
    return _finish_report(
        root,
        output,
        report,
        prefix="repository_publication",
        verified_flag=flag_name,
        test_double=test_double,
    )


def _finite_duration(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    duration = float(value)
    return duration if math.isfinite(duration) else None


def _normalized_duration(value: float) -> int | float:
    return int(value) if value.is_integer() else round(value, 6)


def _english_code(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.strip().lower().replace("_", "-")
    return normalized if normalized in {"en", "eng", "english"} or normalized.startswith("en-") else None


def _english_metadata_evidence(metadata: Mapping[str, Any]) -> dict[str, str] | None:
    language = _english_code(metadata.get("language"))
    if language:
        return {"basis": "metadata_language", "code": language}
    for field, kind in (("subtitles", "manual_subtitles"), ("automatic_captions", "automatic_captions")):
        tracks = metadata.get(field)
        if not isinstance(tracks, Mapping):
            continue
        for raw_code, entries in sorted(tracks.items(), key=lambda item: str(item[0])):
            code = _english_code(raw_code)
            if code and isinstance(entries, (list, tuple)) and len(entries) > 0:
                return {"basis": kind, "code": code}
    return None


def _parse_json_object(stdout: str) -> Mapping[str, Any] | None:
    raw = stdout.encode("utf-8", errors="replace")
    if not raw or len(raw) > MAX_COMMAND_OUTPUT_BYTES:
        return None
    try:
        value = json.loads(stdout)
    except (json.JSONDecodeError, UnicodeError):
        return None
    return value if isinstance(value, dict) else None


def _resolve_video_file(raw: str | Path | None) -> Path:
    if raw is None or not str(raw).strip():
        raise PublicEvidenceGateError("a local final video file is required")
    path = Path(raw).expanduser()
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise PublicEvidenceGateError("local final video file is unavailable") from exc
    if path.is_symlink() or not resolved.is_file():
        raise PublicEvidenceGateError("local final video must be one regular non-symlink file")
    return resolved


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(block)
    except OSError as exc:
        raise PublicEvidenceGateError("local final video could not be read") from exc
    return digest.hexdigest()


def _ffprobe_duration(result: subprocess.CompletedProcess[str]) -> float | None:
    if result.returncode != 0:
        return None
    value = _parse_json_object(result.stdout)
    if value is None:
        return None
    format_value = value.get("format")
    if not isinstance(format_value, Mapping):
        return None
    raw_duration = format_value.get("duration")
    try:
        duration = float(raw_duration)
    except (TypeError, ValueError, OverflowError):
        return None
    return duration if math.isfinite(duration) else None


def capture_video_evidence(
    *,
    repo_root: Path = REPO_ROOT,
    video_url: str | None = None,
    video_file: str | Path | None = None,
    output: str | Path | None = None,
    execute_live_read_only: bool = False,
    confirmation_phrase: str | None = None,
    expected_commit: str | None = None,
    runner: Runner | None = None,
    test_double: bool = False,
) -> dict[str, Any]:
    """Bind public metadata to measured local-file facts, not remote byte identity."""

    root = Path(repo_root).resolve()
    _require_test_double_gate(runner, test_double)
    command_runner = runner or subprocess.run
    evidence_type = "BUILDPROOF_VIDEO_PUBLICATION_CAPTURE"
    flag_name = "public_video_verified"
    if not execute_live_read_only:
        report = _preflight_report(evidence_type, flag_name)
        return _finish_report(
            root,
            output,
            report,
            prefix="video_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )

    _require_live_gate(execute_live_read_only, confirmation_phrase)
    expected = _normalize_expected_commit(expected_commit)
    canonical_url, host = _normalize_video_url(video_url)
    local_video = _resolve_video_file(video_file)
    before = _probe_git(root, command_runner)
    _require_git_provenance(before, expected)

    metadata_result = _invoke(
        command_runner,
        [
            "yt-dlp",
            "--ignore-config",
            "--no-cache-dir",
            "--dump-single-json",
            "--skip-download",
            "--no-playlist",
            "--no-warnings",
            "--",
            canonical_url,
        ],
        cwd=root,
        timeout=60,
    )
    metadata_hash = sha256_bytes(metadata_result.stdout.encode("utf-8", errors="replace"))
    metadata = _parse_json_object(metadata_result.stdout) if metadata_result.returncode == 0 else None
    if metadata is None:
        provenance = _finish_git_provenance(root, command_runner, expected, before)
        report = _hold_report(
            evidence_type,
            flag_name,
            "VIDEO_METADATA_UNAVAILABLE",
            safe_observation={
                "source_commit": expected,
                "video_host": host,
                "video_url_sha256": sha256_bytes(canonical_url.encode("utf-8")),
                "yt_dlp_exit_code": int(metadata_result.returncode),
                "metadata_response_sha256": metadata_hash,
                "git_provenance": provenance,
            },
            network_commands_executed=1,
        )
        return _finish_report(
            root,
            output,
            report,
            prefix="video_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )

    duration = _finite_duration(metadata.get("duration"))
    availability = str(metadata.get("availability", "")).strip().lower()
    language_evidence = _english_metadata_evidence(metadata)
    metadata_page = metadata.get("webpage_url")
    try:
        metadata_canonical, _ = _normalize_video_url(metadata_page)
    except PublicEvidenceGateError:
        metadata_canonical = None
    target_matches = metadata_canonical == canonical_url
    safe_metadata = {
        "source_commit": expected,
        "video_host": host,
        "video_url_sha256": sha256_bytes(canonical_url.encode("utf-8")),
        "metadata_response_sha256": metadata_hash,
        "availability": availability or "UNRESOLVED",
        "duration_seconds": _normalized_duration(duration) if duration is not None else None,
        "metadata_url_matches_requested": target_matches,
        "english_metadata_evidence": language_evidence,
    }

    if availability != "public":
        provenance = _finish_git_provenance(root, command_runner, expected, before)
        safe_metadata["git_provenance"] = provenance
        report = _hold_report(
            evidence_type,
            flag_name,
            "VIDEO_NOT_METADATA_VERIFIED_PUBLIC",
            safe_observation=safe_metadata,
            network_commands_executed=1,
        )
        return _finish_report(
            root,
            output,
            report,
            prefix="video_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )
    if duration is None or not (0 < duration <= VIDEO_DURATION_LIMIT_SECONDS):
        provenance = _finish_git_provenance(root, command_runner, expected, before)
        safe_metadata["git_provenance"] = provenance
        report = _hold_report(
            evidence_type,
            flag_name,
            "VIDEO_DURATION_OUTSIDE_ALLOWED_RANGE",
            safe_observation=safe_metadata,
            network_commands_executed=1,
        )
        return _finish_report(
            root,
            output,
            report,
            prefix="video_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )
    if not target_matches:
        provenance = _finish_git_provenance(root, command_runner, expected, before)
        safe_metadata["git_provenance"] = provenance
        report = _hold_report(
            evidence_type,
            flag_name,
            "VIDEO_METADATA_TARGET_MISMATCH",
            safe_observation=safe_metadata,
            network_commands_executed=1,
        )
        return _finish_report(
            root,
            output,
            report,
            prefix="video_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )
    if language_evidence is None:
        provenance = _finish_git_provenance(root, command_runner, expected, before)
        safe_metadata["git_provenance"] = provenance
        report = _hold_report(
            evidence_type,
            flag_name,
            "ENGLISH_LANGUAGE_OR_SUBTITLES_NOT_VERIFIED_IN_METADATA",
            safe_observation=safe_metadata,
            network_commands_executed=1,
        )
        return _finish_report(
            root,
            output,
            report,
            prefix="video_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )

    hash_before = _file_sha256(local_video)
    try:
        file_size = local_video.stat().st_size
    except OSError as exc:
        raise PublicEvidenceGateError("local final video could not be inspected") from exc
    ffprobe_result = _invoke(
        command_runner,
        [
            "ffprobe",
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "json",
            "--",
            str(local_video),
        ],
        cwd=root,
        timeout=30,
    )
    local_duration = _ffprobe_duration(ffprobe_result)
    hash_after = _file_sha256(local_video)
    try:
        final_size = local_video.stat().st_size
    except OSError as exc:
        raise PublicEvidenceGateError("local final video could not be inspected") from exc
    stable_file = hash_before == hash_after and final_size == file_size
    provenance = _finish_git_provenance(root, command_runner, expected, before)
    local_safe = {
        "bytes": final_size,
        "sha256": hash_after,
        "duration_seconds": (
            _normalized_duration(local_duration) if local_duration is not None else None
        ),
        "ffprobe_observation_sha256": sha256_bytes(
            ffprobe_result.stdout.encode("utf-8", errors="replace")
        ),
        "stable_during_observation": stable_file,
    }
    local_video_binding_sha256 = sha256_json(local_safe)
    safe_metadata["local_video"] = local_safe
    safe_metadata["local_video_binding_sha256"] = local_video_binding_sha256
    safe_metadata["remote_byte_identity_verified"] = False
    safe_metadata["remote_local_identity_scope"] = REMOTE_LOCAL_IDENTITY_SCOPE
    safe_metadata["git_provenance"] = provenance
    if (
        local_duration is None
        or not (0 < local_duration <= VIDEO_DURATION_LIMIT_SECONDS)
        or abs(local_duration - duration) > VIDEO_DURATION_TOLERANCE_SECONDS
        or final_size <= 0
        or not stable_file
    ):
        report = _hold_report(
            evidence_type,
            flag_name,
            "LOCAL_VIDEO_DURATION_SIZE_OR_STABILITY_GATE_FAILED",
            safe_observation=safe_metadata,
            network_commands_executed=1,
        )
        return _finish_report(
            root,
            output,
            report,
            prefix="video_publication",
            verified_flag=flag_name,
            test_double=test_double,
        )

    normalized_remote_duration = _normalized_duration(duration)
    remote_observation = {
        "video_url": canonical_url,
        "duration_seconds": normalized_remote_duration,
        "publicly_accessible": True,
        "availability": "public",
        "metadata_url_matches_requested": True,
        "metadata_response_sha256": metadata_hash,
        "english_metadata_evidence": language_evidence,
        "local_video_binding_sha256": local_video_binding_sha256,
        "remote_byte_identity_verified": False,
        "remote_local_identity_scope": REMOTE_LOCAL_IDENTITY_SCOPE,
    }
    record = {
        "source_commit": expected,
        "observed_at_utc": _utc_now(),
        "video_url": canonical_url,
        "duration_seconds": normalized_remote_duration,
        "visibility": "public",
        "language_or_subtitles": "ENGLISH",
        "local_video": local_safe,
        "local_video_binding_sha256": local_video_binding_sha256,
        "remote_byte_identity_verified": False,
        "remote_local_identity_scope": REMOTE_LOCAL_IDENTITY_SCOPE,
        "git_provenance": provenance,
        "remote_observation": remote_observation,
        "remote_observation_sha256": sha256_json(remote_observation),
    }
    report = {
        "schema_version": 1,
        "evidence_type": evidence_type,
        "mode": "LIVE_READ_ONLY",
        "status": "PUBLIC_VIDEO_VERIFIED",
        flag_name: True,
        "explicit_live_flag": True,
        "network_commands_executed": 1,
        "network_request_count": None,
        "network_request_count_instrumented": False,
        "external_mutations_performed": 0,
        "record": record,
        "record_sha256": sha256_json(record),
    }
    return _finish_report(
        root,
        output,
        report,
        prefix="video_publication",
        verified_flag=flag_name,
        test_double=test_double,
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    subparsers = parser.add_subparsers(dest="lane", required=True)

    repository = subparsers.add_parser("repository", help="verify anonymous public Git HEAD")
    repository.add_argument("--repository-url")
    repository.add_argument("--visibility", choices=("public", "private"), default="public")
    repository.add_argument(
        "--output",
        default="evidence/submission/repository_publication.json",
    )

    video = subparsers.add_parser("video", help="verify public video metadata and local final file")
    video.add_argument("--video-url")
    video.add_argument("--video-file", type=Path)
    video.add_argument(
        "--output",
        default="evidence/submission/video_publication.json",
    )

    for child in (repository, video):
        child.add_argument("--execute-live-read-only", action="store_true")
        child.add_argument("--confirmation-phrase")
        child.add_argument("--expected-commit")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = build_parser().parse_args(argv)
    common = {
        "repo_root": arguments.repo_root,
        "output": arguments.output,
        "execute_live_read_only": arguments.execute_live_read_only,
        "confirmation_phrase": arguments.confirmation_phrase,
        "expected_commit": arguments.expected_commit,
    }
    try:
        if arguments.lane == "repository":
            report = capture_repository_evidence(
                **common,
                repository_url=arguments.repository_url,
                visibility=arguments.visibility,
            )
        else:
            report = capture_video_evidence(
                **common,
                video_url=arguments.video_url,
                video_file=arguments.video_file,
            )
    except PublicEvidenceGateError as exc:
        print(f"public evidence capture rejected: {exc}", file=sys.stderr)
        return 2
    print(
        json.dumps(
            {
                "evidence_type": report["evidence_type"],
                "status": report["status"],
                "record_sha256": report.get("record_sha256"),
            },
            sort_keys=True,
        )
    )
    return 0 if report["status"] != "HOLD" else 3


if __name__ == "__main__":  # pragma: no cover - exercised through main tests
    raise SystemExit(main())
