"""Create local, hash-bound human and Devpost gate records without network access.

Both subcommands are inert preflights unless ``--execute-manual-record`` is
present.  The live/manual path records only operator-supplied observations; it
does not open accounts, accept terms, authenticate, publish, or submit.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import parse_qs, urlparse

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json


REPO_ROOT = Path(__file__).resolve().parents[1]
HUMAN_APPROVAL = (
    "I APPROVE THIS EXACT BUILDPROOF HUMAN GATE RECORD AND ITS SEVEN LISTED ACTIONS"
)
DEVPOST_APPROVAL = (
    "I CONFIRM THIS EXACT BUILDPROOF TASKMASTER DEVPOST SUBMISSION RECORD"
)
HUMAN_TYPE = "BUILDPROOF_HUMAN_GATE_APPROVAL"
DEVPOST_TYPE = "BUILDPROOF_DEVPOST_SUBMISSION_CAPTURE"
DEVPOST_DEADLINE_UTC = datetime(2026, 9, 1, 0, 0, 0, tzinfo=timezone.utc)
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
LABEL_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
REGION_RE = re.compile(r"^[a-z]+(?:-[a-z0-9]+)+[0-9]$")
LOCATION_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}$")
PROJECT_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$")
VIDEO_ID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")
PLACEHOLDER_RE = re.compile(
    r"(?i)(?:PENDING(?:_[A-Z]+)?|UNSET|PLACEHOLDER|CHANGE[-_ ]?ME|"
    r"<[^>]+>|\[enter\b|example\.(?:com|org|net)|localhost|127\.0\.0\.1)"
)
EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
DNI_RE = re.compile(r"(?i)\b\d{8}[A-Z]\b")
PHONE_RE = re.compile(r"(?<!\w)(?:\+?\d[\s().-]*){9,15}(?!\w)")
WINDOWS_PATH_RE = re.compile(r"(?i)(?:\b[A-Z]:[\\/]|\\\\[^\\\s]+[\\/])")
POSIX_PRIVATE_PATH_RE = re.compile(r"(?:^|\s)/(?:Users|home|root|etc|tmp|mnt)/\S+")
SECRET_TEXT_RE = re.compile(
    r"(?i)(?:AIza[0-9A-Za-z_-]{16,}|\bbearer\s+[A-Za-z0-9._~+/=-]{8,}|"
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"\b(?:api[_-]?key|password|secret|token|credential)\s*[:=]\s*\S+)"
)
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:dni|nif|email|phone|address|api[_-]?key|password|secret|token|"
    r"credential|cookie|authorization|private[_-]?key)"
)

HUMAN_ACTIONS = (
    "accounts_terms_identity",
    "billing_budget",
    "live_gemini_call",
    "cloud_build_deploy_teardown",
    "repository_publication",
    "video_publication",
    "final_devpost_submission",
)
CREATIVE_MINIMUMS = {
    "release_friction_story": 80,
    "final_name_and_tagline": 10,
    "gemini_decision_boundary": 40,
    "verdict_semantics": 40,
    "post_receipt_interruption_rationale": 30,
    "fixture_scope_limitation": 30,
    "prior_work_ai_license_confirmation": 30,
}


class SubmissionGateError(ValueError):
    """A record was rejected before it could be persisted as evidence."""


ProvenanceProbe = Callable[[Path, str], Mapping[str, Any]]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_timestamp(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise SubmissionGateError(f"{name} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise SubmissionGateError(f"{name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise SubmissionGateError(f"{name} must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _safe_text(value: Any, name: str, minimum: int = 1) -> str:
    if not isinstance(value, str):
        raise SubmissionGateError(f"{name} must be text")
    normalized = " ".join(value.split())
    if len(normalized) < minimum or PLACEHOLDER_RE.search(normalized):
        raise SubmissionGateError(f"{name} is unresolved or not substantive")
    _reject_sensitive(normalized, name)
    return normalized


def _reject_sensitive(value: Any, location: str = "input") -> None:
    if isinstance(value, Mapping):
        for key, child in value.items():
            if (
                str(key) != "no_credentials_or_identity_numbers"
                and SENSITIVE_KEY_RE.search(str(key))
            ):
                raise SubmissionGateError(f"{location} contains a forbidden sensitive key")
            _reject_sensitive(child, f"{location}.{key}")
        return
    if isinstance(value, list):
        for index, child in enumerate(value):
            _reject_sensitive(child, f"{location}[{index}]")
        return
    if not isinstance(value, str):
        return
    if (
        EMAIL_RE.search(value)
        or DNI_RE.search(value)
        or PHONE_RE.search(value)
        or WINDOWS_PATH_RE.search(value)
        or POSIX_PRIVATE_PATH_RE.search(value)
        or SECRET_TEXT_RE.search(value)
    ):
        raise SubmissionGateError(f"{location} contains forbidden identity, secret, or host-path data")


def _git_snapshot(repo_root: Path, expected_commit: str) -> dict[str, Any]:
    root = repo_root.resolve()

    def git(*arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(root), *arguments],
            capture_output=True,
            text=True,
            check=False,
            shell=False,
        )

    root_result = git("rev-parse", "--show-toplevel")
    head_result = git("rev-parse", "--verify", "HEAD")
    status_result = git("status", "--porcelain=v1", "--untracked-files=all")
    try:
        root_matches = root_result.returncode == 0 and Path(root_result.stdout.strip()).resolve() == root
    except OSError:
        root_matches = False
    head = head_result.stdout.strip().lower() if head_result.returncode == 0 else ""
    dirty = [line for line in status_result.stdout.splitlines() if line.strip()]
    clean = status_result.returncode == 0 and not dirty
    eligible = bool(
        root_matches and COMMIT_RE.fullmatch(head) and head == expected_commit and clean
    )
    return {
        "repository_detected": root_result.returncode == 0,
        "repository_root_matches": root_matches,
        "head_commit": head if COMMIT_RE.fullmatch(head) else None,
        "expected_commit": expected_commit,
        "head_matches_expected_commit": head == expected_commit,
        "clean": clean,
        "dirty_entry_count": len(dirty) if status_result.returncode == 0 else None,
        "eligible": eligible,
    }


def _expected_commit(value: str | None) -> str:
    normalized = (value or "").strip().lower()
    if not COMMIT_RE.fullmatch(normalized):
        raise SubmissionGateError("expected commit must be exactly 40 hexadecimal characters")
    return normalized


def _require_provenance(value: Mapping[str, Any]) -> None:
    expected = value.get("expected_commit")
    if not isinstance(expected, str) or not COMMIT_RE.fullmatch(expected):
        raise SubmissionGateError("manual record requires an exact expected Git commit")
    if not _eligible_provenance_snapshot(value, expected):
        raise SubmissionGateError("manual record requires the exact expected commit in a clean repository")


def _eligible_provenance_snapshot(value: Mapping[str, Any], commit: str) -> bool:
    return bool(
        value.get("repository_detected") is True
        and value.get("repository_root_matches") is True
        and value.get("head_commit") == commit
        and value.get("expected_commit") == commit
        and value.get("head_matches_expected_commit") is True
        and value.get("clean") is True
        and value.get("dirty_entry_count") == 0
        and not isinstance(value.get("dirty_entry_count"), bool)
        and value.get("eligible") is True
    )


def _stable(started: Mapping[str, Any], completed: Mapping[str, Any], commit: str) -> bool:
    return bool(
        _eligible_provenance_snapshot(started, commit)
        and _eligible_provenance_snapshot(completed, commit)
        and started.get("head_commit") == completed.get("head_commit") == commit
    )


def _destination(repo_root: Path, output: str | Path, expected_prefix: str) -> Path:
    relative = Path(output)
    if relative.is_absolute() or ".." in relative.parts:
        raise SubmissionGateError("output must be a confined relative JSON path")
    if len(relative.parts) != 3 or relative.parts[:2] != ("evidence", "submission"):
        raise SubmissionGateError("output must be evidence/submission/<expected-name>.json")
    if not relative.name.startswith(expected_prefix) or relative.suffix != ".json":
        raise SubmissionGateError(f"output filename must start with {expected_prefix}")
    resolved_root = repo_root.resolve()
    is_junction = getattr(os.path, "isjunction", lambda _path: False)
    evidence = resolved_root / "evidence"
    submission = evidence / "submission"
    for directory in (evidence, submission):
        if directory.exists() and (
            directory.is_symlink() or is_junction(directory) or not directory.is_dir()
        ):
            raise SubmissionGateError("submission evidence directory is not safe")
        directory.mkdir(exist_ok=True)
    resolved_submission = submission.resolve(strict=True)
    if resolved_root != resolved_submission and resolved_root not in resolved_submission.parents:
        raise SubmissionGateError("output escapes evidence/submission")
    resolved = (submission / relative.name).resolve(strict=False)
    if (
        resolved.parent != resolved_submission
        or resolved.is_symlink()
        or is_junction(resolved)
    ):
        raise SubmissionGateError("output is not one safe evidence/submission file")
    return resolved


def _write_new(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as handle:
            handle.write(canonical_bytes(value) + b"\n")
    except FileExistsError as exc:
        raise SubmissionGateError("refusing to overwrite an existing evidence record") from exc


def _preflight(evidence_type: str, kind: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "evidence_type": evidence_type,
        "status": "PREFLIGHT_NO_EXTERNAL_ACTION",
        "gate_kind": kind,
        "explicit_manual_flag": False,
        "network_requests_performed": 0,
        "external_actions_performed": 0,
        "record": None,
        "record_sha256": None,
    }


def _validate_human_payload(data: Mapping[str, Any]) -> dict[str, Any]:
    _reject_sensitive(data)
    actions = data.get("approved_actions")
    if not isinstance(actions, Mapping) or set(actions) != set(HUMAN_ACTIONS):
        raise SubmissionGateError("approved_actions must contain exactly the seven required actions")
    if not all(actions.get(name) is True for name in HUMAN_ACTIONS):
        raise SubmissionGateError("all seven approved_actions must be true")
    creative = data.get("creative_decisions")
    if not isinstance(creative, Mapping) or set(creative) != set(CREATIVE_MINIMUMS):
        raise SubmissionGateError("creative_decisions must contain exactly the required decisions")
    safe_creative = {
        name: _safe_text(creative.get(name), name, minimum)
        for name, minimum in CREATIVE_MINIMUMS.items()
    }
    cloud = data.get("cloud_boundary")
    if not isinstance(cloud, Mapping):
        raise SubmissionGateError("cloud_boundary is required")
    if set(cloud) != {
        "backend",
        "project_alias",
        "region",
        "model_location",
        "eur_max",
        "max_instances",
        "teardown_approved",
    }:
        raise SubmissionGateError("cloud_boundary contains missing or unexpected fields")
    backend = cloud.get("backend")
    if backend != "gemini_api":
        raise SubmissionGateError("cloud backend must be gemini_api")
    project_alias = _safe_text(cloud.get("project_alias"), "project_alias", 3)
    if not PROJECT_ALIAS_RE.fullmatch(project_alias):
        raise SubmissionGateError("project_alias is not a safe non-secret alias")
    region = _safe_text(cloud.get("region"), "region", 3).lower()
    if not REGION_RE.fullmatch(region):
        raise SubmissionGateError("region is invalid")
    model_location: str | None = None
    if cloud.get("model_location") is not None:
        raise SubmissionGateError("model_location must be null for the Gemini API backend")
    budget = cloud.get("eur_max")
    if (
        not isinstance(budget, (int, float))
        or isinstance(budget, bool)
        or not math.isfinite(budget)
        or budget < 0
    ):
        raise SubmissionGateError("eur_max must be a finite non-negative number")
    if cloud.get("max_instances") != 1 or isinstance(cloud.get("max_instances"), bool):
        raise SubmissionGateError("max_instances must be exactly 1")
    if cloud.get("teardown_approved") is not True:
        raise SubmissionGateError("teardown_approved must be true")
    if data.get("human_acknowledged") is not True:
        raise SubmissionGateError("human_acknowledged must be true")
    if data.get("no_credentials_or_identity_numbers") is not True:
        raise SubmissionGateError("no_credentials_or_identity_numbers must be true")
    return {
        "decision": "APPROVE",
        "human_acknowledged": True,
        "approved_actions": {name: True for name in HUMAN_ACTIONS},
        "creative_decisions": safe_creative,
        "cloud_boundary": {
            "backend": backend,
            "project_alias": project_alias,
            "region": region,
            "model_location": model_location,
            "eur_max": budget,
            "max_instances": 1,
            "teardown_approved": True,
        },
        "no_credentials_or_identity_numbers": True,
    }


def capture_human_gate(
    *,
    repo_root: Path = REPO_ROOT,
    output: str | Path = "evidence/submission/human_gate_approval-preflight.json",
    execute_manual_record: bool = False,
    expected_commit: str | None = None,
    approval: str | None = None,
    input_data: Mapping[str, Any] | None = None,
    provenance_probe: ProvenanceProbe | None = None,
    provenance_is_test_double: bool = False,
) -> dict[str, Any]:
    destination = _destination(repo_root, output, "human_gate_approval")
    if not execute_manual_record:
        if input_data is not None or provenance_probe is not None:
            raise SubmissionGateError("human preflight cannot accept record data or provenance injectors")
        report = _preflight(HUMAN_TYPE, "human")
        _write_new(destination, report)
        return report
    if approval != HUMAN_APPROVAL:
        raise SubmissionGateError("exact human approval text is required")
    if input_data is None:
        raise SubmissionGateError("human record data is required")
    if provenance_probe is not None and not provenance_is_test_double:
        raise SubmissionGateError("injected provenance probes must be declared test doubles")
    if provenance_is_test_double and provenance_probe is None:
        raise SubmissionGateError("test-double provenance mode requires an injected probe")
    commit = _expected_commit(expected_commit)
    probe = provenance_probe or _git_snapshot
    started = dict(probe(repo_root.resolve(), commit))
    _require_provenance(started)
    human = _validate_human_payload(input_data)
    completed = dict(probe(repo_root.resolve(), commit))
    if not _stable(started, completed, commit):
        raise SubmissionGateError("Git provenance changed during human record validation")
    record = {
        "source_commit": commit,
        "observed_at_utc": _utc_now(),
        **human,
        "git_provenance": {
            "capture_started": started,
            "capture_completed": completed,
            "stable_during_capture": True,
        },
    }
    eligible = not provenance_is_test_double
    report = {
        "schema_version": 1,
        "evidence_type": HUMAN_TYPE,
        "status": "HUMAN_GATE_APPROVED" if eligible else "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE",
        "human_gate_verified": eligible,
        "explicit_manual_flag": True,
        "network_requests_performed": 0,
        "external_actions_performed": 0,
        "test_double_used": provenance_is_test_double,
        "record": record,
        "record_sha256": sha256_json(record),
    }
    _write_new(destination, report)
    return report


def _canonical_json(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_bytes()
        value = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SubmissionGateError("required local evidence JSON is unreadable") from exc
    if not isinstance(value, dict) or raw != canonical_bytes(value) + b"\n":
        raise SubmissionGateError("required local evidence JSON is not canonical")
    return value


def _human_evidence(repo_root: Path, raw_path: str | Path, commit: str) -> dict[str, Any]:
    relative = Path(raw_path)
    if relative.is_absolute() or ".." in relative.parts:
        raise SubmissionGateError("human evidence path must be confined and relative")
    resolved = (repo_root.resolve() / relative).resolve()
    try:
        resolved.relative_to((repo_root.resolve() / "evidence" / "submission").resolve())
    except ValueError as exc:
        raise SubmissionGateError("human evidence must be under evidence/submission") from exc
    if not resolved.name.startswith("human_gate_approval") or resolved.suffix != ".json":
        raise SubmissionGateError("human evidence filename is invalid")
    value = _canonical_json(resolved)
    record = value.get("record")
    provenance = record.get("git_provenance") if isinstance(record, Mapping) else None
    started = provenance.get("capture_started") if isinstance(provenance, Mapping) else None
    completed = provenance.get("capture_completed") if isinstance(provenance, Mapping) else None
    if (
        value.get("schema_version") != 1
        or value.get("evidence_type") != HUMAN_TYPE
        or value.get("status") != "HUMAN_GATE_APPROVED"
        or value.get("human_gate_verified") is not True
        or value.get("explicit_manual_flag") is not True
        or value.get("network_requests_performed") != 0
        or value.get("external_actions_performed") != 0
        or value.get("test_double_used") is not False
        or not isinstance(record, dict)
        or value.get("record_sha256") != sha256_json(record)
        or record.get("source_commit") != commit
        or not isinstance(started, Mapping)
        or not isinstance(completed, Mapping)
        or provenance.get("stable_during_capture") is not True
        or not _stable(started, completed, commit)
    ):
        raise SubmissionGateError("human evidence is not an eligible same-commit approval")
    _normalize_timestamp(record.get("observed_at_utc"), "human observed_at_utc")
    _validate_human_payload(record)
    return value


def _public_url(value: Any, name: str, allowed_host: str | None = None) -> str:
    candidate = _safe_text(value, name, 8)
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https"
        or not host
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
        or (allowed_host and not (host == allowed_host or host.endswith(f".{allowed_host}")))
    ):
        raise SubmissionGateError(f"{name} must be an allowed HTTPS URL")
    return candidate


def _devpost_submission_url(value: Any) -> str:
    candidate = _public_url(value, "submission_url", "devpost.com")
    parsed = urlparse(candidate)
    segments = [part for part in parsed.path.split("/") if part]
    if (
        parsed.query
        or parsed.fragment
        or len(segments) != 2
        or segments[0] != "software"
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,98}[a-z0-9]", segments[1])
    ):
        raise SubmissionGateError("submission_url must be one Devpost /software/<slug> URL")
    return f"https://devpost.com/software/{segments[1]}"


def _canonical_video_url(value: Any) -> str:
    candidate = _safe_text(value, "video_url", 8)
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https"
        or parsed.username
        or parsed.password
        or parsed.fragment
    ):
        raise SubmissionGateError("video_url must be one public YouTube or Vimeo URL")
    if host in {"youtube.com", "www.youtube.com", "m.youtube.com"}:
        query = parse_qs(parsed.query, keep_blank_values=True)
        values = query.get("v", [])
        if parsed.path != "/watch" or len(values) != 1 or not VIDEO_ID_RE.fullmatch(values[0]):
            raise SubmissionGateError("video_url is not one canonicalizable YouTube video")
        return f"https://www.youtube.com/watch?v={values[0]}"
    if host == "youtu.be":
        segments = [part for part in parsed.path.split("/") if part]
        if parsed.query or len(segments) != 1 or not VIDEO_ID_RE.fullmatch(segments[0]):
            raise SubmissionGateError("video_url is not one canonicalizable YouTube video")
        return f"https://www.youtube.com/watch?v={segments[0]}"
    if host in {"vimeo.com", "www.vimeo.com"}:
        segments = [part for part in parsed.path.split("/") if part]
        if parsed.query or len(segments) != 1 or not segments[0].isdigit():
            raise SubmissionGateError("video_url is not one canonical Vimeo video")
        return f"https://vimeo.com/{segments[0]}"
    raise SubmissionGateError("video_url must be hosted on YouTube or Vimeo")


def capture_devpost_gate(
    *,
    repo_root: Path = REPO_ROOT,
    output: str | Path = "evidence/submission/devpost_submission-preflight.json",
    execute_manual_record: bool = False,
    expected_commit: str | None = None,
    approval: str | None = None,
    human_evidence: str | Path | None = None,
    submission_url: str | None = None,
    submitted_at_utc: str | None = None,
    confirmation_id: str | None = None,
    repository_url: str | None = None,
    video_url: str | None = None,
    provenance_probe: ProvenanceProbe | None = None,
    provenance_is_test_double: bool = False,
) -> dict[str, Any]:
    destination = _destination(repo_root, output, "devpost_submission")
    if not execute_manual_record:
        if provenance_probe is not None:
            raise SubmissionGateError("Devpost preflight cannot accept provenance injectors")
        report = _preflight(DEVPOST_TYPE, "devpost")
        _write_new(destination, report)
        return report
    if approval != DEVPOST_APPROVAL:
        raise SubmissionGateError("exact Devpost confirmation text is required")
    if provenance_probe is not None and not provenance_is_test_double:
        raise SubmissionGateError("injected provenance probes must be declared test doubles")
    if provenance_is_test_double and provenance_probe is None:
        raise SubmissionGateError("test-double provenance mode requires an injected probe")
    commit = _expected_commit(expected_commit)
    probe = provenance_probe or _git_snapshot
    started = dict(probe(repo_root.resolve(), commit))
    _require_provenance(started)
    if human_evidence is None:
        raise SubmissionGateError("same-commit human gate evidence is required")
    human = _human_evidence(repo_root, human_evidence, commit)
    safe_submission_url = _devpost_submission_url(submission_url)
    safe_submitted_at = _normalize_timestamp(submitted_at_utc, "submitted_at_utc")
    observed_at = _utc_now()
    submitted_at = datetime.fromisoformat(safe_submitted_at.replace("Z", "+00:00"))
    observed = datetime.fromisoformat(observed_at.replace("Z", "+00:00"))
    if submitted_at > DEVPOST_DEADLINE_UTC:
        raise SubmissionGateError("submitted_at_utc is after the official deadline")
    if submitted_at > observed:
        raise SubmissionGateError("submitted_at_utc cannot be later than the capture observation")
    safe_confirmation = _safe_text(confirmation_id, "confirmation_id", 4)
    safe_repository_url = _public_url(repository_url, "repository_url")
    safe_video_url = _canonical_video_url(video_url)
    completed = dict(probe(repo_root.resolve(), commit))
    if not _stable(started, completed, commit):
        raise SubmissionGateError("Git provenance changed during Devpost record validation")
    confirmation = {
        "submitted": True,
        "submitted_at_utc": safe_submitted_at,
        "confirmation_id_sha256": sha256_bytes(safe_confirmation.encode("utf-8")),
    }
    record = {
        "source_commit": commit,
        "observed_at_utc": observed_at,
        "category": "Taskmaster",
        "submission_url": safe_submission_url,
        "submitted_at_utc": safe_submitted_at,
        "repository_url_sha256": sha256_bytes(safe_repository_url.encode("utf-8")),
        "video_url_sha256": sha256_bytes(safe_video_url.encode("utf-8")),
        "confirmation": confirmation,
        "confirmation_sha256": sha256_json(confirmation),
        "human_gate_record_sha256": human["record_sha256"],
        "git_provenance": {
            "capture_started": started,
            "capture_completed": completed,
            "stable_during_capture": True,
        },
    }
    eligible = not provenance_is_test_double
    report = {
        "schema_version": 1,
        "evidence_type": DEVPOST_TYPE,
        "status": "DEVPOST_SUBMISSION_CONFIRMED" if eligible else "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE",
        "submission_confirmed": eligible,
        "explicit_manual_flag": True,
        "network_requests_performed": 0,
        "external_actions_performed": 0,
        "test_double_used": provenance_is_test_double,
        "record": record,
        "record_sha256": sha256_json(record),
    }
    _write_new(destination, report)
    return report


def _load_input_json(path: Path) -> Mapping[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SubmissionGateError("human input JSON is unreadable") from exc
    if not isinstance(value, dict):
        raise SubmissionGateError("human input JSON must contain an object")
    _reject_sensitive(value)
    return value


def _human_args(args: argparse.Namespace) -> dict[str, Any]:
    return {
        "approved_actions": {name: getattr(args, name) for name in HUMAN_ACTIONS},
        "creative_decisions": {name: getattr(args, name) for name in CREATIVE_MINIMUMS},
        "cloud_boundary": {
            "backend": args.backend,
            "project_alias": args.project_alias,
            "region": args.region,
            "model_location": args.model_location,
            "eur_max": args.eur_max,
            "max_instances": args.max_instances,
            "teardown_approved": args.teardown_approved,
        },
        "human_acknowledged": args.human_acknowledged,
        "no_credentials_or_identity_numbers": args.no_credentials_or_identity_numbers,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="kind", required=True)
    human = subparsers.add_parser("human")
    human.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    human.add_argument("--output", default="evidence/submission/human_gate_approval-preflight.json")
    human.add_argument("--execute-manual-record", action="store_true")
    human.add_argument("--expected-commit")
    human.add_argument("--approval")
    human.add_argument("--input-json", type=Path)
    for action in HUMAN_ACTIONS:
        human.add_argument(f"--{action.replace('_', '-')}", action="store_true")
    for name in CREATIVE_MINIMUMS:
        human.add_argument(f"--{name.replace('_', '-')}")
    human.add_argument("--backend")
    human.add_argument("--project-alias")
    human.add_argument("--region")
    human.add_argument("--model-location")
    human.add_argument("--eur-max", type=float)
    human.add_argument("--max-instances", type=int)
    human.add_argument("--teardown-approved", action="store_true")
    human.add_argument("--human-acknowledged", action="store_true")
    human.add_argument("--no-credentials-or-identity-numbers", action="store_true")

    devpost = subparsers.add_parser("devpost")
    devpost.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    devpost.add_argument("--output", default="evidence/submission/devpost_submission-preflight.json")
    devpost.add_argument("--execute-manual-record", action="store_true")
    devpost.add_argument("--expected-commit")
    devpost.add_argument("--approval")
    devpost.add_argument("--human-evidence")
    devpost.add_argument("--submission-url")
    devpost.add_argument("--submitted-at-utc")
    devpost.add_argument("--confirmation-id")
    devpost.add_argument("--repository-url")
    devpost.add_argument("--video-url")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.kind == "human":
            if args.input_json is not None and any(
                getattr(args, name)
                for name in (
                    *HUMAN_ACTIONS,
                    *CREATIVE_MINIMUMS,
                    "backend",
                    "project_alias",
                    "region",
                    "model_location",
                    "eur_max",
                    "max_instances",
                    "teardown_approved",
                    "human_acknowledged",
                    "no_credentials_or_identity_numbers",
                )
            ):
                raise SubmissionGateError("use either --input-json or explicit human fields, not both")
            data = _load_input_json(args.input_json) if args.input_json else (
                _human_args(args) if args.execute_manual_record else None
            )
            report = capture_human_gate(
                repo_root=args.repo_root,
                output=args.output,
                execute_manual_record=args.execute_manual_record,
                expected_commit=args.expected_commit,
                approval=args.approval,
                input_data=data,
            )
        else:
            report = capture_devpost_gate(
                repo_root=args.repo_root,
                output=args.output,
                execute_manual_record=args.execute_manual_record,
                expected_commit=args.expected_commit,
                approval=args.approval,
                human_evidence=args.human_evidence,
                submission_url=args.submission_url,
                submitted_at_utc=args.submitted_at_utc,
                confirmation_id=args.confirmation_id,
                repository_url=args.repository_url,
                video_url=args.video_url,
            )
    except SubmissionGateError as exc:
        sys.stderr.write(f"submission gate rejected: {exc}\n")
        return 2
    sys.stdout.buffer.write(canonical_bytes(report) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
