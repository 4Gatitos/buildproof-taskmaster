"""Produce hash-bound local-container smoke evidence for the readiness auditor.

The default mode is inert.  The execution mode is deliberately awkward to
invoke: it requires a clean, exact Git commit, the observed Dockerfile hash, an
immutable registry digest, a commit-bound local tag, an explicit runtime and an
exact approval phrase.  It never invokes a shell and it never performs a cloud
operation.  ``build --pull`` is the sole operation allowed to reach beyond the
host: it may pull Dockerfile base images and resolve/download the Python
dependencies pinned in ``requirements.lock``.  That build-network request
count is not instrumented; HTTP probes are confined to loopback.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.request import Request, urlopen

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json


REPO_ROOT = Path(__file__).resolve().parents[1]
APPROVAL_PHRASE = (
    "I_APPROVE_BUILDPROOF_LOCAL_BUILD_BASE_IMAGE_PULLS_AND_"
    "PINNED_PYTHON_DEPENDENCY_DOWNLOADS"
)
BUILD_NETWORK_SCOPE = (
    "DOCKERFILE_BASE_IMAGE_PULLS_AND_PINNED_PYTHON_DEPENDENCY_DOWNLOADS"
)
EVIDENCE_TYPE = "BUILDPROOF_CONTAINER_SMOKE_CAPTURE"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
IMAGE_URI_RE = re.compile(
    r"^(?!localhost(?:[:/]|$))(?!127\.0\.0\.1(?:[:/]|$))"
    r"[a-z0-9][a-z0-9.-]*(?::[0-9]{2,5})?/[a-z0-9][a-z0-9._/-]*"
    r"@sha256:(?P<digest>[0-9a-f]{64})$"
)
SAFE_TAG_RE = re.compile(r"^buildproof-local-smoke:[0-9a-f]{12}$")
SAFE_OUTPUT_RE = re.compile(r"^container_smoke[A-Za-z0-9._-]*\.json$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{64}$")
SAFE_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,63}(?::[A-Za-z0-9_.-]{1,64})?$")
SECRET_NAME_RE = re.compile(
    r"(?:api[_-]?key|token|secret|password|credential|authorization|cookie)", re.I
)
SECRET_SHAPES = (
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
)
MAX_HTTP_BYTES = 1024 * 1024


class ContainerSmokeGateError(ValueError):
    """Raised before a container mutation when an operator gate is not met."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _default_runner(argv: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
    # ``_call`` supplies ``shell=False`` explicitly for both the real runner
    # and test doubles; do not duplicate that keyword here.
    return subprocess.run(list(argv), **kwargs)


def _call(
    runner: Callable[..., subprocess.CompletedProcess[str]],
    argv: Sequence[str],
    *,
    cwd: Path,
    timeout: float = 180.0,
) -> subprocess.CompletedProcess[str]:
    if not argv or any(not isinstance(item, str) for item in argv):
        raise TypeError("command argv must be a non-empty string sequence")
    try:
        return runner(
            list(argv),
            cwd=str(cwd),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(list(argv), 124, stdout="", stderr="")
    except OSError:
        return subprocess.CompletedProcess(list(argv), 127, stdout="", stderr="")


def _secret_values(environment: Mapping[str, str]) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                value
                for name, value in environment.items()
                if SECRET_NAME_RE.search(name) and isinstance(value, str) and len(value) >= 4
            },
            key=len,
            reverse=True,
        )
    )


def _sanitize(value: str, *, repo_root: Path, secrets: Sequence[str]) -> tuple[str, int]:
    safe = value.replace(str(repo_root), "<REPO_ROOT>").replace(str(repo_root.resolve()), "<REPO_ROOT>")
    redactions = 0
    for secret in secrets:
        count = safe.count(secret)
        if count:
            safe = safe.replace(secret, "<REDACTED>")
            redactions += count
    for pattern in SECRET_SHAPES:
        safe, count = pattern.subn("<REDACTED>", safe)
        redactions += count
    return safe, redactions


def _observation(
    action: str,
    result: subprocess.CompletedProcess[str],
    *,
    repo_root: Path,
    secrets: Sequence[str],
) -> tuple[dict[str, Any], int]:
    stdout, first = _sanitize(result.stdout or "", repo_root=repo_root, secrets=secrets)
    stderr, second = _sanitize(result.stderr or "", repo_root=repo_root, secrets=secrets)
    return (
        {
            "action": action,
            "exit_code": int(result.returncode),
            "stdout_sha256": sha256_bytes(stdout.encode("utf-8")),
            "stderr_sha256": sha256_bytes(stderr.encode("utf-8")),
        },
        first + second,
    )


def _resolve_output(repo_root: Path, raw: str | Path) -> tuple[Path, str]:
    relative = Path(raw)
    if relative.is_absolute() or ".." in relative.parts:
        raise ContainerSmokeGateError("output must be a confined relative path")
    if len(relative.parts) != 3 or relative.parts[:2] != ("evidence", "live"):
        raise ContainerSmokeGateError("output must be evidence/live/container_smoke*.json")
    if not SAFE_OUTPUT_RE.fullmatch(relative.name):
        raise ContainerSmokeGateError("output filename must match container_smoke*.json")
    root = repo_root.resolve()
    is_junction = getattr(os.path, "isjunction", lambda _path: False)
    live_root = root / "evidence" / "live"
    for directory in (root / "evidence", live_root):
        if directory.exists():
            if directory.is_symlink() or is_junction(directory) or not directory.is_dir():
                raise ContainerSmokeGateError(
                    "output ancestor must be a regular directory, not a link or junction"
                )
        else:
            try:
                directory.mkdir()
            except FileExistsError:
                pass
            if directory.is_symlink() or is_junction(directory) or not directory.is_dir():
                raise ContainerSmokeGateError(
                    "output ancestor must be a regular directory, not a link or junction"
                )
    candidate = (root / relative).resolve()
    try:
        candidate.relative_to(root)
        candidate.relative_to(live_root.resolve())
    except ValueError as exc:
        raise ContainerSmokeGateError("output escapes evidence/live") from exc
    if candidate.exists() or candidate.is_symlink() or is_junction(candidate):
        raise ContainerSmokeGateError("output already exists")
    return candidate, relative.as_posix()


def _git_state(
    runner: Callable[..., subprocess.CompletedProcess[str]],
    root: Path,
    expected_commit: str,
) -> dict[str, Any]:
    root_result = _call(runner, ["git", "-C", str(root), "rev-parse", "--show-toplevel"], cwd=root)
    head_result = _call(runner, ["git", "-C", str(root), "rev-parse", "--verify", "HEAD"], cwd=root)
    status_result = _call(
        runner,
        ["git", "-C", str(root), "status", "--porcelain=v1", "--untracked-files=all"],
        cwd=root,
    )
    try:
        observed_root = Path(root_result.stdout.strip()).resolve()
    except (OSError, ValueError):
        observed_root = Path("__invalid_git_root__")
    head = head_result.stdout.strip().lower()
    dirty_count = len([line for line in status_result.stdout.splitlines() if line.strip()])
    root_matches = root_result.returncode == 0 and observed_root == root.resolve()
    head_valid = head_result.returncode == 0 and bool(COMMIT_RE.fullmatch(head))
    clean = status_result.returncode == 0 and dirty_count == 0
    return {
        "repository_root_matches": root_matches,
        "head_commit": head if head_valid else None,
        "head_is_40hex": head_valid,
        "expected_commit": expected_commit,
        "head_matches_expected_commit": head_valid and head == expected_commit,
        "clean": clean,
        "dirty_entry_count": dirty_count if status_result.returncode == 0 else None,
        "eligible": bool(root_matches and head_valid and head == expected_commit and clean),
    }


def _tracked_output(
    runner: Callable[..., subprocess.CompletedProcess[str]], root: Path, relative_output: str
) -> bool:
    result = _call(
        runner,
        ["git", "-C", str(root), "ls-files", "--error-unmatch", "--", relative_output],
        cwd=root,
    )
    return result.returncode == 0


def _parse_inspect(stdout: str) -> dict[str, Any] | None:
    try:
        value = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return None
    if isinstance(value, list) and len(value) == 1 and isinstance(value[0], dict):
        return value[0]
    if isinstance(value, dict):
        return value
    return None


def _image_identity(value: Mapping[str, Any]) -> tuple[str | None, list[str], str | None, Mapping[str, Any]]:
    image_id = value.get("Id")
    if not isinstance(image_id, str) or not IMAGE_ID_RE.fullmatch(image_id):
        image_id = None
    digests = value.get("RepoDigests")
    repo_digests = [item for item in digests if isinstance(item, str)] if isinstance(digests, list) else []
    config = value.get("Config") if isinstance(value.get("Config"), dict) else {}
    user = config.get("User") if isinstance(config.get("User"), str) else None
    labels = config.get("Labels") if isinstance(config.get("Labels"), dict) else {}
    return image_id, repo_digests, user, labels


def _safe_non_root_user(user: str | None) -> bool:
    if not user or not SAFE_USER_RE.fullmatch(user):
        return False
    principal = user.split(":", 1)[0].lower()
    return principal not in {"0", "root"}


def _select_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as handle:
        handle.bind(("127.0.0.1", 0))
        return int(handle.getsockname()[1])


def _http_probe(
    opener: Callable[..., Any], url: str, *, maximum: int = MAX_HTTP_BYTES
) -> tuple[int, bytes, str]:
    request = Request(url, method="GET", headers={"Accept": "application/json, text/javascript"})
    with opener(request, timeout=2.0) as response:
        status = int(getattr(response, "status", response.getcode()))
        body = response.read(maximum + 1)
        if len(body) > maximum:
            raise ValueError("response exceeds bounded capture size")
        content_type = str(response.headers.get("Content-Type", "")).split(";", 1)[0].lower()
        return status, body, content_type


def _probe_health(
    opener: Callable[..., Any], port: int, sleep_fn: Callable[[float], None]
) -> tuple[dict[str, Any], int]:
    attempts = 0
    for _ in range(20):
        attempts += 1
        try:
            status, body, _ = _http_probe(opener, f"http://127.0.0.1:{port}/healthz", maximum=16_384)
            parsed = json.loads(body.decode("utf-8"))
            if status == 200 and parsed == {"status": "ok"}:
                return {"http_status": 200, "body": {"status": "ok"}}, attempts
        except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
            pass
        sleep_fn(0.25)
    return {"http_status": 0, "body": None}, attempts


def _probe_static(opener: Callable[..., Any], port: int) -> dict[str, Any]:
    try:
        status, body, content_type = _http_probe(opener, f"http://127.0.0.1:{port}/static/app.js")
    except (OSError, ValueError):
        return {"http_status": 0, "body_bytes": 0, "body_sha256": None, "content_type": None}
    return {
        "http_status": status,
        "body_bytes": len(body),
        "body_sha256": sha256_bytes(body),
        "content_type": content_type,
    }


def _write(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as handle:
            handle.write(canonical_bytes(value) + b"\n")
    except FileExistsError as exc:
        raise ContainerSmokeGateError("output already exists") from exc


def _report(
    *,
    status: str,
    verified: bool,
    mode: str,
    record: dict[str, Any],
    external_actions: list[dict[str, Any]],
    test_double_used: bool,
) -> dict[str, Any]:
    report = {
        "schema_version": 1,
        "evidence_type": EVIDENCE_TYPE,
        "mode": mode,
        "status": status,
        "container_smoke_verified": verified,
        "test_double_used": test_double_used,
        "external_actions": [] if test_double_used else external_actions,
        "record": record,
        "record_sha256": sha256_json(record),
    }
    if test_double_used:
        report["simulated_external_actions"] = external_actions
    return report


def capture_container_smoke(
    *,
    repo_root: Path = REPO_ROOT,
    output: str | Path | None = None,
    execute_local_smoke: bool = False,
    expected_commit: str | None = None,
    engine: str | None = None,
    dockerfile_sha256: str | None = None,
    image_tag: str | None = None,
    image_uri: str | None = None,
    approval: str | None = None,
    environment: Mapping[str, str] | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    opener: Callable[..., Any] | None = None,
    now: Callable[[], str] = _utc_now,
    port_selector: Callable[[], int] = _select_port,
    sleep_fn: Callable[[float], None] = time.sleep,
    capture_id: str | None = None,
    test_double: bool = False,
) -> dict[str, Any]:
    """Capture an inert preflight or one tightly gated local smoke run."""

    injected_dependencies = bool(
        environment is not None
        or runner is not None
        or opener is not None
        or now is not _utc_now
        or port_selector is not _select_port
        or sleep_fn is not time.sleep
        or capture_id is not None
    )
    if injected_dependencies and not test_double:
        raise ContainerSmokeGateError(
            "injected environment, runner, opener, clock, port, sleep, or capture_id "
            "requires test_double=True"
        )
    if test_double and not injected_dependencies:
        raise ContainerSmokeGateError("test_double=True requires at least one injected dependency")

    root = repo_root.resolve()
    environment = os.environ if environment is None else environment
    runner = _default_runner if runner is None else runner
    opener = urlopen if opener is None else opener
    secrets = _secret_values(environment)
    dockerfile = root / "Dockerfile"
    if not dockerfile.is_file() or dockerfile.is_symlink():
        raise ContainerSmokeGateError("Dockerfile must be a regular file")
    observed_dockerfile_sha = sha256_bytes(dockerfile.read_bytes())
    default_name = (
        f"container_smoke-{expected_commit[:12]}.json"
        if execute_local_smoke and isinstance(expected_commit, str) and len(expected_commit) >= 12
        else "container_smoke-preflight.json"
    )
    output_path, relative_output = _resolve_output(
        root, output or Path("evidence", "live", default_name)
    )

    if not execute_local_smoke:
        preflight_image_match = (
            IMAGE_URI_RE.fullmatch(image_uri) if isinstance(image_uri, str) else None
        )
        record = {
            "observed_at_utc": now(),
            "source_commit": None,
            "dockerfile_sha256": observed_dockerfile_sha,
            "container_engine": engine or "UNSET",
            "build_exit_code": None,
            "container_started": False,
            "non_root_verified": False,
            "image_uri_sha256": (
                sha256_bytes(image_uri.encode("utf-8"))
                if preflight_image_match is not None
                else None
            ),
            "image_digest": (
                f"sha256:{preflight_image_match.group('digest')}"
                if preflight_image_match is not None
                else None
            ),
            "health_response": None,
            "logs": {},
            "logs_sha256": sha256_json({}),
            "cloud_actions_performed": 0,
            "container_engine_command_count": 0,
            "loopback_http_request_count": 0,
            "build_network": {
                "authorized": False,
                "scope": BUILD_NETWORK_SCOPE,
                "request_count": None,
                "request_count_instrumented": False,
            },
        }
        report = _report(
            status=(
                "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE"
                if test_double
                else "PREFLIGHT_NO_CONTAINER_CALL"
            ),
            verified=False,
            mode="PREFLIGHT_NO_CONTAINER_CALL",
            record=record,
            external_actions=[],
            test_double_used=test_double,
        )
        _write(output_path, report)
        return report

    if not isinstance(expected_commit, str) or not COMMIT_RE.fullmatch(expected_commit):
        raise ContainerSmokeGateError("--expected-commit must be exact lowercase 40-hex")
    if engine not in {"docker", "podman"}:
        raise ContainerSmokeGateError("--engine must explicitly be docker or podman")
    if not isinstance(dockerfile_sha256, str) or not SHA_RE.fullmatch(dockerfile_sha256):
        raise ContainerSmokeGateError("--dockerfile-sha256 must be exact lowercase SHA-256")
    if dockerfile_sha256 != observed_dockerfile_sha:
        raise ContainerSmokeGateError("Dockerfile hash does not match --dockerfile-sha256")
    expected_tag = f"buildproof-local-smoke:{expected_commit[:12]}"
    if image_tag != expected_tag or not SAFE_TAG_RE.fullmatch(image_tag or ""):
        raise ContainerSmokeGateError(f"--image-tag must be exactly {expected_tag}")
    image_match = IMAGE_URI_RE.fullmatch(image_uri) if isinstance(image_uri, str) else None
    if image_match is None:
        raise ContainerSmokeGateError("--image-uri must be an immutable non-local registry digest URI")
    image_uri_sha256 = sha256_bytes(image_uri.encode("utf-8"))
    image_digest = f"sha256:{image_match.group('digest')}"
    if approval != APPROVAL_PHRASE:
        raise ContainerSmokeGateError(f"--approval must exactly equal {APPROVAL_PHRASE}")

    provenance_before = _git_state(runner, root, expected_commit)
    if not provenance_before["eligible"]:
        raise ContainerSmokeGateError("repository must be clean at the exact expected commit")
    if _tracked_output(runner, root, relative_output):
        raise ContainerSmokeGateError("capture refuses to overwrite a Git-tracked path")

    observations: list[dict[str, Any]] = []
    external_actions: list[dict[str, Any]] = []
    redactions = 0
    engine_calls = 0
    loopback_calls = 0
    build_exit_code: int | None = None
    built_image_id: str | None = None
    runtime_image_id: str | None = None
    config_user: str | None = None
    runtime_uid: int | None = None
    container_id: str | None = None
    container_started = False
    health = {"http_status": 0, "body": None}
    static = {"http_status": 0, "body_bytes": 0, "body_sha256": None, "content_type": None}
    error_code: str | None = None
    cleanup = {"container_removed": False, "local_tag_removed": False, "scoped": True}
    marker = capture_id or uuid.uuid4().hex[:16]
    if not re.fullmatch(r"[0-9a-f]{16}", marker):
        raise ContainerSmokeGateError("capture_id test seam must be 16 lowercase hex")
    container_name = f"buildproof-smoke-{marker}"
    label = f"org.buildproof.capture_id={marker}"

    def command(action: str, argv: Sequence[str], timeout: float = 180.0) -> subprocess.CompletedProcess[str]:
        nonlocal redactions, engine_calls
        result = _call(runner, argv, cwd=root, timeout=timeout)
        item, count = _observation(action, result, repo_root=root, secrets=secrets)
        observations.append(item)
        redactions += count
        engine_calls += 1
        return result

    # Every runtime-mutating command is below this point and accounted for.
    version = command("engine_version", [engine, "version"])
    if version.returncode != 0:
        raise ContainerSmokeGateError("selected container engine is unavailable")
    existing_tag = command("local_tag_precheck", [engine, "image", "inspect", image_tag])
    if existing_tag.returncode == 0:
        raise ContainerSmokeGateError("local build tag already exists; refusing destructive reuse")
    exact_image = command("exact_digest_precheck", [engine, "image", "inspect", image_uri])
    exact_info = _parse_inspect(exact_image.stdout) if exact_image.returncode == 0 else None
    if exact_info is None:
        raise ContainerSmokeGateError("exact --image-uri must already exist locally; no app-image pull is performed")
    runtime_image_id, runtime_digests, config_user, _ = _image_identity(exact_info)
    if runtime_image_id is None or image_uri not in runtime_digests:
        raise ContainerSmokeGateError("local exact image does not prove the requested RepoDigest")

    try:
        external_actions.append(
            {
                "kind": "LOCAL_CONTAINER_BUILD",
                "network_scope": BUILD_NETWORK_SCOPE,
                "request_count": None,
                "request_count_instrumented": False,
                "cloud_action": False,
            }
        )
        built = command(
            "build",
            [
                engine,
                "build",
                "--pull",
                "--file",
                str(dockerfile),
                "--tag",
                image_tag,
                "--label",
                label,
                str(root),
            ],
            timeout=900.0,
        )
        build_exit_code = int(built.returncode)
        if built.returncode != 0:
            error_code = "BUILD_FAILED"
        else:
            built_inspect = command("built_image_inspect", [engine, "image", "inspect", image_tag])
            built_info = _parse_inspect(built_inspect.stdout) if built_inspect.returncode == 0 else None
            if built_info is None:
                error_code = "BUILT_IMAGE_INSPECT_FAILED"
            else:
                built_image_id, _, _, built_labels = _image_identity(built_info)
                if built_labels.get("org.buildproof.capture_id") != marker:
                    error_code = "BUILT_IMAGE_LABEL_MISMATCH"
                elif built_image_id != runtime_image_id:
                    error_code = "BUILT_IMAGE_ID_DOES_NOT_MATCH_EXACT_DIGEST"

        if error_code is None and not _safe_non_root_user(config_user):
            error_code = "IMAGE_CONFIG_USER_NOT_NON_ROOT"

        if error_code is None:
            external_actions.append(
                {"kind": "LOCAL_CONTAINER_RUN", "network_scope": "LOOPBACK_ONLY", "cloud_action": False}
            )
            port = int(port_selector())
            if not 1024 <= port <= 65535:
                raise ValueError("port selector returned unsafe port")
            started = command(
                "run",
                [
                    engine,
                    "run",
                    "--detach",
                    "--pull=never",
                    "--name",
                    container_name,
                    "--label",
                    label,
                    "--publish",
                    f"127.0.0.1:{port}:8080",
                    image_uri,
                ],
            )
            candidate_id = started.stdout.strip().lower()
            if started.returncode != 0 or not CONTAINER_ID_RE.fullmatch(candidate_id):
                error_code = "CONTAINER_START_FAILED"
            else:
                container_id = candidate_id
                inspected = command("container_inspect", [engine, "container", "inspect", container_id])
                info = _parse_inspect(inspected.stdout) if inspected.returncode == 0 else None
                labels = ((info or {}).get("Config") or {}).get("Labels", {}) if info else {}
                container_started = bool(
                    info
                    and info.get("Id") == container_id
                    and info.get("Image") == runtime_image_id
                    and ((info.get("Config") or {}).get("Image") == image_uri)
                    and isinstance(labels, dict)
                    and labels.get("org.buildproof.capture_id") == marker
                )
                if not container_started:
                    error_code = "CONTAINER_IDENTITY_MISMATCH"

        if error_code is None and container_id:
            uid_result = command("runtime_uid", [engine, "exec", container_id, "id", "-u"])
            try:
                runtime_uid = int(uid_result.stdout.strip()) if uid_result.returncode == 0 else None
            except ValueError:
                runtime_uid = None
            if runtime_uid is None or runtime_uid <= 0:
                error_code = "RUNTIME_UID_NOT_NON_ROOT"

        if error_code is None and container_id:
            health, attempts = _probe_health(opener, port, sleep_fn)
            loopback_calls += attempts
            external_actions.append(
                {"kind": "LOOPBACK_HTTP_HEALTH", "request_count": attempts, "cloud_action": False}
            )
            if health != {"http_status": 200, "body": {"status": "ok"}}:
                error_code = "HEALTH_PROBE_FAILED"

        if error_code is None and container_id:
            static = _probe_static(opener, port)
            loopback_calls += 1
            external_actions.append(
                {"kind": "LOOPBACK_HTTP_STATIC", "request_count": 1, "cloud_action": False}
            )
            if not (
                static["http_status"] == 200
                and static["body_bytes"] > 0
                and static["body_sha256"] is not None
                and "javascript" in (static["content_type"] or "")
            ):
                error_code = "STATIC_PROBE_FAILED"

        if container_id:
            command("container_logs", [engine, "logs", container_id])
    finally:
        # Remove only resources whose exact identity and capture label still match.
        if container_id:
            before_remove = command("cleanup_container_inspect", [engine, "container", "inspect", container_id])
            info = _parse_inspect(before_remove.stdout) if before_remove.returncode == 0 else None
            labels = ((info or {}).get("Config") or {}).get("Labels", {}) if info else {}
            scoped = bool(
                info
                and info.get("Id") == container_id
                and isinstance(labels, dict)
                and labels.get("org.buildproof.capture_id") == marker
            )
            cleanup["scoped"] = cleanup["scoped"] and scoped
            if scoped:
                removed = command("cleanup_container", [engine, "container", "rm", "--force", container_id])
                cleanup["container_removed"] = removed.returncode == 0
        if build_exit_code == 0:
            before_tag_remove = command("cleanup_image_inspect", [engine, "image", "inspect", image_tag])
            info = _parse_inspect(before_tag_remove.stdout) if before_tag_remove.returncode == 0 else None
            image_id, _, _, labels = _image_identity(info or {})
            scoped = bool(
                image_id
                and image_id == built_image_id
                and labels.get("org.buildproof.capture_id") == marker
            )
            cleanup["scoped"] = cleanup["scoped"] and scoped
            if scoped:
                removed = command("cleanup_local_tag", [engine, "image", "rm", image_tag])
                cleanup["local_tag_removed"] = removed.returncode == 0

    provenance_after = _git_state(runner, root, expected_commit)
    stable = bool(
        provenance_after["eligible"]
        and provenance_after["head_commit"] == provenance_before["head_commit"]
    )
    cleanup_ok = bool(
        cleanup["scoped"]
        and (container_id is None or cleanup["container_removed"])
        and (build_exit_code != 0 or cleanup["local_tag_removed"])
    )
    verified = bool(
        not test_double
        and error_code is None
        and build_exit_code == 0
        and built_image_id == runtime_image_id
        and container_started
        and runtime_uid is not None
        and runtime_uid > 0
        and health == {"http_status": 200, "body": {"status": "ok"}}
        and static["http_status"] == 200
        and static["body_bytes"] > 0
        and stable
        and cleanup_ok
        and redactions == 0
    )
    if not cleanup_ok and error_code is None:
        error_code = "SCOPED_CLEANUP_FAILED"
    if not stable and error_code is None:
        error_code = "GIT_PROVENANCE_CHANGED"
    if redactions and error_code is None:
        error_code = "OUTPUT_REDACTION_REQUIRED"

    logs = {
        "schema": "SANITIZED_COMMAND_FINGERPRINTS_V1",
        "observations": observations,
        "raw_stdout_or_stderr_persisted": False,
    }
    record = {
        "source_commit": expected_commit,
        "observed_at_utc": now(),
        "container_engine": engine,
        "dockerfile_sha256": observed_dockerfile_sha,
        "image_tag": image_tag,
        # The exact registry URI is an input-only value.  Registry/project names
        # are not retained; cross-artifact binding uses this hash plus digest.
        "image_uri_sha256": image_uri_sha256,
        "image_digest": image_digest,
        "built_image_id": built_image_id,
        "runtime_image_id": runtime_image_id,
        "image_id_binding_verified": built_image_id is not None and built_image_id == runtime_image_id,
        "image_config_user": config_user if _safe_non_root_user(config_user) else None,
        "runtime_uid": runtime_uid,
        "build_exit_code": build_exit_code,
        "container_started": container_started,
        "non_root_verified": bool(_safe_non_root_user(config_user) and runtime_uid and runtime_uid > 0),
        "health_response": health,
        "static_response": static,
        "logs": logs,
        "logs_sha256": sha256_json(logs),
        "git_provenance_before": provenance_before,
        "git_provenance_after": provenance_after,
        "git_provenance_stable": stable,
        "cleanup": cleanup,
        "redaction_count": redactions,
        "error_code": error_code,
        "cloud_actions_performed": 0,
        "container_engine_command_count": engine_calls,
        "loopback_http_request_count": loopback_calls,
        "build_network": {
            "authorized": True,
            "scope": BUILD_NETWORK_SCOPE,
            "request_count": None,
            "request_count_instrumented": False,
        },
        "app_image_pull_performed": False,
    }
    report = _report(
        status=(
            "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE"
            if test_double
            else "CONTAINER_SMOKE_VERIFIED" if verified else "CONTAINER_SMOKE_FAILED"
        ),
        verified=verified,
        mode="LOCAL_CONTAINER_SMOKE",
        record=record,
        external_actions=external_actions,
        test_double_used=test_double,
    )
    _write(output_path, report)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Capture hash-bound BuildProof container smoke evidence.")
    parser.add_argument("--output", help="confined evidence/live/container_smoke*.json path")
    parser.add_argument("--execute-local-smoke", action="store_true")
    parser.add_argument("--expected-commit")
    parser.add_argument("--engine", choices=("docker", "podman"))
    parser.add_argument("--dockerfile-sha256")
    parser.add_argument("--image-tag")
    parser.add_argument("--image-uri")
    parser.add_argument("--approval")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = capture_container_smoke(
            output=args.output,
            execute_local_smoke=args.execute_local_smoke,
            expected_commit=args.expected_commit,
            engine=args.engine,
            dockerfile_sha256=args.dockerfile_sha256,
            image_tag=args.image_tag,
            image_uri=args.image_uri,
            approval=args.approval,
        )
    except ContainerSmokeGateError as exc:
        sys.stderr.write(f"container smoke gate rejected: {exc}\n")
        return 2
    sys.stdout.buffer.write(canonical_bytes(report) + b"\n")
    return 0 if report["container_smoke_verified"] or report["mode"] == "PREFLIGHT_NO_CONTAINER_CALL" else 3


if __name__ == "__main__":
    raise SystemExit(main())
