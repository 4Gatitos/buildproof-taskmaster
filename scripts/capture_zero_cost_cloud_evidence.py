"""Capture fail-closed ZERO_COST Firestore evidence from an existing local run.

Preflight writes only a local declaration and never starts a process or makes a
network request.  Live mode is read-only: it checks Cloud Billing before and
after, reads one existing Firestore run, and reads the already-running app's
loopback ``/inspect`` endpoint.  It does not create a database, enable an API,
write Firestore, call Gemini, deploy, or mutate a cloud resource.

The GCP project ID and credential material are transient inputs.  Only a
project hash/alias and bounded, hash-bound run facts are persisted.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode, urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json


REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_TYPE = "BUILDPROOF_ZERO_COST_FIRESTORE_CAPTURE"
EXACT_LIVE_APPROVAL = (
    "I CONFIRM THE GEMINI API KEY AND FIRESTORE USE THIS SAME BILLING-DISABLED "
    "PROJECT AND AUTHORIZE ZERO-COST READ-ONLY EVIDENCE CAPTURE"
)
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
RUN_ID_RE = re.compile(r"^[0-9a-f]{32}$")
PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
DATABASE_RE = re.compile(r"^(?:\(default\)|[a-z][a-z0-9-]{2,61}[a-z0-9])$")
NAMESPACE_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
OUTPUT_RE = re.compile(r"^zero_cost_cloud[A-Za-z0-9._-]{0,108}\.json$")
PLACEHOLDER_RE = re.compile(
    r"(?i)(?:placeholder|pending|unset|change[-_ ]?me|your[-_ ]|<[^>]+>|\[[^]]+])"
)
F04_ID = "F04_stale_readme_command"
MODEL = "gemini-3.5-flash"
FRAMEWORK = "Google GenAI SDK"
BACKEND = "gemini_api"
SDK = "google-genai"
ZERO_HASH = "0" * 64
SUBMISSION_HOLD_REASON = (
    "BILLING_WINDOW_DOES_NOT_ENCLOSE_F06_AND_F04_AND_"
    "RECOMPUTABLE_WORKFLOW_PROJECTIONS_ARE_ABSENT"
)
FUTURE_LIVE_REQUIRED_PROJECTIONS = (
    "F06_CANONICAL_REQUEST_RESPONSE_PLAN_AND_EXECUTION",
    "F04_CANONICAL_PLAN_RESULT_EVENTS_AND_RECEIPTS",
    "F04_RECOMPUTABLE_EVENT_CHAIN_RECEIPT_HASHES_AND_IDEMPOTENCY_KEYS",
    "BILLING_DISABLED_BEFORE_AND_AFTER_F06",
    "BILLING_DISABLED_BEFORE_AND_AFTER_F04",
    "SAME_PROJECT_BACKEND_MODEL_FRAMEWORK_AND_COMMIT_BINDING",
)
MAX_JSON_BYTES = 8 * 1024 * 1024
MAX_COLLECTION_DOCUMENTS = 64
PUBLIC_RECEIPT_KEYS = (
    "task_id",
    "idempotency_key",
    "receipt_sha256",
    "previous_event_sha256",
    "command_sha256",
    "requirement_ids",
    "exit_code",
    "timed_out",
    "duration_ms",
    "stdout_sha256",
    "stderr_sha256",
    "artifact_hashes",
    "redaction_count",
)
PUBLIC_PLAN_ACCEPTED_KEYS = (
    "fixture_id",
    "fixture_sha256",
    "checklist_sha256",
    "plan_sha256",
    "planner_mode",
    "model",
    "framework",
)
EXPECTED_DECISIONS = [
    {
        "requirement_id": "REQ_INVENTORY",
        "decision": "PASS",
        "reason_code": "ALL_REQUIRED_EVIDENCE_BOUND",
    },
    {
        "requirement_id": "REQ_DOCUMENTED_COMMAND",
        "decision": "HOLD",
        "reason_code": "UNEXPECTED_EXIT_CODE",
    },
    {
        "requirement_id": "REQ_RELEASE_SUMMARY",
        "decision": "PASS",
        "reason_code": "ALL_REQUIRED_EVIDENCE_BOUND",
    },
]


class ZeroCostEvidenceGateError(ValueError):
    """No eligible ZERO_COST evidence can be produced from these inputs."""


ProvenanceProbe = Callable[[Path, str], Mapping[str, Any]]
BillingProbe = Callable[[str, str], Mapping[str, Any]]
FirestoreProbe = Callable[[str, str, str, str], Mapping[str, Any]]
InspectProbe = Callable[[str, str], Mapping[str, Any]]


def _classify_evidence(*, stable: bool, seam_used: bool, test_double: bool) -> dict[str, Any]:
    """Firestore can be proven; provider key ownership and zero cost cannot."""

    eligible_firestore = bool(stable and not seam_used and not test_double)
    return {
        "status": (
            "FIRESTORE_READ_VERIFIED_BILLING_DISABLED_AT_CAPTURE"
            if eligible_firestore
            else "TEST_DOUBLE_NOT_EVIDENCE"
        ),
        "eligible_zero_cost_cloud_evidence": False,
        "eligible_firestore_evidence": eligible_firestore,
        "zero_cost_stack_verified": False,
        "gcp_evidence_verified": eligible_firestore,
        "submission_qualification_status": "HOLD",
        "submission_qualification_reason": (
            "TEST_DOUBLE_NOT_EVIDENCE"
            if seam_used or test_double
            else SUBMISSION_HOLD_REASON
        ),
        "qualifying_projection_schema_version": None,
        "recomputable_workflow_projections_present": False,
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _timestamp(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _require(value: str | None, pattern: re.Pattern[str], label: str) -> str:
    candidate = (value or "").strip()
    if (
        not candidate
        or PLACEHOLDER_RE.search(candidate)
        or pattern.fullmatch(candidate) is None
    ):
        raise ZeroCostEvidenceGateError(f"{label} is unresolved or invalid")
    return candidate


def _validate_loopback_origin(value: str | None) -> str:
    candidate = (value or "").strip()
    parsed = urlparse(candidate)
    try:
        address = ipaddress.ip_address(parsed.hostname or "")
        port = parsed.port
    except (ValueError, TypeError):
        raise ZeroCostEvidenceGateError(
            "base URL must use a numeric loopback address and explicit port"
        ) from None
    if (
        parsed.scheme != "http"
        or not address.is_loopback
        or port is None
        or not 1024 <= port <= 65535
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.params
        or parsed.query
        or parsed.fragment
    ):
        raise ZeroCostEvidenceGateError(
            "base URL must be an exact uncredentialed HTTP loopback origin"
        )
    host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return f"http://{host}:{port}"


def _is_link_or_junction(path: Path) -> bool:
    is_junction = getattr(os.path, "isjunction", lambda _path: False)
    return path.is_symlink() or bool(is_junction(path))


def _resolve_output(repo_root: Path, output: str | Path, *, create: bool) -> Path:
    relative = Path(output)
    if (
        relative.is_absolute()
        or ".." in relative.parts
        or len(relative.parts) != 3
        or relative.parts[:2] != ("evidence", "live")
        or OUTPUT_RE.fullmatch(relative.name) is None
    ):
        raise ZeroCostEvidenceGateError(
            "output must match evidence/live/zero_cost_cloud*.json"
        )
    root = repo_root.resolve(strict=True)
    if not root.is_dir() or _is_link_or_junction(repo_root):
        raise ZeroCostEvidenceGateError("repository root is not a safe directory")
    evidence = root / "evidence"
    live = evidence / "live"
    for directory in (evidence, live):
        if directory.exists() and (
            _is_link_or_junction(directory) or not directory.is_dir()
        ):
            raise ZeroCostEvidenceGateError(
                "evidence output ancestor is not a safe directory"
            )
        if create and not directory.exists():
            directory.mkdir(exist_ok=False)
    if live.exists():
        resolved_live = live.resolve(strict=True)
        if resolved_live != live or root not in resolved_live.parents:
            raise ZeroCostEvidenceGateError("evidence/live escapes the repository")
        resolved = (resolved_live / relative.name).resolve(strict=False)
        if resolved.parent != resolved_live:
            raise ZeroCostEvidenceGateError("output escapes evidence/live")
    else:
        resolved = live / relative.name
    if resolved.exists() or _is_link_or_junction(resolved):
        raise ZeroCostEvidenceGateError("output already exists")
    return resolved


def _write(path: Path, value: Mapping[str, Any]) -> None:
    try:
        with path.open("xb") as handle:
            handle.write(canonical_bytes(value) + b"\n")
    except FileExistsError as exc:
        raise ZeroCostEvidenceGateError("output already exists") from exc


def _git_snapshot(repo_root: Path, expected_commit: str) -> dict[str, Any]:
    root = repo_root.resolve()

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            text=True,
            check=False,
            shell=False,
        )

    root_result = git("rev-parse", "--show-toplevel")
    head_result = git("rev-parse", "--verify", "HEAD")
    status_result = git("status", "--porcelain=v1", "--untracked-files=all")
    try:
        root_matches = (
            root_result.returncode == 0
            and Path(root_result.stdout.strip()).resolve() == root
        )
    except OSError:
        root_matches = False
    head = head_result.stdout.strip().lower() if head_result.returncode == 0 else ""
    dirty = [line for line in status_result.stdout.splitlines() if line.strip()]
    clean = status_result.returncode == 0 and not dirty
    eligible = bool(
        root_matches
        and COMMIT_RE.fullmatch(head)
        and head == expected_commit
        and clean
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


def _require_provenance(value: Mapping[str, Any]) -> None:
    if value.get("eligible") is not True:
        raise ZeroCostEvidenceGateError(
            "live capture requires the exact expected commit in a clean repository"
        )


def _safe_provenance(value: Mapping[str, Any]) -> dict[str, Any]:
    """Retain only bounded Git facts; injected/raw probes may contain secrets."""

    return {
        key: value.get(key)
        for key in (
            "repository_detected",
            "repository_root_matches",
            "head_commit",
            "expected_commit",
            "head_matches_expected_commit",
            "clean",
            "dirty_entry_count",
            "eligible",
        )
    }


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _loopback_inspect(base_url: str, run_id: str) -> dict[str, Any]:
    url = f"{base_url}/api/runs/{run_id}/inspect"
    request = Request(url, headers={"Accept": "application/json"}, method="GET")
    opener = build_opener(ProxyHandler({}), _NoRedirect())
    observed_at = _utc_now()
    try:
        with opener.open(request, timeout=15) as response:
            if response.status != 200:
                raise ZeroCostEvidenceGateError("loopback inspect returned non-200")
            raw = response.read(MAX_JSON_BYTES + 1)
    except (HTTPError, URLError, OSError) as exc:
        raise ZeroCostEvidenceGateError("loopback inspect read failed") from exc
    if len(raw) > MAX_JSON_BYTES:
        raise ZeroCostEvidenceGateError("loopback inspect response exceeds size limit")
    try:
        value = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ZeroCostEvidenceGateError("loopback inspect returned invalid JSON") from exc
    if not isinstance(value, dict):
        raise ZeroCostEvidenceGateError("loopback inspect did not return an object")
    return {
        "snapshot": value,
        "observed_at_utc": observed_at,
        "application_request_count": 1,
    }


class _AuthorizedReadClient:
    """Instrument explicit application GETs; credential refresh remains separate."""

    def __init__(self) -> None:
        try:
            import google.auth
            from google.auth.transport.requests import AuthorizedSession
        except ImportError as exc:
            raise ZeroCostEvidenceGateError(
                "google-auth is required for live read-only capture"
            ) from exc
        try:
            credentials, _ = google.auth.default(
                scopes=["https://www.googleapis.com/auth/cloud-platform"]
            )
            self._session = AuthorizedSession(credentials)
        except Exception as exc:
            raise ZeroCostEvidenceGateError(
                "Application Default Credentials are unavailable"
            ) from exc
        self.external_get_count = 0

    def get_json(self, url: str, *, label: str) -> Any:
        self.external_get_count += 1
        try:
            response = self._session.get(url, timeout=20, allow_redirects=False)
        except Exception as exc:
            raise ZeroCostEvidenceGateError(f"{label} read failed") from exc
        if response.status_code != 200:
            raise ZeroCostEvidenceGateError(f"{label} read returned non-200")
        if len(response.content) > MAX_JSON_BYTES:
            raise ZeroCostEvidenceGateError(f"{label} response exceeds size limit")
        try:
            return response.json()
        except (ValueError, TypeError) as exc:
            raise ZeroCostEvidenceGateError(f"{label} returned invalid JSON") from exc

    def billing(self, project: str, phase: str) -> dict[str, Any]:
        started = self.external_get_count
        encoded = quote(project, safe="")
        raw = self.get_json(
            f"https://cloudbilling.googleapis.com/v1/projects/{encoded}/billingInfo",
            label=f"Cloud Billing {phase}",
        )
        return {
            "raw": raw,
            "observed_at_utc": _utc_now(),
            "application_request_count": self.external_get_count - started,
        }

    def firestore(
        self, project: str, database: str, namespace: str, run_id: str
    ) -> dict[str, Any]:
        started = self.external_get_count
        base = (
            "https://firestore.googleapis.com/v1/projects/"
            f"{quote(project, safe='')}/databases/{quote(database, safe='')}/documents"
        )
        run_path = f"{namespace}_runs/{run_id}"
        run_doc = self.get_json(
            f"{base}/{quote(run_path, safe='/')}", label="Firestore run document"
        )
        events = self._list_documents(base, f"{run_path}/events", "Firestore events")
        receipts = self._list_documents(
            base, f"{run_path}/receipts", "Firestore receipts"
        )
        return {
            "run_document": run_doc,
            "event_documents": events,
            "receipt_documents": receipts,
            "observed_at_utc": _utc_now(),
            "application_request_count": self.external_get_count - started,
        }

    def _list_documents(self, base: str, path: str, label: str) -> list[dict[str, Any]]:
        raw = self.get_json(
            f"{base}/{quote(path, safe='/')}?"
            + urlencode({"pageSize": str(MAX_COLLECTION_DOCUMENTS)}),
            label=label,
        )
        if not isinstance(raw, dict):
            raise ZeroCostEvidenceGateError(f"{label} list is malformed")
        documents = raw.get("documents", [])
        if (
            not isinstance(documents, list)
            or any(not isinstance(item, dict) for item in documents)
            or len(documents) > MAX_COLLECTION_DOCUMENTS
        ):
            raise ZeroCostEvidenceGateError(f"{label} documents are malformed")
        if raw.get("nextPageToken") is not None:
            raise ZeroCostEvidenceGateError(
                f"{label} exceeds the one-read ZERO_COST collection bound"
            )
        return documents


def _decode_firestore_value(value: Any) -> Any:
    if not isinstance(value, dict) or len(value) != 1:
        raise ZeroCostEvidenceGateError("Firestore value is malformed")
    kind, child = next(iter(value.items()))
    if kind in {"stringValue", "timestampValue", "referenceValue"} and isinstance(child, str):
        return child
    if kind == "integerValue" and isinstance(child, str):
        try:
            return int(child)
        except ValueError:
            pass
    if kind == "doubleValue" and type(child) in {int, float}:
        return float(child)
    if kind == "booleanValue" and type(child) is bool:
        return child
    if kind == "nullValue" and child is None:
        return None
    if kind == "arrayValue" and isinstance(child, dict):
        values = child.get("values", [])
        if isinstance(values, list):
            return [_decode_firestore_value(item) for item in values]
    if kind == "mapValue" and isinstance(child, dict):
        fields = child.get("fields", {})
        if isinstance(fields, dict):
            return {key: _decode_firestore_value(item) for key, item in fields.items()}
    raise ZeroCostEvidenceGateError("Firestore value uses an unsupported encoding")


def _decode_firestore_document(
    document: Any, *, expected_suffix: str
) -> tuple[dict[str, Any], dict[str, str | None]]:
    if not isinstance(document, dict):
        raise ZeroCostEvidenceGateError("Firestore document is malformed")
    name = document.get("name")
    fields = document.get("fields")
    if (
        not isinstance(name, str)
        or not name.endswith(f"/documents/{expected_suffix}")
        or not isinstance(fields, dict)
    ):
        raise ZeroCostEvidenceGateError("Firestore document path or fields mismatch")
    created = _timestamp(document.get("createTime"))
    updated = _timestamp(document.get("updateTime"))
    if created is None or updated is None:
        raise ZeroCostEvidenceGateError("Firestore document timestamps are missing")
    return (
        {key: _decode_firestore_value(value) for key, value in fields.items()},
        {"create_time_utc": created, "update_time_utc": updated},
    )


def _normalize_firestore(
    raw: Mapping[str, Any], *, namespace: str, run_id: str
) -> dict[str, Any]:
    observed = _timestamp(raw.get("observed_at_utc"))
    request_count = raw.get("application_request_count")
    if observed is None or type(request_count) is not int or request_count < 3:
        raise ZeroCostEvidenceGateError("Firestore probe accounting is incomplete")
    run_path = f"{namespace}_runs/{run_id}"
    run, run_times = _decode_firestore_document(
        raw.get("run_document"), expected_suffix=run_path
    )
    event_documents = raw.get("event_documents")
    receipt_documents = raw.get("receipt_documents")
    if not isinstance(event_documents, list) or not isinstance(receipt_documents, list):
        raise ZeroCostEvidenceGateError("Firestore collections are malformed")
    events: list[dict[str, Any]] = []
    event_times: list[dict[str, str | None]] = []
    for document in event_documents:
        name = document.get("name") if isinstance(document, dict) else None
        document_id = name.rsplit("/", 1)[-1] if isinstance(name, str) else ""
        value, times = _decode_firestore_document(
            document, expected_suffix=f"{run_path}/events/{document_id}"
        )
        payload_json = value.get("payload_json")
        try:
            payload = json.loads(payload_json) if isinstance(payload_json, str) else None
        except json.JSONDecodeError as exc:
            raise ZeroCostEvidenceGateError("Firestore event payload JSON is invalid") from exc
        if not isinstance(payload, dict):
            raise ZeroCostEvidenceGateError("Firestore event payload is not an object")
        events.append(
            {
                "run_id": value.get("run_id"),
                "sequence": value.get("sequence"),
                "event_type": value.get("event_type"),
                "payload": payload,
                "previous_sha256": value.get("previous_sha256"),
                "event_sha256": value.get("event_sha256"),
            }
        )
        event_times.append(times)
    receipts: list[dict[str, Any]] = []
    receipt_times: list[dict[str, str | None]] = []
    for document in receipt_documents:
        name = document.get("name") if isinstance(document, dict) else None
        document_id = name.rsplit("/", 1)[-1] if isinstance(name, str) else ""
        value, times = _decode_firestore_document(
            document, expected_suffix=f"{run_path}/receipts/{document_id}"
        )
        receipt_json = value.get("receipt_json")
        try:
            receipt = json.loads(receipt_json) if isinstance(receipt_json, str) else None
        except json.JSONDecodeError as exc:
            raise ZeroCostEvidenceGateError("Firestore receipt JSON is invalid") from exc
        if not isinstance(receipt, dict):
            raise ZeroCostEvidenceGateError("Firestore receipt is not an object")
        if (
            value.get("task_id") != receipt.get("task_id")
            or value.get("idempotency_key") != receipt.get("idempotency_key")
            or value.get("receipt_sha256") != receipt.get("receipt_sha256")
            or document_id != receipt.get("task_id")
        ):
            raise ZeroCostEvidenceGateError("Firestore receipt wrapper mismatch")
        receipts.append(receipt)
        receipt_times.append(times)
    events.sort(key=lambda item: item.get("sequence") if type(item.get("sequence")) is int else -1)
    receipts.sort(key=lambda item: str(item.get("task_id", "")))
    return {
        "run": run,
        "events": events,
        "receipts": receipts,
        "observed_at_utc": observed,
        "application_request_count": request_count,
        "document_timestamps": {
            "run": run_times,
            "events": event_times,
            "receipts": receipt_times,
        },
    }


def _billing_record(raw: Mapping[str, Any], *, project: str, phase: str) -> dict[str, Any]:
    observed = _timestamp(raw.get("observed_at_utc"))
    count = raw.get("application_request_count")
    body = raw.get("raw")
    if (
        observed is None
        or count != 1
        or type(count) is not int
        or not isinstance(body, dict)
        or body.get("billingEnabled") is not False
    ):
        raise ZeroCostEvidenceGateError(
            f"Cloud Billing {phase} must explicitly report billingEnabled=false"
        )
    if body.get("projectId") not in {None, project}:
        raise ZeroCostEvidenceGateError(f"Cloud Billing {phase} project mismatch")
    expected_name = f"projects/{project}/billingInfo"
    if body.get("name") not in {None, expected_name}:
        raise ZeroCostEvidenceGateError(f"Cloud Billing {phase} resource mismatch")
    return {
        "phase": phase,
        "billing_enabled": False,
        "observed_at_utc": observed,
        "application_request_count": 1,
    }


def _public_event(event: Mapping[str, Any]) -> dict[str, Any]:
    payload = event["payload"]
    if event["event_type"] == "PLAN_ACCEPTED":
        payload = {key: payload[key] for key in PUBLIC_PLAN_ACCEPTED_KEYS if key in payload}
    return {
        "sequence": event["sequence"],
        "event_type": event["event_type"],
        "payload": payload,
        "previous_sha256": event["previous_sha256"],
        "event_sha256": event["event_sha256"],
    }


def _project_public_event(event: Any) -> dict[str, Any]:
    if not isinstance(event, dict):
        raise ZeroCostEvidenceGateError("inspect event is malformed")
    try:
        projected = {
            "sequence": event["sequence"],
            "event_type": event["event_type"],
            "payload": event["payload"],
            "previous_sha256": event["previous_sha256"],
            "event_sha256": event["event_sha256"],
        }
    except KeyError as exc:
        raise ZeroCostEvidenceGateError("inspect event is incomplete") from exc
    return projected


def _public_receipt(receipt: Mapping[str, Any]) -> dict[str, Any]:
    return {key: receipt[key] for key in PUBLIC_RECEIPT_KEYS if key in receipt}


def _project_public_receipt(receipt: Any) -> dict[str, Any]:
    if not isinstance(receipt, dict):
        raise ZeroCostEvidenceGateError("inspect receipt is malformed")
    return {key: receipt[key] for key in PUBLIC_RECEIPT_KEYS if key in receipt}


def _verify_chain(events: list[dict[str, Any]], *, run_id: str) -> str:
    if not events:
        raise ZeroCostEvidenceGateError("Firestore event chain is empty")
    previous = ZERO_HASH
    for sequence, event in enumerate(events, start=1):
        if (
            event.get("run_id") != run_id
            or event.get("sequence") != sequence
            or event.get("previous_sha256") != previous
            or not isinstance(event.get("event_type"), str)
            or not isinstance(event.get("payload"), dict)
        ):
            raise ZeroCostEvidenceGateError("Firestore event sequence or binding is invalid")
        envelope = {
            "run_id": run_id,
            "sequence": sequence,
            "event_type": event["event_type"],
            "payload": event["payload"],
            "previous_sha256": previous,
        }
        if event.get("event_sha256") != sha256_json(envelope):
            raise ZeroCostEvidenceGateError("Firestore event hash chain is invalid")
        previous = event["event_sha256"]
    return previous


def _verify_receipts(receipts: list[dict[str, Any]]) -> list[str]:
    if len(receipts) != 3:
        raise ZeroCostEvidenceGateError("F04 requires exactly three receipts")
    hashes: list[str] = []
    task_ids: set[str] = set()
    keys: set[str] = set()
    for receipt in receipts:
        receipt_hash = receipt.get("receipt_sha256")
        unsigned = {key: value for key, value in receipt.items() if key != "receipt_sha256"}
        task_id = receipt.get("task_id")
        key = receipt.get("idempotency_key")
        artifact_hashes = receipt.get("artifact_hashes")
        if (
            not isinstance(task_id, str)
            or not isinstance(key, str)
            or SHA_RE.fullmatch(key) is None
            or task_id in task_ids
            or key in keys
            or receipt.get("schema_version") != 1
            or not all(
                SHA_RE.fullmatch(str(receipt.get(field, "")))
                for field in (
                    "fixture_sha256",
                    "checklist_sha256",
                    "plan_sha256",
                    "command_sha256",
                    "previous_event_sha256",
                    "stdout_sha256",
                    "stderr_sha256",
                )
            )
            or type(receipt.get("exit_code")) is not int
            or type(receipt.get("timed_out")) is not bool
            or type(receipt.get("redaction_count")) is not int
            or receipt.get("redaction_count") != 0
            or type(receipt.get("started_unix_ns")) is not int
            or type(receipt.get("completed_unix_ns")) is not int
            or receipt["started_unix_ns"] > receipt["completed_unix_ns"]
            or type(receipt.get("duration_ms")) not in {int, float}
            or receipt["duration_ms"] < 0
            or not isinstance(receipt.get("requirement_ids"), list)
            or not receipt["requirement_ids"]
            or not isinstance(artifact_hashes, dict)
            or any(
                not isinstance(path, str)
                or not (
                    digest is None
                    or (isinstance(digest, str) and SHA_RE.fullmatch(digest))
                )
                for path, digest in artifact_hashes.items()
            )
            or receipt_hash != sha256_json(unsigned)
        ):
            raise ZeroCostEvidenceGateError("Firestore receipt hash binding is invalid")
        task_ids.add(task_id)
        keys.add(key)
        hashes.append(receipt_hash)
    return hashes


def _verify_task_receipt_bindings(
    *,
    events: list[dict[str, Any]],
    receipts: list[dict[str, Any]],
    tasks: list[dict[str, Any]],
    run_id: str,
    fixture_sha256: str,
    checklist_sha256: str,
    plan_sha256: str,
) -> dict[str, Any]:
    """Bind every task/key/receipt and the first checkpoint-resume triplet."""

    by_task = {receipt["task_id"]: receipt for receipt in receipts}
    for task in tasks:
        task_id = task.get("task_id")
        receipt = by_task.get(task_id)
        expected_key = sha256_json(
            {
                "run_id": run_id,
                "task": task,
                "fixture_sha256": fixture_sha256,
                "checklist_sha256": checklist_sha256,
                "plan_sha256": plan_sha256,
            }
        )
        started = [
            event
            for event in events
            if event["event_type"] == "TASK_STARTED"
            and event["payload"].get("task_id") == task_id
        ]
        committed = [
            event
            for event in events
            if event["event_type"] == "TASK_RECEIPT_COMMITTED"
            and event["payload"].get("task_id") == task_id
        ]
        if not (
            isinstance(receipt, dict)
            and receipt.get("run_id") == run_id
            and receipt.get("fixture_id") == F04_ID
            and receipt.get("fixture_sha256") == fixture_sha256
            and receipt.get("checklist_sha256") == checklist_sha256
            and receipt.get("plan_sha256") == plan_sha256
            and receipt.get("idempotency_key") == expected_key
            and receipt.get("command_sha256") == sha256_json(task.get("command"))
            and receipt.get("requirement_ids") == task.get("requirement_ids")
            and len(started) == 1
            and len(committed) == 1
            and receipt.get("previous_event_sha256") == started[0]["event_sha256"]
            and started[0]["payload"].get("idempotency_key") == expected_key
            and committed[0]["payload"].get("idempotency_key") == expected_key
            and committed[0]["payload"].get("receipt_sha256")
            == receipt.get("receipt_sha256")
            and committed[0]["payload"].get("exit_code") == receipt.get("exit_code")
            and started[0]["sequence"] < committed[0]["sequence"]
        ):
            raise ZeroCostEvidenceGateError(
                "task, idempotency key, receipt internals, or commit binding mismatch"
            )

    first_task = tasks[0]
    first_receipt = by_task[first_task["task_id"]]
    first_commits = [
        event for event in events if event["event_type"] == "TASK_RECEIPT_COMMITTED"
    ]
    interruptions = [
        event
        for event in events
        if event["event_type"] == "INTERRUPTION_FORCED_AFTER_CHECKPOINT"
    ]
    skips = [
        event
        for event in events
        if event["event_type"] == "RESUME_SKIPPED_COMPLETED_TASK"
    ]
    if not (
        len(first_commits) == 3
        and len(interruptions) == 1
        and len(skips) == 1
        and first_commits[0]["payload"].get("task_id") == first_task["task_id"]
        and first_commits[0]["payload"].get("idempotency_key")
        == first_receipt["idempotency_key"]
        and first_commits[0]["payload"].get("receipt_sha256")
        == first_receipt["receipt_sha256"]
        and interruptions[0]["payload"].get("task_id") == first_task["task_id"]
        and interruptions[0]["payload"].get("receipt_sha256")
        == first_receipt["receipt_sha256"]
        and skips[0]["payload"].get("task_id") == first_task["task_id"]
        and skips[0]["payload"].get("idempotency_key")
        == first_receipt["idempotency_key"]
        and skips[0]["payload"].get("receipt_sha256")
        == first_receipt["receipt_sha256"]
        and first_commits[0]["sequence"] < interruptions[0]["sequence"]
        < skips[0]["sequence"]
    ):
        raise ZeroCostEvidenceGateError(
            "first receipt checkpoint, interruption, and resume-skip binding mismatch"
        )
    binding = {
        "task_id": first_task["task_id"],
        "idempotency_key": first_receipt["idempotency_key"],
        "receipt_sha256": first_receipt["receipt_sha256"],
        "commit_event_sha256": first_commits[0]["event_sha256"],
        "interruption_event_sha256": interruptions[0]["event_sha256"],
        "resume_skip_event_sha256": skips[0]["event_sha256"],
    }
    return {**binding, "binding_sha256": sha256_json(binding)}


def _verify_run(
    firestore: dict[str, Any],
    inspect_raw: Mapping[str, Any],
    *,
    run_id: str,
    project_id_sha256: str,
    database: str,
    namespace: str,
) -> dict[str, Any]:
    run = firestore["run"]
    events = firestore["events"]
    receipts = firestore["receipts"]
    snapshot = inspect_raw.get("snapshot")
    observed = _timestamp(inspect_raw.get("observed_at_utc"))
    inspect_count = inspect_raw.get("application_request_count")
    if not isinstance(snapshot, dict) or observed is None or inspect_count != 1:
        raise ZeroCostEvidenceGateError("loopback inspect accounting is incomplete")
    head = _verify_chain(events, run_id=run_id)
    receipt_hashes = _verify_receipts(receipts)
    if (
        run.get("run_id") != run_id
        or run.get("fixture_id") != F04_ID
        or run.get("head_sequence") != len(events)
        or run.get("head_sha256") != head
    ):
        raise ZeroCostEvidenceGateError("Firestore run head or F04 binding mismatch")
    accepted = [event for event in events if event["event_type"] == "PLAN_ACCEPTED"]
    terminal = [event for event in events if event["event_type"] == "RUN_VERDICT_EMITTED"]
    event_types = [event["event_type"] for event in events]
    if len(accepted) != 1 or len(terminal) != 1 or events[-1] is not terminal[0]:
        raise ZeroCostEvidenceGateError("run must contain one accepted plan and terminal verdict")
    plan = accepted[0]["payload"].get("plan")
    plan_sha = accepted[0]["payload"].get("plan_sha256")
    fixture_sha = accepted[0]["payload"].get("fixture_sha256")
    checklist_sha = accepted[0]["payload"].get("checklist_sha256")
    if not isinstance(plan, dict) or plan_sha != sha256_json(plan):
        raise ZeroCostEvidenceGateError("accepted plan hash binding is invalid")
    metadata = plan.get("metadata")
    response_id_sha = metadata.get("response_id_sha256") if isinstance(metadata, dict) else None
    tasks = plan.get("tasks")
    planned_task_ids = (
        [item.get("task_id") for item in tasks if isinstance(item, dict)]
        if isinstance(tasks, list)
        else None
    )
    documented_tasks = (
        [
            item
            for item in tasks
            if isinstance(item, dict)
            and isinstance(item.get("requirement_ids"), list)
            and "REQ_DOCUMENTED_COMMAND" in item["requirement_ids"]
        ]
        if isinstance(tasks, list)
        else []
    )
    adaptive_direct_verifier_selected = bool(
        len(documented_tasks) == 1
        and documented_tasks[0].get("command") == ["{python}", "verify_readme.py"]
        and all(
            item.get("command") != ["{python}", "check_handoff_files.py"]
            for item in tasks
            if isinstance(item, dict)
        )
    )
    if not (
        accepted[0]["payload"].get("fixture_id") == F04_ID
        and SHA_RE.fullmatch(str(fixture_sha or ""))
        and SHA_RE.fullmatch(str(checklist_sha or ""))
        and accepted[0]["payload"].get("planner_mode") == "LIVE_GEMINI"
        and accepted[0]["payload"].get("model") == MODEL
        and accepted[0]["payload"].get("framework") == FRAMEWORK
        and plan.get("schema_version") == 1
        and plan.get("planner_mode") == "LIVE_GEMINI"
        and plan.get("model") == MODEL
        and plan.get("framework") == FRAMEWORK
        and isinstance(metadata, dict)
        and metadata.get("backend") == BACKEND
        and metadata.get("sdk") == SDK
        and metadata.get("eligible_stack_evidence") is True
        and metadata.get("test_double") is False
        and metadata.get("configured_project_id_sha256") == project_id_sha256
        and metadata.get("configured_project_binding")
        == "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
        and isinstance(planned_task_ids, list)
        and isinstance(tasks, list)
        and len(tasks) == 3
        and all(isinstance(item, dict) for item in tasks)
        and len(planned_task_ids) == 3
        and all(isinstance(item, str) for item in planned_task_ids)
        and len(set(planned_task_ids)) == 3
        and sorted(planned_task_ids) == sorted(
            receipt.get("task_id") for receipt in receipts
        )
        and adaptive_direct_verifier_selected
        and SHA_RE.fullmatch(str(plan.get("response_sha256", "")))
        and SHA_RE.fullmatch(str(response_id_sha or ""))
    ):
        raise ZeroCostEvidenceGateError(
            "accepted plan is not one real Gemini 3.5 SDK adaptive direct-verifier plan"
        )
    documented_task_id = documented_tasks[0]["task_id"]
    documented_receipts = [
        receipt for receipt in receipts if receipt.get("task_id") == documented_task_id
    ]
    if not (
        len(documented_receipts) == 1
        and documented_receipts[0].get("exit_code") == 1
        and documented_receipts[0].get("timed_out") is False
    ):
        raise ZeroCostEvidenceGateError(
            "direct README verifier receipt does not bind the exact hidden failure"
        )
    if (
        event_types.count("INTERRUPTION_FORCED_AFTER_CHECKPOINT") != 1
        or event_types.count("RESUME_SKIPPED_COMPLETED_TASK") != 1
        or event_types.count("TASK_RECEIPT_COMMITTED") != 3
        or event_types.index("INTERRUPTION_FORCED_AFTER_CHECKPOINT")
        >= event_types.index("RESUME_SKIPPED_COMPLETED_TASK")
    ):
        raise ZeroCostEvidenceGateError("run does not prove interruption and idempotent resume")
    first_receipt_binding = _verify_task_receipt_bindings(
        events=events,
        receipts=receipts,
        tasks=tasks,
        run_id=run_id,
        fixture_sha256=fixture_sha,
        checklist_sha256=checklist_sha,
        plan_sha256=plan_sha,
    )
    committed_hashes = [
        event["payload"].get("receipt_sha256")
        for event in events
        if event["event_type"] == "TASK_RECEIPT_COMMITTED"
    ]
    if sorted(committed_hashes) != sorted(receipt_hashes):
        raise ZeroCostEvidenceGateError("receipt commit events do not match Firestore receipts")
    result = snapshot.get("result")
    result_sha = terminal[0]["payload"].get("result_sha256")
    if not isinstance(result, dict) or result_sha != sha256_bytes(canonical_bytes(result) + b"\n"):
        raise ZeroCostEvidenceGateError("terminal result hash binding is invalid")
    result_decisions = result.get("requirement_verdicts")
    projected_decisions = (
        [
            {
                key: item.get(key)
                for key in ("requirement_id", "decision", "reason_code")
            }
            for item in result_decisions
            if isinstance(item, dict)
        ]
        if isinstance(result_decisions, list)
        else None
    )
    if not (
        result.get("run_id") == run_id
        and result.get("fixture_id") == F04_ID
        and result.get("verdict") == "HOLD"
        and projected_decisions == EXPECTED_DECISIONS
        and result.get("plan_sha256") == plan_sha
        and result.get("ledger_head_before_verdict_sha256") == events[-2]["event_sha256"]
        and result.get("receipt_count") == 3
        and result.get("planner_mode") == "LIVE_GEMINI"
    ):
        raise ZeroCostEvidenceGateError("result is not the exact COMPLETE/HOLD F04 result")
    inspect_events = snapshot.get("events")
    inspect_receipts = snapshot.get("receipts")
    if not isinstance(inspect_events, list) or not isinstance(inspect_receipts, list):
        raise ZeroCostEvidenceGateError("inspect event or receipt collection is missing")
    if [_project_public_event(item) for item in inspect_events] != [
        _public_event(item) for item in events
    ]:
        raise ZeroCostEvidenceGateError("inspect events do not exactly match Firestore")
    if [_project_public_receipt(item) for item in inspect_receipts] != [
        _public_receipt(item) for item in receipts
    ]:
        raise ZeroCostEvidenceGateError("inspect receipts do not exactly match Firestore")
    inspect_plan = snapshot.get("plan")
    inspect_metadata = inspect_plan.get("metadata") if isinstance(inspect_plan, dict) else None
    ledger_configuration = snapshot.get("ledger_configuration")
    if not (
        snapshot.get("run_id") == run_id
        and snapshot.get("fixture_id") == F04_ID
        and snapshot.get("status") == "COMPLETE"
        and snapshot.get("mode") == "LIVE_GEMINI"
        and snapshot.get("planner_mode") == "LIVE_GEMINI"
        and snapshot.get("model") == MODEL
        and snapshot.get("framework") == FRAMEWORK
        and snapshot.get("receipt_count") == 3
        and snapshot.get("final_ledger_head_sha256") == head
        and isinstance(inspect_plan, dict)
        and inspect_plan.get("response_sha256") == plan.get("response_sha256")
        and isinstance(inspect_metadata, dict)
        and inspect_metadata.get("backend") == BACKEND
        and inspect_metadata.get("sdk") == SDK
        and inspect_metadata.get("test_double") is False
        and inspect_metadata.get("eligible_stack_evidence") is True
        and inspect_metadata.get("response_id_sha256") == response_id_sha
        and inspect_metadata.get("configured_project_id_sha256")
        == project_id_sha256
        and inspect_metadata.get("configured_project_binding")
        == "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED"
        and isinstance(ledger_configuration, dict)
        and ledger_configuration.get("backend") == "firestore"
        and ledger_configuration.get("project_alias_sha256") == project_id_sha256
        and ledger_configuration.get("database") == database
        and ledger_configuration.get("namespace") == namespace
        and ledger_configuration.get("configuration_is_evidence") is False
        and ledger_configuration.get("gcp_evidence_verified") is False
    ):
        raise ZeroCostEvidenceGateError("loopback inspect provenance or head mismatch")
    return {
        "fixture_id": F04_ID,
        "run_id": run_id,
        "status": "COMPLETE",
        "verdict": "HOLD",
        "planner_mode": "LIVE_GEMINI",
        "backend": BACKEND,
        "model": MODEL,
        "framework": FRAMEWORK,
        "sdk": SDK,
        "test_double": False,
        "plan_sha256": plan_sha,
        "result_sha256": result_sha,
        "final_ledger_head_sha256": head,
        "response_sha256": plan["response_sha256"],
        "response_id_sha256": response_id_sha,
        "configured_project_id_sha256": project_id_sha256,
        "configured_project_binding": "OPERATOR_CONFIG_NOT_PROVIDER_VERIFIED",
        "same_project_operator_confirmed": True,
        "same_project_provider_verified": False,
        "adaptive_direct_verifier_selected": True,
        "shallow_handoff_check_selected": False,
        "first_receipt_checkpoint_binding": first_receipt_binding,
        "event_count": len(events),
        "event_set_sha256": sha256_json([event["event_sha256"] for event in events]),
        "receipt_count": 3,
        "receipt_set_sha256": sha256_json(receipt_hashes),
        "interruption_event_count": 1,
        "resume_skip_event_count": 1,
        "requirement_decisions": EXPECTED_DECISIONS,
        "requirement_decisions_sha256": sha256_json(EXPECTED_DECISIONS),
        "inspect_observed_at_utc": observed,
    }


def capture_zero_cost_cloud_evidence(
    *,
    repo_root: Path = REPO_ROOT,
    output: str | Path = "evidence/live/zero_cost_cloud-preflight.json",
    execute_live_reads: bool = False,
    expected_commit: str | None = None,
    project: str | None = None,
    database: str = "(default)",
    namespace: str = "buildproof_demo_v1",
    run_id: str | None = None,
    base_url: str | None = None,
    approval: str | None = None,
    provenance_probe: ProvenanceProbe | None = None,
    billing_probe: BillingProbe | None = None,
    firestore_probe: FirestoreProbe | None = None,
    inspect_probe: InspectProbe | None = None,
) -> dict[str, Any]:
    """Write preflight or verify an existing, billing-disabled Firestore run."""

    root = repo_root.resolve(strict=True)
    resolved = _resolve_output(root, output, create=False)
    injected = [provenance_probe, billing_probe, firestore_probe, inspect_probe]
    if not execute_live_reads:
        if any(item is not None for item in injected):
            raise ZeroCostEvidenceGateError("preflight cannot accept injected probes")
        report = {
            "schema_version": 1,
            "evidence_type": EVIDENCE_TYPE,
            "status": "PREFLIGHT_NO_NETWORK_OR_SUBPROCESS",
            "eligible_zero_cost_cloud_evidence": False,
            "eligible_firestore_evidence": False,
            "zero_cost_stack_verified": False,
            "gcp_evidence_verified": False,
            "submission_qualification_status": "HOLD",
            "submission_qualification_reason": "PREFLIGHT_HAS_NO_LIVE_EVIDENCE",
            "qualifying_projection_schema_version": None,
            "recomputable_workflow_projections_present": False,
            "future_live_required_projections": list(
                FUTURE_LIVE_REQUIRED_PROJECTIONS
            ),
            "test_double_used": False,
            "claim_boundary": (
                "CONFIGURATION_ENVIRONMENT_AND_CLOUD_SHELL_MARKERS_ARE_NOT_CLOUD_EVIDENCE"
            ),
            "external_actions": {
                "accounting_scope": "THIS_CAPTURE_PRODUCER_ONLY",
                "explicit_native_read_only_application_gets": 0,
                "cloud_writes": 0,
                "gemini_calls": 0,
                "deployments": 0,
            },
            "subprocess_invocation_count": 0,
            "network_command_count": 0,
            "application_http_get_request_count": 0,
            "application_http_get_request_count_instrumented": True,
            "network_request_count": 0,
            "network_request_count_instrumented": True,
            "network_request_count_lower_bound": 0,
            "record": None,
            "record_sha256": None,
        }
        resolved = _resolve_output(root, output, create=True)
        _write(resolved, report)
        return report

    commit = _require((expected_commit or "").lower(), COMMIT_RE, "expected commit")
    project_id = _require((project or "").lower(), PROJECT_RE, "project")
    safe_database = _require(database, DATABASE_RE, "database")
    safe_namespace = _require(namespace, NAMESPACE_RE, "namespace")
    safe_run_id = _require((run_id or "").lower(), RUN_ID_RE, "run_id")
    loopback_origin = _validate_loopback_origin(base_url)
    if approval != EXACT_LIVE_APPROVAL:
        raise ZeroCostEvidenceGateError("exact read-only ZERO_COST approval text is required")
    seam_used = any(item is not None for item in injected)
    if seam_used and not all(item is not None for item in injected):
        raise ZeroCostEvidenceGateError(
            "test-double capture requires all provenance and read probes to be injected"
        )
    project_hash = sha256_bytes(project_id.encode("utf-8"))
    project_alias = f"project-sha256-{project_hash[:16]}"
    provenance = provenance_probe or _git_snapshot
    started_raw = dict(provenance(root, commit))
    _require_provenance(started_raw)
    started = _safe_provenance(started_raw)
    rest_client: _AuthorizedReadClient | None = None
    if seam_used:
        read_billing = billing_probe
        read_firestore = firestore_probe
        read_inspect = inspect_probe
    else:
        rest_client = _AuthorizedReadClient()
        read_billing = rest_client.billing
        read_firestore = rest_client.firestore
        read_inspect = _loopback_inspect
    assert read_billing is not None and read_firestore is not None and read_inspect is not None
    billing_before = _billing_record(
        read_billing(project_id, "before"), project=project_id, phase="before"
    )
    firestore = _normalize_firestore(
        read_firestore(project_id, safe_database, safe_namespace, safe_run_id),
        namespace=safe_namespace,
        run_id=safe_run_id,
    )
    run_binding = _verify_run(
        firestore,
        read_inspect(loopback_origin, safe_run_id),
        run_id=safe_run_id,
        project_id_sha256=project_hash,
        database=safe_database,
        namespace=safe_namespace,
    )
    billing_after = _billing_record(
        read_billing(project_id, "after"), project=project_id, phase="after"
    )
    if not (
        billing_before["observed_at_utc"]
        <= firestore["observed_at_utc"]
        <= run_binding["inspect_observed_at_utc"]
        <= billing_after["observed_at_utc"]
    ):
        raise ZeroCostEvidenceGateError("billing observations are not chronological")
    completed_raw = dict(provenance(root, commit))
    _require_provenance(completed_raw)
    completed = _safe_provenance(completed_raw)
    stable = bool(
        started.get("head_commit") == completed.get("head_commit") == commit
        and started.get("clean") is True
        and completed.get("clean") is True
    )
    if not stable:
        raise ZeroCostEvidenceGateError("repository changed during capture")
    external_count = (
        billing_before["application_request_count"]
        + firestore["application_request_count"]
        + 1
        + billing_after["application_request_count"]
    )
    if rest_client is not None and rest_client.external_get_count + 1 != external_count:
        raise ZeroCostEvidenceGateError("instrumented request accounting mismatch")
    classification = _classify_evidence(
        stable=stable,
        seam_used=seam_used,
        test_double=run_binding["test_double"] is not False,
    )
    record = {
        "source_commit": commit,
        "observed_at_utc": _utc_now(),
        "project_alias": project_alias,
        "project_id_sha256": project_hash,
        "database": safe_database,
        "namespace": safe_namespace,
        "billing_observations": [billing_before, billing_after],
        "billing_temporal_scope": (
            "CAPTURE_WINDOW_ONLY_NOT_RETROACTIVE_TO_THE_EXISTING_GEMINI_CALL"
        ),
        "billing_workflow_enclosure": {
            "capture_started_after_existing_f04_completed": True,
            "f06_call_enclosed": False,
            "f04_workflow_enclosed": False,
        },
        "firestore_observed_at_utc": firestore["observed_at_utc"],
        "firestore_document_timestamps": firestore["document_timestamps"],
        "run_binding": run_binding,
        "run_binding_sha256": sha256_json(run_binding),
        "recomputable_workflow_projections": None,
        "missing_qualifying_projections": list(
            FUTURE_LIVE_REQUIRED_PROJECTIONS
        ),
        "git_provenance": {
            "capture_started": started,
            "capture_completed": completed,
            "stable_during_capture": stable,
        },
        "cloud_shell_marker_observed_not_evidence": bool(
            os.environ.get("CLOUD_SHELL", "").strip()
            or os.environ.get("DEVSHELL_PROJECT_ID", "").strip()
        ),
        "claim_boundary": (
            "FIRESTORE_READ_AND_LOOPBACK_RUN_MATCHED_WITH_BILLING_DISABLED_ONLY_DURING_"
            "CAPTURE;API_KEY_PROJECT_OWNERSHIP_AND_ZERO_COST_STACK_NOT_PROVIDER_VERIFIED;"
            "NO_GEMINI_CALL_DATABASE_CREATION_API_ENABLEMENT_DEPLOYMENT_OR_CLOUD_WRITE_"
            "BY_THIS_CAPTURE_PRODUCER"
        ),
    }
    report = {
        "schema_version": 1,
        "evidence_type": EVIDENCE_TYPE,
        **classification,
        "future_live_required_projections": list(
            FUTURE_LIVE_REQUIRED_PROJECTIONS
        ),
        "test_double_used": seam_used,
        "test_double_gate": "NOT_APPLICABLE" if not seam_used else "TEST_DOUBLE_NOT_EVIDENCE",
        "external_actions": {
            "accounting_scope": "THIS_CAPTURE_PRODUCER_ONLY_AFTER_EXISTING_RUN",
            "explicit_native_read_only_application_gets": (
                0 if seam_used else external_count
            ),
            "cloud_writes": None if seam_used else 0,
            "gemini_calls": None if seam_used else 0,
            "deployments": None if seam_used else 0,
        },
        "simulated_read_only_requests": external_count if seam_used else 0,
        "subprocess_invocation_count": None if seam_used else 6,
        "subprocess_invocation_count_instrumented": not seam_used,
        "subprocess_invocation_count_scope": "EXPLICIT_PRODUCER_CALLS_ONLY",
        "network_command_count": None if seam_used else 0,
        "network_command_count_instrumented": not seam_used,
        "application_http_get_request_count": (
            None if seam_used else external_count
        ),
        "application_http_get_request_count_instrumented": not seam_used,
        "network_request_count": None,
        "network_request_count_instrumented": False,
        "network_request_count_lower_bound": (
            None if seam_used else external_count
        ),
        "credential_refresh_request_count": None,
        "credential_refresh_request_count_instrumented": False,
        "record": record,
        "record_sha256": sha256_json(record),
    }
    resolved = _resolve_output(root, output, create=True)
    _write(resolved, report)
    return report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT)
    parser.add_argument("--output", default="evidence/live/zero_cost_cloud-preflight.json")
    parser.add_argument("--execute-live-reads", action="store_true")
    parser.add_argument("--expected-commit")
    parser.add_argument("--project")
    parser.add_argument("--database", default="(default)")
    parser.add_argument("--namespace", default="buildproof_demo_v1")
    parser.add_argument("--run-id")
    parser.add_argument("--base-url")
    parser.add_argument("--approval")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report = capture_zero_cost_cloud_evidence(
            repo_root=args.repo_root,
            output=args.output,
            execute_live_reads=args.execute_live_reads,
            expected_commit=args.expected_commit,
            project=args.project,
            database=args.database,
            namespace=args.namespace,
            run_id=args.run_id,
            base_url=args.base_url,
            approval=args.approval,
        )
    except ZeroCostEvidenceGateError as exc:
        sys.stderr.write(f"ZERO_COST evidence gate rejected: {exc}\n")
        return 2
    except OSError:
        sys.stderr.write("ZERO_COST evidence gate rejected: local filesystem operation failed\n")
        return 2
    sys.stdout.buffer.write(canonical_bytes(report) + b"\n")
    if report["status"] == "PREFLIGHT_NO_NETWORK_OR_SUBPROCESS":
        return 0
    # A partial Firestore observation is useful evidence, but must never look
    # like a qualifying integrated-stack success to shell automation.
    return 0 if report.get("submission_qualification_status") == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
