"""Fail-closed app factory for the private ZERO_COST Gemini + Firestore lane.

Use with ``uvicorn buildproof.zero_cost_app:create_zero_cost_app --factory``.
The generic ``buildproof.web:app`` deliberately has no Firestore access guard.
This module performs read-only Cloud Billing checks and never enables an API,
creates a resource, changes billing or treats configuration as cloud evidence.
"""

from __future__ import annotations

import os
from typing import Any, Callable
from urllib.parse import quote

from .canonical import sha256_bytes
from .web import PROCESS_INSTANCE_NONCE_PATTERN, create_app


ZERO_COST_RUNTIME_APPROVAL = (
    "I_CONFIRM_SAME_PROJECT_GEMINI_FREE_FIREBASE_SPARK_AND_CLOUD_BILLING_DISABLED"
)
BILLING_SCOPE = "https://www.googleapis.com/auth/cloud-platform"
MAX_BILLING_RESPONSE_BYTES = 256 * 1024


class ZeroCostRuntimeGateError(RuntimeError):
    """The app must not make a model call or Firestore access in this state."""


def _authorized_session() -> Any:
    try:
        import google.auth
        from google.auth.transport.requests import AuthorizedSession
    except ImportError as exc:
        raise ZeroCostRuntimeGateError(
            "google-auth is required for the read-only billing guard"
        ) from exc
    try:
        credentials, _ = google.auth.default(scopes=[BILLING_SCOPE])
        return AuthorizedSession(credentials)
    except Exception as exc:
        raise ZeroCostRuntimeGateError(
            "Application Default Credentials are unavailable"
        ) from exc


def _validate_zero_cost_environment() -> str:
    project = os.environ.get("BUILDPROOF_ZERO_COST_PROJECT_ID", "").strip()
    if not project or project != os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip():
        raise ZeroCostRuntimeGateError(
            "Gemini and Firestore must use the same configured project"
        )
    required = {
        "BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL": ZERO_COST_RUNTIME_APPROVAL,
        "BUILDPROOF_LEDGER_BACKEND": "firestore",
        "BUILDPROOF_GEMINI_BACKEND": "gemini_api",
        "BUILDPROOF_GEMINI_MODEL": "gemini-3.5-flash",
    }
    for name, expected in required.items():
        if os.environ.get(name, "").strip() != expected:
            raise ZeroCostRuntimeGateError(f"{name} is not the exact ZERO_COST value")
    if os.environ.get("BUILDPROOF_ENABLE_LIVE_GEMINI", "").strip().lower() not in {
        "1",
        "true",
        "yes",
    }:
        raise ZeroCostRuntimeGateError("live Gemini is not explicitly enabled")
    if not (
        os.environ.get("GEMINI_API_KEY", "").strip()
        or os.environ.get("GOOGLE_API_KEY", "").strip()
    ):
        raise ZeroCostRuntimeGateError("a locally injected Gemini API key is required")
    process_nonce = os.environ.get("BUILDPROOF_PROCESS_INSTANCE_NONCE", "").strip()
    if PROCESS_INSTANCE_NONCE_PATTERN.fullmatch(process_nonce) is None:
        raise ZeroCostRuntimeGateError(
            "BUILDPROOF_PROCESS_INSTANCE_NONCE must be exact lowercase 64-hex"
        )
    return project


def _billing_disabled_guard(
    *,
    expected_project: str,
    session_factory: Callable[[], Any],
) -> Callable[..., dict[str, Any]]:
    expected_hash = sha256_bytes(expected_project.encode("utf-8"))
    endpoint = (
        "https://cloudbilling.googleapis.com/v1/projects/"
        f"{quote(expected_project, safe='')}/billingInfo"
    )

    def guard(*, project: str, database: str, namespace: str) -> dict[str, Any]:
        del database, namespace
        if project != expected_project:
            raise ZeroCostRuntimeGateError("Firestore project changed after startup")
        try:
            response = session_factory().get(endpoint, timeout=20)
        except Exception as exc:
            raise ZeroCostRuntimeGateError("Cloud Billing read failed") from exc
        content = getattr(response, "content", b"")
        if (
            getattr(response, "status_code", None) != 200
            or not isinstance(content, bytes)
            or len(content) > MAX_BILLING_RESPONSE_BYTES
        ):
            raise ZeroCostRuntimeGateError("Cloud Billing did not return bounded HTTP 200")
        try:
            body = response.json()
        except Exception as exc:
            raise ZeroCostRuntimeGateError("Cloud Billing returned invalid JSON") from exc
        expected_name = f"projects/{expected_project}/billingInfo"
        if (
            not isinstance(body, dict)
            or body.get("billingEnabled") is not False
            or body.get("projectId") not in {None, expected_project}
            or body.get("name") not in {None, expected_name}
        ):
            raise ZeroCostRuntimeGateError(
                "Cloud Billing must explicitly report billingEnabled=false"
            )
        return {
            "project_alias_sha256": expected_hash,
            "billing_enabled": False,
        }

    return guard


def create_zero_cost_app(
    *,
    session_factory: Callable[[], Any] | None = None,
    firestore_ledger_factory: Callable[..., Any] | None = None,
) -> Any:
    """Create the private app only after exact non-billable configuration checks."""

    project = _validate_zero_cost_environment()
    return create_app(
        firestore_ledger_factory=firestore_ledger_factory,
        firestore_access_guard=_billing_disabled_guard(
            expected_project=project,
            session_factory=session_factory or _authorized_session,
        )
    )
