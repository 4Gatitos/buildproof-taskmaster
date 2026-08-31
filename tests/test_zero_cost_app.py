from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


BUILDPROOF_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BUILDPROOF_ROOT / "src"))

try:
    from fastapi.testclient import TestClient

    from buildproof.canonical import sha256_bytes
    from buildproof.zero_cost_app import (
        ZERO_COST_RUNTIME_APPROVAL,
        ZeroCostRuntimeGateError,
        create_zero_cost_app,
    )
except ImportError as exc:  # pragma: no cover
    raise unittest.SkipTest(f"zero-cost web dependencies are unavailable: {exc}") from exc


class _Response:
    def __init__(self, body: dict, status_code: int = 200) -> None:
        self._body = body
        self.status_code = status_code
        self.content = json.dumps(body).encode("utf-8")

    def json(self) -> dict:
        return dict(self._body)


class _Session:
    def __init__(self, response: _Response) -> None:
        self.response = response
        self.calls: list[tuple[str, int]] = []

    def get(self, url: str, timeout: int) -> _Response:
        self.calls.append((url, timeout))
        return self.response


class ZeroCostAppTests(unittest.TestCase):
    def environment(self, project: str = "buildproof-free-12345") -> dict[str, str]:
        return {
            "BUILDPROOF_ZERO_COST_PROJECT_ID": project,
            "GOOGLE_CLOUD_PROJECT": project,
            "BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL": ZERO_COST_RUNTIME_APPROVAL,
            "BUILDPROOF_LEDGER_BACKEND": "firestore",
            "BUILDPROOF_FIRESTORE_DATABASE": "(default)",
            "BUILDPROOF_FIRESTORE_NAMESPACE": "buildproof_demo_v1",
            "BUILDPROOF_GEMINI_BACKEND": "gemini_api",
            "BUILDPROOF_GEMINI_MODEL": "gemini-3.5-flash",
            "BUILDPROOF_ENABLE_LIVE_GEMINI": "true",
            "BUILDPROOF_PROCESS_INSTANCE_NONCE": "a" * 64,
            "GEMINI_API_KEY": "test-only-not-a-real-secret",
        }

    def test_factory_rejects_missing_or_mismatched_zero_cost_inputs(self) -> None:
        base = self.environment()
        cases = [
            {**base, "BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL": ""},
            {**base, "BUILDPROOF_LEDGER_BACKEND": "sqlite"},
            {**base, "BUILDPROOF_GEMINI_BACKEND": "vertex"},
            {**base, "BUILDPROOF_GEMINI_MODEL": "gemini-3.6-flash"},
            {**base, "BUILDPROOF_ENABLE_LIVE_GEMINI": "false"},
            {**base, "BUILDPROOF_PROCESS_INSTANCE_NONCE": ""},
            {**base, "BUILDPROOF_PROCESS_INSTANCE_NONCE": "A" * 64},
            {**base, "GEMINI_API_KEY": ""},
            {**base, "GOOGLE_CLOUD_PROJECT": "other-free-67890"},
        ]
        for environment in cases:
            with self.subTest(environment=environment), patch.dict(
                os.environ, environment, clear=True
            ), self.assertRaises(ZeroCostRuntimeGateError):
                create_zero_cost_app(session_factory=lambda: None)

    def test_billing_guard_is_fresh_exact_and_never_exposes_project(self) -> None:
        project = "buildproof-free-12345"
        session = _Session(
            _Response(
                {
                    "name": f"projects/{project}/billingInfo",
                    "projectId": project,
                    "billingEnabled": False,
                }
            )
        )
        class FactoryReached(RuntimeError):
            pass

        factory_calls: list[dict] = []

        def stop_after_guard(**kwargs):
            factory_calls.append(kwargs)
            raise FactoryReached("test stops before Firestore access")

        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            os.environ,
            {
                **self.environment(project),
                "BUILDPROOF_STATE_ROOT": str(Path(temporary) / "state"),
                "BUILDPROOF_FIXTURE_ROOT": str(BUILDPROOF_ROOT / "fixtures"),
            },
            clear=True,
        ):
            app = create_zero_cost_app(
                session_factory=lambda: session,
                firestore_ledger_factory=stop_after_guard,
            )
            with TestClient(app) as client:
                meta = client.get("/api/meta")
                self.assertEqual(meta.status_code, 200)
                with self.assertRaises(FactoryReached):
                    client.post("/api/runs", json={"planner_mode": "OFFLINE"})
        self.assertEqual(len(factory_calls), 1)
        self.assertEqual(len(session.calls), 2)
        self.assertTrue(all(call == session.calls[0] for call in session.calls))
        self.assertEqual(
            session.calls[0],
            (
                f"https://cloudbilling.googleapis.com/v1/projects/{project}/billingInfo",
                20,
            ),
        )
        self.assertNotIn(project, meta.text)
        self.assertIn(sha256_bytes(project.encode("utf-8")), meta.text)
        self.assertEqual(
            meta.json()["runtime"]["process_instance_sha256"],
            sha256_bytes(("a" * 64).encode("ascii")),
        )
        self.assertNotIn("a" * 64, meta.text)

    def test_billing_true_unknown_or_non_200_blocks_before_provider(self) -> None:
        project = "buildproof-free-12345"
        responses = [
            _Response({"billingEnabled": True}),
            _Response({}),
            _Response({"billingEnabled": False}, status_code=403),
        ]
        for response in responses:
            session = _Session(response)
            factory_called = False

            def forbidden_factory(**_kwargs):
                nonlocal factory_called
                factory_called = True
                raise AssertionError("billing rejection must precede Firestore")

            with self.subTest(body=response._body, status=response.status_code), tempfile.TemporaryDirectory() as temporary, patch.dict(
                os.environ,
                {
                    **self.environment(project),
                    "BUILDPROOF_STATE_ROOT": str(Path(temporary) / "state"),
                    "BUILDPROOF_FIXTURE_ROOT": str(BUILDPROOF_ROOT / "fixtures"),
                },
                clear=True,
            ):
                app = create_zero_cost_app(
                    session_factory=lambda: session,
                    firestore_ledger_factory=forbidden_factory,
                )
                with TestClient(app) as client:
                    result = client.post("/api/runs", json={})
                self.assertEqual(result.status_code, 503)
                self.assertEqual(
                    result.json()["detail"]["code"],
                    "FIRESTORE_ZERO_COST_GUARD_REJECTED",
                )
                self.assertEqual(len(session.calls), 1)
                self.assertFalse(factory_called)


if __name__ == "__main__":
    unittest.main()
