from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


BUILDPROOF_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BUILDPROOF_ROOT / "src"))

try:
    from fastapi.testclient import TestClient

    from buildproof.web import create_app
except ImportError as exc:  # pragma: no cover - explicit dependency diagnostic
    raise unittest.SkipTest(f"cloud preparation test dependencies unavailable: {exc}") from exc


class DeployContractTests(unittest.TestCase):
    def test_local_runtime_is_explicitly_not_cloud_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            os.environ,
            {"K_SERVICE": "", "K_REVISION": "", "K_CONFIGURATION": ""},
            clear=False,
        ):
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                enable_live_gemini=False,
            )
            with TestClient(app) as client:
                runtime = client.get("/api/runtime")
                self.assertEqual(runtime.status_code, 200)
                value = runtime.json()
                self.assertEqual(value["runtime_kind"], "LOCAL_OR_NON_CLOUD_RUN")
                self.assertFalse(value["cloud_run_env_marker_observed"])
                self.assertFalse(value["gcp_evidence"])
                self.assertFalse(value["gcp_evidence_verified"])
                self.assertIsNone(value["verified_capture_id"])
                self.assertIsNone(value["process_instance_sha256"])
                self.assertEqual(value["process_instance_binding"], "NOT_CONFIGURED")

    def test_process_instance_nonce_exposes_only_sha256(self) -> None:
        nonce = "b" * 64
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            os.environ,
            {"BUILDPROOF_PROCESS_INSTANCE_NONCE": nonce},
            clear=False,
        ):
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                enable_live_gemini=False,
            )
            with TestClient(app) as client:
                runtime = client.get("/api/runtime").json()
        self.assertEqual(
            runtime["process_instance_sha256"],
            hashlib.sha256(nonce.encode("ascii")).hexdigest(),
        )
        self.assertEqual(
            runtime["process_instance_binding"],
            "OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE",
        )
        self.assertNotIn(nonce, json.dumps(runtime))

    def test_cloud_run_marker_never_self_certifies_gcp_evidence(self) -> None:
        marker = {
            "K_SERVICE": "buildproof-taskmaster",
            "K_REVISION": "buildproof-taskmaster-00001-abc",
            "K_CONFIGURATION": "buildproof-taskmaster",
        }
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            os.environ, marker, clear=False
        ):
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                enable_live_gemini=False,
            )
            with TestClient(app) as client:
                meta = client.get("/api/meta").json()
                runtime = client.get("/api/runtime").json()
                self.assertEqual(
                    runtime["runtime_kind"],
                    "CLOUD_RUN_ENV_MARKER_OBSERVED_NOT_VERIFIED",
                )
                self.assertTrue(runtime["cloud_run_env_marker_observed"])
                self.assertEqual(runtime["service_name"], marker["K_SERVICE"])
                self.assertFalse(runtime["gcp_evidence"])
                self.assertFalse(runtime["gcp_evidence_verified"])
                self.assertFalse(meta["gcp_evidence"])
                self.assertEqual(meta["runtime"], {key: runtime[key] for key in meta["runtime"]})

    def test_malformed_runtime_label_is_not_echoed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary, patch.dict(
            os.environ,
            {"K_SERVICE": "not safe / possible secret-shaped value"},
            clear=False,
        ):
            app = create_app(
                fixture_root=BUILDPROOF_ROOT / "fixtures",
                state_root=Path(temporary) / "state",
                enable_live_gemini=False,
            )
            with TestClient(app) as client:
                runtime = client.get("/api/runtime").json()
                self.assertEqual(runtime["service_name"], "PRESENT_REDACTED")
                self.assertNotIn("possible secret", json.dumps(runtime))
                self.assertFalse(runtime["gcp_evidence"])

    def test_deploy_script_is_hard_disabled_before_command_resolution(self) -> None:
        script = (BUILDPROOF_ROOT / "deploy" / "deploy_cloud_run.ps1").read_text(
            encoding="utf-8"
        )
        lowered = script.lower()
        for forbidden in (
            "gcloud auth",
            "services enable",
            "artifacts repositories create",
            "firestore databases create",
        ):
            self.assertNotIn(forbidden, lowered)
        self.assertIn("[switch]$Execute", script)
        self.assertIn("status = 'FORBIDDEN_NOT_USED'", script)
        self.assertIn("[switch]$ConfirmTemporaryPublicAccess", script)
        self.assertEqual(script.count("$ConfirmBillingBudget"), 1)
        self.assertNotIn("Get-Command 'gcloud'", script)
        self.assertNotIn("& $Gcloud.Source", script)
        self.assertNotIn("@Arguments", script)
        self.assertNotIn("'run', 'deploy'", script)
        self.assertNotIn("gcloud run deploy", lowered)

        powershell = shutil.which("powershell.exe") or shutil.which("pwsh")
        if powershell is None:
            self.skipTest("PowerShell is unavailable for executable preflight")
        result = subprocess.run(
            [
                powershell,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(BUILDPROOF_ROOT / "deploy" / "deploy_cloud_run.ps1"),
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        preflight = json.loads(result.stdout)
        self.assertEqual(preflight["status"], "FORBIDDEN_NOT_USED")
        self.assertEqual(preflight["mode"], "HISTORICAL_PREFLIGHT_ONLY")
        self.assertEqual(preflight["external_actions_performed"], 0)
        self.assertFalse(preflight["gcloud_found"])
        self.assertEqual(
            preflight["gcloud_resolution"],
            "NOT_ATTEMPTED_FORBIDDEN_NOT_USED",
        )
        self.assertFalse(preflight["placeholders_resolved"])
        self.assertFalse(preflight["immutable_image_digest_pinned"])
        self.assertFalse(preflight["temporary_public_access_requested"])
        self.assertTrue(preflight["temporary_public_access_gate_satisfied"])
        self.assertFalse(preflight["ready_to_execute"])
        self.assertTrue(preflight["legacy_confirmation_inputs_ignored"])
        self.assertFalse(preflight["billing_budget_gate_operational"])
        self.assertIsNone(preflight["command_shape"]["executable"])
        self.assertEqual(
            preflight["command_shape"]["operation"], "FORBIDDEN_NOT_USED"
        )
        self.assertEqual(preflight["ledger_backend"], "SQLITE_EPHEMERAL")
        self.assertFalse(preflight["firestore_claimed"])

        digest_uri = (
            "europe-west1-docker.pkg.dev/test-project-123/buildproof/"
            f"buildproof@sha256:{'a' * 64}"
        )
        digest_preflight = subprocess.run(
            [
                powershell,
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(BUILDPROOF_ROOT / "deploy" / "deploy_cloud_run.ps1"),
                "-ProjectId",
                "test-project-123",
                "-Region",
                "europe-west1",
                "-ServiceAccount",
                "buildproof@test-project-123.iam.gserviceaccount.com",
                "-ImageUri",
                digest_uri,
            ],
            capture_output=True,
            check=False,
            text=True,
            timeout=20,
        )
        self.assertEqual(digest_preflight.returncode, 0, digest_preflight.stderr)
        digest_report = json.loads(digest_preflight.stdout)
        self.assertTrue(digest_report["placeholders_resolved"])
        self.assertTrue(digest_report["immutable_image_digest_pinned"])
        self.assertFalse(digest_report["ready_to_execute"])
        project_id = "test-project-123"
        service_account = "buildproof@test-project-123.iam.gserviceaccount.com"
        project_hash = hashlib.sha256(project_id.encode("utf-8")).hexdigest()
        image_hash = hashlib.sha256(digest_uri.encode("utf-8")).hexdigest()
        service_account_hash = hashlib.sha256(
            service_account.encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            digest_report["input_privacy"],
            "RAW_PROJECT_IMAGE_AND_SERVICE_ACCOUNT_INPUTS_NOT_EMITTED",
        )
        self.assertEqual(
            digest_report["project_alias"],
            f"project-sha256-{project_hash[:16]}",
        )
        self.assertEqual(digest_report["project_id_sha256"], project_hash)
        self.assertEqual(digest_report["image_uri_sha256"], image_hash)
        self.assertEqual(digest_report["image_digest"], f"sha256:{'a' * 64}")
        self.assertEqual(
            digest_report["service_account_alias"],
            f"service-account-sha256-{service_account_hash[:16]}",
        )
        self.assertEqual(
            digest_report["service_account_sha256"], service_account_hash
        )
        self.assertNotIn("rendered_command", digest_report)
        self.assertEqual(
            digest_report["command_shape"]["project"],
            digest_report["project_alias"],
        )
        self.assertEqual(
            digest_report["command_shape"]["service_account"],
            digest_report["service_account_alias"],
        )
        self.assertEqual(
            digest_report["command_shape"]["image"],
            f"image-uri-sha256-{image_hash[:16]}",
        )
        for forbidden_raw_input in (project_id, service_account, digest_uri):
            self.assertNotIn(forbidden_raw_input, digest_preflight.stdout)
            self.assertNotIn(forbidden_raw_input, digest_preflight.stderr)
            self.assertNotIn(
                forbidden_raw_input,
                json.dumps(digest_report, sort_keys=True),
            )

        with tempfile.TemporaryDirectory() as temporary:
            marker = Path(temporary) / "gcloud-was-invoked.txt"
            fake_gcloud = Path(temporary) / "gcloud.cmd"
            fake_gcloud.write_text(
                f'@echo invoked>"{marker}"\r\n@exit /b 0\r\n',
                encoding="utf-8",
            )
            execute_environment = os.environ.copy()
            execute_environment["PATH"] = (
                f"{temporary}{os.pathsep}{execute_environment.get('PATH', '')}"
            )
            blocked = subprocess.run(
                [
                    powershell,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(BUILDPROOF_ROOT / "deploy" / "deploy_cloud_run.ps1"),
                    "-ProjectId",
                    "test-project-123",
                    "-Region",
                    "europe-west1",
                    "-ServiceName",
                    "buildproof-taskmaster",
                    "-ServiceAccount",
                    "buildproof@test-project-123.iam.gserviceaccount.com",
                    "-ImageUri",
                    digest_uri,
                    "-AllowUnauthenticated",
                    "-Execute",
                    "-ConfirmAccountTerms",
                    "-ConfirmBillingBudget",
                    "-ConfirmDeployment",
                    "-ConfirmTemporaryPublicAccess",
                    "-ApprovalText",
                    "APPROVE_BUILDPROOF_CLOUD_RUN_DEPLOYMENT",
                ],
                capture_output=True,
                check=False,
                env=execute_environment,
                text=True,
                timeout=20,
            )
            self.assertEqual(blocked.returncode, 64)
            forbidden = json.loads(blocked.stderr)
            self.assertEqual(forbidden["status"], "FORBIDDEN_NOT_USED")
            self.assertEqual(forbidden["mode"], "EXECUTION_FORBIDDEN")
            self.assertEqual(forbidden["external_actions_performed"], 0)
            self.assertFalse(marker.exists(), "fake gcloud must never be invoked")

    def test_container_contract_is_non_root_and_uses_locked_dependencies(self) -> None:
        dockerfile = (BUILDPROOF_ROOT / "Dockerfile").read_text(encoding="utf-8")
        lock = (BUILDPROOF_ROOT / "requirements.lock").read_text(encoding="utf-8")
        self.assertIn("python -m pip install --no-cache-dir -r requirements.lock", dockerfile)
        self.assertIn("--no-build-isolation --no-deps .", dockerfile)
        self.assertIn("hatchling==1.27.0", lock)
        self.assertIn("editables==0.5", lock)
        self.assertIn("USER buildproof", dockerfile)
        self.assertIn("BUILDPROOF_STATE_ROOT=/tmp/buildproof", dockerfile)
        self.assertIn('"--port", "8080"', dockerfile)
        lowered = dockerfile.lower()
        self.assertNotIn("gemini_api_key", lowered)
        self.assertNotIn("google_api_key", lowered)
        self.assertNotIn("application_default_credentials", lowered)

    def test_docker_context_is_allowlisted_and_excludes_local_state(self) -> None:
        dockerignore = (BUILDPROOF_ROOT / ".dockerignore").read_text(encoding="utf-8")
        lines = [line.strip() for line in dockerignore.splitlines() if line.strip()]
        self.assertEqual(lines[0], "**")
        for included in (
            "!Dockerfile",
            "!pyproject.toml",
            "!requirements.lock",
            "!src/**",
            "!fixtures/**",
        ):
            self.assertIn(included, lines)
        for excluded in (
            ".env",
            ".env.*",
            ".git/",
            ".venv/",
            ".buildproof/",
            "evidence/",
            "tests/",
            "submission/",
        ):
            self.assertIn(excluded, lines)

        gcloudignore = (BUILDPROOF_ROOT / ".gcloudignore").read_text(encoding="utf-8")
        gcloud_lines = [line.strip() for line in gcloudignore.splitlines() if line.strip()]
        self.assertEqual(gcloud_lines[0], "**")
        for required in (
            "!Dockerfile",
            "!pyproject.toml",
            "!requirements.lock",
            "!src/**",
            "!fixtures/**",
        ):
            self.assertIn(required, gcloud_lines)
        for sensitive in (
            ".env",
            ".git/",
            ".venv/",
            ".buildproof/",
            "evidence/",
            "**/manifest.local.json",
        ):
            self.assertIn(sensitive, gcloud_lines)


if __name__ == "__main__":
    unittest.main()
