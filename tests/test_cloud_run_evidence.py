from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json
from scripts.capture_cloud_run_evidence import (
    EXACT_LIVE_APPROVAL,
    CloudEvidenceGateError,
    capture_cloud_run_evidence,
)


COMMIT = "a" * 40
DIGEST = "b" * 64
OTHER_DIGEST = "c" * 64
PROJECT = "jan-buildproof-12345"
REGION = "europe-west1"
VERTEX_LOCATION = "us-central1"
SERVICE = "buildproof-taskmaster"
REVISION = "buildproof-taskmaster-00001-abc"
RUN_ID = "d" * 32
URL = "https://buildproof-taskmaster-x7z-ew.a.run.app"
IMAGE = f"{REGION}-docker.pkg.dev/{PROJECT}/buildproof/app@sha256:{DIGEST}"
SECRET = "AI" + "zaUnitTestSecretThatMustNeverPersist123456"
HOST_PATH = "C:\\" + r"Users\jan\private\credentials.json"


def _app_observation(
    action: str, *, fixture_id: str | None, run_id: str, backend: str = "vertex"
) -> dict:
    decisions = (
        [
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
        if action == "RESUME_RUN_RETURNED"
        else []
    )
    content = {
        "buildproof_event": "BUILDPROOF_RUN_OBSERVATION_V1",
        "action": action,
        "fixture_id": fixture_id,
        "run_id": run_id,
        "status": (
            "COMPLETE"
            if action == "RESUME_RUN_RETURNED"
            else "INTERRUPTED_AFTER_DURABLE_CHECKPOINT"
        ),
        "planner_mode": "LIVE_GEMINI",
        "model": "gemini-3.5-flash",
        "framework": "Google GenAI SDK",
        "backend": backend,
        "sdk": "google-genai",
        "eligible_stack_evidence": True,
        "response_sha256": "1" * 64,
        "response_id_sha256": "2" * 64,
        "plan_sha256": "3" * 64,
        "receipt_count": 3 if action == "RESUME_RUN_RETURNED" else 1,
        "receipt_set_sha256": (
            "4" * 64 if action == "RESUME_RUN_RETURNED" else "5" * 64
        ),
        "final_ledger_head_sha256": (
            "6" * 64 if action == "RESUME_RUN_RETURNED" else "7" * 64
        ),
        "result_sha256": "8" * 64 if action == "RESUME_RUN_RETURNED" else None,
        "verdict": "HOLD" if action == "RESUME_RUN_RETURNED" else None,
        "requirement_decisions": decisions,
        "requirement_decisions_sha256": sha256_json(decisions),
    }
    return {**content, "observation_sha256": sha256_json(content)}


def _provenance(*, clean: bool = True):
    def probe(_root: Path, expected: str):
        return {
            "repository_detected": True,
            "repository_root_matches": True,
            "head_commit": COMMIT,
            "expected_commit": expected,
            "head_matches_expected_commit": expected == COMMIT,
            "clean": clean,
            "dirty_entry_count": 0 if clean else 1,
            "eligible": clean and expected == COMMIT,
        }

    return probe


class FakeRunner:
    def __init__(
        self,
        *,
        revision: str = REVISION,
        image: str = IMAGE,
        log_revision: str = REVISION,
        log_run_id: str = RUN_ID,
        fixture_id: str | None = "F04_stale_readme_command",
        include_resume: bool = True,
        log_backend: str = "vertex",
    ) -> None:
        self.calls: list[tuple[list[str], dict]] = []
        self.outputs = [
            {
                "metadata": {
                    "name": SERVICE,
                    "creationTimestamp": "2026-08-26T12:00:00Z",
                    "annotations": {"credential": SECRET, "host_path": HOST_PATH},
                },
                "status": {
                    "latestReadyRevisionName": revision,
                    "url": URL,
                    "conditions": [
                        {
                            "type": "Ready",
                            "status": "True",
                            "lastTransitionTime": "2026-08-26T12:00:30Z",
                        }
                    ],
                },
                "spec": {"template": {"spec": {"containers": [{"image": image}]}}},
            },
            [
                {
                    "timestamp": "2026-08-26T12:01:00Z",
                    "resource": {
                        "type": "cloud_run_revision",
                        "labels": {
                            "service_name": SERVICE,
                            "revision_name": log_revision,
                            "project_id": PROJECT,
                            "secret": SECRET,
                            "host_path": HOST_PATH,
                        },
                    },
                    "jsonPayload": _app_observation(
                        "START_RUN_RETURNED",
                        fixture_id=fixture_id,
                        run_id=log_run_id,
                        backend=log_backend,
                    ),
                    "httpRequest": {
                        "requestUrl": f"https://{SERVICE}-private.run.app/api/runs/{log_run_id}",
                        "email": "private@example.invalid",
                    },
                },
                *(
                    [
                        {
                            "timestamp": "2026-08-26T12:02:00Z",
                            "resource": {
                                "type": "cloud_run_revision",
                                "labels": {
                                    "service_name": SERVICE,
                                    "revision_name": log_revision,
                                    "project_id": PROJECT,
                                },
                            },
                            "jsonPayload": _app_observation(
                                "RESUME_RUN_RETURNED",
                                fixture_id=fixture_id,
                                run_id=log_run_id,
                                backend=log_backend,
                            ),
                        }
                    ]
                    if include_resume
                    else []
                ),
            ],
        ]

    def __call__(self, argv, **kwargs):
        self.calls.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(
            list(argv), 0, stdout=json.dumps(self.outputs[len(self.calls) - 1]), stderr=""
        )


class CloudRunEvidenceTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.f06_relative = "evidence/live/F06_held_out_planner_ablation-live.json"
        project_hash = sha256_bytes(PROJECT.encode())
        f06 = {
            "schema_version": 1,
            "evidence_type": "BUILDPROOF_GEMINI_PLANNER_CAPTURE",
            "fixture_id": "F06_held_out_planner_ablation",
            "mode": "LIVE_GEMINI",
            "status": "LIVE_PLAN_EXECUTED",
            "backend": "vertex",
            "backend_binding": {
                "project_alias": f"project-sha256-{project_hash[:16]}",
                "project_id_sha256": project_hash,
                "location": VERTEX_LOCATION,
            },
            "model": "gemini-3.5-flash",
            "real_call_made": True,
            "eligible_stack_evidence": True,
            "eligible_f06_materiality": True,
            "sdk_call_count": 1,
            "response_sha256": "e" * 64,
            "call_started_at_utc": "2026-08-26T11:59:00Z",
            "git_provenance": {
                "head_commit": COMMIT,
                "expected_commit": COMMIT,
                "clean": True,
                "stable_during_capture": True,
                "eligible_live_provenance": True,
            },
        }
        path = self.root / self.f06_relative
        path.parent.mkdir(parents=True)
        path.write_bytes(canonical_bytes(f06) + b"\n")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _capture(self, runner: FakeRunner, **overrides):
        values = {
            "repo_root": self.root,
            "output": "evidence/live/cloud_run-test.json",
            "execute_live_query": True,
            "expected_commit": COMMIT,
            "project": PROJECT,
            "region": REGION,
            "service": SERVICE,
            "revision": REVISION,
            "run_id": RUN_ID,
            "image_uri": IMAGE,
            "expected_url": URL,
            "f06_evidence": self.f06_relative,
            "approval": EXACT_LIVE_APPROVAL,
            "runner": runner,
            "runner_is_test_double": True,
            "provenance_probe": _provenance(),
        }
        values.update(overrides)
        return capture_cloud_run_evidence(**values)

    def test_preflight_is_canonical_and_never_starts_a_process(self) -> None:
        with (
            patch("scripts.capture_cloud_run_evidence.subprocess.run") as process,
            patch("scripts.capture_cloud_run_evidence._git_snapshot") as git,
        ):
            report = capture_cloud_run_evidence(repo_root=self.root)
        process.assert_not_called()
        git.assert_not_called()
        self.assertEqual(report["status"], "PREFLIGHT_NO_GCLOUD_CALL")
        self.assertEqual(report["external_actions"], {"read_only_queries": 0, "writes": 0})
        self.assertEqual(report["gcloud_commands_executed"], 0)
        self.assertIsNone(report["network_request_count"])
        self.assertFalse(report["network_request_count_instrumented"])
        self.assertFalse(report["eligible_cloud_run_evidence"])
        raw = (self.root / "evidence/live/cloud_run-preflight.json").read_bytes()
        self.assertEqual(raw, canonical_bytes(json.loads(raw)) + b"\n")

    def test_existing_output_is_never_overwritten(self) -> None:
        target = self.root / "evidence/live/cloud_run-preserve.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"preserve")
        with self.assertRaisesRegex(CloudEvidenceGateError, "already exists"):
            capture_cloud_run_evidence(
                repo_root=self.root,
                output="evidence/live/cloud_run-preserve.json",
            )
        self.assertEqual(target.read_bytes(), b"preserve")

    def test_injected_provenance_without_test_double_is_rejected(self) -> None:
        with self.assertRaisesRegex(CloudEvidenceGateError, "test doubles"):
            capture_cloud_run_evidence(
                repo_root=self.root,
                output="evidence/live/cloud_run-injected-provenance.json",
                execute_live_query=True,
                expected_commit=COMMIT,
                project=PROJECT,
                region=REGION,
                service=SERVICE,
                revision=REVISION,
                run_id=RUN_ID,
                image_uri=IMAGE,
                expected_url=URL,
                approval=EXACT_LIVE_APPROVAL,
                provenance_probe=_provenance(),
            )

    def test_happy_fake_validates_contract_but_can_never_be_evidence(self) -> None:
        runner = FakeRunner()
        report = self._capture(runner)
        self.assertEqual(len(runner.calls), 2)
        self.assertTrue(all(call[1]["shell"] is False for call in runner.calls))
        self.assertIn("run", runner.calls[0][0])
        self.assertIn("services", runner.calls[0][0])
        self.assertIn("logging", runner.calls[1][0])
        self.assertIn(SERVICE, runner.calls[1][0][3])
        self.assertIn(REVISION, runner.calls[1][0][3])
        self.assertIn(RUN_ID, runner.calls[1][0][3])
        self.assertIn("jsonPayload.buildproof_event", runner.calls[1][0][3])
        self.assertIn(
            'jsonPayload.fixture_id="F04_stale_readme_command"',
            runner.calls[1][0][3],
        )
        self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
        self.assertFalse(report["eligible_cloud_run_evidence"])
        self.assertFalse(report["gcp_evidence_verified"])
        self.assertEqual(report["external_actions"], {"read_only_queries": 0, "writes": 0})
        self.assertEqual(report["gcloud_commands_executed"], 0)
        self.assertIsNone(report["network_request_count"])
        self.assertFalse(report["network_request_count_instrumented"])
        self.assertEqual(report["simulated_read_only_queries"], 2)
        self.assertEqual(report["record_sha256"], sha256_json(report["record"]))
        record = report["record"]
        self.assertEqual(
            record["service_description_sha256"], sha256_json(record["service_description"])
        )
        self.assertEqual(record["request_logs_sha256"], sha256_json(record["request_logs"]))
        self.assertEqual(record["ready_transition_at_utc"], "2026-08-26T12:00:30Z")
        self.assertNotIn("deployed_at_utc", record)
        self.assertEqual(record["image_uri_sha256"], sha256_bytes(IMAGE.encode()))
        self.assertEqual(record["image_digest"], f"sha256:{DIGEST}")
        self.assertEqual(
            record["service_description"]["image_uri_sha256"],
            record["image_uri_sha256"],
        )
        self.assertEqual(
            record["service_description"]["image_digest"],
            record["image_digest"],
        )
        self.assertEqual(
            record["f06_evidence_sha256"],
            sha256_bytes((self.root / self.f06_relative).read_bytes()),
        )
        self.assertEqual(record["vertex_model_call"]["model"], "gemini-3.5-flash")
        self.assertEqual(record["vertex_model_call"]["location"], VERTEX_LOCATION)

    def test_placeholders_mutable_tag_and_wrong_approval_fail_before_runner(self) -> None:
        cases = (
            {"project": "<PROJECT_ID>"},
            {"image_uri": f"{REGION}-docker.pkg.dev/{PROJECT}/buildproof/app:latest"},
            {"approval": "yes"},
        )
        for override in cases:
            with self.subTest(override=override):
                runner = FakeRunner()
                with self.assertRaises(CloudEvidenceGateError):
                    self._capture(runner, **override)
                self.assertEqual(runner.calls, [])

    def test_revision_digest_and_log_mismatches_are_fail_closed(self) -> None:
        runners = (
            FakeRunner(revision="buildproof-taskmaster-00002-wrong"),
            FakeRunner(image=IMAGE.replace(DIGEST, OTHER_DIGEST)),
            FakeRunner(log_revision="buildproof-taskmaster-00002-wrong"),
            FakeRunner(log_run_id="e" * 32),
            FakeRunner(fixture_id="F01_clean_python_cli"),
            FakeRunner(fixture_id=None),
            FakeRunner(include_resume=False),
        )
        for runner in runners:
            with self.subTest(output=runner.outputs):
                with self.assertRaises(CloudEvidenceGateError):
                    self._capture(runner)

    def test_f06_binding_is_required_and_must_match_vertex_project(self) -> None:
        missing = FakeRunner()
        with self.assertRaisesRegex(CloudEvidenceGateError, "F06 evidence"):
            self._capture(missing, f06_evidence="evidence/live/F06_missing.json")
        self.assertEqual(missing.calls, [])

        path = self.root / self.f06_relative
        value = json.loads(path.read_bytes())
        value["backend_binding"]["project_id_sha256"] = "f" * 64
        path.write_bytes(canonical_bytes(value) + b"\n")
        mismatch = FakeRunner()
        with self.assertRaisesRegex(CloudEvidenceGateError, "project/location"):
            self._capture(mismatch)
        self.assertEqual(mismatch.calls, [])

    def test_f04_log_backend_must_match_f06_planner_binding(self) -> None:
        mismatch = FakeRunner(log_backend="gemini_api")
        with self.assertRaisesRegex(CloudEvidenceGateError, "structured F04"):
            self._capture(mismatch)
        self.assertEqual(len(mismatch.calls), 2)

    def test_dirty_git_fails_before_any_gcloud_query(self) -> None:
        runner = FakeRunner()
        with self.assertRaisesRegex(CloudEvidenceGateError, "clean repository"):
            self._capture(runner, provenance_probe=_provenance(clean=False))
        self.assertEqual(runner.calls, [])

    def test_allowlisted_projection_drops_project_secrets_email_and_host_paths(self) -> None:
        report = self._capture(FakeRunner())
        serialized = canonical_bytes(report).decode("utf-8")
        self.assertNotIn(PROJECT, serialized)
        self.assertNotIn(SECRET, serialized)
        self.assertNotIn("private@example.invalid", serialized)
        self.assertNotIn(HOST_PATH, serialized)
        self.assertNotIn("requestUrl", serialized)
        self.assertIn("project_id_sha256", serialized)
        self.assertIn(DIGEST, serialized)


if __name__ == "__main__":
    unittest.main()
