from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from buildproof.canonical import sha256_bytes, sha256_json
from scripts.capture_container_smoke import (
    APPROVAL_PHRASE,
    ContainerSmokeGateError,
    capture_container_smoke,
)
from scripts.audit_submission_readiness import _validate_container


COMMIT = "1" * 40
IMAGE_ID = "sha256:" + "a" * 64
CONTAINER_ID = "b" * 64
IMAGE_URI = "europe-west1-docker.pkg.dev/buildproof-demo/app/buildproof@sha256:" + "c" * 64
MARKER = "d" * 16


class FakeResponse:
    def __init__(self, status: int, body: bytes, content_type: str) -> None:
        self.status = status
        self.body = body
        self.headers = {"Content-Type": content_type}

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def getcode(self) -> int:
        return self.status

    def read(self, maximum: int) -> bytes:
        return self.body[:maximum]


class FakeOpener:
    def __init__(self, *, health_ok: bool = True, static_ok: bool = True) -> None:
        self.health_ok = health_ok
        self.static_ok = static_ok
        self.urls: list[str] = []

    def __call__(self, request: Any, **_: Any) -> FakeResponse:
        self.urls.append(request.full_url)
        if request.full_url.endswith("/healthz"):
            if self.health_ok:
                return FakeResponse(200, b'{"status":"ok"}', "application/json")
            return FakeResponse(503, b'{"status":"starting"}', "application/json")
        if self.static_ok:
            return FakeResponse(200, b"const buildProof = true;", "text/javascript")
        return FakeResponse(404, b"", "text/plain")


class FakeRunner:
    def __init__(
        self,
        root: Path,
        *,
        dirty: bool = False,
        tracked: bool = False,
        config_user: str = "buildproof",
        runtime_uid: str = "65532",
        built_image_id: str = IMAGE_ID,
        secret: str = "not-a-real-secret",
        emit_sensitive_output: bool = False,
    ) -> None:
        self.root = root.resolve()
        self.dirty = dirty
        self.tracked = tracked
        self.config_user = config_user
        self.runtime_uid = runtime_uid
        self.built_image_id = built_image_id
        self.secret = secret
        self.emit_sensitive_output = emit_sensitive_output
        self.built = False
        self.running = False
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    @staticmethod
    def result(argv: list[str], code: int = 0, out: str = "", err: str = "") -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, code, stdout=out, stderr=err)

    def image(self, image_id: str, *, exact: bool = False, labelled: bool = False) -> str:
        return json.dumps(
            [
                {
                    "Id": image_id,
                    "RepoDigests": [IMAGE_URI] if exact else [],
                    "Config": {
                        "User": self.config_user,
                        "Labels": {"org.buildproof.capture_id": MARKER} if labelled else {},
                    },
                }
            ]
        )

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(argv), dict(kwargs)))
        if argv[0] == "git":
            if "--show-toplevel" in argv:
                return self.result(argv, out=str(self.root) + "\n")
            if "--verify" in argv:
                return self.result(argv, out=COMMIT + "\n")
            if "status" in argv:
                return self.result(argv, out=" M secret/path.txt\n" if self.dirty else "")
            if "ls-files" in argv:
                return self.result(argv, 0 if self.tracked else 1)
        if argv[1] == "version":
            return self.result(argv, out="fake-runtime\n")
        if argv[1:3] == ["image", "inspect"]:
            target = argv[-1]
            if target == IMAGE_URI:
                return self.result(argv, out=self.image(IMAGE_ID, exact=True))
            if target.startswith("buildproof-local-smoke:"):
                if self.built:
                    return self.result(argv, out=self.image(self.built_image_id, labelled=True))
                return self.result(argv, 1, err="missing")
        if argv[1] == "build":
            self.built = True
            sensitive = f" {self.secret}" if self.emit_sensitive_output else ""
            return self.result(argv, out=f"built {self.root}{sensitive}\n")
        if argv[1] == "run":
            self.running = True
            return self.result(argv, out=CONTAINER_ID + "\n")
        if argv[1:3] == ["container", "inspect"]:
            if self.running and argv[-1] == CONTAINER_ID:
                return self.result(
                    argv,
                    out=json.dumps(
                        [
                            {
                                "Id": CONTAINER_ID,
                                "Image": IMAGE_ID,
                                "Config": {
                                    "Image": IMAGE_URI,
                                    "Labels": {"org.buildproof.capture_id": MARKER},
                                },
                            }
                        ]
                    ),
                )
            return self.result(argv, 1)
        if argv[1] == "exec":
            return self.result(argv, out=self.runtime_uid + "\n")
        if argv[1] == "logs":
            sensitive = f" {self.secret}" if self.emit_sensitive_output else ""
            return self.result(argv, out=f"safe log {self.root}{sensitive}\n")
        if argv[1:4] == ["container", "rm", "--force"]:
            self.running = False
            return self.result(argv)
        if argv[1:3] == ["image", "rm"]:
            self.built = False
            return self.result(argv)
        return self.result(argv, 99, err="unexpected fake command")


class ContainerSmokeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="buildproof-container-test-")
        self.root = Path(self.temporary.name).resolve()
        (self.root / "Dockerfile").write_text("FROM python:3.12-slim\nUSER 65532\n", encoding="utf-8")
        self.dockerfile_hash = sha256_bytes((self.root / "Dockerfile").read_bytes())
        self.output = "evidence/live/container_smoke-test.json"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def execute(self, runner: FakeRunner, opener: FakeOpener | None = None) -> dict[str, Any]:
        return capture_container_smoke(
            repo_root=self.root,
            output=self.output,
            execute_local_smoke=True,
            expected_commit=COMMIT,
            engine="docker",
            dockerfile_sha256=self.dockerfile_hash,
            image_tag=f"buildproof-local-smoke:{COMMIT[:12]}",
            image_uri=IMAGE_URI,
            approval=APPROVAL_PHRASE,
            environment={"MY_API_KEY": runner.secret},
            runner=runner,
            opener=opener or FakeOpener(),
            now=lambda: "2026-08-26T20:00:00Z",
            port_selector=lambda: 43123,
            sleep_fn=lambda _: None,
            capture_id=MARKER,
            test_double=True,
        )

    def test_preflight_is_canonical_and_makes_zero_calls(self) -> None:
        runner = FakeRunner(self.root)
        report = capture_container_smoke(
            repo_root=self.root,
            output=self.output,
            image_uri=IMAGE_URI,
            runner=runner,
            now=lambda: "2026-08-26T20:00:00Z",
            test_double=True,
        )
        self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
        self.assertFalse(report["container_smoke_verified"])
        self.assertTrue(report["test_double_used"])
        self.assertEqual(report["external_actions"], [])
        self.assertEqual(runner.calls, [])
        self.assertEqual(
            report["record"]["build_network"],
            {
                "authorized": False,
                "scope": (
                    "DOCKERFILE_BASE_IMAGE_PULLS_AND_"
                    "PINNED_PYTHON_DEPENDENCY_DOWNLOADS"
                ),
                "request_count": None,
                "request_count_instrumented": False,
            },
        )
        self.assertNotIn("image_uri", report["record"])
        self.assertEqual(
            report["record"]["image_uri_sha256"],
            sha256_bytes(IMAGE_URI.encode("utf-8")),
        )
        self.assertNotIn(IMAGE_URI, json.dumps(report, sort_keys=True))
        self.assertNotIn("buildproof-demo", json.dumps(report, sort_keys=True))
        raw = (self.root / self.output).read_bytes()
        self.assertEqual(raw, json.dumps(report, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode() + b"\n")

    def test_happy_path_double_is_hash_bound_scoped_and_never_evidence(self) -> None:
        runner = FakeRunner(self.root)
        report = self.execute(runner)
        record = report["record"]
        self.assertFalse(report["container_smoke_verified"])
        self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
        self.assertTrue(report["test_double_used"])
        self.assertEqual(report["external_actions"], [])
        expected_actions = [
            {
                "kind": "LOCAL_CONTAINER_BUILD",
                "network_scope": (
                    "DOCKERFILE_BASE_IMAGE_PULLS_AND_"
                    "PINNED_PYTHON_DEPENDENCY_DOWNLOADS"
                ),
                "request_count": None,
                "request_count_instrumented": False,
                "cloud_action": False,
            },
            {
                "kind": "LOCAL_CONTAINER_RUN",
                "network_scope": "LOOPBACK_ONLY",
                "cloud_action": False,
            },
            {
                "kind": "LOOPBACK_HTTP_HEALTH",
                "request_count": 1,
                "cloud_action": False,
            },
            {
                "kind": "LOOPBACK_HTTP_STATIC",
                "request_count": 1,
                "cloud_action": False,
            },
        ]
        self.assertEqual(report["simulated_external_actions"], expected_actions)
        self.assertEqual(report["record_sha256"], sha256_json(record))
        self.assertNotIn("image_uri", record)
        self.assertEqual(record["image_uri_sha256"], sha256_bytes(IMAGE_URI.encode("utf-8")))
        self.assertEqual(record["image_digest"], "sha256:" + "c" * 64)
        self.assertTrue(record["image_id_binding_verified"])
        self.assertEqual(
            record["build_network"],
            {
                "authorized": True,
                "scope": (
                    "DOCKERFILE_BASE_IMAGE_PULLS_AND_"
                    "PINNED_PYTHON_DEPENDENCY_DOWNLOADS"
                ),
                "request_count": None,
                "request_count_instrumented": False,
            },
        )
        self.assertIn("BASE_IMAGE_PULLS", APPROVAL_PHRASE)
        self.assertIn("PINNED_PYTHON_DEPENDENCY_DOWNLOADS", APPROVAL_PHRASE)
        eligible_shape = dict(report)
        eligible_shape.update(
            {
                "status": "CONTAINER_SMOKE_VERIFIED",
                "container_smoke_verified": True,
                "test_double_used": False,
                "external_actions": report["simulated_external_actions"],
            }
        )
        self.assertTrue(_validate_container(eligible_shape, record, COMMIT))
        self.assertTrue(record["cleanup"]["container_removed"])
        self.assertTrue(record["cleanup"]["local_tag_removed"])
        for argv, kwargs in runner.calls:
            self.assertIsInstance(argv, list)
            self.assertIs(kwargs.get("shell"), False)
        destructive = [argv for argv, _ in runner.calls if "rm" in argv]
        self.assertEqual(
            destructive,
            [
                ["docker", "container", "rm", "--force", CONTAINER_ID],
                ["docker", "image", "rm", f"buildproof-local-smoke:{COMMIT[:12]}"],
            ],
        )
        self.assertFalse(any("prune" in argv for argv, _ in runner.calls))
        serialized = json.dumps(report, sort_keys=True)
        self.assertNotIn(IMAGE_URI, serialized)
        self.assertNotIn("buildproof-demo", serialized)

    def test_injected_dependency_without_test_double_is_rejected_before_call(self) -> None:
        runner = FakeRunner(self.root)
        with self.assertRaisesRegex(ContainerSmokeGateError, "test_double=True"):
            capture_container_smoke(
                repo_root=self.root,
                output=self.output,
                runner=runner,
            )
        self.assertEqual(runner.calls, [])
        self.assertFalse((self.root / self.output).exists())

    def test_existing_output_is_never_overwritten(self) -> None:
        target = self.root / self.output
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"preserve")
        with self.assertRaisesRegex(ContainerSmokeGateError, "already exists"):
            capture_container_smoke(repo_root=self.root, output=self.output)
        self.assertEqual(target.read_bytes(), b"preserve")

    def test_dirty_or_tracked_output_stops_before_engine(self) -> None:
        for runner in (FakeRunner(self.root, dirty=True), FakeRunner(self.root, tracked=True)):
            with self.subTest(dirty=runner.dirty, tracked=runner.tracked):
                with self.assertRaises(ContainerSmokeGateError):
                    self.execute(runner)
                self.assertFalse(any(call[0][0] == "docker" for call in runner.calls))
                if (self.root / self.output).exists():
                    (self.root / self.output).unlink()

    def test_built_image_must_causally_match_exact_digest_image_id(self) -> None:
        runner = FakeRunner(self.root, built_image_id="sha256:" + "e" * 64)
        report = self.execute(runner)
        self.assertFalse(report["container_smoke_verified"])
        self.assertEqual(report["record"]["error_code"], "BUILT_IMAGE_ID_DOES_NOT_MATCH_EXACT_DIGEST")
        self.assertFalse(any(argv[1] == "run" for argv, _ in runner.calls if argv[0] == "docker"))
        self.assertTrue(report["record"]["cleanup"]["local_tag_removed"])

    def test_health_static_and_nonroot_fail_closed_and_cleanup(self) -> None:
        cases = (
            (FakeRunner(self.root, config_user="root"), FakeOpener(), "IMAGE_CONFIG_USER_NOT_NON_ROOT"),
            (FakeRunner(self.root, runtime_uid="0"), FakeOpener(), "RUNTIME_UID_NOT_NON_ROOT"),
            (FakeRunner(self.root), FakeOpener(health_ok=False), "HEALTH_PROBE_FAILED"),
            (FakeRunner(self.root), FakeOpener(static_ok=False), "STATIC_PROBE_FAILED"),
        )
        for index, (runner, opener, code) in enumerate(cases):
            with self.subTest(code=code):
                output = f"evidence/live/container_smoke-failure-{index}.json"
                self.output = output
                report = self.execute(runner, opener)
                self.assertFalse(report["container_smoke_verified"])
                self.assertEqual(report["record"]["error_code"], code)
                self.assertTrue(report["record"]["cleanup"]["local_tag_removed"])
                if report["record"]["container_started"]:
                    self.assertTrue(report["record"]["cleanup"]["container_removed"])

    def test_secret_and_host_paths_are_not_persisted(self) -> None:
        runner = FakeRunner(
            self.root,
            secret="AIza" + "z" * 24,
            emit_sensitive_output=True,
        )
        report = self.execute(runner)
        serialized = json.dumps(report, sort_keys=True)
        self.assertNotIn(runner.secret, serialized)
        self.assertNotIn(str(self.root), serialized)
        self.assertGreater(report["record"]["redaction_count"], 0)
        self.assertFalse(report["container_smoke_verified"])
        self.assertEqual(report["record"]["error_code"], "OUTPUT_REDACTION_REQUIRED")


if __name__ == "__main__":
    unittest.main()
