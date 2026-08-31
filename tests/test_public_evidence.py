from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from buildproof.canonical import canonical_bytes, sha256_json
from scripts.audit_submission_readiness import _validate_repository, _validate_video
from scripts.capture_public_evidence import (
    LIVE_CONFIRMATION_PHRASE,
    PublicEvidenceGateError,
    build_parser,
    capture_repository_evidence,
    capture_video_evidence,
)


HEAD = "a" * 40
OTHER_HEAD = "b" * 40
VIDEO_URL = "https://www.youtube.com/watch?v=abc123XYZ_0"
TEST_SECRET = "test-token-NEVER-PERSIST-4f862b"


def _all_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [
            text
            for key, child in value.items()
            for text in (_all_strings(key) + _all_strings(child))
        ]
    if isinstance(value, (list, tuple)):
        return [text for child in value for text in _all_strings(child)]
    return []


class _FakeRunner:
    def __init__(
        self,
        root: Path,
        *,
        head: str = HEAD,
        dirty: bool = False,
        remote_head: str | None = HEAD,
        remote_returncode: int = 0,
        metadata: dict | None = None,
        metadata_returncode: int = 0,
        local_duration: float = 100.0,
        ffprobe_returncode: int = 0,
        noisy_secret: str | None = None,
    ) -> None:
        self.root = root.resolve()
        self.head = head
        self.dirty = dirty
        self.remote_head = remote_head
        self.remote_returncode = remote_returncode
        self.metadata = metadata or {
            "availability": "public",
            "duration": 100,
            "language": "en",
            "webpage_url": VIDEO_URL,
        }
        self.metadata_returncode = metadata_returncode
        self.local_duration = local_duration
        self.ffprobe_returncode = ffprobe_returncode
        self.noisy_secret = noisy_secret
        self.calls: list[list[str]] = []

    def __call__(self, argv, **kwargs):
        command = [str(item) for item in argv]
        self.calls.append(command)
        if kwargs.get("shell") is not False:
            raise AssertionError("every command must use shell=False")
        for required in ("cwd", "env", "capture_output", "text", "check", "timeout"):
            if required not in kwargs:
                raise AssertionError(f"missing subprocess option: {required}")
        if kwargs["check"] is not False or kwargs["capture_output"] is not True:
            raise AssertionError("capture command has unsafe subprocess options")

        stderr = self.noisy_secret or ""
        if "ls-remote" in command:
            stdout = ""
            if self.remote_head is not None:
                stdout = f"{self.remote_head}\tHEAD\n"
            if self.noisy_secret:
                stdout += f"not-a-commit\trefs/heads/{self.noisy_secret}\n"
            return subprocess.CompletedProcess(command, self.remote_returncode, stdout, stderr)
        if command[0] == "git" and "--show-toplevel" in command:
            return subprocess.CompletedProcess(command, 0, f"{self.root}\n", stderr)
        if command[0] == "git" and "--verify" in command:
            return subprocess.CompletedProcess(command, 0, f"{self.head}\n", stderr)
        if command[0] == "git" and "status" in command:
            stdout = "?? secret-host-filename.txt\n" if self.dirty else ""
            return subprocess.CompletedProcess(command, 0, stdout, stderr)
        if command[0] == "yt-dlp":
            return subprocess.CompletedProcess(
                command,
                self.metadata_returncode,
                json.dumps(self.metadata),
                stderr,
            )
        if command[0] == "ffprobe":
            return subprocess.CompletedProcess(
                command,
                self.ffprobe_returncode,
                json.dumps({"format": {"duration": str(self.local_duration)}}),
                stderr,
            )
        raise AssertionError(f"unexpected command: {command}")

    @property
    def network_calls(self) -> list[list[str]]:
        return [call for call in self.calls if "ls-remote" in call or call[0] == "yt-dlp"]


class PublicEvidenceCaptureTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "repo-with-host-path"
        self.root.mkdir()
        self.video = Path(self.temporary.name) / "final-video.mp4"
        self.video.write_bytes(b"synthetic-final-video-bytes")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _live_repository(self, runner: _FakeRunner, **overrides):
        arguments = {
            "repo_root": self.root,
            "repository_url": "https://github.com/buildproof/demo.git",
            "visibility": "public",
            "execute_live_read_only": True,
            "confirmation_phrase": LIVE_CONFIRMATION_PHRASE,
            "expected_commit": HEAD,
            "runner": runner,
            "test_double": True,
        }
        arguments.update(overrides)
        return capture_repository_evidence(**arguments)

    def _live_video(self, runner: _FakeRunner, **overrides):
        arguments = {
            "repo_root": self.root,
            "video_url": VIDEO_URL,
            "video_file": self.video,
            "execute_live_read_only": True,
            "confirmation_phrase": LIVE_CONFIRMATION_PHRASE,
            "expected_commit": HEAD,
            "runner": runner,
            "test_double": True,
        }
        arguments.update(overrides)
        return capture_video_evidence(**arguments)

    def test_preflight_for_both_lanes_performs_zero_runner_calls(self) -> None:
        runner = _FakeRunner(self.root)
        repository_output = "evidence/submission/repository_publication-preflight.json"
        repository = capture_repository_evidence(
            repo_root=self.root,
            output=repository_output,
            runner=runner,
            test_double=True,
        )
        video_output = "evidence/submission/video_publication-preflight.json"
        video = capture_video_evidence(
            repo_root=self.root,
            output=video_output,
            runner=runner,
            test_double=True,
        )

        self.assertEqual(runner.calls, [])
        for report, flag in (
            (repository, "repository_access_verified"),
            (video, "public_video_verified"),
        ):
            self.assertEqual(report["mode"], "PREFLIGHT_NO_NETWORK")
            self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
            self.assertEqual(report["simulated_status"], "PREFLIGHT_NO_NETWORK")
            self.assertTrue(report["test_double_used"])
            self.assertFalse(report[flag])
            self.assertEqual(report["network_commands_executed"], 0)
            self.assertEqual(report["simulated_network_commands_executed"], 0)
            self.assertIsNone(report["network_request_count"])
            self.assertFalse(report["network_request_count_instrumented"])
            self.assertNotIn("network_calls_attempted", report)
        for relative in (repository_output, video_output):
            written = (self.root / relative).read_bytes()
            self.assertEqual(written, canonical_bytes(json.loads(written)) + b"\n")

    def test_cli_exposes_repository_and_video_subcommands_inert_by_default(self) -> None:
        parser = build_parser()
        repository = parser.parse_args(["repository"])
        video = parser.parse_args(["video"])
        self.assertEqual(repository.lane, "repository")
        self.assertEqual(video.lane, "video")
        self.assertFalse(repository.execute_live_read_only)
        self.assertFalse(video.execute_live_read_only)

    def test_live_requires_exact_phrase_before_any_runner_call(self) -> None:
        for phrase in (None, "I authorize read-only public evidence capture", "wrong"):
            runner = _FakeRunner(self.root)
            with self.assertRaisesRegex(PublicEvidenceGateError, "exact read-only"):
                self._live_repository(runner, confirmation_phrase=phrase)
            self.assertEqual(runner.calls, [])

    def test_supported_repository_hosts_produce_validator_compatible_records(self) -> None:
        urls = (
            "https://github.com/buildproof/demo.git",
            "https://gitlab.com/buildproof/group/demo.git",
            "https://bitbucket.org/buildproof/demo.git",
        )
        for url in urls:
            with self.subTest(url=url):
                runner = _FakeRunner(self.root)
                report = self._live_repository(runner, repository_url=url)
                self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
                self.assertEqual(report["simulated_status"], "REPOSITORY_ACCESS_VERIFIED")
                self.assertFalse(report["repository_access_verified"])
                self.assertTrue(report["simulated_verified"])
                self.assertFalse(_validate_repository(report, report["record"], HEAD))
                self.assertEqual(report["record_sha256"], sha256_json(report["record"]))
                self.assertEqual(report["network_commands_executed"], 0)
                self.assertEqual(report["simulated_network_commands_executed"], 1)
                self.assertIsNone(report["network_request_count"])
                self.assertFalse(report["network_request_count_instrumented"])
                self.assertEqual(len(runner.network_calls), 1)
                remote_call = runner.network_calls[0]
                self.assertIn("credential.helper=", remote_call)
                self.assertEqual(remote_call[-1], "HEAD")

    def test_repository_rejects_lookalike_credentials_and_non_https_hosts_pre_network(self) -> None:
        invalid = (
            "http://github.com/buildproof/demo",
            "https://github.com.evil.invalid/buildproof/demo",
            "https://token@github.com/buildproof/demo",
            "https://github.com/buildproof/demo?token=secret",
        )
        for url in invalid:
            with self.subTest(url=url):
                runner = _FakeRunner(self.root)
                with self.assertRaises(PublicEvidenceGateError):
                    self._live_repository(runner, repository_url=url)
                self.assertEqual(runner.calls, [])

    def test_public_repository_requires_exact_remote_head(self) -> None:
        runner = _FakeRunner(self.root, remote_head=OTHER_HEAD)
        report = self._live_repository(runner)
        self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
        self.assertEqual(report["simulated_status"], "HOLD")
        self.assertFalse(report["repository_access_verified"])
        self.assertEqual(report["reason_code"], "PUBLIC_REPOSITORY_EXACT_HEAD_NOT_OBSERVED")
        self.assertNotIn("record", report)

    def test_private_repository_remains_manual_hold_without_remote_probe_or_raw_url(self) -> None:
        private_url = "https://gitlab.com/buildproof/private-demo.git"
        runner = _FakeRunner(self.root)
        report = self._live_repository(
            runner,
            repository_url=private_url,
            visibility="private",
        )
        serialized = json.dumps(report, sort_keys=True)
        self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
        self.assertEqual(report["simulated_status"], "HOLD")
        self.assertEqual(
            report["reason_code"],
            "PRIVATE_REPOSITORY_REQUIRES_MANUAL_JUDGE_ACCESS_EVIDENCE",
        )
        self.assertFalse(report["repository_access_verified"])
        self.assertEqual(runner.network_calls, [])
        self.assertNotIn(private_url, serialized)
        self.assertFalse(report["safe_observation"]["judge_access_verified"])

    def test_commit_mismatch_and_dirty_git_block_before_network(self) -> None:
        mismatch = _FakeRunner(self.root, head=OTHER_HEAD)
        with self.assertRaisesRegex(PublicEvidenceGateError, "does not match"):
            self._live_repository(mismatch)
        self.assertEqual(mismatch.network_calls, [])

        dirty = _FakeRunner(self.root, dirty=True)
        with self.assertRaisesRegex(PublicEvidenceGateError, "must be clean"):
            self._live_repository(dirty)
        self.assertEqual(dirty.network_calls, [])

    def test_video_hosts_and_exact_230_second_boundary_pass(self) -> None:
        cases = (
            (VIDEO_URL, VIDEO_URL),
            ("https://youtu.be/abc123XYZ_0", VIDEO_URL),
            ("https://vimeo.com/123456789", "https://vimeo.com/123456789"),
        )
        for supplied, metadata_url in cases:
            with self.subTest(supplied=supplied):
                runner = _FakeRunner(
                    self.root,
                    metadata={
                        "availability": "public",
                        "duration": 230,
                        "language": "en-US",
                        "webpage_url": metadata_url,
                    },
                    local_duration=230,
                )
                report = self._live_video(runner, video_url=supplied)
                self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
                self.assertEqual(report["simulated_status"], "PUBLIC_VIDEO_VERIFIED")
                self.assertFalse(report["public_video_verified"])
                self.assertTrue(report["simulated_verified"])
                self.assertEqual(report["record"]["duration_seconds"], 230)
                self.assertFalse(_validate_video(report, report["record"], HEAD))
                self.assertEqual(report["record_sha256"], sha256_json(report["record"]))
                local_video = report["record"]["local_video"]
                self.assertRegex(local_video["sha256"], r"^[0-9a-f]{64}$")
                self.assertEqual(local_video["bytes"], len(b"synthetic-final-video-bytes"))
                self.assertEqual(local_video["duration_seconds"], 230)
                self.assertEqual(
                    report["record"]["local_video_binding_sha256"],
                    sha256_json(local_video),
                )
                remote = report["record"]["remote_observation"]
                self.assertEqual(
                    remote["local_video_binding_sha256"],
                    report["record"]["local_video_binding_sha256"],
                )
                self.assertFalse(remote["remote_byte_identity_verified"])
                self.assertFalse(report["record"]["remote_byte_identity_verified"])
                self.assertIn(
                    "NOT_BYTE_FOR_BYTE_IDENTITY",
                    report["record"]["remote_local_identity_scope"],
                )
                self.assertEqual(report["network_commands_executed"], 0)
                self.assertEqual(report["simulated_network_commands_executed"], 1)
                self.assertIsNone(report["network_request_count"])
                self.assertFalse(report["network_request_count_instrumented"])

    def test_231_second_remote_duration_is_hold_without_false_pass(self) -> None:
        runner = _FakeRunner(
            self.root,
            metadata={
                "availability": "public",
                "duration": 231,
                "language": "en",
                "webpage_url": VIDEO_URL,
            },
            local_duration=231,
        )
        report = self._live_video(runner)
        self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
        self.assertEqual(report["simulated_status"], "HOLD")
        self.assertEqual(report["reason_code"], "VIDEO_DURATION_OUTSIDE_ALLOWED_RANGE")
        self.assertFalse(report["public_video_verified"])
        self.assertFalse(any(call[0] == "ffprobe" for call in runner.calls))

    def test_local_duration_tolerance_is_inclusive_at_half_second(self) -> None:
        at_limit = _FakeRunner(self.root, local_duration=100.5)
        passed = self._live_video(at_limit)
        self.assertEqual(passed["simulated_status"], "PUBLIC_VIDEO_VERIFIED")

        outside = _FakeRunner(self.root, local_duration=100.500001)
        held = self._live_video(outside)
        self.assertEqual(held["simulated_status"], "HOLD")
        self.assertEqual(
            held["reason_code"],
            "LOCAL_VIDEO_DURATION_SIZE_OR_STABILITY_GATE_FAILED",
        )

    def test_local_metadata_duration_mismatch_and_ffprobe_failure_are_hold(self) -> None:
        mismatch = _FakeRunner(self.root, local_duration=100.6)
        mismatch_report = self._live_video(mismatch)
        self.assertEqual(mismatch_report["simulated_status"], "HOLD")
        self.assertFalse(mismatch_report["public_video_verified"])

        failed = _FakeRunner(self.root, ffprobe_returncode=1)
        failed_report = self._live_video(failed)
        self.assertEqual(failed_report["simulated_status"], "HOLD")
        self.assertFalse(failed_report["public_video_verified"])

        empty_video = Path(self.temporary.name) / "empty-final-video.mp4"
        empty_video.write_bytes(b"")
        empty_report = self._live_video(
            _FakeRunner(self.root),
            video_file=empty_video,
        )
        self.assertEqual(empty_report["simulated_status"], "HOLD")
        self.assertEqual(
            empty_report["reason_code"],
            "LOCAL_VIDEO_DURATION_SIZE_OR_STABILITY_GATE_FAILED",
        )
        self.assertEqual(empty_report["safe_observation"]["local_video"]["bytes"], 0)
        self.assertEqual(
            empty_report["safe_observation"]["local_video_binding_sha256"],
            sha256_json(empty_report["safe_observation"]["local_video"]),
        )
        self.assertFalse(empty_report["safe_observation"]["remote_byte_identity_verified"])

    def test_english_must_be_observed_in_metadata_not_operator_asserted(self) -> None:
        absent = _FakeRunner(
            self.root,
            metadata={
                "availability": "public",
                "duration": 100,
                "language": "es",
                "subtitles": {"es": [{"ext": "vtt"}]},
                "webpage_url": VIDEO_URL,
            },
        )
        held = self._live_video(absent)
        self.assertEqual(held["simulated_status"], "HOLD")
        self.assertEqual(
            held["reason_code"],
            "ENGLISH_LANGUAGE_OR_SUBTITLES_NOT_VERIFIED_IN_METADATA",
        )

        subtitle = _FakeRunner(
            self.root,
            metadata={
                "availability": "public",
                "duration": 100,
                "language": "es",
                "subtitles": {"en-GB": [{"ext": "vtt", "url": "not-persisted"}]},
                "webpage_url": VIDEO_URL,
            },
        )
        passed = self._live_video(subtitle)
        self.assertEqual(passed["simulated_status"], "PUBLIC_VIDEO_VERIFIED")
        evidence = passed["record"]["remote_observation"]["english_metadata_evidence"]
        self.assertEqual(evidence, {"basis": "manual_subtitles", "code": "en-gb"})

    def test_video_private_availability_and_metadata_target_mismatch_hold(self) -> None:
        private = _FakeRunner(
            self.root,
            metadata={
                "availability": "private",
                "duration": 100,
                "language": "en",
                "webpage_url": VIDEO_URL,
            },
        )
        self.assertEqual(
            self._live_video(private)["reason_code"],
            "VIDEO_NOT_METADATA_VERIFIED_PUBLIC",
        )

        mismatch = _FakeRunner(
            self.root,
            metadata={
                "availability": "public",
                "duration": 100,
                "language": "en",
                "webpage_url": "https://www.youtube.com/watch?v=different99",
            },
        )
        self.assertEqual(
            self._live_video(mismatch)["reason_code"],
            "VIDEO_METADATA_TARGET_MISMATCH",
        )

    def test_video_rejects_unsupported_hosts_and_missing_local_file_before_calls(self) -> None:
        invalid_urls = (
            "http://youtube.com/watch?v=abc123XYZ_0",
            "https://youtube.com.evil.invalid/watch?v=abc123XYZ_0",
            "https://token@youtu.be/abc123XYZ_0",
        )
        for url in invalid_urls:
            runner = _FakeRunner(self.root)
            with self.assertRaises(PublicEvidenceGateError):
                self._live_video(runner, video_url=url)
            self.assertEqual(runner.calls, [])

        runner = _FakeRunner(self.root)
        with self.assertRaisesRegex(PublicEvidenceGateError, "unavailable"):
            self._live_video(runner, video_file=self.root / "missing.mp4")
        self.assertEqual(runner.calls, [])

    def test_pass_output_hashes_raw_observations_without_secrets_paths_or_provider_ids(self) -> None:
        secret_video = Path(self.temporary.name) / f"{TEST_SECRET}.mp4"
        secret_video.write_bytes(TEST_SECRET.encode("utf-8"))
        metadata = {
            "availability": "public",
            "duration": 100,
            "language": "en",
            "webpage_url": VIDEO_URL,
            "id": "raw-provider-id-MUST-NOT-PERSIST",
            "channel_id": "raw-channel-id-MUST-NOT-PERSIST",
            "title": f"{TEST_SECRET} {self.root.resolve()}",
            "http_headers": {"Authorization": f"Bearer {TEST_SECRET}"},
        }
        runner = _FakeRunner(
            self.root,
            metadata=metadata,
            noisy_secret=f"{TEST_SECRET} {self.root.resolve()}",
        )
        output = "evidence/submission/video_publication-sanitized.json"
        report = self._live_video(runner, video_file=secret_video, output=output)
        persisted = (self.root / output).read_text(encoding="utf-8")
        rendered = json.dumps(report, sort_keys=True)
        persisted_strings = _all_strings(json.loads(persisted))
        report_strings = _all_strings(report)
        for forbidden in (
            TEST_SECRET,
            str(self.root.resolve()),
            str(secret_video.resolve()),
            "raw-provider-id-MUST-NOT-PERSIST",
            "raw-channel-id-MUST-NOT-PERSIST",
        ):
            self.assertNotIn(forbidden, persisted)
            self.assertNotIn(forbidden, rendered)
            self.assertTrue(all(forbidden not in value for value in persisted_strings))
            self.assertTrue(all(forbidden not in value for value in report_strings))
        self.assertEqual(
            report["record"]["remote_observation_sha256"],
            sha256_json(report["record"]["remote_observation"]),
        )
        self.assertRegex(report["record"]["local_video"]["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(
            report["record"]["local_video_binding_sha256"],
            sha256_json(report["record"]["local_video"]),
        )
        self.assertFalse(report["record"]["remote_byte_identity_verified"])

    def test_repository_output_drops_noisy_remote_text_and_host_paths(self) -> None:
        runner = _FakeRunner(
            self.root,
            noisy_secret=f"{TEST_SECRET}-{self.root.resolve()}",
        )
        output = "evidence/submission/repository_publication-sanitized.json"
        report = self._live_repository(runner, output=output)
        persisted = (self.root / output).read_text(encoding="utf-8")
        self.assertEqual(report["simulated_status"], "REPOSITORY_ACCESS_VERIFIED")
        self.assertNotIn(TEST_SECRET, persisted)
        self.assertNotIn(str(self.root.resolve()), persisted)
        self.assertEqual(
            report["record"]["remote_observation_sha256"],
            sha256_json(report["record"]["remote_observation"]),
        )

    def test_output_is_confined_and_existing_evidence_is_not_overwritten(self) -> None:
        runner = _FakeRunner(self.root)
        with self.assertRaisesRegex(PublicEvidenceGateError, "confined"):
            capture_repository_evidence(
                repo_root=self.root,
                output="../repository_publication.json",
                runner=runner,
                test_double=True,
            )
        output = "evidence/submission/repository_publication-once.json"
        capture_repository_evidence(
            repo_root=self.root, output=output, runner=runner, test_double=True
        )
        with self.assertRaisesRegex(PublicEvidenceGateError, "already exists"):
            capture_repository_evidence(
                repo_root=self.root, output=output, runner=runner, test_double=True
            )
        self.assertEqual(runner.calls, [])

    def test_injected_runner_without_test_double_is_rejected_before_calls(self) -> None:
        runner = _FakeRunner(self.root)
        with self.assertRaisesRegex(PublicEvidenceGateError, "test_double=True"):
            capture_repository_evidence(repo_root=self.root, runner=runner)
        self.assertEqual(runner.calls, [])

    def test_default_preflight_remains_inert_and_is_not_a_test_double(self) -> None:
        output = "evidence/submission/repository_publication-real-preflight.json"
        report = capture_repository_evidence(repo_root=self.root, output=output)
        self.assertEqual(report["status"], "PREFLIGHT_NO_NETWORK")
        self.assertFalse(report["repository_access_verified"])
        self.assertFalse(report["test_double_used"])
        self.assertEqual(report["network_commands_executed"], 0)
        self.assertIsNone(report["network_request_count"])
        self.assertFalse(report["network_request_count_instrumented"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
