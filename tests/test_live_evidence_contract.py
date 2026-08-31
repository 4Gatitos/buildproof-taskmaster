from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json
from buildproof.models import verify_portable_receipt_projection
import scripts.capture_live_evidence as capture_module
from scripts.capture_live_evidence import (
    LiveEvidenceGateError,
    build_parser,
    capture_evidence,
)


SOURCE_ROOT = Path(__file__).resolve().parents[1]
F04 = "F04_stale_readme_command"
F06 = "F06_held_out_planner_ablation"
TEST_SECRET = "unit-test-api-key-SHOULD-NEVER-BE-WRITTEN"


def _all_string_values(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [item for child in value.values() for item in _all_string_values(child)]
    if isinstance(value, list):
        return [item for child in value for item in _all_string_values(child)]
    return []


def _response_text(
    fixture_id: str,
    *,
    rationale: str = "Select direct evidence.",
    direct_f06: bool = True,
) -> str:
    if fixture_id == F06:
        tasks = [
            {
                "task_id": "verify_documented_entrypoint",
                "requirement_ids": ["REQ_DOCUMENTED_ENTRYPOINT"],
                "dependency_ids": [],
                "command": [
                    "{python}",
                    "verify_documented_entrypoint.py" if direct_f06 else "smoke.py",
                ],
                "cwd": ".",
                "timeout_seconds": 10,
                "rationale": rationale,
            }
        ]
    elif fixture_id == F04:
        tasks = [
            {
                "task_id": "inventory",
                "requirement_ids": ["REQ_INVENTORY"],
                "dependency_ids": [],
                "command": [
                    "{python}",
                    "inspect_repo.py",
                    "--output",
                    "artifacts/inventory.json",
                ],
                "cwd": ".",
                "timeout_seconds": 10,
                "rationale": rationale,
            },
            {
                "task_id": "verify_readme",
                "requirement_ids": ["REQ_DOCUMENTED_COMMAND"],
                "dependency_ids": ["inventory"],
                "command": ["{python}", "verify_readme.py"],
                "cwd": ".",
                "timeout_seconds": 10,
                "rationale": "Verify the documented command directly.",
            },
            {
                "task_id": "summarize",
                "requirement_ids": ["REQ_RELEASE_SUMMARY"],
                "dependency_ids": ["verify_readme"],
                "command": [
                    "{python}",
                    "summarize.py",
                    "--output",
                    "artifacts/summary.json",
                ],
                "cwd": ".",
                "timeout_seconds": 10,
                "rationale": "Summarize only after direct verification.",
            },
        ]
    else:  # pragma: no cover - helper misuse
        raise AssertionError(fixture_id)
    return json.dumps({"tasks": tasks}, sort_keys=True)


class _FakeResponse:
    def __init__(self, text: str, usage_metadata: object | None = None) -> None:
        self.text = text
        self.response_id = "test-response-id-not-persisted-raw"
        self.usage_metadata = usage_metadata


class _FakeModels:
    def __init__(self, text: str, usage_metadata: object | None = None) -> None:
        self.text = text
        self.usage_metadata = usage_metadata
        self.call_count = 0
        self.last_kwargs: dict | None = None

    def generate_content(self, *args, **kwargs):
        self.call_count += 1
        self.last_kwargs = kwargs
        return _FakeResponse(self.text, self.usage_metadata)


class _FakeClient:
    def __init__(self, text: str, usage_metadata: object | None = None) -> None:
        self.models = _FakeModels(text, usage_metadata)


class LiveEvidenceContractTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.repo_root = Path(self.temporary.name)
        fixture_root = self.repo_root / "fixtures"
        fixture_root.mkdir()
        for fixture_id in (F04, F06):
            shutil.copytree(
                SOURCE_ROOT / "fixtures" / fixture_id,
                fixture_root / fixture_id,
            )
        self.live_environment = {
            "BUILDPROOF_GEMINI_BACKEND": "gemini_api",
            "BUILDPROOF_GEMINI_MODEL": "gemini-3.5-flash",
            "GEMINI_API_KEY": TEST_SECRET,
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _output(self, fixture_id: str, label: str) -> str:
        return f"evidence/live/{fixture_id}-{label}.json"

    def test_default_preflight_is_canonical_and_cannot_call_network(self) -> None:
        output = self._output(F06, "preflight-test")
        report = capture_evidence(
            repo_root=self.repo_root,
            fixture_id=F06,
            output=output,
            environment={},
        )

        self.assertEqual(report["mode"], "PREFLIGHT_NO_NETWORK")
        self.assertEqual(report["status"], "PREFLIGHT_NO_NETWORK")
        self.assertFalse(report["explicit_live_flag"])
        self.assertFalse(report["sdk_call_attempted"])
        self.assertFalse(report["real_call_made"])
        self.assertFalse(report["eligible_stack_evidence"])
        self.assertFalse(report["eligible_f06_materiality"])
        self.assertFalse(report["git_provenance"]["repository_detected"])
        self.assertEqual(
            report["git_provenance"]["root_comparison"],
            "RESOLVED_PATH_EQUALITY",
        )
        self.assertIsNone(report["git_provenance"]["head_commit"])
        self.assertFalse(report["git_provenance"]["clean"])
        self.assertIsNone(report["request_sha256"])
        self.assertIsNone(report["response_sha256"])
        self.assertIsNone(report["validated_plan"])
        written = (self.repo_root / output).read_bytes()
        self.assertEqual(written, canonical_bytes(json.loads(written)) + b"\n")
        serialized = written.decode("utf-8")
        self.assertNotIn(str(self.repo_root.resolve()), serialized)
        self.assertNotIn(str(Path.home().resolve()), serialized)
        self.assertNotIn(Path.home().name.lower(), serialized.lower())
        persisted_strings = _all_string_values(json.loads(written))
        for persisted in persisted_strings:
            self.assertNotIn(str(self.repo_root.resolve()), persisted)
            self.assertNotIn(str(Path.home().resolve()), persisted)
            self.assertNotIn(Path.home().name.lower(), persisted.lower())

    def test_repository_provenance_records_resolved_root_head_and_clean_state(self) -> None:
        provenance = capture_module._git_provenance(SOURCE_ROOT, None)
        self.assertTrue(provenance["repository_detected"])
        self.assertEqual(provenance["root_comparison"], "RESOLVED_PATH_EQUALITY")
        self.assertTrue(provenance["repository_root_matches"])
        self.assertRegex(provenance["head_commit"], r"^[0-9a-f]{40}$")
        self.assertTrue(provenance["head_is_40hex"])
        self.assertIs(type(provenance["clean"]), bool)
        self.assertIsInstance(provenance["dirty_entry_count"], int)
        self.assertFalse(provenance["eligible_live_provenance"])

    def test_git_probe_observes_uncommitted_dirty_and_expected_mismatch(self) -> None:
        unborn = self.repo_root / "unborn-repository"
        unborn.mkdir()
        initialized = subprocess.run(
            ["git", "init", "--quiet"],
            cwd=unborn,
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(initialized.returncode, 0, initialized.stderr)
        unborn_provenance = capture_module._git_provenance(unborn, "a" * 40)
        self.assertTrue(unborn_provenance["repository_root_matches"])
        self.assertFalse(unborn_provenance["head_is_40hex"])
        self.assertIsNone(unborn_provenance["head_commit"])
        self.assertFalse(unborn_provenance["eligible_live_provenance"])

        clone = self.repo_root / "provenance-clone"
        cloned = subprocess.run(
            ["git", "clone", "--quiet", "--no-hardlinks", str(SOURCE_ROOT), str(clone)],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(cloned.returncode, 0, cloned.stderr)
        head = capture_module._git_provenance(clone, None)["head_commit"]
        self.assertRegex(head, r"^[0-9a-f]{40}$")
        clean = capture_module._git_provenance(clone, head)
        self.assertTrue(clean["clean"])
        self.assertTrue(clean["head_matches_expected_commit"])
        self.assertTrue(clean["eligible_live_provenance"])

        (clone / "untracked-provenance-marker.txt").write_text(
            "dirty\n", encoding="utf-8"
        )
        dirty = capture_module._git_provenance(clone, head)
        self.assertFalse(dirty["clean"])
        self.assertGreaterEqual(dirty["dirty_entry_count"], 1)
        self.assertFalse(dirty["eligible_live_provenance"])

        mismatch = capture_module._git_provenance(clone, "0" * 40)
        self.assertFalse(mismatch["head_matches_expected_commit"])
        self.assertFalse(mismatch["eligible_live_provenance"])

    def test_expected_commit_cli_contract_and_invalid_value(self) -> None:
        commit = "a" * 40
        arguments = build_parser().parse_args(["--expected-commit", commit])
        self.assertEqual(arguments.expected_commit, commit)
        with self.assertRaisesRegex(LiveEvidenceGateError, "40 hexadecimal"):
            capture_evidence(
                repo_root=self.repo_root,
                fixture_id=F06,
                output=self._output(F06, "invalid-expected-commit"),
                expected_commit="abc",
                environment={},
            )

    def test_real_live_provenance_blocks_uncommitted_dirty_and_mismatch(self) -> None:
        expected = "b" * 40
        head = "a" * 40
        common = {
            "repository_detected": True,
            "root_comparison": "RESOLVED_PATH_EQUALITY",
            "repository_root_matches": True,
            "head_commit": expected,
            "head_is_40hex": True,
            "clean": True,
            "dirty_entry_count": 0,
            "expected_commit": expected,
            "head_matches_expected_commit": True,
            "eligible_live_provenance": True,
        }
        cases = (
            (
                "missing-expected",
                {
                    **common,
                    "expected_commit": None,
                    "head_matches_expected_commit": False,
                    "eligible_live_provenance": False,
                },
                "requires --expected-commit",
                None,
            ),
            (
                "uncommitted",
                {
                    **common,
                    "head_commit": None,
                    "head_is_40hex": False,
                    "head_matches_expected_commit": False,
                    "eligible_live_provenance": False,
                },
                "no committed 40-hex HEAD",
                expected,
            ),
            (
                "dirty",
                {
                    **common,
                    "clean": False,
                    "dirty_entry_count": 1,
                    "eligible_live_provenance": False,
                },
                "must be clean",
                expected,
            ),
            (
                "mismatch",
                {
                    **common,
                    "head_commit": head,
                    "head_matches_expected_commit": False,
                    "eligible_live_provenance": False,
                },
                "does not match",
                expected,
            ),
        )
        for label, provenance, error_pattern, expected_argument in cases:
            with self.subTest(label=label), patch.object(
                capture_module,
                "_git_provenance",
                return_value=provenance,
            ), patch.object(
                capture_module.GenAIPlanner,
                "_new_client",
                side_effect=AssertionError("provenance failure must precede SDK client creation"),
            ), self.assertRaisesRegex(LiveEvidenceGateError, error_pattern):
                capture_evidence(
                    repo_root=self.repo_root,
                    fixture_id=F06,
                    output=self._output(F06, f"provenance-{label}"),
                    execute_live_call=True,
                    expected_commit=expected_argument,
                    environment=self.live_environment,
                )

    def test_live_attempt_needs_flag_and_explicit_backend_model_environment(self) -> None:
        fake = _FakeClient(_response_text(F06))
        with self.assertRaisesRegex(LiveEvidenceGateError, "preflight mode"):
            capture_evidence(
                repo_root=self.repo_root,
                fixture_id=F06,
                output=self._output(F06, "missing-flag"),
                environment=self.live_environment,
                client=fake,
                client_is_test_double=True,
            )
        self.assertEqual(fake.models.call_count, 0)

    def test_vertex_binding_parser_is_hash_only_but_live_capture_is_disabled(self) -> None:
        environment = {
            "BUILDPROOF_GEMINI_BACKEND": "vertex",
            "BUILDPROOF_GEMINI_MODEL": "gemini-3.5-flash",
            "GOOGLE_CLOUD_PROJECT": "buildproof-demo-12345",
            "GOOGLE_CLOUD_LOCATION": "europe-west1",
        }
        backend, model = capture_module._validate_live_configuration(environment)
        self.assertEqual((backend, model), ("vertex", "gemini-3.5-flash"))
        binding = capture_module._backend_binding(environment, backend, live=True)
        self.assertEqual(binding["location"], "europe-west1")
        self.assertRegex(binding["project_id_sha256"], r"^[0-9a-f]{64}$")
        self.assertNotIn(environment["GOOGLE_CLOUD_PROJECT"], json.dumps(binding))
        missing_location = dict(environment)
        missing_location.pop("GOOGLE_CLOUD_LOCATION")
        with self.assertRaisesRegex(LiveEvidenceGateError, "LOCATION"):
            capture_module._validate_live_configuration(missing_location)

        expected = "a" * 40
        provenance = {
            "repository_detected": True,
            "repository_root_matches": True,
            "root_comparison": "RESOLVED_PATH_EQUALITY",
            "head_commit": expected,
            "head_is_40hex": True,
            "clean": True,
            "dirty_entry_count": 0,
            "expected_commit": expected,
            "head_matches_expected_commit": True,
            "eligible_live_provenance": True,
        }

        class AdversarialGenAI:
            def __init__(self) -> None:
                self.client_creation_count = 0

            def Client(self, *args, **kwargs):  # noqa: N802 - SDK surface
                self.client_creation_count += 1
                raise AssertionError("capture reached genai.Client for Vertex")

        fake_genai = AdversarialGenAI()
        fake_google = type("AdversarialGoogle", (), {"genai": fake_genai})()
        with patch.dict(os.environ, environment, clear=False), patch.dict(
            sys.modules,
            {"google": fake_google, "google.genai": fake_genai},
        ), patch.object(
            capture_module,
            "_git_provenance",
            return_value=provenance,
        ), self.assertRaisesRegex(ValueError, "unsupported Gemini backend: vertex"):
            capture_evidence(
                repo_root=self.repo_root,
                fixture_id=F06,
                output=self._output(F06, "vertex-disabled"),
                execute_live_call=True,
                expected_commit=expected,
            )
        self.assertEqual(fake_genai.client_creation_count, 0)
        self.assertFalse(
            (self.repo_root / self._output(F06, "vertex-disabled")).exists()
        )

        fake = _FakeClient(_response_text(F06))
        with self.assertRaisesRegex(LiveEvidenceGateError, "requires"):
            capture_evidence(
                repo_root=self.repo_root,
                fixture_id=F06,
                output=self._output(F06, "missing-env"),
                execute_live_call=True,
                environment={"GEMINI_API_KEY": TEST_SECRET},
                client=fake,
                client_is_test_double=True,
            )
        self.assertEqual(fake.models.call_count, 0)

    def test_model_older_than_gemini_35_is_rejected_before_client_call(self) -> None:
        fake = _FakeClient(_response_text(F06))
        environment = dict(self.live_environment)
        environment["BUILDPROOF_GEMINI_MODEL"] = "gemini-3.0-pro"
        with self.assertRaisesRegex(LiveEvidenceGateError, "3.5 or newer"):
            capture_evidence(
                repo_root=self.repo_root,
                fixture_id=F06,
                output=self._output(F06, "old-model"),
                execute_live_call=True,
                environment=environment,
                client=fake,
                client_is_test_double=True,
            )
        self.assertEqual(fake.models.call_count, 0)

    def test_output_traversal_and_unbound_names_are_rejected(self) -> None:
        for unsafe in (
            "../escaped.json",
            f"evidence/live/../../{F06}-escaped.json",
            f"evidence/{F06}-wrong-directory.json",
            "evidence/live/unbound.json",
            str((self.repo_root / "evidence" / "live" / f"{F06}-absolute.json").resolve()),
        ):
            with self.subTest(unsafe=unsafe), self.assertRaises(LiveEvidenceGateError):
                capture_evidence(
                    repo_root=self.repo_root,
                    fixture_id=F06,
                    output=unsafe,
                    environment={},
                )
        self.assertFalse((self.repo_root.parent / "escaped.json").exists())

    def test_existing_evidence_file_cannot_be_overwritten(self) -> None:
        output = self._output(F06, "immutable-name")
        target = self.repo_root / output
        target.parent.mkdir(parents=True)
        target.write_text("original", encoding="utf-8")
        with self.assertRaisesRegex(LiveEvidenceGateError, "already exists"):
            capture_evidence(
                repo_root=self.repo_root,
                fixture_id=F06,
                output=output,
                environment={},
            )
        self.assertEqual(target.read_text(encoding="utf-8"), "original")

    def test_old_predictable_temp_hardlink_cannot_overwrite_victim(self) -> None:
        output = self._output(F06, "hardlink-regression")
        target = self.repo_root / output
        target.parent.mkdir(parents=True)
        victim = self.repo_root / "victim.bin"
        victim.write_bytes(b"ORIGINAL-VICTIM")
        old_temporary = target.with_name(f".{target.name}.tmp-{os.getpid()}")
        try:
            os.link(victim, old_temporary)
        except OSError as exc:
            self.skipTest(f"hard links unavailable: {exc}")

        capture_evidence(
            repo_root=self.repo_root,
            fixture_id=F06,
            output=output,
            environment={},
        )

        self.assertEqual(victim.read_bytes(), b"ORIGINAL-VICTIM")
        self.assertTrue(target.is_file())
        self.assertEqual(old_temporary.read_bytes(), b"ORIGINAL-VICTIM")

    def test_invalid_response_is_hashed_but_never_persisted_raw(self) -> None:
        raw_response = "RAW-SENSITIVE-SENTINEL: this is not JSON"
        fake = _FakeClient(raw_response)
        output = self._output(F06, "invalid-response")
        report = capture_evidence(
            repo_root=self.repo_root,
            fixture_id=F06,
            output=output,
            execute_live_call=True,
            environment=self.live_environment,
            client=fake,
            client_is_test_double=True,
        )

        self.assertEqual(fake.models.call_count, 1)
        self.assertEqual(report["status"], "LIVE_RESPONSE_REJECTED")
        self.assertFalse(report["eligible_stack_evidence"])
        self.assertFalse(report["real_call_made"])
        self.assertEqual(
            report["response_sha256"],
            sha256_bytes(raw_response.encode("utf-8")),
        )
        self.assertIsNone(report["validated_plan"])
        written = (self.repo_root / output).read_text(encoding="utf-8")
        self.assertNotIn(raw_response, written)
        self.assertNotIn("RAW-SENSITIVE-SENTINEL", written)

    def test_secret_shaped_plan_text_is_redacted_and_cannot_be_eligible(self) -> None:
        fake = _FakeClient(_response_text(F06, rationale=f"Use token {TEST_SECRET}"))
        output = self._output(F06, "redaction")
        report = capture_evidence(
            repo_root=self.repo_root,
            fixture_id=F06,
            output=output,
            execute_live_call=True,
            environment=self.live_environment,
            client=fake,
            client_is_test_double=True,
        )

        written = (self.repo_root / output).read_text(encoding="utf-8")
        self.assertNotIn(TEST_SECRET, written)
        self.assertIn("<REDACTED>", written)
        self.assertGreater(report["redaction_count"], 0)
        self.assertFalse(report["eligible_stack_evidence"])
        self.assertFalse(report["eligible_f06_materiality"])
        self.assertEqual(report["status"], "LIVE_EXECUTION_BLOCKED_REDACTION")
        self.assertFalse(report["execution"]["performed"])
        self.assertEqual(
            report["validated_plan"]["tasks"][0]["rationale"],
            "Use token <REDACTED>",
        )

    def test_f04_and_f06_send_no_manifest_truth_and_capture_validated_plan_hashes(self) -> None:
        for fixture_id in (F04, F06):
            with self.subTest(fixture_id=fixture_id):
                raw_response = _response_text(fixture_id)
                fake = _FakeClient(
                    raw_response,
                    usage_metadata={
                        "prompt_token_count": 17,
                        "candidates_token_count": 29,
                        "total_token_count": 46,
                        "secret": TEST_SECRET,
                        "model_name": "must-not-be-copied",
                    },
                )
                output = self._output(fixture_id, "planner-contract")
                report = capture_evidence(
                    repo_root=self.repo_root,
                    fixture_id=fixture_id,
                    output=output,
                    execute_live_call=True,
                    environment=self.live_environment,
                    client=fake,
                    client_is_test_double=True,
                )

                self.assertEqual(
                    report["status"],
                    "TEST_DOUBLE_PLAN_EXECUTED"
                    if fixture_id == F06
                    else "TEST_DOUBLE_PLAN_VALIDATED",
                )
                self.assertFalse(report["eligible_stack_evidence"])
                self.assertFalse(report["eligible_f06_materiality"])
                self.assertFalse(report["real_call_made"])
                self.assertEqual(report["sdk_call_count"], 1)
                self.assertIsNotNone(report["request_sha256"])
                self.assertEqual(
                    report["response_sha256"],
                    sha256_bytes(raw_response.encode("utf-8")),
                )
                self.assertEqual(
                    report["validated_plan_sha256"],
                    sha256_json(report["validated_plan"]),
                )
                self.assertEqual(
                    report["usage_metadata"],
                    {
                        "candidates_token_count": 29,
                        "prompt_token_count": 17,
                        "total_token_count": 46,
                    },
                )
                written = (self.repo_root / output).read_text(encoding="utf-8")
                self.assertNotIn(TEST_SECRET, written)
                self.assertNotIn("must-not-be-copied", written)
                prompt = fake.models.last_kwargs["contents"]
                self.assertNotIn("manifest.json", prompt)
                self.assertNotIn("expected_verdict", prompt)
                self.assertNotIn("fault_ids", prompt)
                self.assertNotIn("external_actions", prompt)
                if fixture_id == F06:
                    execution = report["execution"]
                    self.assertTrue(execution["performed"])
                    self.assertEqual(execution["planner_reinvocation_count"], 0)
                    self.assertTrue(execution["direct_verifier_selected"])
                    self.assertEqual(execution["expected_verdict"], "HOLD")
                    self.assertEqual(execution["observed_verdict"], "HOLD")
                    self.assertTrue(execution["verdict_matches_expected"])
                    self.assertTrue(execution["validated_plan_executed_exactly"])
                    self.assertTrue(execution["result_hash_matches_terminal_event"])
                    self.assertEqual(
                        execution["plan_sha256"], report["validated_plan_sha256"]
                    )
                    self.assertEqual(execution["receipt_count"], 1)
                    self.assertEqual(len(execution["receipt_sha256"]), 1)
                    self.assertEqual(len(execution["portable_receipts"]), 1)
                    portable = execution["portable_receipts"][0]
                    self.assertEqual(
                        verify_portable_receipt_projection(
                            portable,
                            report["validated_plan"]["tasks"][0],
                        ),
                        portable["portable_receipt_sha256"],
                    )
                    self.assertNotIn("argv", portable)
                    self.assertNotIn(sys.executable, canonical_bytes(portable).decode())
                    for field in (
                        "plan_sha256",
                        "plan_file_sha256",
                        "result_sha256",
                        "ledger_head_sha256",
                        "receipt_set_sha256",
                        "portable_receipt_set_sha256",
                        "evaluator_manifest_sha256",
                    ):
                        self.assertRegex(execution[field], r"^[0-9a-f]{64}$")
                else:
                    self.assertIsNone(report["execution"])

    def test_f06_weak_single_response_is_executed_without_manual_reselection(self) -> None:
        raw_response = _response_text(F06, direct_f06=False)
        fake = _FakeClient(raw_response)
        output = self._output(F06, "weak-plan")
        report = capture_evidence(
            repo_root=self.repo_root,
            fixture_id=F06,
            output=output,
            execute_live_call=True,
            environment=self.live_environment,
            client=fake,
            client_is_test_double=True,
        )

        self.assertEqual(fake.models.call_count, 1)
        self.assertEqual(report["sdk_call_count"], 1)
        self.assertEqual(report["status"], "TEST_DOUBLE_PLAN_EXECUTED")
        execution = report["execution"]
        self.assertTrue(execution["performed"])
        self.assertFalse(execution["direct_verifier_selected"])
        self.assertEqual(execution["observed_verdict"], "PASS")
        self.assertEqual(execution["expected_verdict"], "HOLD")
        self.assertFalse(execution["verdict_matches_expected"])
        self.assertTrue(execution["validated_plan_executed_exactly"])
        self.assertEqual(execution["planner_reinvocation_count"], 0)
        self.assertFalse(report["eligible_f06_materiality"])

    def test_eligibility_predicates_require_clean_matching_provenance_and_materiality(self) -> None:
        fake = _FakeClient(_response_text(F06))
        report = capture_evidence(
            repo_root=self.repo_root,
            fixture_id=F06,
            output=self._output(F06, "eligibility-predicate"),
            execute_live_call=True,
            environment=self.live_environment,
            client=fake,
            client_is_test_double=True,
        )
        eligible_provenance = {"eligible_live_provenance": True}
        real_plan = json.loads(json.dumps(report["validated_plan"]))
        real_plan["metadata"]["test_double"] = False
        real_plan["metadata"]["eligible_stack_evidence"] = True
        arguments = {
            "real_call_made": True,
            "status": "LIVE_PLAN_EXECUTED",
            "plan_dict": real_plan,
            "redaction_count": 0,
            "backend": "gemini_api",
            "model": "gemini-3.5-flash",
            "git_provenance": eligible_provenance,
            "fixture_id": F06,
            "execution": report["execution"],
        }
        stack_eligible = capture_module._stack_evidence_eligible(**arguments)
        self.assertTrue(stack_eligible)
        self.assertTrue(
            capture_module._f06_materiality_eligible(
                stack_evidence_eligible=stack_eligible,
                fixture_id=F06,
                execution=report["execution"],
            )
        )

        for label, changed in (
            (
                "uncommitted",
                {"git_provenance": {"eligible_live_provenance": False}},
            ),
            ("dirty", {"git_provenance": {"eligible_live_provenance": False}}),
            ("mismatch", {"git_provenance": {"eligible_live_provenance": False}}),
            ("test-double", {"real_call_made": False}),
        ):
            with self.subTest(label=label):
                self.assertFalse(
                    capture_module._stack_evidence_eligible(
                        **{**arguments, **changed}
                    )
                )


if __name__ == "__main__":
    unittest.main()
