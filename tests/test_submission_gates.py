from __future__ import annotations

import json
import math
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from buildproof.canonical import canonical_bytes, sha256_bytes, sha256_json
from scripts.audit_submission_readiness import _validate_human, _validate_submission
from scripts.capture_submission_gates import (
    DEVPOST_APPROVAL,
    DEVPOST_TYPE,
    HUMAN_ACTIONS,
    HUMAN_APPROVAL,
    HUMAN_TYPE,
    SubmissionGateError,
    capture_devpost_gate,
    capture_human_gate,
)


COMMIT = "a" * 40
OTHER_COMMIT = "b" * 40
CONFIRMATION_ID = "devpost-confirmation-private-843720"
REPOSITORY_URL = "https://github.com/buildproof/taskmaster"
VIDEO_URL = "https://youtu.be/AbCdEf12345"
CANONICAL_VIDEO_URL = "https://www.youtube.com/watch?v=AbCdEf12345"
SUBMITTED_AT = "2026-08-26T00:00:00Z"


def provenance(*, clean: bool = True, head: str = COMMIT):
    def probe(_root: Path, expected: str):
        return {
            "repository_detected": True,
            "repository_root_matches": True,
            "head_commit": head,
            "expected_commit": expected,
            "head_matches_expected_commit": head == expected,
            "clean": clean,
            "dirty_entry_count": 0 if clean else 1,
            "eligible": clean and head == expected,
        }

    return probe


def human_data() -> dict:
    return {
        "approved_actions": {name: True for name in HUMAN_ACTIONS},
        "creative_decisions": {
            "release_friction_story": (
                "Release checks fail late and leave teams guessing which artifact changed; "
                "BuildProof turns that uncertainty into a bounded, inspectable workflow before release."
            ),
            "final_name_and_tagline": "BuildProof — evidence before confidence",
            "gemini_decision_boundary": (
                "Gemini proposes the verification DAG, while deterministic policy validates and executes it."
            ),
            "verdict_semantics": (
                "PASS requires exact evidence; HOLD is known non-compliance; UNKNOWN means evidence is insufficient."
            ),
            "post_receipt_interruption_rationale": (
                "Interrupting after a durable receipt demonstrates resumable, idempotent execution."
            ),
            "fixture_scope_limitation": (
                "The measured claim is limited to owned fixtures and is not generalized to arbitrary repositories."
            ),
            "prior_work_ai_license_confirmation": (
                "Prior work and AI assistance are disclosed; owned fixtures and MIT licensing are confirmed."
            ),
        },
        "cloud_boundary": {
            "backend": "gemini_api",
            "project_alias": "buildproof-demo-project",
            "region": "europe-west1",
            "model_location": None,
            "eur_max": 0,
            "max_instances": 1,
            "teardown_approved": True,
        },
        "human_acknowledged": True,
        "no_credentials_or_identity_numbers": True,
    }


def make_eligible_human(root: Path) -> tuple[dict, str]:
    relative = "evidence/submission/human_gate_approval-test-double.json"
    report = capture_human_gate(
        repo_root=root,
        output=relative,
        execute_manual_record=True,
        expected_commit=COMMIT,
        approval=HUMAN_APPROVAL,
        input_data=human_data(),
        provenance_probe=provenance(),
        provenance_is_test_double=True,
    )
    report["status"] = "HUMAN_GATE_APPROVED"
    report["human_gate_verified"] = True
    report["test_double_used"] = False
    path = root / relative
    path.write_bytes(canonical_bytes(report) + b"\n")
    return report, relative


class SubmissionGateTests(unittest.TestCase):
    maxDiff = None

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_both_preflights_are_canonical_and_start_no_subprocess(self) -> None:
        with patch("scripts.capture_submission_gates.subprocess.run") as process:
            human = capture_human_gate(repo_root=self.root)
            devpost = capture_devpost_gate(repo_root=self.root)
        process.assert_not_called()
        for report, relative, kind in (
            (human, "evidence/submission/human_gate_approval-preflight.json", "human"),
            (devpost, "evidence/submission/devpost_submission-preflight.json", "devpost"),
        ):
            self.assertEqual(report["status"], "PREFLIGHT_NO_EXTERNAL_ACTION")
            self.assertEqual(report["gate_kind"], kind)
            self.assertEqual(report["network_requests_performed"], 0)
            self.assertEqual(report["external_actions_performed"], 0)
            raw = (self.root / relative).read_bytes()
            self.assertEqual(raw, canonical_bytes(json.loads(raw)) + b"\n")

    def test_human_test_double_is_ineligible_but_record_matches_readiness_contract(self) -> None:
        report = capture_human_gate(
            repo_root=self.root,
            output="evidence/submission/human_gate_approval-contract.json",
            execute_manual_record=True,
            expected_commit=COMMIT,
            approval=HUMAN_APPROVAL,
            input_data=human_data(),
            provenance_probe=provenance(),
            provenance_is_test_double=True,
        )
        self.assertEqual(report["evidence_type"], HUMAN_TYPE)
        self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
        self.assertFalse(report["human_gate_verified"])
        self.assertEqual(report["record_sha256"], sha256_json(report["record"]))
        eligible_view = {
            **report,
            "status": "HUMAN_GATE_APPROVED",
            "human_gate_verified": True,
            "test_double_used": False,
        }
        self.assertTrue(_validate_human(eligible_view, report["record"], COMMIT))

    def test_human_gate_rejects_retired_vertex_backend(self) -> None:
        payload = human_data()
        payload["cloud_boundary"]["backend"] = "vertex"
        payload["cloud_boundary"]["model_location"] = "us-central1"
        with self.assertRaisesRegex(
            SubmissionGateError, "cloud backend must be gemini_api"
        ):
            capture_human_gate(
                repo_root=self.root,
                output="evidence/submission/human_gate_approval-vertex.json",
                execute_manual_record=True,
                expected_commit=COMMIT,
                approval=HUMAN_APPROVAL,
                input_data=payload,
                provenance_probe=provenance(),
                provenance_is_test_double=True,
            )
        self.assertFalse(
            (self.root / "evidence/submission/human_gate_approval-vertex.json").exists()
        )

    def test_human_inputs_and_provenance_fail_closed(self) -> None:
        calls = 0

        def changing_probe(_root: Path, expected: str):
            nonlocal calls
            calls += 1
            return provenance(head=COMMIT if calls == 1 else OTHER_COMMIT)(_root, expected)

        cases: list[tuple[str, dict, object]] = []
        missing_action = human_data()
        missing_action["approved_actions"][HUMAN_ACTIONS[0]] = False
        cases.append(("action", missing_action, provenance()))
        short_creative = human_data()
        short_creative["creative_decisions"]["release_friction_story"] = "too short"
        cases.append(("creative", short_creative, provenance()))
        nonfinite = human_data()
        nonfinite["cloud_boundary"]["eur_max"] = math.inf
        cases.append(("budget", nonfinite, provenance()))
        wrong_instances = human_data()
        wrong_instances["cloud_boundary"]["max_instances"] = 2
        cases.append(("instances", wrong_instances, provenance()))
        cases.append(("dirty", human_data(), provenance(clean=False)))
        cases.append(("commit", human_data(), provenance(head=OTHER_COMMIT)))
        cases.append(("unstable", human_data(), changing_probe))
        for index, (label, data, probe) in enumerate(cases):
            with self.subTest(label=label), self.assertRaises(SubmissionGateError):
                capture_human_gate(
                    repo_root=self.root,
                    output=f"evidence/submission/human_gate_approval-negative-{index}.json",
                    execute_manual_record=True,
                    expected_commit=COMMIT,
                    approval=HUMAN_APPROVAL,
                    input_data=data,
                    provenance_probe=probe,
                    provenance_is_test_double=True,
                )

    def test_sensitive_values_and_overwrite_are_rejected(self) -> None:
        sensitive_values = (
            "Contact entrant@private.tld before release and keep this explanation long enough for validation.",
            "Identity reference 12345678Z must never appear and this sentence is deliberately substantive.",
            "Read C:\\"
            + r"Users\jan\private\token.json before release; this sentence is deliberately long enough.",
            "api_key="
            + "AI"
            + "zaPrivateUnitTestValue123456789 must never persist in a substantive rationale.",
        )
        for index, value in enumerate(sensitive_values):
            data = human_data()
            data["creative_decisions"]["release_friction_story"] = value
            with self.subTest(index=index), self.assertRaises(SubmissionGateError):
                capture_human_gate(
                    repo_root=self.root,
                    output=f"evidence/submission/human_gate_approval-sensitive-{index}.json",
                    execute_manual_record=True,
                    expected_commit=COMMIT,
                    approval=HUMAN_APPROVAL,
                    input_data=data,
                    provenance_probe=provenance(),
                    provenance_is_test_double=True,
                )
        output = "evidence/submission/human_gate_approval-no-overwrite.json"
        capture_human_gate(repo_root=self.root, output=output)
        with self.assertRaisesRegex(SubmissionGateError, "overwrite"):
            capture_human_gate(repo_root=self.root, output=output)

    def test_devpost_requires_human_gate_hashes_private_fields_and_matches_readiness(self) -> None:
        human, human_relative = make_eligible_human(self.root)
        report = capture_devpost_gate(
            repo_root=self.root,
            output="evidence/submission/devpost_submission-contract.json",
            execute_manual_record=True,
            expected_commit=COMMIT,
            approval=DEVPOST_APPROVAL,
            human_evidence=human_relative,
            submission_url="https://devpost.com/software/buildproof-taskmaster",
            submitted_at_utc=SUBMITTED_AT,
            confirmation_id=CONFIRMATION_ID,
            repository_url=REPOSITORY_URL,
            video_url=VIDEO_URL,
            provenance_probe=provenance(),
            provenance_is_test_double=True,
        )
        self.assertEqual(report["evidence_type"], DEVPOST_TYPE)
        self.assertEqual(report["status"], "TEST_DOUBLE_VALIDATED_NOT_EVIDENCE")
        self.assertFalse(report["submission_confirmed"])
        record = report["record"]
        self.assertEqual(record["human_gate_record_sha256"], human["record_sha256"])
        self.assertEqual(
            record["confirmation"]["confirmation_id_sha256"],
            sha256_bytes(CONFIRMATION_ID.encode()),
        )
        self.assertEqual(record["repository_url_sha256"], sha256_bytes(REPOSITORY_URL.encode()))
        self.assertEqual(
            record["video_url_sha256"], sha256_bytes(CANONICAL_VIDEO_URL.encode())
        )
        serialized = canonical_bytes(report).decode()
        self.assertNotIn(CONFIRMATION_ID, serialized)
        self.assertNotIn(REPOSITORY_URL, serialized)
        self.assertNotIn(VIDEO_URL, serialized)
        eligible_view = {
            **report,
            "status": "DEVPOST_SUBMISSION_CONFIRMED",
            "submission_confirmed": True,
            "test_double_used": False,
        }
        self.assertTrue(_validate_submission(eligible_view, record, COMMIT))

    def test_devpost_rejects_tampered_test_double_human_gate(self) -> None:
        relative = "evidence/submission/human_gate_approval-tampered-test-double.json"
        report = capture_human_gate(
            repo_root=self.root,
            output=relative,
            execute_manual_record=True,
            expected_commit=COMMIT,
            approval=HUMAN_APPROVAL,
            input_data=human_data(),
            provenance_probe=provenance(),
            provenance_is_test_double=True,
        )
        report["status"] = "HUMAN_GATE_APPROVED"
        report["human_gate_verified"] = True
        (self.root / relative).write_bytes(canonical_bytes(report) + b"\n")

        with self.assertRaisesRegex(SubmissionGateError, "eligible same-commit"):
            capture_devpost_gate(
                repo_root=self.root,
                output="evidence/submission/devpost_submission-reject-test-double.json",
                execute_manual_record=True,
                expected_commit=COMMIT,
                approval=DEVPOST_APPROVAL,
                human_evidence=relative,
                submission_url="https://devpost.com/software/buildproof-taskmaster",
                submitted_at_utc=SUBMITTED_AT,
                confirmation_id=CONFIRMATION_ID,
                repository_url=REPOSITORY_URL,
                video_url=VIDEO_URL,
                provenance_probe=provenance(),
                provenance_is_test_double=True,
            )

    def test_devpost_negatives_reject_without_eligible_record(self) -> None:
        _, human_relative = make_eligible_human(self.root)
        common = {
            "repo_root": self.root,
            "execute_manual_record": True,
            "expected_commit": COMMIT,
            "approval": DEVPOST_APPROVAL,
            "human_evidence": human_relative,
            "submission_url": "https://devpost.com/software/buildproof-taskmaster",
            "submitted_at_utc": SUBMITTED_AT,
            "confirmation_id": CONFIRMATION_ID,
            "repository_url": REPOSITORY_URL,
            "video_url": VIDEO_URL,
            "provenance_probe": provenance(),
            "provenance_is_test_double": True,
        }
        cases = (
            {"human_evidence": "evidence/submission/missing.json"},
            {"submission_url": "https://attacker.invalid/fake"},
            {"approval": "yes"},
            {"confirmation_id": "token=super-secret-value"},
            {"provenance_probe": provenance(clean=False)},
            {"submission_url": "https://devpost.com/"},
            {"submitted_at_utc": "2026-09-01T00:00:01Z"},
        )
        for index, override in enumerate(cases):
            args = {**common, **override, "output": f"evidence/submission/devpost_submission-negative-{index}.json"}
            with self.subTest(index=index), self.assertRaises(SubmissionGateError):
                capture_devpost_gate(**args)


if __name__ == "__main__":
    unittest.main()
