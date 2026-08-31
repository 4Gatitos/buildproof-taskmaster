from __future__ import annotations

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"!?(?:\[[^\]]*\])\(([^)]+)\)")


class DocumentationContractTests(unittest.TestCase):
    def test_zero_cost_environment_template_is_complete_and_fail_closed(self) -> None:
        values: dict[str, str] = {}
        for raw in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            name, value = line.split("=", 1)
            values[name] = value

        self.assertEqual(
            set(values),
            {
                "BUILDPROOF_GEMINI_BACKEND",
                "BUILDPROOF_GEMINI_MODEL",
                "BUILDPROOF_ENABLE_LIVE_GEMINI",
                "GEMINI_API_KEY",
                "BUILDPROOF_LEDGER_BACKEND",
                "BUILDPROOF_FIRESTORE_DATABASE",
                "BUILDPROOF_FIRESTORE_NAMESPACE",
                "GOOGLE_CLOUD_PROJECT",
                "BUILDPROOF_ZERO_COST_PROJECT_ID",
                "BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL",
                "BUILDPROOF_PROCESS_INSTANCE_NONCE",
            },
        )
        self.assertEqual(values["BUILDPROOF_GEMINI_BACKEND"], "gemini_api")
        self.assertEqual(values["BUILDPROOF_GEMINI_MODEL"], "gemini-3.5-flash")
        self.assertEqual(values["BUILDPROOF_LEDGER_BACKEND"], "firestore")
        self.assertEqual(values["BUILDPROOF_FIRESTORE_DATABASE"], "(default)")
        self.assertEqual(
            values["BUILDPROOF_FIRESTORE_NAMESPACE"], "buildproof_demo_v1"
        )
        self.assertEqual(values["BUILDPROOF_ENABLE_LIVE_GEMINI"], "false")
        for name in (
            "GEMINI_API_KEY",
            "GOOGLE_CLOUD_PROJECT",
            "BUILDPROOF_ZERO_COST_PROJECT_ID",
            "BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL",
            "BUILDPROOF_PROCESS_INSTANCE_NONCE",
        ):
            with self.subTest(name=name):
                self.assertEqual(values[name], "")

    def test_required_delivery_documents_exist(self) -> None:
        required = (
            "README.md",
            "LICENSE",
            "THIRD_PARTY_NOTICES.md",
            "docs/architecture.svg",
            "docs/ARCHITECTURE.md",
            "docs/THREAT_MODEL.md",
            "docs/OFFICIAL_RULES_SUMMARY.md",
            "docs/PRIOR_WORK_AND_AI_DISCLOSURE.md",
            "docs/AUTHORSHIP_AND_DECISIONS.md",
            "submission/DEVPOST_SUBMISSION_DRAFT.md",
            "submission/VIDEO_SCRIPT.md",
            "submission/DEMO_RUNBOOK.md",
            "submission/HUMAN_GATE_CHECKLIST.md",
            "submission/HUMAN_GATE_INPUT_TEMPLATE.json",
            "deploy/README.md",
        )
        for relative in required:
            with self.subTest(relative=relative):
                self.assertTrue((ROOT / relative).is_file())

    def test_third_party_inventory_covers_exact_locked_versions(self) -> None:
        locked: dict[str, str] = {}
        for raw in (ROOT / "requirements.lock").read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            name, version = line.split("==", 1)
            locked[name.casefold()] = version

        inventory = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
        rows: dict[str, str] = {}
        for line in inventory.splitlines():
            if not line.startswith("| ") or line.startswith("| ---"):
                continue
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) == 3 and cells[0] != "Package":
                rows[cells[0].casefold()] = cells[1]

        self.assertEqual(rows, locked)
        self.assertNotIn("PENDING_LIVE_EVIDENCE", inventory)

    def test_human_gate_template_is_exact_and_non_authorizing(self) -> None:
        payload = json.loads(
            (ROOT / "submission" / "HUMAN_GATE_INPUT_TEMPLATE.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            set(payload),
            {
                "approved_actions",
                "creative_decisions",
                "cloud_boundary",
                "human_acknowledged",
                "no_credentials_or_identity_numbers",
            },
        )
        self.assertEqual(
            set(payload["approved_actions"]),
            {
                "accounts_terms_identity",
                "billing_budget",
                "live_gemini_call",
                "cloud_build_deploy_teardown",
                "repository_publication",
                "video_publication",
                "final_devpost_submission",
            },
        )
        self.assertTrue(
            all(value is False for value in payload["approved_actions"].values())
        )
        self.assertEqual(
            set(payload["creative_decisions"]),
            {
                "release_friction_story",
                "final_name_and_tagline",
                "gemini_decision_boundary",
                "verdict_semantics",
                "post_receipt_interruption_rationale",
                "fixture_scope_limitation",
                "prior_work_ai_license_confirmation",
            },
        )
        self.assertTrue(
            all(
                isinstance(value, str) and value.startswith("PENDING_JAN")
                for value in payload["creative_decisions"].values()
            )
        )
        self.assertEqual(
            set(payload["cloud_boundary"]),
            {
                "backend",
                "project_alias",
                "region",
                "model_location",
                "eur_max",
                "max_instances",
                "teardown_approved",
            },
        )
        self.assertEqual(payload["cloud_boundary"]["backend"], "gemini_api")
        self.assertEqual(
            payload["cloud_boundary"]["project_alias"],
            "project-sha256-PENDING16",
        )
        self.assertIsNone(payload["cloud_boundary"]["eur_max"])
        self.assertIsNone(payload["cloud_boundary"]["model_location"])
        self.assertEqual(payload["cloud_boundary"]["max_instances"], 1)
        self.assertIs(payload["cloud_boundary"]["teardown_approved"], False)
        self.assertIs(payload["human_acknowledged"], False)
        self.assertIs(payload["no_credentials_or_identity_numbers"], False)

    def test_release_documentation_preserves_fail_closed_live_contract(self) -> None:
        documents = (
            ROOT / "README.md",
            ROOT / "submission" / "DEMO_RUNBOOK.md",
            ROOT / "submission" / "HUMAN_GATE_CHECKLIST.md",
            ROOT / "submission" / "DEVPOST_SUBMISSION_DRAFT.md",
            ROOT / "submission" / "COMPLETION_MATRIX.md",
        )
        for document in documents:
            text = document.read_text(encoding="utf-8")
            with self.subTest(document=document.relative_to(ROOT)):
                self.assertNotIn("GEMINI_API_KEY", text)
                self.assertIn("START_RUN_RETURNED", text)
                self.assertIn("RESUME_RUN_RETURNED", text)
                self.assertRegex(text, r"(?is)private.{0,220}`?HOLD`?")
        combined = "\n".join(
            document.read_text(encoding="utf-8") for document in documents
        )
        self.assertNotIn("start/inspect/resume", combined)
        self.assertNotIn("start, inspect and resume", combined)
        self.assertNotIn("resume/inspect path", combined)
        self.assertIn("seven inert preflights", combined)
        self.assertIn("F06_held_out_planner_ablation-preflight", combined)
        self.assertIn("project-sha256-<first16_sha256_hex>", combined)
        self.assertIn(
            "CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE", combined
        )
        self.assertIn("TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE", combined)
        self.assertIn(
            "RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE",
            combined,
        )
        self.assertIn("INCOMPLETE_HOLD", combined)
        self.assertIn("COMPLETE_LOCKED_NO_AUTOMATIC_RETRY", combined)
        self.assertIn("real integrated runner is not reviewed", combined)
        completion_matrix = (ROOT / "submission" / "COMPLETION_MATRIX.md").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "No same-project Gemini credential/Firestore binding has been observed",
            completion_matrix,
        )
        self.assertIn("explicitly not provider-verified", completion_matrix)

        nonce_documents = (
            ROOT / "README.md",
            ROOT / "deploy" / "README.md",
            ROOT / "submission" / "DEMO_RUNBOOK.md",
            ROOT / "docs" / "ARCHITECTURE.md",
        )
        for document in nonce_documents:
            text = document.read_text(encoding="utf-8")
            with self.subTest(nonce_document=document.relative_to(ROOT)):
                self.assertIn("BUILDPROOF_PROCESS_INSTANCE_NONCE", text)
                self.assertIn(
                    "OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE",
                    text,
                )
        self.assertNotRegex(
            combined,
            r"(?is)(?:authoritative current boundary|current release).{0,100}v1[34]",
        )

    def test_cloud_run_is_hard_disabled_not_merely_policy_forbidden(self) -> None:
        documents = (
            ROOT / "README.md",
            ROOT / "deploy" / "README.md",
            ROOT / "submission" / "COMPLETION_MATRIX.md",
        )
        for document in documents:
            text = document.read_text(encoding="utf-8")
            with self.subTest(document=document.relative_to(ROOT)):
                self.assertIn("FORBIDDEN_NOT_USED", text)
                self.assertRegex(text, r"(?is)Cloud Run.{0,500}no deploy(?:ment)? branch")
                self.assertRegex(
                    text,
                    r"(?is)`-Execute`.{0,220}`FORBIDDEN_NOT_USED`.{0,220}"
                    r"(?:before|without).{0,80}`?gcloud`?",
                )
                self.assertRegex(
                    text,
                    r"(?is)policy prose alone.{0,100}not\s+an\s+execution\s+control",
                )
                self.assertRegex(
                    text,
                    r"(?is)`vertex`.{0,220}before.{0,180}"
                    r"(?:Google GenAI SDK|SDK import).{0,220}client",
                )
                self.assertRegex(
                    text,
                    r"(?is)(?:only executable.{0,100}`gemini_api`|"
                    r"`gemini_api`.{0,100}only executable)",
                )
                self.assertRegex(
                    text,
                    r"(?is)F06 readiness.{0,100}(?:rejects Vertex|"
                    r"accepts only `gemini_api`)",
                )

        script = (ROOT / "deploy" / "deploy_cloud_run.ps1").read_text(
            encoding="utf-8"
        )
        for marker in (
            "FORBIDDEN_NOT_USED",
            "EXECUTION_FORBIDDEN",
            "CLOUD_RUN_ROUTE_HARD_DISABLED_ZERO_COST_ONLY",
            "HISTORICAL_PREFLIGHT_ONLY",
            "NOT_ATTEMPTED_FORBIDDEN_NOT_USED",
            "legacy_confirmation_inputs_ignored",
        ):
            with self.subTest(script_marker=marker):
                self.assertIn(marker, script)
        execute_guard = script.index("if ($Execute)")
        hashing_boundary = script.index("function Get-Sha256Hex")
        self.assertLess(execute_guard, hashing_boundary)
        self.assertRegex(
            script[execute_guard:hashing_boundary],
            r"(?is)FORBIDDEN_NOT_USED.{0,500}exit 64",
        )
        self.assertNotRegex(
            script,
            r"(?im)^\s*&\s*\$Gcloud(?:\.Source)?\b",
        )
        self.assertNotRegex(
            script,
            r"(?im)^\s*gcloud(?:\.cmd|\.exe)?\s+run\s+deploy\b",
        )
        self.assertNotRegex(
            script,
            r"(?is)['\"]run['\"]\s*,\s*['\"]deploy['\"]",
        )
        self.assertNotIn("APPROVE_BUILDPROOF_CLOUD_RUN_DEPLOYMENT", script)

    def test_release_provenance_wording_is_atemporal_and_externally_bound(self) -> None:
        documents = (
            ROOT / "README.md",
            ROOT / "deploy" / "README.md",
            ROOT / "docs" / "ARCHITECTURE.md",
            ROOT / "docs" / "THREAT_MODEL.md",
            ROOT / "docs" / "AUTHORSHIP_AND_DECISIONS.md",
            ROOT / "submission" / "DEMO_RUNBOOK.md",
            ROOT / "submission" / "HUMAN_GATE_CHECKLIST.md",
            ROOT / "submission" / "DEVPOST_SUBMISSION_DRAFT.md",
            ROOT / "submission" / "COMPLETION_MATRIX.md",
            ROOT / "submission" / "VIDEO_SCRIPT.md",
        )
        combined = "\n".join(
            document.read_text(encoding="utf-8") for document in documents
        )
        for document in documents:
            text = document.read_text(encoding="utf-8")
            with self.subTest(release_document=document.relative_to(ROOT)):
                self.assertIn("offline-freeze-2026-08-31-v18", text)
                self.assertIn("offline-freeze-2026-08-28-v17", text)
                self.assertIn("offline-freeze-2026-08-28-v16", text)
                self.assertRegex(
                    text,
                    r"(?is)v18.{0,620}224\s+tests.{0,180}366\s+subtests",
                )
                self.assertRegex(
                    text,
                    r"(?is)(?:externally bound\s+v17\s+release|"
                    r"historical:\s*v17|predecessor measurements historical:\s*v17)"
                    r".{0,420}223\s+tests.{0,180}363\s+subtests",
                )
                self.assertRegex(
                    text,
                    r"(?is)(?:externally bound\s+v16\s+release|"
                    r"historical:\s*v16|predecessor measurements historical:\s*v16)"
                    r".{0,420}218\s+tests.{0,180}343\s+subtests",
                )
                self.assertIn("103/103", text)
                self.assertRegex(
                    text,
                    r"(?is)five(?:\s+measured)?(?:\s+release-safety)?\s+fixtures",
                )
                self.assertRegex(
                    text,
                    r"(?is)four(?:\s+are)?\s+invalid\s+fixtures",
                )
                self.assertRegex(
                    text,
                    r"(?is)zero\s+(?:invalid-fixture\s+)?false\s+`PASS`\s+results",
                )
                self.assertRegex(
                    text,
                    r"(?is)16 `PASS`.{0,120}11 `HOLD`.{0,120}"
                    r"0\s+`UNKNOWN`.{0,120}(?:and\s+)?(?:overall\s+)?`HOLD`",
                )
                self.assertRegex(
                    text,
                    r"(?is)two.{0,120}v17.{0,260}`LIVE_RESPONSE_REJECTED`"
                    r".{0,80}`PolicyError`.{0,320}(?:neither.{0,120}`PASS`|"
                    r"not\s+(?:a\s+)?`PASS`)",
                )
        for stale_phrase in (
            "not-yet-created annotated tag",
            "not yet created",
            "have not been created",
            "do not yet exist",
            "no v18 annotated tag",
            "no v17 annotated tag",
            "tag/manifest pending",
            "future annotated tag",
            "future local annotated tag",
            "future v18 tag",
            "future v17 tag",
            "future external v18",
            "future external v17",
            "future v18 external",
            "future v17 external",
            "future tag and manifest",
            "until its future tag",
            "through the future v18",
            "through the future v17",
            "future v18-or-later",
            "future v17-or-later",
            "future v18 fresh-clone report",
            "future v17 fresh-clone report",
            "new v18 tag",
            "new v17 tag",
            "recompute for v18",
            "recompute for v17",
            "bound to a later freeze",
            "only a new external release manifest",
            "without a new exact-commit",
        ):
            with self.subTest(stale_phrase=stale_phrase):
                self.assertNotIn(stale_phrase, combined.casefold())
        self.assertNotRegex(
            combined,
            r"(?is)(?:create|recompute|resolve).{0,80}v1[78].{0,80}"
            r"(?:tag|manifest|report)|v1[78].{0,120}(?:future|pending|absent|"
            r"not yet|does not exist|later freeze|new external)|"
            r"future.{0,100}v1[78].{0,100}(?:tag|manifest|report)",
        )
        self.assertNotRegex(
            combined,
            r"(?is)(?:current|clean-head|local)\s+v17\s+candidate|"
            r"v17\s+release(?:\s+boundary)?\s+is\s+authoritative|"
            r"matching\s+v17\s+(?:tag|manifest)|v17\s+frozen\s+release|"
            r"v17\s+has\s+no\s+reviewed",
        )
        self.assertIn("offline-freeze-2026-08-31-v18", combined)
        self.assertIn("offline-freeze-2026-08-28-v17", combined)
        self.assertIn("offline-freeze-2026-08-28-v16", combined)
        self.assertIn("offline-freeze-2026-08-28-v15", combined)
        self.assertIn("offline-freeze-2026-08-27-v14", combined)
        self.assertRegex(
            combined,
            r"(?is)v18 release.{0,180}authoritative only when.{0,240}"
            r"tag.{0,180}manifest.{0,120}(?:agree|bind)",
        )
        self.assertRegex(
            combined,
            r"(?is)v18.{0,220}224 tests.{0,120}366 subtests.{0,320}"
            r"five measured fixtures.{0,160}four invalid fixtures"
            r".{0,180}zero (?:invalid-fixture )?false `PASS` results.{0,260}"
            r"16 `PASS`.{0,100}11 `HOLD`.{0,100}0 `UNKNOWN`.{0,100}"
            r"overall `HOLD`",
        )
        self.assertRegex(
            combined,
            r"(?is)(?:externally bound\s+v17\s+release|historical:\s*v17)"
            r".{0,320}223\s+tests.{0,160}363\s+subtests.{0,320}103/103",
        )
        self.assertRegex(
            combined,
            r"(?is)v17.{0,720}five\s+measured\s+fixtures.{0,220}"
            r"four\s+invalid\s+fixtures.{0,220}zero\s+"
            r"(?:invalid-fixture\s+)?false\s+`PASS`\s+results.{0,220}"
            r"bind\s+v17\s+only",
        )
        self.assertRegex(
            combined,
            r"(?is)two.{0,120}v17.{0,260}`LIVE_RESPONSE_REJECTED`"
            r".{0,80}`PolicyError`.{0,320}(?:neither.{0,120}`PASS`|"
            r"not\s+(?:a\s+)?`PASS`)",
        )
        self.assertRegex(
            combined,
            r"(?is)(?:externally bound\s+v16\s+release|historical:\s*v16)"
            r".{0,320}218\s+tests.{0,160}343\s+subtests.{0,320}103/103",
        )
        self.assertRegex(
            combined,
            r"(?is)v16.{0,720}five\s+measured\s+fixtures.{0,220}"
            r"four\s+invalid\s+fixtures.{0,220}zero\s+"
            r"(?:invalid-fixture\s+)?false\s+`PASS`\s+results.{0,220}"
            r"bind\s+v16\s+only",
        )
        self.assertRegex(
            combined,
            r"(?is)(?:externally bound\s+v15\s+release|historical:\s*v15)"
            r".{0,320}217\s+tests.{0,160}334\s+subtests.{0,320}103/103",
        )
        self.assertRegex(
            combined,
            r"(?is)v15.{0,720}five\s+measured\s+fixtures.{0,220}"
            r"four\s+invalid\s+fixtures.{0,220}zero\s+"
            r"(?:invalid-fixture\s+)?false\s+`PASS`\s+results.{0,220}"
            r"bind\s+v15\s+only",
        )
        self.assertIn("216 tests and 329 subtests", combined)
        self.assertIn("canonical bundle passed 102/102", combined)
        self.assertIn(
            "five measured fixtures, four invalid fixtures and zero "
            "invalid-fixture false `PASS` results",
            combined,
        )
        self.assertIn("194 tests and 235 subtests", combined)
        self.assertRegex(
            combined,
            r"(?is)tracked (?:file|document|runbook|checklist|draft|matrix|script)"
            r".{0,80}alone.{0,100}(?:never establishes|claims no|does not claim)",
        )

    def test_historical_snapshot_project_privacy_and_container_scope(self) -> None:
        snapshot_documents = (
            ROOT / "README.md",
            ROOT / "docs" / "AUTHORSHIP_AND_DECISIONS.md",
            ROOT / "docs" / "THREAT_MODEL.md",
            ROOT / "submission" / "DEMO_RUNBOOK.md",
            ROOT / "submission" / "HUMAN_GATE_CHECKLIST.md",
            ROOT / "submission" / "DEVPOST_SUBMISSION_DRAFT.md",
            ROOT / "submission" / "COMPLETION_MATRIX.md",
        )
        historical_commit = "ca078683a46c1249e846478d5ed225fda7004dc6"
        report_sha256 = (
            "1890995245cbd859a820f8ab626ebc0551f857fbad902baf8e547fee5baaf0cf"
        )
        retired_markers = (
            "90cde6b",
            "39.376",
            "66 tests",
            "102 subtests",
            "bec9c15",
        )
        for document in snapshot_documents:
            text = document.read_text(encoding="utf-8")
            with self.subTest(document=document.relative_to(ROOT)):
                self.assertIn(historical_commit, text)
                self.assertIn("111.667", text)
                self.assertIn("146 tests", text)
                self.assertIn("177 subtests", text)
                self.assertIn(report_sha256, text)
                self.assertRegex(text, r"(?is)out-of-tree.{0,500}tag.{0,500}bundle")
                for marker in retired_markers:
                    self.assertNotIn(marker, text)

        command_documents = (
            ROOT / "README.md",
            ROOT / "submission" / "DEMO_RUNBOOK.md",
        )
        exact_container_approval = (
            "I_APPROVE_BUILDPROOF_LOCAL_BUILD_BASE_IMAGE_PULLS_AND_"
            "PINNED_PYTHON_DEPENDENCY_DOWNLOADS"
        )
        for document in command_documents:
            text = document.read_text(encoding="utf-8")
            with self.subTest(document=document.relative_to(ROOT)):
                self.assertNotIn("pending-valid-project-id", text)
                self.assertNotIn("PENDING_JAN_PROJECT_ID", text)
                self.assertIn("Read-Host", text)
                self.assertRegex(
                    text,
                    r"(?i)Remove-Variable\s+(?:BuildProof|buildproof)ProjectId",
                )
                self.assertIn("pinned Python dependency downloads", text)
                self.assertIn(exact_container_approval, text)

        deploy_runbook = (ROOT / "deploy" / "README.md").read_text(
            encoding="utf-8"
        )
        for forbidden_literal in (
            "<PROJECT_ID>",
            "-ProjectId 'PENDING",
            "--project 'PENDING",
            "<SERVICE_ACCOUNT_EMAIL>",
        ):
            self.assertNotIn(forbidden_literal, deploy_runbook)
        for transient_input in (
            "BuildProofProjectId = Read-Host",
            "BuildProofServiceAccount = Read-Host",
            "BuildProofImageUri = Read-Host",
            "BuildProofImageBase = Read-Host",
        ):
            self.assertIn(transient_input, deploy_runbook)
        self.assertRegex(
            deploy_runbook,
            r"(?i)Remove-Variable\s+BuildProofProjectId[^\r\n]*"
            r"BuildProofServiceAccount[^\r\n]*BuildProofImageUri",
        )
        self.assertIn("project alias/hash", deploy_runbook)
        self.assertIn("image-URI hash plus immutable", deploy_runbook)
        self.assertIn("service-account alias/hash", deploy_runbook)
        self.assertIn('jsonPayload.buildproof_event="BUILDPROOF_RUN_OBSERVATION_V1"', deploy_runbook)
        self.assertIn('jsonPayload.action="START_RUN_RETURNED"', deploy_runbook)
        self.assertIn('jsonPayload.action="RESUME_RUN_RETURNED"', deploy_runbook)
        self.assertIn("PENDING_LIVE_CLOUD_RUN_REVISION", deploy_runbook)
        self.assertIn("--order asc", deploy_runbook)
        self.assertNotIn("textPayload:", deploy_runbook)

    def test_authorship_maps_exact_human_creative_fields(self) -> None:
        payload = json.loads(
            (ROOT / "submission" / "HUMAN_GATE_INPUT_TEMPLATE.json").read_text(
                encoding="utf-8"
            )
        )
        authorship = (ROOT / "docs" / "AUTHORSHIP_AND_DECISIONS.md").read_text(
            encoding="utf-8"
        )
        section = authorship.split("## Substantive entrant decisions required", 1)[
            1
        ].split("## Attribution boundary", 1)[0]
        documented_fields = re.findall(
            r"^\d+\. `([a-z][a-z0-9_]*)`:", section, flags=re.MULTILINE
        )
        self.assertEqual(len(documented_fields), 7)
        self.assertEqual(set(documented_fields), set(payload["creative_decisions"]))

    def test_relative_markdown_links_are_self_contained_and_resolve(self) -> None:
        markdown_files = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md")), *sorted((ROOT / "submission").glob("*.md")), ROOT / "deploy" / "README.md"]
        for document in markdown_files:
            for raw in LINK.findall(document.read_text(encoding="utf-8")):
                target = raw.split("#", 1)[0].strip().strip("<>")
                if not target or "://" in target or target.startswith("mailto:"):
                    continue
                resolved = (document.parent / target).resolve()
                with self.subTest(document=document.relative_to(ROOT), target=target):
                    resolved.relative_to(ROOT.resolve())
                    self.assertTrue(resolved.exists())


if __name__ == "__main__":
    unittest.main()
