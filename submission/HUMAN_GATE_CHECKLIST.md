# BuildProof grouped human gate — zero-cost lane

**Status:** `PENDING_HUMAN_TERMS / PENDING_CREATIVE_DECISIONS /
PENDING_PUBLICATION_SUBMISSION`.

This checklist separates Jan's decisions from the technical evidence a reviewer
must verify. Jan does not need to certify hashes, event counts or capture
schemas. His response cannot authorize cost: any billing account, card, paid
trial, credits, upgrade or uncertain route remains `HOLD`.

Never send credentials, raw project IDs, identity numbers, cards or billing data
in a reply. Jan must enter any existing model credential himself through a
masked local provider/runtime mechanism.

## Part A — decisions for Jan

### 1. Eligibility, identity and terms

- [ ] I confirm the entrant/team identity and that every participant is
  eligible.
- [ ] I reviewed the current Official Rules, privacy/publicity terms and Devpost
  account terms.
- [ ] I personally handled any required Google AI Studio/Gemini, Firebase,
  Cloud Shell and Devpost login or terms acceptance.
- [ ] I reviewed the dedicated Firebase Spark project in the signed-in provider
  UI and confirmed that no billing account, card, paid trial, credits or upgrade
  is attached or activated.
- [ ] I understand that an unknown mandatory declaration remains `HOLD`.

### 2. Creative decisions

Jan should answer these in his own words:

1. `release_friction_story` — What release problem did you encounter, and why
   did it matter?
2. `gemini_decision_boundary` — What may Gemini choose, and what does policy
   still control?
3. `verdict_semantics` — What do `PASS`, `HOLD` and `UNKNOWN` mean in plain
   English?
4. `post_receipt_interruption_rationale` — Why does the demo stop only after a
   receipt is committed?
5. `fixture_scope_limitation` — What does the `0/4` result cover, and what does
   it not cover?
6. `prior_work_ai_license_confirmation` — What prior work and AI assistance
   must be disclosed, who owns the rights and is MIT publication approved?

The working recommendation is **BuildProof** with the tagline **“Catch the false
green before release.”**

- [ ] `final_name_and_tagline` — Jan approves that exact public name and tagline.

- [ ] Every answer is substantive, truthful and reviewed by Jan.
- [ ] Jan can explain the architecture and zero-cost constraint without reading
  generated marketing copy verbatim.

### 3. Authorship, prior work, AI and license

- [ ] I reviewed the complete Git history and confirmed that work used in the
  submission was created during the allowed period or properly disclosed.
- [ ] I approve the explicit disclosure that OpenAI Codex assisted with
  research, implementation, testing, red-team review, UI work and
  documentation.
- [ ] I confirmed the source, ownership or authorization of every fixture,
  screenshot and incorporated prior-work element.
- [ ] I approve MIT licensing of the new BuildProof source and confirm that
  third-party notices match the locked dependencies.
- [ ] I reviewed the public bundle and found no sensitive private workspace
  material.

### 4. Repository publication

- [ ] I approve the exact repository content and its visibility.
- [ ] If private, the required judge accounts have verified access; I understand
  that an automated public-only check may still remain `HOLD`.
- [ ] If public, anonymous access resolves to the exact frozen commit.

### 5. Video publication

- [ ] I approve the exact video and public YouTube/Vimeo upload; duration is no
  more than four minutes.
- [ ] Frame-by-frame and audio review found no credential, raw project ID,
  email, account identity, billing data, host path or unrelated Firestore data.
- [ ] The first 30 seconds show the F06 contrast and F04 interruption/resume
  preview, and the critical F04 sequence later remains continuous and legible.
- [ ] The video calls `0/4` a scoped synthetic result and claims no users,
  savings or production validation.

### 6. Final Devpost send

- [ ] I reviewed the authenticated form and confirmed the category, project
  start date, team identity and eligibility.
- [ ] Built-with tags include only technology supported by the final observed
  record. Vertex AI, Cloud Run and Cloud Shell-as-hosting are absent.
- [ ] Repository and video URLs are exact and accessible as required; a private
  Web Preview is not used as a hosted-project URL.
- [ ] Prior work, Codex assistance, data sources and limitations are disclosed.
- [ ] Every placeholder was removed only after evidence review.
- [ ] I personally authorize the final irreversible send after reviewing the
  completed form.
- [ ] The submission receipt, ID, time and artifact hashes will be saved. Without
  a receipt, the result is `SUBMISSION_UNKNOWN`, never success.

## One grouped response from Jan

Jan may answer once without including credentials or private identifiers:

```text
BUILDPROOF ZERO-COST HUMAN GATE

Eligibility, identity and terms reviewed: YES / NO
Creative answers, public name and tagline reviewed and explainable: YES / NO
Authorship, prior work, Codex disclosure and MIT license reviewed: YES / NO
Repository publication approved: YES / NO
Video publication approved: YES / NO
Final Devpost send approved after completed-form review: YES / NO

final_name_and_tagline: BuildProof / Catch the false green before release. — APPROVE / REVISE: ...
release_friction_story: ...
gemini_decision_boundary: ...
verdict_semantics: ...
post_receipt_interruption_rationale: ...
fixture_scope_limitation: ...
prior_work_ai_license_confirmation: ...

I confirm no cost, billing, card, trial, credits or paid activation is authorized.
```

A `YES` records only Jan's decision. It does not replace the technical evidence
below or turn an unknown fact into approval.

---

## Part B — reviewer-verified technical gate

This part is verified from the exact artifacts. It is not answered from memory
and is not part of Jan's grouped response.

### Release and current evidence

- [ ] The recorded checkout matches the exact commit, annotated tag, external
  manifest, fresh-clone report and source bundle.
- [ ] The current offline candidate facts are reported exactly: the v18
  working tree passed 224 tests and 366 subtests in normal and optimized Python,
  and its five measured fixtures contained four invalid fixtures with zero false
  `PASS` results. These are not clean-HEAD, fresh-clone or source-bundle facts.
- [ ] The matching readiness report records exactly 16 `PASS`, 11 `HOLD`, 0
  `UNKNOWN` and overall `HOLD`.
- [ ] Those measurements are labelled local/offline and are not presented as
  Gemini, Firestore, process-restart or production evidence.

V18 has no reviewed integrated live runner. Its schema-v2 public CLI creates a
no-network `CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE`; injected-seam
exercises are `TEST_DOUBLE_NOT_EVIDENCE`. The real adapter rejects before output
reservation, network or provider action. Readiness remains `HOLD` until a future
reviewed evidence binding exists; code, configuration, tests and self-authored
JSON are not historical provider evidence.

Two standalone one-call v17 attempts did reach real Gemini, but both failed
closed as `LIVE_RESPONSE_REJECTED` / `PolicyError`. Neither validated or
executed a plan, neither is a `PASS`, neither closes F06, and neither may be
transferred to v18 or selected as the better of multiple responses.

### Same-project and zero-cost record

- [ ] The signed-in provider UI shows the selected model credential on Gemini
  Free Tier and Firestore on the same dedicated Firebase Spark project with
  Cloud Billing disabled.
- [ ] The guarded runtime enforces equal local project values and retains only
  `project-sha256-<first16_sha256_hex>`.
- [ ] The binding is labelled
  `OPERATOR_UI_CONFIRMED_NOT_PROVIDER_VERIFIED`; ambiguity remains `HOLD`, and
  no lookup API is enabled merely to close the gate.
- [ ] Independent read-only checks immediately before and after F06 return
  exactly `billingEnabled=false`.
- [ ] Independent read-only checks immediately before and after F04 return
  exactly `billingEnabled=false`.
- [ ] A `403`, empty, malformed, `true` or `UNKNOWN` response stops before the
  next call or write and invalidates the affected capture.
- [ ] No card, billing account, trial, credits, upgrade or billable service is
  activated. Vertex AI, Cloud Run, Cloud Build and Artifact Registry remain
  `FORBIDDEN_NOT_USED`.
- [ ] The retained Cloud Run stub has no deployment branch: `-Execute` exits 64
  before `gcloud`. V17 rejects `vertex` before Google GenAI SDK import/client
  creation; exact `gemini_api` is the only executable backend and F06 readiness
  rejects Vertex.

The `HUMAN_GATE_INPUT_TEMPLATE.json` is non-authorizing: every action is false,
its cloud boundary fixes exact `gemini_api`, and `model_location` is null because
Vertex is hard-disabled. Its `EUR_MAX` field is retired; a monetary ceiling
never authorizes spend.

### Live F06 and F04 record

- [ ] For the frozen v18 candidate, F06 makes exactly one new real Free Tier
  Gemini call; the two rejected v17 calls remain separately disclosed and are
  not counted as v18 evidence. Its returned exact plan selects and executes the
  direct verifier without replanning and finishes at the observed `HOLD`.
- [ ] The F06 record retains provider-safe response metadata plus plan, result,
  receipt and ledger hashes without secrets.
- [ ] After eligible F06, F04 makes one separate real Gemini planning call and
  uses the real Firestore ledger. This is a different workflow, not an F06
  retry.
- [ ] F04 continuously shows start, committed receipt, interruption, Python
  process restart, idempotent resume and final `PASS / HOLD / PASS → HOLD`.
- [ ] Firestore and the UI show the same privacy-safe run ID and correlated
  document updates.
- [ ] Exactly one `START_RUN_RETURNED` and one `RESUME_RUN_RETURNED` exist for
  that run.
- [ ] Resume emits `RESUME_SKIPPED_COMPLETED_TASK` and does not duplicate the
  completed receipt.
- [ ] Each process receives a fresh lowercase 64-hex nonce; only different
  hashes labelled `OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE`
  are retained.
- [ ] Cloud Shell/Web Preview is described only as a private ephemeral demo
  runtime. If private access fails, keep `HOLD`; never auto-publish.
- [ ] The guarded process uses the reviewed zero-cost app factory, exact
  Gemini/API/model/Firestore settings and masked existing credential. The
  generic app is not used to bypass a safety stop.
- [ ] The Firestore/billing helper is described only as at-capture evidence, not
  as Gemini, during-run billing proof or full-stack evidence.

### Integrated record and retry boundary

- [ ] Any integrated report agrees with the canonical repository-wide sidecar.
- [ ] `INCOMPLETE_HOLD` or `COMPLETE_LOCKED_NO_AUTOMATIC_RETRY` triggers manual
  review, with `automatic_retry_count=0` and no automatic deletion or retry.
- [ ] Readiness no longer reports
  `NO_SUPPORTED_RECOMPUTABLE_ZERO_COST_CAPTURE_SCHEMA`,
  `TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE` or
  `RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE` as a blocking
  state.

## Provenance retained for audit

Historical v2 commit `ca078683a46c1249e846478d5ed225fda7004dc6`
installed in 111.667 seconds; 146 tests and 177 subtests passed. Its out-of-tree
report SHA-256 is
`1890995245cbd859a820f8ab626ebc0551f857fbad902baf8e547fee5baaf0cf`;
its tag and verified source bundle bind only that historical snapshot.

The v18 release is authoritative only when annotated tag
`offline-freeze-2026-08-31-v18` and its sibling external manifest exist and
agree. This tracked checklist alone does not claim or establish that binding.

The externally bound v17 release, tag `offline-freeze-2026-08-28-v17`, is
historical. Its clean clone passed 223 tests and 363 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those facts bind v17 only and cannot be transferred to v18. The two
later rejected Gemini attempts are not part of that freeze and are not a
`PASS`.

The externally bound v16 release, tag `offline-freeze-2026-08-28-v16`, is
historical. Its clean clone passed 218 tests and 343 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those facts bind v16 only and cannot be transferred to a later release.

The externally bound v15 release, tag `offline-freeze-2026-08-28-v15`, is
historical. Its clean clone passed 217 tests and 334 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those facts bind v15 only and cannot be transferred to a later release.

The earlier externally bound v14 release, tag
`offline-freeze-2026-08-27-v14`, is the source of its historical 216-test,
329-subtest, 102/102, five-fixture, four-invalid-fixture and zero-false-`PASS`
facts. Those measurements bind v14 only. Earlier v13 remains historical with
194 tests and 235 subtests in its correct fresh clone. All local facts leave the
live and human gates open.

## References

- [Official rules summary](../docs/OFFICIAL_RULES_SUMMARY.md)
- [Authorship and decisions](../docs/AUTHORSHIP_AND_DECISIONS.md)
- [Threat model](../docs/THREAT_MODEL.md)
- [Demo runbook](DEMO_RUNBOOK.md)
- [Devpost draft](DEVPOST_SUBMISSION_DRAFT.md)
