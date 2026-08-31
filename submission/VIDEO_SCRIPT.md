# BuildProof demo video script

**Target:** 3:28; hard stop 3:50. Devpost limit: four minutes.
**Status:** `PENDING_LIVE / PENDING_HUMAN_TERMS / PENDING_PUBLICATION`.

This is a future recording script, not evidence that the integrated demo exists.
Use the narration only after the matching live Gemini and Firestore records have
passed the reviewer gate. The v18 working-tree candidate verifies the local
engine with 224 tests and 366 subtests in both Python modes; these are pre-freeze
measurements, not clean-HEAD or fresh-clone evidence. The v18 release is
authoritative only when its tag and external manifest exist and agree. The
separate real Firestore run used an offline planner. Two one-call v17 attempts
received real Gemini responses but failed closed as `LIVE_RESPONSE_REJECTED` /
`PolicyError`; neither is a `PASS`, neither closes F06, and neither supplies the
successful shots or narration below. Qualifying live Gemini plan
validation/execution remains `HOLD`; the two rejected v17 responses remain
disclosed attempt evidence only.

## Storyboard and narration

### 0:00–0:08 — Cold open: the failure

**Screen:** Final F04 result. Highlight the stale README command and global
`HOLD`.

**Narration:**

> “This release looks ready. Its documented command is wrong.”

### 0:08–0:20 — Cold open: why Gemini matters

**Conditional shot — use only after eligible v18 F06. Screen:** Side-by-side F06 comparison. The fixed baseline selects `smoke.py`
and returns `PASS`; the live record selects
`verify_documented_entrypoint.py` and returns `HOLD`.

**Narration:**

> “A shallow smoke check passes. Gemini chooses the direct verifier, and
> BuildProof catches the failure.”

### 0:20–0:30 — Cold open: restart preview

**Screen:** Three quick shots: receipt committed, Python process stopped, resume
skips the completed task.

**Narration:**

> “Then I stop the process. Firestore keeps the receipt, and BuildProof resumes
> without rerunning completed work.”

### 0:30–0:48 — How it works

**Screen:** Architecture diagram focused on Gemini → policy → engine → Firestore
→ verdict.

**Narration:**

> “Gemini proposes the task graph. Deterministic policy decides what may run.
> Firestore stores checkpoints and receipts, and the evidence produces PASS,
> HOLD or UNKNOWN.”

### 0:48–1:10 — The model makes a testable choice

**Screen:** Return to F06. Show the planner-visible inventory, fixed baseline,
v18-capture call counter (`1`), with the two rejected v17 attempts disclosed
separately, accepted Gemini plan and same-plan hash.

**Narration:**

> “F06 tests whether the model changes the evidence path. The fixed baseline
> picks a smoke check. One Gemini Free Tier call picks the documented-entrypoint
> verifier. Policy validates that plan, and the same plan runs once without
> replanning.”

### 1:10–1:25 — Real demo context

**Screen:** Cloud Shell terminal running the guarded Python app, private Web
Preview and a narrow Firestore console pane. Show only the project alias. Small
caption: `private demo runtime · not production hosting`.

**Narration:**

> “The app is running in a private Cloud Shell preview. Firestore holds this
> run's plan, checkpoint, events and receipts.”

### 1:25–1:55 — Plan, execute and interrupt

**Conditional shot — use only after eligible v18 F06 and reviewed F04 adapter.
Screen:** Start F04. Show the accepted plan, first task, committed receipt and
intentional interruption in one continuous sequence. Keep the run ID visible.

**Narration:**

> “For F04, Gemini sees a limited project inventory and proposes an allowed
> plan. The first task runs, its receipt reaches Firestore, and BuildProof stops
> at the deliberate failpoint.”

### 1:55–2:15 — Stop and restart the process

**Screen:** Show the Firestore checkpoint, stop Python, start a new Python
process and reopen the same run. Show different privacy-safe `/api/runtime`
process hashes. Caption: `self-reported process hash · raw nonce never shown`.

**Narration:**

> “I stop the Python process, start a new one and reopen the same run. The
> process hash changes, while the Firestore checkpoint stays in place.”

### 2:15–2:43 — Resume and expose the stale command

**Screen:** Resume. Highlight `RESUME_SKIPPED_COMPLETED_TASK`, unchanged receipt
count for the first task, direct verifier failure and final verdict.

**Narration:**

> “Resume loads the stored plan and skips the completed task, so its receipt is
> not duplicated. The direct verifier then exposes the stale README command.
> BuildProof returns PASS, HOLD, PASS—and one global HOLD.”

### 2:43–3:03 — Match the app to Firestore

**Screen:** App and Firestore side by side for the same alias and run ID.
Highlight one `START_RUN_RETURNED`, one `RESUME_RUN_RETURNED`, ordered events,
three terminal receipts and the ledger head.

**Narration:**

> “Here is the same run in the app and Firestore: one start, one resume, ordered
> events, three receipts and one ledger head.”

### 3:03–3:18 — State the measured scope

**Screen:** Simple card: `owned synthetic fixtures · 0/4 invalid fixtures
emitted PASS · no production claim`.

**Narration:**

> “Across four invalid synthetic fixtures, none produced PASS. This is a safety
> check on our fixtures, not a general accuracy result.”

### 3:18–3:28 — Close

**Screen:** BuildProof, “Catch the false green before release.” and the
repository URL after publication.

**Narration:**

> “BuildProof shows what ran, what failed and what still cannot be proven.”

---

## Reviewer gate — not narration

Do not record until all items below are reviewer-verified. If any item is
missing, ambiguous, `403`, `UNKNOWN`, billable or unsafe to redact, keep
`HOLD`.

### Release and provider record

- Record the exact commit bound by annotated tag
  `offline-freeze-2026-08-31-v18`, its matching external manifest, clean-clone
  report and source bundle. The tracked script alone does not claim that the
  recorded checkout matches them. Before that binding, the local v18
  working-tree measurements are 224 tests and 366 subtests in normal and
  optimized Python, five measured fixtures, four invalid fixtures and zero
  invalid-fixture false `PASS` results; they are not clean-clone or
  source-bundle evidence. Its matching readiness report must record 16 `PASS`,
  11 `HOLD`, 0 `UNKNOWN` and overall `HOLD`.
- Keep predecessor measurements historical: v17
  (`offline-freeze-2026-08-28-v17`) passed 223 tests and 363 subtests in both
  Python modes, canonical 103/103 source entries, five measured fixtures, four
  invalid fixtures and zero invalid-fixture false `PASS` results. Those facts
  bind v17 only and cannot be transferred to v18. Its two later
  `LIVE_RESPONSE_REJECTED` / `PolicyError` attempts are not part of the freeze,
  are not a `PASS` and cannot be edited into a successful F06 sequence. The
  externally bound v16 release (`offline-freeze-2026-08-28-v16`) passed 218
  tests and 343 subtests in both Python modes, canonical 103/103 source entries,
  five measured fixtures, four invalid fixtures and zero invalid-fixture false
  `PASS` results. Those facts bind v16 only and cannot be transferred to a later
  release. V15
  (`offline-freeze-2026-08-28-v15`) passed 217 tests and 334 subtests in both
  Python modes, canonical 103/103 source entries, five measured fixtures, four
  invalid fixtures and zero invalid-fixture false `PASS` results. Those facts
  bind v15 only and cannot be transferred to a later release. V14
  (`offline-freeze-2026-08-27-v14`) passed 216 tests and 329 subtests in both
  Python modes, canonical 102/102 checks, five measured fixtures, four invalid
  fixtures and zero invalid-fixture false `PASS` results. Earlier v13 remains
  historical with 194 tests and 235 subtests in its correct fresh clone.
- Capture `F06_PRE`, `F06_POST`, `F04_PRE` and `F04_POST` as independent
  read-only `billingEnabled=false` observations tied to one project alias.
- Jan must confirm in the signed-in provider UI that the model credential and
  Firestore use the same dedicated Firebase Spark project. Label the result
  `OPERATOR_UI_CONFIRMED_NOT_PROVIDER_VERIFIED`.
- Never show the raw project ID, model credential, email, avatar, account or
  billing identity. Retain only `project-sha256-<first16_sha256_hex>`.
- The F06 record must contain one new v18 Gemini response and show that its
  exact validated plan selected and executed the direct verifier without
  replanning.
- The F04 record must continuously show plan, durable receipt, interruption,
  process stop, process restart, resume, skip and final `HOLD`.
- The start and resume process hashes must differ and remain labelled
  `OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE`; they are not
  provider attestation.
- Any integrated report must agree with the canonical sidecar. A preflight,
  injected seam, self-authored JSON, `INCOMPLETE_HOLD` or mismatched sidecar is
  not live evidence.

### Zero-cost and service boundary

The only permitted lane is Gemini Developer API Free Tier through Google GenAI
SDK plus Firestore in Firebase Spark. The Python UI may run temporarily in a
private Cloud Shell Web Preview. Vertex AI, Cloud Run, Cloud Build, Artifact
Registry, trials, credits and billable activation are `FORBIDDEN_NOT_USED`.
V16 hard-disabled Cloud Run: the retained stub has no deploy branch and
`-Execute` exits 64 before `gcloud`. V17 introduced rejection of `vertex`
before Google GenAI SDK import/client creation, and v18 retains it; exact
`gemini_api` is the only executable backend, including CLI/capture paths, and
F06 readiness rejects Vertex.

The same-project and four billing observations belong on screen as compact
evidence, not as spoken legal language. The video must not describe Cloud Shell
as hosting, the Firestore/billing helper as a Gemini run, or a local fixture
result as provider evidence.

### Privacy and continuity review

Reject the take if:

- it reaches four minutes;
- a key, raw project ID, identity, billing datum, host path or unrelated
  Firestore document appears;
- the first 30 seconds omit the F06 contrast or F04 restart preview;
- a cut hides the F04 receipt-to-resume sequence;
- Firestore cannot be matched to the UI run;
- completed work runs twice;
- model-call count or same-plan execution is unclear;
- either process hash is missing or the two hashes match; or
- any pending, local or simulated fact is narrated as live.

Retired verifier markers are retained only for document compatibility: the old
target was `3:50`, and `eligible_f06_materiality=true` was an expected producer
field. Neither is an observed current fact.

## Related files

- [Demo runbook](DEMO_RUNBOOK.md)
- [Architecture](../docs/ARCHITECTURE.md)
- [Threat model](../docs/THREAT_MODEL.md)
- [Devpost draft](DEVPOST_SUBMISSION_DRAFT.md)
