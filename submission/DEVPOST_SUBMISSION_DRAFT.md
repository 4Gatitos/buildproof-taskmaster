# Devpost submission draft — BuildProof

**Internal status:** `HOLD_DRAFT_NOT_FOR_SUBMISSION`. The public copy below is
written for Devpost, but it must not be pasted or submitted until every live,
human, publication and legal gate in the internal review section is complete.

## Public copy

**BuildProof — Catch the false green before release.**

### Inspiration

A release can look ready until someone follows its README from a clean
environment. A stale command, a missing artifact or a repeated step after a
restart can survive a shallow smoke test. The hard part is not producing another
confidence score. It is showing what ran, what failed and what is still missing.

BuildProof grew from that specific problem. It treats release readiness as an
evidence workflow: choose the right checks, limit what those checks may do,
preserve progress through interruption and refuse to say `PASS` when the proof
is incomplete.

### What it does

BuildProof receives an owned synthetic project fixture and a mandatory
acceptance checklist. It exposes a small inventory of allowed checks to the
planner, validates the proposed dependency graph and runs only declared
commands. Each task produces a receipt tied to its command, logs, artifacts and
place in the run.

The workflow can stop after a receipt is committed and continue from the stored
checkpoint. Completed work is skipped instead of run again. BuildProof then
derives a requirement-level result and one global verdict:

- `PASS` means every mandatory requirement has the expected execution and
  artifact evidence.
- `HOLD` means the run found contrary evidence or crossed a safety boundary.
- `UNKNOWN` means a required check or artifact is missing.

The demo uses two deliberately different fixtures. F04 contains a stale command
in its README and exercises interruption and resume. F06 compares a shallow
fixed baseline with the direct documented-entrypoint check that Gemini is meant
to select. This makes the model's decision visible and testable instead of using
AI as decoration.

### How we built it

BuildProof is a Python workflow engine with stable run and idempotency keys. A
Google GenAI SDK integration accepts a structured Gemini plan. Deterministic
policy decides which commands, paths and artifacts are allowed. The runner
captures redacted output and hashes the evidence it produces.

The ledger interface supports local SQLite rehearsal and Firestore-backed
checkpoints, events and receipts. A FastAPI interface lets the operator start a
run, inspect the interruption, restart the process and resume the same plan. The
live demo is designed to run temporarily in a private Cloud Shell Web Preview;
Cloud Shell is a recording environment, not production hosting.

The repository also contains owned fixtures, release tests, a source-bundle
verifier and a fail-closed readiness auditor. Local controls are never treated
as proof that an external provider action happened.

V16 turned the Cloud Run boundary into an execution control: the retired stub
cannot deploy and `-Execute` exits 64 before `gcloud`. V17 hard-disables Vertex
too: `vertex` is rejected before Google GenAI SDK import/client creation, exact
`gemini_api` is the only executable backend, and F06 readiness rejects Vertex.

### How Gemini and Google Cloud fit

Gemini has one narrow but meaningful job: choose the smallest allowed task graph
that covers the acceptance checklist and the visible project inventory. The
policy layer retains execution authority, and the engine derives verdicts from
the resulting evidence rather than from model confidence.

Firestore is the durable workflow ledger. It stores the plan, checkpoint,
ordered events and receipts needed to reopen a run after the Python process is
stopped. The intended live sequence joins that planner decision to the
Firestore-backed interruption and resume in one visible workflow.

At this draft's evidence cut, the real Firestore run used the offline
deterministic planner. It is reported only as partial Firestore evidence, not as
a combined Gemini-and-Firestore run. The integrated live demonstration is
excluded until a reviewed record exists.

### Challenges

The first challenge was giving Gemini a decision that matters without allowing
model output to authorize arbitrary shell execution. The second was defining a
restart boundary we could state precisely: BuildProof resumes after a durable
receipt, but it does not claim general exactly-once subprocess effects. The
third was keeping every statement tied to one fixture, plan, run and set of
receipts instead of turning a local result into a broad reliability claim.

### Accomplishments

The current local release runs the non-chat workflow: planning contracts, policy
validation, execution, interruption, same-process resume and verdict derivation.
It includes five release-safety fixtures and a held-out planner-choice fixture.
The UI shows the plan, events, receipts and verdict without exposing raw logs or
private project identifiers.

A separate bounded record also shows real Firestore persistence and causal
resume with an offline planner. That is useful infrastructure evidence, but it
is not presented as Gemini or combined-stack evidence.

### Testing

The current v18 working-tree candidate passed **224 tests and 366 subtests** in
normal and optimized Python. The measured release suite contains five fixtures;
four are invalid and none of those four emitted a false `PASS` (`0/4`). These
are pre-freeze local measurements, not clean-HEAD, fresh-clone or source-bundle
evidence. The candidate becomes a frozen release only when its exact commit and
recomputed reports are bound externally. The matching readiness report must
record 16 `PASS`, 11 `HOLD`, 0 `UNKNOWN` and overall `HOLD`.

Two earlier one-call v17 attempts received real Gemini responses but failed
closed as `LIVE_RESPONSE_REJECTED` / `PolicyError`. Neither produced a validated
or executed plan, neither is a `PASS`, neither closes F06, and neither may be
transferred to v18. V18 tightens the single-requirement plan contract without
relaxing deterministic policy; no qualifying v18 live result is claimed.

These measurements cover owned fixtures and the local release only. The `0/4`
result is a release-safety check, not a system-accuracy claim. They do not cover
a combined live Gemini-and-Firestore run, a process restart in that combined
lane or public-hosted artifacts.

### What we learned

A deterministic executor does not make the planner's choice useful; that choice
needs its own falsifiable comparison. Exit code zero is not enough when an
expected artifact is absent. Resume claims also need a named crash boundary and
an observable skip, not just a retry button. Most importantly, configuration is
not evidence: a provider integration counts only when the matching run is
captured and reviewable.

### Data, limitations and safety

BuildProof uses repository-authored synthetic fixtures and acceptance
checklists. It uses no personal, customer or production data, and it is not an
arbitrary-repository service. Firestore is mutable, so its hash chain is a
tamper-evident run record rather than a signed provider attestation. We claim no
users, customers, savings, adoption, security certification or production
validation.

### Prior work and AI assistance

OpenAI Codex assisted with research, implementation, testing, red-team review,
UI work and documentation. The project makes no claim of unaided human
authorship; incorporated prior work, licensing and the assistance boundary are
documented in the repository.

### What's next

Next comes a frozen, single-call v18 F06 capture and a reviewed integrated F04
restart/resume path. After that, BuildProof can compare more held-out plans and
test more owned release workflows without widening the execution policy.

---

## Internal review controls — do not paste into Devpost

### Basic fields

| Field | Internal value |
| --- | --- |
| Project name | BuildProof |
| Tagline | Catch the false green before release. |
| Category | Taskmaster |
| Project start date | 2026-08-10 — earliest dated BuildProof design artifacts; executable repository began with commit `2bb8f9d…` on 2026-08-26 |
| Team / representative | `PENDING_JAN_IDENTITY_REVIEW` |
| Repository URL | `PENDING_PUBLIC_OR_JUDGE_ACCESSIBLE_REPOSITORY` |
| Demo video URL | `PENDING_PUBLIC_YOUTUBE_OR_VIMEO_AT_MOST_4_MINUTES` |
| Try-it-out URL | Omit unless a truthful, stable and approved public URL exists |
| Architecture image | [Architecture PNG](../docs/architecture.png) ([editable SVG](../docs/architecture.svg)) |
| License | MIT file exists; final rights and publication approval remain pending |

The authenticated form is authoritative. Unknown mandatory fields remain
`HOLD`; never infer identity, eligibility, dates or declarations.

### Built-with and zero-cost gate

Select Gemini 3.5 Flash, Google GenAI SDK and Google Cloud Firestore only after
the matching live evidence exists. Do not select Vertex AI, Cloud Run, Cloud
Build or Artifact Registry; they are `FORBIDDEN_NOT_USED`. Cloud Shell may be
named only as the temporary private recording runtime.

The permitted lane is Gemini Developer API Free Tier plus Firestore in a
dedicated Firebase Spark project with Cloud Billing disabled. Jan must review
the relevant account and provider terms. The signed-in UI must show the model
credential and Firestore on the same project; the guarded runtime must retain
only the privacy-safe `project-sha256-<first16_sha256_hex>` alias. This binding
is operator-confirmed, not provider-verified key metadata.

Independent read-only checks immediately before and after both F06 and F04 must
return exactly `billingEnabled=false`. A `403`, `UNKNOWN`, `true`, empty or
malformed response stops before the next call or write. If the private preview
or zero-cost condition cannot be verified, keep `HOLD`; never publish a fallback
endpoint or activate billing, a card, trial or credits.

### Required live record

V18 has no reviewed real integrated runner. Its schema-v2 producer creates a
no-network preflight; injected seams are `TEST_DOUBLE_NOT_EVIDENCE`. The real
adapter rejects before output reservation, network or provider action. A
preflight, test double or self-authored JSON must never become a live claim.
The separate F06 capture path made two real one-call v17 requests, but both
responses were rejected by deterministic policy and are not qualifying records.

The qualifying record must show:

- exactly one new real Free Tier Gemini call for frozen v18 F06, selecting and
  executing the same direct-verifier plan once; and
- only after eligible F06, one separate F04 Gemini planning call followed by a
  durable receipt, process stop, process restart and resume. The F04 call is
  not an F06 retry;
- one `START_RUN_RETURNED`, one `RESUME_RUN_RETURNED` and one
  `RESUME_SKIPPED_COMPLETED_TASK` for the same F04 run;
- correlated UI and Firestore records with exact receipt and ledger hashes;
- different privacy-safe process hashes labelled
  `OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE`; and
- the canonical sidecar state, with `INCOMPLETE_HOLD` or
  `COMPLETE_LOCKED_NO_AUTOMATIC_RETRY` sent to manual review and no automatic
  deletion or retry.

The final record must not turn `CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE`,
`TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE` or
`RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE` into qualifying
evidence.

### Provenance note retained for audit

Historical v2 commit `ca078683a46c1249e846478d5ed225fda7004dc6`
installed in 111.667 seconds; 146 tests and 177 subtests passed. Its out-of-tree
report SHA-256 is
`1890995245cbd859a820f8ab626ebc0551f857fbad902baf8e547fee5baaf0cf`;
the tag and verified source bundle bind only that historical snapshot.

The v18 release boundary is authoritative only when annotated tag
`offline-freeze-2026-08-31-v18` and the external manifest exist and agree. This
tracked draft alone does not claim or establish that binding. The working-tree
candidate passed 224 tests and 366 subtests in both Python modes, with five
measured fixtures, four invalid fixtures and zero false `PASS` results; those
pre-freeze values are not a clean-clone or source-bundle claim.

The externally bound v17 release, tag `offline-freeze-2026-08-28-v17`, is
historical. Its clean clone passed 223 tests and 363 subtests in both Python
modes, canonical verification covered 103/103 source entries, and its five
measured fixtures included four invalid fixtures with zero false `PASS` results.
Those facts bind v17 only and cannot be transferred to v18. The two later v17
`LIVE_RESPONSE_REJECTED` / `PolicyError` attempts are not part of the freeze and
are not a `PASS`.

The externally bound v16 release, tag `offline-freeze-2026-08-28-v16`, is
historical. Its clean clone passed 218 tests and 343 subtests in both Python
modes, canonical verification covered 103/103 source entries, and its five
measured fixtures included four invalid fixtures with zero false `PASS` results.
Those facts bind v16 only and cannot be transferred to a later release.

The externally bound v15 release, tag `offline-freeze-2026-08-28-v15`, is
historical. Its clean clone passed 217 tests and 334 subtests in both Python
modes, canonical verification covered 103/103 source entries, and its five
measured fixtures included four invalid fixtures with zero false `PASS` results.
Those facts bind v15 only and cannot be transferred to a later release.

The earlier externally bound v14 release, tag `offline-freeze-2026-08-27-v14`, passed 216
tests and 329 subtests in both Python modes, canonical 102/102 bundle checks,
and five measured fixtures with four invalid and zero false `PASS` results.
Those facts bind v14 only. Earlier v13 remains historical with 194 tests and
235 subtests in its correct fresh clone. If the public text changes, the
publishable commit must receive its own matching fresh-clone report, tag,
manifest and bundle.

### Final transfer gate

Before copying the public section, Jan must review the personal story,
authorship, AI disclosure, limitations and every form field. Repository
and video URLs must be accessible as required. The video must be at most four
minutes and must pass a frame-by-frame privacy review.

Remove a `PENDING` marker only with evidence. The readiness auditor must no
longer report either
`NO_SUPPORTED_RECOMPUTABLE_ZERO_COST_CAPTURE_SCHEMA` or
`RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE`. Jan must review
the authenticated form and personally authorize the irreversible send. Save
the receipt, ID, time and artifact hashes; without a receipt, record
`SUBMISSION_UNKNOWN`, never success.
