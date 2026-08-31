# BuildProof zero-cost demo runbook

**Policy:** `ZERO_COST_ONLY`
**Status:** `HOLD` until Gemini Free Tier, Firestore Spark, billing-disabled
state, same-project binding and human terms are independently verified.
**Do not use:** Vertex AI, Cloud Run, Cloud Build, Artifact Registry, paid
trials, credits, billing attachment or budget alerts.

V16 hard-disabled Cloud Run: the retained compatibility stub has
no deployment branch, and `-Execute` exits 64 as `FORBIDDEN_NOT_USED` before
`gcloud`. V17 introduced rejection of `vertex` before Google GenAI SDK
import/client creation, and v18 retains it. Exact `gemini_api` is the only
executable backend, including CLI and capture paths, and F06 readiness rejects
Vertex; historical parsing cannot call the provider.

Legacy verifier marker: `LIVE_PLAN_EXECUTED` names the prior F06 eligible status
only after real evidence; it is not currently observed. The required human gate
and zero-cost live gates remain open.

This runbook prepares two exact live workflows: F06 proves material Gemini plan
choice; F04 proves the full action/interruption/restart/resume/verdict path with
Firestore as material Google Cloud state. Cloud Shell/Web Preview is a private,
ephemeral demo runtime—not production hosting and not GCP proof by itself.

For the v18 candidate these workflows are an acceptance protocol, not an
executable integrated evidence command. The schema-v2 producer supports a no-network
preflight and an internal all-or-nothing injected-seam exercise only. Its real
adapter is explicitly not reviewed and rejects before output reservation,
network or provider action. Do not hand-author a v2 record or infer a live route
from the `--execute-live` flag.

## Evidence labels

| Label | Meaning |
| --- | --- |
| `LOCAL_OFFLINE_ONLY` | Engine/tests/fixtures; not Gemini or GCP evidence |
| `LOCAL_CONTAINER_ONLY` | Manual Podman runtime; not producer PASS or GCP |
| `PENDING_HUMAN_TERMS` | Human must review/accept account or provider terms |
| `PENDING_LIVE_GEMINI` | Real v17 responses were observed but rejected; no qualifying validated-and-executed model plan exists |
| `PASS_REAL_FIRESTORE_OFFLINE_PLANNER` | Real Firestore write/read/same-process resume observed with an offline planner; not integrated Gemini or process-restart evidence |
| `FORBIDDEN_NOT_USED` | Any billable/risk-bearing route; never a fallback |
| `HOLD` | Required fact/action/evidence absent or unsafe |

Never describe tests, a fake client, configuration, Cloud Shell presence or a
console screenshot as live model/cloud proof.

## A. Freeze and local baseline

Start from a new clean clone of the exact candidate commit. Install the pinned
lock, project and tests; then build/verify a source bundle outside the repo.

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --disable-pip-version-check --no-build-isolation --no-deps -e .
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest
.\.venv\Scripts\python.exe -O -m pytest
.\.venv\Scripts\python.exe scripts\verify_release.py --require-clean-git
git diff --check
```

Do not present a local freeze as live Gemini/Firestore or public evidence. The
v18 release is authoritative only when annotated tag
`offline-freeze-2026-08-31-v18` and its sibling external manifest both exist
and agree; this tracked runbook alone claims no v18 commit, freeze or external
binding. The working-tree candidate passed 224 tests and 366 subtests in normal
and optimized Python, with five measured fixtures, four invalid fixtures and
zero invalid-fixture false `PASS` results. These pre-freeze measurements are not
clean-HEAD, fresh-clone or source-bundle evidence. Transfer them to a frozen
release only through the matching pair. The matching readiness report must
record 16 `PASS`, 11 `HOLD`, 0 `UNKNOWN` and overall `HOLD`.

The externally bound v17 release, tag `offline-freeze-2026-08-28-v17`, is
historical. Its clean clone passed 223 tests and 363 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Two later one-call v17 attempts received real Gemini responses but
failed closed as `LIVE_RESPONSE_REJECTED` / `PolicyError`; neither validated or
executed a plan, neither is a `PASS`, neither closes F06, and neither transfers
to v18.

The externally bound v16 release, tag `offline-freeze-2026-08-28-v16`, is
historical. Its clean clone passed 218 tests and 343 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those measurements bind v16 only and cannot be transferred to a later
release.

The externally bound v15 release, tag `offline-freeze-2026-08-28-v15`, is
historical. Its clean clone passed 217 tests and 334 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those measurements bind v15 only and cannot be transferred to a later
release.

The earlier externally bound v14 release, tag
`offline-freeze-2026-08-27-v14`, passed 216 tests and 329 subtests in normal and
optimized Python. Its canonical bundle passed 102/102 checks and recorded five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those measurements bind v14 only and must not be transferred to a later release.
Earlier v13 is independently bound by its existing tag/manifest: its correct
fresh clone passed 194 tests and 235 subtests. Those facts remain historical.
Separately, the parent evidence package records real Firestore persistence and
causal idempotent resume for F04 with an offline deterministic planner.
Same-process execution was operator-observed, not bundle-bound. It is not
Gemini/framework, process-restart, integrated-stack or universal zero-cost
evidence.

The following older history is retained only for traceability:

Historical v2 commit
`ca078683a46c1249e846478d5ed225fda7004dc6` installed in 111.667 seconds;
146 tests and 177 subtests passed. Its out-of-tree report SHA-256 is
`1890995245cbd859a820f8ab626ebc0551f857fbad902baf8e547fee5baaf0cf`;
tag `offline-freeze-2026-08-26-v2` and a verified source bundle bind only that
snapshot.

Earlier offline v4 commit `ec911c3f808143c6083b420cf419e04d48c7322f`, tag
`offline-freeze-2026-08-27-v4`, passed 151 tests and 186 subtests in a fresh
clone and measured `0/4` invalid release fixtures emitting `PASS`. Later code or
documentation changes invalidate its clean-Git/current-HEAD claim.

### A1. Historical local container observation

The external v4 manual record observed a rootless Podman build, non-root
runtime, `/healthz` 200, exact static asset hash and `pip check` success. Its
own record says the official producer remains false. It is not registry,
Gemini, Firestore or Google Cloud evidence.

The bounded prior network phrase was:

```text
I_APPROVE_BUILDPROOF_LOCAL_BUILD_BASE_IMAGE_PULLS_AND_PINNED_PYTHON_DEPENDENCY_DOWNLOADS
```

It covered anonymous base-image pulls and pinned Python dependency downloads
only. It does not authorize any cloud or registry action.

### A2. Historical preflight inventory

The repository retains **seven inert preflights**; no flag means no external
action. Old Cloud Run fields are historical and `FORBIDDEN_NOT_USED`.

```text
F06_held_out_planner_ablation-preflight-PENDING_CAPTURE_ID.json
container_smoke-preflight-PENDING_CAPTURE_ID.json
cloud_run-preflight-PENDING_CAPTURE_ID.json
repository_publication-preflight-PENDING_CAPTURE_ID.json
video_publication-preflight-PENDING_CAPTURE_ID.json
human_gate_approval-preflight-PENDING_CAPTURE_ID.json
devpost_submission-preflight-PENDING_CAPTURE_ID.json
```

The later schema-v2 integrated producer is separate from those seven legacy
preflights. Its default `CONTRACT_PREFLIGHT` performs zero network/provider
actions and remains
`HOLD / CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE`. Complete seam
exercises are internal test doubles
and remain `TEST_DOUBLE_NOT_EVIDENCE`; they are never Gemini, GCP, Firestore,
zero-cost or competition evidence. There is no reviewed all-in-one F06+F04 real
runner in v18. The standalone F06 capture path made the two rejected v17 calls;
their real responses do not turn rejected plans into evidence.

Even a non-seam v2 document whose structure, hashes and timeline recompute is
still `RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE`; default
readiness cannot promote it to provider or submission proof.

## B. Rehearse F04 offline

Offline rehearsal proves only mechanics and shot timing:

```powershell
.\.venv\Scripts\buildproof.exe run `
  --fixture fixtures\F04_stale_readme_command `
  --run-id rehearsal-f04 `
  --state .buildproof\rehearsal.sqlite3 `
  --evidence evidence `
  --planner offline `
  --interrupt-after-task task_01_req_inventory
```

Repeat without the failpoint to resume. Expected final code is `3`, global
`HOLD`, one `RESUME_SKIPPED_COMPLETED_TASK` and three terminal receipts. This
does not qualify the stack.

## C. Human terms and zero-cost project gate

Before any provider call/write, the human operator must confirm from the live
provider pages that:

- the currently visible billing-context AI Studio project is rejected; its
  “Free”/no-prepaid display is not a hard EUR 0 cap;
- a different dedicated project has Cloud Billing disabled;
- Jan confirms in the live provider UI that the Gemini Developer API key belongs
  to the same dedicated Google/Firebase project used by Firestore;
- Firebase is on Spark and no Cloud Billing account is attached;
- Gemini's exact model is available in the Free Tier;
- the required Google/Gemini/Firebase terms are acceptable; and
- Cloud Shell/Web Preview remains private.

The guarded runtime must also require equal configured project values and retain
the same SHA-256 hash for Firestore. This binding is explicitly
`OPERATOR_UI_CONFIRMED_NOT_PROVIDER_VERIFIED`: no key-lookup API or service may
be enabled. If Jan cannot unambiguously confirm the selected project in the UI,
do not call Gemini or write Firestore.

The initial 2026-08-27 read-only AI Studio check performed no click, terms
acceptance, key action or billing change. A different dedicated billing-disabled
project and real Firestore database now exist. Until Jan confirms Firebase
Spark, Gemini Free Tier/key same-project binding and terms, and all gates below
pass, this section still ends in `HOLD`.

The signed-in provider UI must visibly show the selected key/project associated
with Gemini Free Tier and the same project on Firebase Spark with billing
disabled. Sanitize the capture; without this UI observation the full stack is
`HOLD`.

### C1. Billing-disabled probe

Immediately before **and** after each live workflow (F06 and F04), perform a
read-only Cloud Billing project lookup whose only retained output is the
boolean. The accepted normalized result is exactly:

```text
billingEnabled=false
```

There are four required observations: `F06_PRE`, `F06_POST`, `F04_PRE` and
`F04_POST`. Each is timestamped and bound to the same privacy-safe project
alias. `true`, `403`, empty, malformed or `UNKNOWN` blocks before further
writes/model calls. If a post-check fails, the just-recorded workflow is not
eligible evidence and no next workflow begins.

Do not enable an API merely to make the read work. If the independent read-only
probe is unavailable in the existing free project, stop at `HOLD`.

The tracked zero-cost cloud producer is narrower than these workflow-time
requirements: it reads billing before/after an evidence capture of an existing
Firestore run. It proves `FIRESTORE_AND_BILLING_AT_CAPTURE_ONLY`; it makes no
Gemini call/write and does not prove billing during the prior workflow or the
full stack. The factory guard is also a control, not proof until captured live.

### C2. Private project alias

The raw project ID is transient and never printed. The public record retains
only `project-sha256-<first16_sha256_hex>` derived from normalized project ID
bytes. Illustrative input handling:

```powershell
$BuildProofProjectId = Read-Host 'Private dedicated Spark project ID' -AsSecureString
try {
  # Reviewed helper derives the alias in memory and emits no raw identifier.
  $BuildProofProjectAlias = 'project-sha256-<first16_sha256_hex>'
} finally {
  Remove-Variable BuildProofProjectId, BuildProofProjectAlias -ErrorAction SilentlyContinue
}
```

Never put the raw identifier or model credential in a command argument, source,
history, receipt, screenshot, video, email or Devpost.

## D. Prepare the private Cloud Shell runtime

Only after section C passes:

1. Open Cloud Shell in the exact dedicated Spark project.
2. Disable/purge command history for the temporary session.
3. Clone the exact frozen commit and verify its SHA and clean state.
4. Create a temporary venv and install `requirements.lock` plus the project.
5. Inject the model credential through a masked, non-recorded mechanism.
6. Set `BUILDPROOF_GEMINI_BACKEND=gemini_api`,
   `BUILDPROOF_GEMINI_MODEL=gemini-3.5-flash`,
   `BUILDPROOF_LEDGER_BACKEND=firestore` and
   `BUILDPROOF_ENABLE_LIVE_GEMINI=true`; select the exact database and a bounded
   demo namespace.
7. Set `BUILDPROOF_ZERO_COST_PROJECT_ID` exactly equal to
   `GOOGLE_CLOUD_PROJECT`, and set the exact acknowledgement
   `BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL=I_CONFIRM_SAME_PROJECT_GEMINI_FREE_FIREBASE_SPARK_AND_CLOUD_BILLING_DISABLED`.
8. Make one supported, already-authorized Gemini credential available only
   through a masked environment injection. Set
   `BUILDPROOF_PROCESS_INSTANCE_NONCE` to a freshly generated lowercase 64-hex
   value for this process. A local Cloud Shell pattern that does not place the
   value in command history is:

   ```bash
   export BUILDPROOF_PROCESS_INSTANCE_NONCE="$(python -c 'import secrets; print(secrets.token_hex(32))')"
   ```

9. Start the guarded Python UI/API on port 8080 with:
   `python -m uvicorn buildproof.zero_cost_app:create_zero_cost_app --factory --host 127.0.0.1 --port 8080`.
10. Open only the private Web Preview.

Do not use `buildproof.web:app` for the live Firestore lane. The generic app has
no zero-cost Firestore access guard; its `503` is fail-closed behavior and must
not be bypassed.

Configuration is not evidence. Before recording, the UI must clearly label the
model backend, Firestore ledger, zero-cost lane and `PENDING` state. If private
Web Preview fails, remain `HOLD`; do not expose a public endpoint.

`/api/runtime` exposes only the SHA-256 of the process nonce and the binding
`OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE`; it never exposes
the nonce. This is an operator-controlled restart marker, not provider proof.

## E. Live workflow 1 — F06 Gemini materiality

### E1. Preconditions

- the v18 annotated tag and external freeze manifest exist, agree and
  name the exact clean commit verified after these documentation edits;
- human terms accepted;
- Jan UI confirmation and guarded equality/hash match the Firestore project,
  explicitly not provider-verified key metadata;
- Firebase console visibly shows Spark;
- `F06_PRE` independently records `billingEnabled=false`;
- one fresh output path exists; and
- no secret/raw project identifier is being captured.

### E2. Execute exactly one plan

The fixed baseline for F06 selects `smoke.py` and yields the expected negative-
control false `PASS`. The qualifying real Gemini response must instead select
`verify_documented_entrypoint.py` from the same allowlist. Deterministic policy
must validate it, and the engine must execute that exact plan once without
replanning.

The two v17 one-call attempts are disclosed historical failures: both returned
real responses but ended `LIVE_RESPONSE_REJECTED` / `PolicyError`. Do not retry
either v17 clone, combine their outputs, select the better response, or label
either attempt `PASS`. A v18 attempt is eligible only after the material planner
change is frozen and reviewed, and it remains exactly one new call.

Required record:

- exact commit and clean Git provenance;
- `gemini_api`, provider-returned model/response identifier and one call;
- request schema/plan hash without prompt secrets;
- selected direct verifier;
- observed final `HOLD`;
- receipt, result and ledger hashes; and
- zero redactions in the eligible model record.

Run `F06_POST` immediately after. It must independently return
`billingEnabled=false`. Otherwise F06 stays `HOLD` and F04 does not start.

## F. Live workflow 2 — F04 action/interruption/resume

### F1. Preconditions

- F06 and its post-check are eligible;
- `F04_PRE` independently records `billingEnabled=false`;
- Firestore is the selected real ledger, not SQLite/fake;
- the demo namespace is empty and bounded; and
- Cloud Shell process and private Web Preview are visible.

### F2. Continuous critical sequence

Record without a cut:

1. Select `F04_stale_readme_command`.
2. Start; Gemini proposes one bounded plan.
3. Deterministic policy accepts or rejects it.
4. Execute the first task and commit its receipt to Firestore.
5. Trigger the deliberate post-receipt interruption.
6. Show the Firestore checkpoint/document update and the UI interrupted state.
7. Record the first `/api/runtime` process hash, stop the Python process, and
   observe that it exited.
8. Generate a new process nonce, restart the guarded factory and verify the new
   `/api/runtime` hash differs from the first. Reopen the same private Web
   Preview and resume the same run.
9. Show `RESUME_SKIPPED_COMPLETED_TASK` and no duplicate receipt.
10. Execute the direct README entrypoint verifier and expose the hidden stale
    command.
11. Finish `PASS / HOLD / PASS → HOLD` with exact hashes.

The correlated event record must contain exactly one
`START_RUN_RETURNED` and one `RESUME_RUN_RETURNED` for the same run, project
alias, Firestore namespace and frozen commit. Generic request logs do not count.
The two distinct nonce hashes are required for the v2 restart projection, but
remain self-reported application evidence rather than provider attestation.

Run `F04_POST` immediately after. It must independently return
`billingEnabled=false`. If it does not, the capture remains `HOLD` and cannot be
described as a verified zero-cost stack run.

### F3. Schema-v2 sidecar and retry boundary

The v2 contract reserves one global sidecar at
`evidence/live/.integrated_zero_cost_capture.lock.json`. An interrupted or
failed attempt remains `INCOMPLETE_HOLD`; a completed local contract exercise
becomes `COMPLETE_LOCKED_NO_AUTOMATIC_RETRY`. Both states require manual review,
set `manual_recovery_required=true`, and permit zero automatic retries. The
final report is valid only when its report-core hash and the canonical sidecar
bind each other exactly. Never delete, overwrite or retry around this lock
automatically. V18 has no reviewed real integrated adapter capable of producing
this live pair.

## G. Video capture inventory

The final ≤4-minute video must visibly include:

- exact frozen commit/clean state without host/private paths;
- privacy-safe project alias and four billing-disabled observations;
- real F06 provider response metadata and direct verifier selection;
- Cloud Shell terminal showing the actual Python backend process;
- private Web Preview real UI;
- Firestore console documents changing for the same run;
- uninterrupted F04 start → receipt → interruption → process restart → resume;
- distinct start/resume process-nonce hashes, explicitly labelled self-reported;
- `START_RUN_RETURNED`, `RESUME_RUN_RETURNED`, completed-task skip and final
  exact `HOLD`;
- no project ID, key, email, billing identity or unrelated data; and
- a truthful closing boundary: one owned synthetic workflow, no users or
  production claim.

Do not call Cloud Shell a production host. Do not select Vertex AI or Cloud Run
tags. Do not show slides in place of provider/application action.

## H. Cleanup and retention

- Stop the Python process and private Web Preview.
- Remove the private model credential and project variable from the session.
- Delete only the exact bounded demo namespace if the operation is already
  authorized, free and captured; otherwise leave it for the human operator.
- Keep the dedicated project on Spark with Cloud Billing disabled.
- Preserve sanitized hash-bound evidence outside the repo.
- Do not delete broad directories or unrelated Firestore data.

## Abort conditions

Abort before the next external action if:

- any provider requests billing, payment, trial, credits or upgrade;
- project/key/Firestore same-project binding is unverified;
- any pre/post billing lookup is not exact `false`;
- Free Tier/Spark availability is unclear;
- the model is not Gemini 3.5 or newer;
- the frozen v18 F06 capture makes anything other than one new call, or the
  separate F04 workflow makes anything other than one planning call;
- Firestore isn't the selected real ledger;
- project ID or credential could be exposed;
- private Web Preview is unavailable;
- the plan is invalid or replanning would be needed;
- the process nonce is absent, malformed or reused across restart;
- an integrated-capture sidecar already exists or requires manual recovery;
- Firestore writes cannot be correlated to the UI run;
- resume repeats the completed task; or
- final hashes/verdict differ from the capture narrative.

## References

- [Main README](../README.md)
- [Architecture](../docs/ARCHITECTURE.md)
- [Threat model](../docs/THREAT_MODEL.md)
- [Video script](VIDEO_SCRIPT.md)
- [Human gate](HUMAN_GATE_CHECKLIST.md)
