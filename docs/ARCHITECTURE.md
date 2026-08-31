# BuildProof architecture

**Documentation cut:** 2026-08-31
**Release policy:** `ZERO_COST_ONLY`
**Evidence state:**
`PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_LIVE_GEMINI`. The observed
Firestore workflow used model `NONE` and framework `NONE`; it is not eligible
cumulative-stack evidence.

Here `HOLD_LIVE_GEMINI` means no qualifying validated-and-executed Gemini plan;
it does not mean that no provider response occurred. Two v17 responses were
observed and rejected fail-closed.

Compatibility note: `Gemini 3.5+` is the historical/official minimum marker;
the candidate exact model remains `gemini-3.5-flash`. Historical Cloud Run
markers are `FORBIDDEN_NOT_USED`.

BuildProof is a bounded workflow agent, not a chatbot. Gemini may propose a
dependency graph; deterministic policy decides which declared commands may run
and the engine derives `PASS`, `HOLD`, or `UNKNOWN` from exact evidence.

## Selected zero-cost lane

```mermaid
flowchart LR
  Brief[Owned fixture + acceptance brief] --> Inventory[Bounded observation + hashed inventory]
  Inventory --> Gemini[Gemini 3.5 Flash\nGemini Developer API Free Tier\nGoogle GenAI SDK\nPENDING LIVE + TERMS]
  Gemini --> Policy[Deterministic policy\nallowlist + DAG + paths + timeouts]
  Policy --> Engine[Workflow engine\ninterrupt + idempotent resume]
  Engine --> Exec[Bounded executor\nshell=false + reduced environment]
  Exec --> Evidence[Exact log/artifact hashes\nand task receipts]
  Evidence --> Verdict[PASS / HOLD / UNKNOWN]
  Engine <--> Firestore[Firestore ledger\nreal F04 observed\nOFFLINE planner only]
  Shell[Google Cloud Shell\nprivate Web Preview\nephemeral demo runtime] --> UI[Real Python UI/API]
  UI --> Engine
```

The candidate cumulative stack is:

1. `gemini-3.5-flash` through the Gemini Developer API Free Tier;
2. Google GenAI SDK as the material model integration; and
3. Firestore on Firebase Spark as the material Google Cloud infrastructure
   service and workflow ledger.

The Python UI/API is intended to run temporarily in Google Cloud Shell and be
shown through its private Web Preview. Cloud Shell is a temporary operator
environment, not production hosting and not, by itself, proof that the
mandatory infrastructure requirement is satisfied. The qualifying Google
Cloud claim depends on real Firestore writes, reads and resume state.

The qualifying UI must start through the fail-closed factory
`buildproof.zero_cost_app:create_zero_cost_app --factory`, never the generic
`buildproof.web:app`. The factory requires the exact configuration
`BUILDPROOF_GEMINI_BACKEND=gemini_api`,
`BUILDPROOF_GEMINI_MODEL=gemini-3.5-flash`,
`BUILDPROOF_LEDGER_BACKEND=firestore`, a reviewed
`BUILDPROOF_FIRESTORE_DATABASE`, a bounded
`BUILDPROOF_FIRESTORE_NAMESPACE`, `BUILDPROOF_ENABLE_LIVE_GEMINI=true`, one
existing runtime-supported Gemini credential injected through a masked channel,
and `BUILDPROOF_ZERO_COST_PROJECT_ID=GOOGLE_CLOUD_PROJECT`. It also requires
`BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL` to equal
`I_CONFIRM_SAME_PROJECT_GEMINI_FREE_FIREBASE_SPARK_AND_CLOUD_BILLING_DISABLED`
and `BUILDPROOF_PROCESS_INSTANCE_NONCE` to be exactly 64 lowercase hexadecimal
characters. Only then does it perform a read-only billing guard before
Firestore access.

Every process start must receive a new independent 32-byte nonce. The raw value
must not be printed or persisted. `/api/runtime` exposes only its SHA-256 and
the binding `OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE`; a
claimed restart requires different start/resume hashes. This binds two
operator-configured process instances only and is not provider or cloud
identity evidence.

## Cost and claim boundary

The lane must remain exactly zero cost. The following are
`FORBIDDEN_NOT_USED`: Vertex AI, Cloud Run, Cloud Build, Artifact Registry,
paid Gemini use, billing-enabled trials, promotional-credit assumptions and
budget-alert-based safety. A budget or alert is not a hard spending cap.

V16 hard-disabled Cloud Run. V17 also hard-disables Vertex at the planner
boundary. The retained Cloud Run compatibility stub
has no deployment branch: `-Execute` exits 64 as `FORBIDDEN_NOT_USED` /
`EXECUTION_FORBIDDEN` before any `gcloud` command. The planner rejects legacy
`vertex` before importing the Google GenAI SDK or creating a client; exact
`gemini_api` is the only executable backend, and F06 readiness rejects Vertex.
Historical evidence parsing remains non-executable data compatibility only.

Abort before any external action if the console asks to attach billing,
activate a paid trial, consume credits, upgrade a plan, or if current free-tier
eligibility cannot be verified. Configuration, adapter code, mocks and tests
are never live-service evidence.

The project identifier and model credential are transient private inputs. They
must not appear in source, receipts, screenshots, terminal history, video or
Devpost. Public artifacts use only a derived alias such as
`project-sha256-<first16_sha256_hex>`.

The Gemini credential and Firestore must resolve to that same alias in one
dedicated Spark project. Jan confirms that in the provider UI, while the
guarded runtime enforces equal local project values and retains the same hash.
This is `OPERATOR_UI_CONFIRMED_NOT_PROVIDER_VERIFIED`; no lookup API is enabled,
and any ambiguity stays `HOLD`. A read-only billing lookup must return
exactly `billingEnabled=false` immediately before and after each of F06 and
F04. `403`, empty, malformed, `true` or `UNKNOWN` blocks the next write/call;
a failed post-check makes the affected capture ineligible.

The signed-in provider UI must visibly associate the selected key/project with
Gemini Free Tier and the same project with Firebase Spark/billing disabled;
otherwise the full stack remains `HOLD`. The capture helper is narrower: it can
prove Firestore state and billing-disabled reads at capture time only, not a
Gemini call, billing during an earlier run or full-stack eligibility. The app
factory guard is a safety control until observed live.

The currently visible AI Studio project was rejected read-only because it is in
a billing context; a “Free” label/no prepaid balance is not a hard zero-cost
cap. A separate dedicated project with Cloud Billing disabled was subsequently
used for the narrow Firestore F04 record below. No account, terms, Gemini key or
billing activation occurred, and the billed AI Studio project remains
forbidden.

## End-to-end workflow

1. The operator selects an owned synthetic fixture and acceptance checklist.
2. BuildProof copies only planner-visible fixture files into a confined run
   workspace and withholds evaluator truth.
3. The GenAI planner requests one strict JSON DAG from Gemini. Deterministic
   local validation rejects unlisted commands, uncovered requirements, unsafe
   paths, invalid dependencies or unsupported artifacts.
4. The engine persists the immutable run binding, plan and ordered events.
5. The bounded executor uses argument arrays with `shell=False`, a reduced
   child environment and short timeouts.
6. A deliberate failpoint occurs only after the first terminal receipt is
   durable. Resume skips that completed task and continues the same plan.
7. Receipts bind run, plan, task, command, result, logs, artifacts,
   idempotency key and prior event hash.
8. `PASS` requires complete matching evidence; contrary evidence produces
   `HOLD`; missing mandatory evidence produces `UNKNOWN`.

## Observed real Firestore F04 — non-Gemini partial

The hash-checked v6 wheel ran F04 in Cloud Shell against the real Firestore
`(default)` database. The Cloud Billing API returned `False` immediately before
and after that run. One receipt was durable before the forced interruption; the
same Python process then resumed the run, skipped the completed task exactly
once and completed three terminal receipts and ten hash-chained events with the
expected `HOLD`. A second Firestore client was operator-observed, but client
identity was not bound into the sanitized evidence bundle.

The sanitized evidence lives outside this nested repository at
`parent deliverables/zero-cost-firestore-2026-08-27`. It is labelled exactly
`OFFLINE_DETERMINISTIC_NOT_GEMINI_EVIDENCE`, model `NONE`, framework `NONE`.
Its status is therefore
`PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_LIVE_GEMINI`. It proves material
Firestore state and idempotent same-process resume after a forced interruption
for that bounded run; it does not prove process restart, a Gemini response,
Google GenAI SDK use, the same-project Gemini binding, a universal zero-cost
claim, publication or full-stack eligibility.

## Integrated evidence schema v2 — local contract only

The reviewed public behaviour of
`scripts/capture_integrated_zero_cost_evidence.py` is a no-network preflight.
It checks local contract and source-provenance shape but performs no Gemini,
Firestore, billing or other external action. The complete schema can currently
be exercised only through Python-injected seams used by tests. Every such
record is explicitly `TEST_DOUBLE_INTEGRATED_CAPTURE`,
`TEST_DOUBLE_NOT_EVIDENCE` and `HOLD`.

The real adapter has not been reviewed. Invoking `--execute-live` without
injected seams performs only local provenance/configuration checks and then
rejects with `real integrated runner is not reviewed; no external action was
attempted`, before output reservation, network access or any provider action.
There is no supported live command to document in this architecture cut.

The exercised v2 path reserves the repository-wide sidecar
`evidence/live/.integrated_zero_cost_capture.lock.json` as `INCOMPLETE_HOLD`
before the first action boundary. Finalization writes
`COMPLETE_LOCKED_NO_AUTOMATIC_RETRY`, binds the report-core hash, records
`automatic_retry_count=0` and requires `manual_recovery_required=true`, then
reads the sidecar back. An existing, incomplete or mismatched sidecar blocks
the attempt; it must not be deleted, overwritten or retried automatically.

Readiness cannot reach `PASS` from current v2 output. Injected seams remain
`TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE`; a recomputable self-asserted
projection remains
`RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE`. Recomputed
structure, hashes and chronology establish internal consistency only, not that
a provider call, cloud write, restart or zero-cost condition occurred.

## Firestore materiality gate

Firestore qualifies only if the final capture proves all of the following:

- the application selects the Firestore ledger, not SQLite or a fake client;
- a real run creates and updates Firestore documents during start and resume;
- the UI/API and Firestore console show the same privacy-safe run identifier;
- the post-receipt checkpoint survives process restart and the completed task
  is not repeated;
- the event sequence contains one `START_RUN_RETURNED` and one
  `RESUME_RUN_RETURNED` for the same run;
- exact receipts and ledger hashes still lead to the shown verdict; and
- the console shows the Spark/free plan without revealing the project ID.
- Jan's provider-UI confirmation plus guarded local equality/hash bind Gemini
  and Firestore operationally, explicitly not as provider-verified key metadata;
- `F06_PRE`, `F06_POST`, `F04_PRE` and `F04_POST` each independently show
  `billingEnabled=false`.

The observed offline-planner run closes only the real-provider Firestore,
durable-receipt and same-process resume subset of this gate. Process restart and
the remaining UI, event-cardinality, same-project and live-Gemini observations
remain open, so the truthful state is
`PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_LIVE_GEMINI`, not
eligible-stack `PASS` or “deployed on Google Cloud.” Firestore is mutable; the
hash chain is tamper-evident within this workflow, not a signed or immutable
third-party attestation.

## Component evidence boundary

| Component | Current evidence | Final qualifying evidence still required |
| --- | --- | --- |
| Workflow engine, policy and executor | Local implementation; the v18 working-tree candidate passed 224 tests and 366 subtests in normal and optimized Python | Verify the matching v18 tag, external manifest, source bundle and exact-commit clean-clone report before treating it as a frozen release |
| F04 interruption/resume | Real Firestore provider: one receipt → interruption → resume → one skip → three receipts/ten events → `HOLD`; same-process execution and second-client recreation were operator-observed, not bundle-bound; planner was offline deterministic | Repeat after a real process restart in the qualifying path with live Gemini and exact UI/API correlation |
| Google GenAI SDK planner | Contract tested with simulated client; two real one-call v17 responses failed closed as `LIVE_RESPONSE_REJECTED` / `PolicyError`, so neither is a `PASS` or validated/executed-plan evidence | One qualifying v18 Free Tier call and same-plan execution |
| Firestore ledger | Real `(default)` database and provider client observed for v6 F04; Billing API `False` before/after | Bind real Firestore to eligible Gemini, required provider UI and qualifying capture |
| Cloud Shell/Web Preview | Candidate private runtime only | Visible console + real UI capture; never call it production hosting |
| Vertex AI / Cloud Run | V16 hard-disabled Cloud Run before `gcloud`; V17 rejects `vertex` before SDK import/client creation and F06 readiness accepts only `gemini_api` | `FORBIDDEN_NOT_USED`; preserve only historical parsing metadata |
| Local container | Manual Podman build/smoke observed outside the repo for v4 | Not an official producer PASS and not GCP/Gemini evidence |

## Release provenance and history

The v18 release boundary is authoritative only when local annotated tag
`offline-freeze-2026-08-31-v18` and sibling out-of-tree
`FREEZE_MANIFEST.md` both exist and agree. This tracked document alone does not
claim a v18 freeze, source bundle or exact-commit clean-clone binding. The
working-tree candidate passed 224 tests and 366 subtests in both modes, with
five measured fixtures, four invalid fixtures and zero false `PASS` results.
At review time, the external tag and manifest must bind the exact commit and
recomputed clean-clone, report and canonical source-bundle results.
The matching readiness report must record 16 `PASS`, 11 `HOLD`, 0 `UNKNOWN`
and overall `HOLD`.

The externally bound v17 release, tag `offline-freeze-2026-08-28-v17`, is
historical. Its clean clone passed 223 tests and 363 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those facts bind v17 only and cannot be transferred to v18. Two later
v17 one-call Gemini responses were rejected fail-closed as
`LIVE_RESPONSE_REJECTED` / `PolicyError`; neither is a `PASS`, neither validated
or executed a plan, and neither closes F06.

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

The earlier externally bound predecessor is historical v14, tag
`offline-freeze-2026-08-27-v14`; its clean clone passed 216 tests and 329
subtests in normal and optimized Python. Its canonical bundle passed 102/102
checks, with five measured fixtures, four invalid fixtures and zero
invalid-fixture false `PASS` results. Those local/offline measurements bind v14
only. Earlier v13, tag `offline-freeze-2026-08-27-v13`, remains historical with
194 tests and 235 subtests in its correct fresh clone. The separate real
Firestore run used the v6 wheel but no Gemini. Live Gemini, qualifying UI
correlation, publication and submission remain pending.

The earlier clean offline v4 snapshot is commit
`ec911c3f808143c6083b420cf419e04d48c7322f`, tag
`offline-freeze-2026-08-27-v4`. Its clean clone passed 151 tests and 186
subtests, and the scoped release suite observed `0/4` invalid fixtures emitting
`PASS`. These are historical local measurements. The retired design is
retained only for traceability and is not a current clean-Git boundary.

The local UI contains a “Why Gemini mattered” materiality panel, redacted task
rationales and an F04 causal strip. Working-tree tests do not bind that UI to a
v18 frozen release; only its matching external release manifest, tag and
exact-commit verification can do so. Default offline/unknown rendering is not
Gemini or provider proof.

The external manual Podman record for v4 reports a rootless build, non-root
runtime, `/healthz` 200, static asset hash match and `pip check` success. Its
own boundary says `NOT_OFFICIAL_CAPTURE_CONTAINER_SMOKE_PASS`, `NOT_GCP` and
`NOT_GEMINI`; it must remain described that way.

## Related evidence

- [Architecture diagram](architecture.svg)
- [Threat model](THREAT_MODEL.md)
- [Demo runbook](../submission/DEMO_RUNBOOK.md)
- [Completion matrix](../submission/COMPLETION_MATRIX.md)
