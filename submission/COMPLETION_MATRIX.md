# BuildProof completion matrix

**Decision:** `PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_LIVE_GEMINI / PENDING_HUMAN_TERMS_PUBLICATION_SUBMISSION`
**Policy:** `ZERO_COST_ONLY`
**Candidate stack:** Gemini Developer API Free Tier + Google GenAI SDK +
Firestore Firebase Spark; private Cloud Shell/Web Preview demo runtime.
**Retired stack:** Vertex AI, Cloud Run, Cloud Build, Artifact Registry, paid
trials, credits and billing are `FORBIDDEN_NOT_USED`.

Here `HOLD_LIVE_GEMINI` means no qualifying validated-and-executed Gemini plan;
it does not mean that no provider response occurred. Two v17 responses were
observed and rejected fail-closed.

**Overall state:**
`PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_LIVE_GEMINI / PENDING_JAN`.
Firestore service participation is now observed for one v6 F04 run. Two real
Gemini SDK responses were observed in later v17 attempts, but deterministic
policy rejected both plans; qualifying Gemini-plan execution, publication and
human gates remain open.

No row becomes complete from code presence, mocks, configuration, operator
attestation or screenshots alone. Missing live/provider evidence stays `HOLD`.

Cloud Run is hard-disabled rather than policy-disabled. The retained historical
script has no deploy branch, `-Execute` terminates as `FORBIDDEN_NOT_USED` before
any `gcloud` command can run, and no approval flag or text can unlock it. That
path exits 64 with mode `EXECUTION_FORBIDDEN`; the non-execute record is
`HISTORICAL_PREFLIGHT_ONLY` and permanently `ready_to_execute=false`. The
repository contains no executable `gcloud run deploy` path. Policy prose alone
is not an execution control. V17 rejects legacy `vertex` before Google GenAI
SDK import/client creation; exact `gemini_api` is the only executable backend,
including CLI and capture paths, and F06 readiness rejects Vertex. Historical
record parsing remains non-executable and does not authorize Vertex AI.

The schema-v2 integrated producer added after v13 does not change that state.
Its reviewed public CLI can write only a no-network `CONTRACT_PREFLIGHT`; its
complete injected-seam exercise is test-only and always
`TEST_DOUBLE_NOT_EVIDENCE`. Readiness classifies the preflight as
`CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE`. The real adapter is not
reviewed and rejects before
output reservation, network or provider action. A structurally recomputable
self-asserted v2 JSON still remains
`RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE`. Consequently,
the current readiness implementation has no path to `READY_FOR_SUBMISSION`.

## Requirement-by-requirement audit

| Requirement | Evidence observed | Status | Falsifier / stop rule | Next exact action |
| --- | --- | --- | --- | --- |
| Autonomous multistep workflow, not chatbot | v6 engine executed F04 against real Firestore: one receipt → interruption → same-process resume → one skip → three receipts/ten events → `HOLD`; planner was offline deterministic | `PASS_REAL_FIRESTORE_OFFLINE_PLANNER` | UI becomes prompt/answer only, state is lost or completed work repeats | Repeat with eligible Gemini, a real process restart and exact UI/API correlation |
| Gemini 3.5+ | GenAI planner targets `gemini-3.5-flash`; two one-call v17 attempts received real responses but both ended `LIVE_RESPONSE_REJECTED` / `PolicyError` before plan validation or execution | `REAL_RESPONSE_OBSERVED / HOLD_NO_VALIDATED_PLAN` | Provider returns ineligible model, paid-only route, no exact response ID or another policy-invalid plan | Freeze v18, then make at most one new F06 attempt under the unchanged validator |
| Material Google framework | Google GenAI SDK made the two real v17 calls, but neither response became a validated or executed plan | `REAL_SDK_CALL_OBSERVED / HOLD_NO_MATERIAL_PLAN_EXECUTION` | Final capture does not bind the exact SDK response to the executed plan | Bind one qualifying v18 provider response to its exact executed plan |
| Material GCP infrastructure | v6 wheel used the real Firestore provider client and `(default)` database across causal interruption/resume; same-process execution and second-client recreation were operator-observed, not bundle-bound | `PASS_REAL_FIRESTORE_OFFLINE_PLANNER` | Record/database correlation fails or service is relabelled as Gemini/restart evidence | Bind the proven ledger path to an eligible Gemini plan and qualifying process-restart capture |
| Same dedicated project | No same-project Gemini credential/Firestore binding has been observed; Jan UI confirmation plus guarded equality/hash are required and are explicitly not provider-verified | `PENDING_HUMAN_UI_AND_RUNTIME_GUARD` | UI selection ambiguous or configured hashes differ | Confirm in UI, run guarded factory, keep `HOLD` if ambiguous |
| Cloud Billing disabled | Cloud Billing API returned `False` immediately before and after the offline-planner F04 run | `PASS_F04_OFFLINE_PRE_POST / PENDING_QUALIFYING_F06_F04` | Any later result is `true`, `403`, empty, malformed or `UNKNOWN` | Repeat exact independent checks around qualifying F06 and live-Gemini F04 |
| Absolutely zero cost | No billable activation authorized | `POLICY_ENFORCED_NOT_LIVE_PROOF` | Billing/trial/card/credits/upgrade prompt appears | Abort before action and keep `HOLD` |
| Dedicated billing-disabled project | Separate project and real Firestore database observed; the prior billed-context AI Studio project remains forbidden | `PASS_FIRESTORE_PROJECT / HOLD_GEMINI_BINDING` | Billing becomes enabled or Gemini key binding is ambiguous | Keep billed project forbidden; complete only the zero-cost Gemini UI/terms gate |
| Cloud Shell/Web Preview UI | v6 wheel and Firestore F04 ran in Cloud Shell CLI; private Web Preview was not the evidence surface | `PASS_CLOUD_SHELL_CLI / PENDING_PRIVATE_UI` | CLI record is described as hosted/public UI | Run the later frozen UI privately or remain `HOLD` |
| Guarded zero-cost app factory | Exact project equality, backend/model/ledger values, live-enable flag, masked credential, approval string, 64-lowercase-hex process nonce and read-only billing guard are implemented; configuration remains local safety control | `PENDING_LIVE` | Required value absent, generic app used, guard bypassed or `503` ignored | After every human/provider gate, launch only `buildproof.zero_cost_app:create_zero_cost_app --factory`; use a fresh nonce for each process |
| Real Firestore F04 record | External sanitized record at `parent deliverables/zero-cost-firestore-2026-08-27`; planner `OFFLINE_DETERMINISTIC_NOT_GEMINI_EVIDENCE`, model/framework `NONE` | `PASS_REAL_FIRESTORE_OFFLINE_PLANNER` | Described as Gemini/framework/full-stack or universal cost evidence | Preserve boundary and combine with distinct eligible Gemini evidence |
| Hidden failure → adaptive plan | F04/F06 contracts and offline controls exist; two real v17 responses failed deterministic plan validation and are not `PASS` | `HOLD_LIVE_RESPONSE_REJECTED` | Gemini chooses a weak check, emits another invalid plan or the plan is changed after response | Freeze v18; one new F06 call must select and execute the direct verifier, then F04 must show it in the visual flow |
| Execution → interruption → resume | Real Firestore retained the first receipt across forced interruption and same-process resume; final result was `HOLD`; process restart was not observed | `PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_PROCESS_RESTART` | Checkpoint is unavailable or state diverges after restart | Repeat after a real process restart with eligible Gemini and exact UI/API events |
| Resume idempotency | Real Firestore F04 observed exactly one completed-task skip and three terminal receipts | `PASS_REAL_FIRESTORE_OFFLINE_PLANNER` | Receipt/task repeats or skip cardinality changes | Preserve exact causal strip in qualifying capture |
| Exact verdict evidence | Deterministic `PASS/HOLD/UNKNOWN` and hashes implemented; the v18 working tree passed 224 tests and 366 subtests in normal and optimized Python, while real Firestore F04 ended exact `HOLD` | `LOCAL_V18_PREFREEZE_PLUS_NARROW_REAL_FIRESTORE / EXTERNAL_BINDING_REQUIRED` | Missing evidence becomes `PASS` or predecessor results are borrowed by later code | Freeze v18 with exact reports, then bind eligible live hashes separately |
| Reproducible fixtures | The v18 working-tree suite records five measured release-safety fixtures plus the separate F06 ablation | `LOCAL_V18_PREFREEZE / EXTERNAL_BINDING_REQUIRED` | Fixture ownership or deterministic expected verdict breaks | Verify the v18 clean-clone report named by the matching external manifest; never transfer implicitly |
| Negative tests / false PASS | The v18 working-tree suite records four invalid fixtures and zero invalid-fixture false `PASS` results | `LOCAL_V18_PREFREEZE_SCOPED / EXTERNAL_BINDING_REQUIRED` | Denominator changes or any invalid release fixture passes | Use only the exact v18 report named by its matching external manifest; never generalize beyond that denominator |
| Hash-bound receipts | Run/plan/task/log/artifact/prior-event bindings exist | `PROVEN_LOCAL_HISTORICAL` | Hash chain or stable receipt locator fails | Verify on next fresh clone and live Firestore run |
| Local container | External v4 Podman build/health/static/pip-check observed | `MANUAL_LOCAL_ONLY` | Record mismatch or cleanup not observed | Cite as local only; official producer remains false |
| UI/demonstration | V18 working-tree tests cover the “Why Gemini mattered” boundary and F04 causal strip; no eligible capture exists | `LOCAL_V18_PREFREEZE / HOLD_LIVE / EXTERNAL_BINDING_REQUIRED` | UI labels offline/test-double or self-asserted data as provider evidence | Verify the matching external v18 tag/manifest pair, then populate only from independently corroborated records |
| Integrated schema v2 | No-network preflight and all-or-nothing injected seams exercise the contract locally; the seam record is always `HOLD` | `LOCAL_CONTRACT_ONLY / REAL_RUNNER_NOT_REVIEWED` | Preflight, seam or hand-authored JSON is presented as provider evidence | Keep live execution blocked until a separately reviewed adapter and safe private-input path exist |
| Process restart binding | Runtime exposes only SHA-256 of required `BUILDPROOF_PROCESS_INSTANCE_NONCE`; v2 requires distinct start/resume hashes | `SELF_REPORTED_CONTROL / HOLD_LIVE` | Nonce is absent/reused or described as provider proof | Generate a fresh lowercase 64-hex nonce per process and preserve `OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE` |
| Integrated capture sidecar | V2 requires a canonical global lock sidecar bound to the report core, with zero automatic retries | `LOCAL_CONTRACT_ONLY` | Sidecar is missing, overwritten or automatically removed/retried | Treat `INCOMPLETE_HOLD` or `COMPLETE_LOCKED_NO_AUTOMATIC_RETRY` as manual-recovery state |
| Readiness v2 gate | Default audit rejects test doubles and keeps even recomputable self-asserted v2 records in `HOLD` | `NO_FINAL_PASS_PATH` | A local JSON alone promotes the stack or identity gate | Add independently corroborated provider/identity binding in a future reviewed schema before claiming readiness |
| Architecture/threat/license/disclosure | Tracked documents and MIT file exist; current commit is named only by the external manifest | `READY_FOR_REVIEW / EXTERNAL_BINDING_REQUIRED` | Freeze/docs diverge or rights unresolved | Verify current manifest and final entrant/license/AI review |
| Repository deliverable | Nested Git repo exists; no remote verified | `PENDING_PUBLICATION` | Private repo lacks judge access or public HEAD differs | Human publication gate + anonymous/judge access verification |
| Public video ≤4 min | Script/runbook prepared | `PENDING_LIVE_AND_PUBLICATION` | Missing live evidence, >4:00 or secrets | Record, frame-scan, publish after human approval |
| Devpost text/form | Draft exists; authenticated fields unverified | `PENDING_HUMAN_TERMS_AND_FORM` | Required field unknown or terms not reviewed | Transfer only verified text, then human final send |
| Grouped entrant/legal/publication gate | Terms, creative answers, identity, repo/video and final send require Jan | `PENDING_JAN` | Any mandatory answer or approval absent | Resolve once, without credentials or cost authority |
| Vertex/Cloud Run path | Historical fields remain readable, but the Cloud Run stub has no deploy branch; V17 rejects `vertex` before SDK import/client creation and F06 readiness accepts only `gemini_api` | `FORBIDDEN_NOT_USED` | Any executable deploy invocation, Vertex promotion, or claim that policy text/configuration alone is a sufficient control | Keep both routes hard-disabled, preserve fail-closed tests and omit final claims |

The qualifying F04 record must include exactly one `START_RUN_RETURNED` and one
`RESUME_RUN_RETURNED` for the same run. If private Web Preview cannot be used,
the correct release state remains `HOLD`; no public fallback is authorized.

## Historical evidence boundary

Historical v2 commit
`ca078683a46c1249e846478d5ed225fda7004dc6` installed in 111.667 seconds;
146 tests and 177 subtests passed. Its out-of-tree report SHA-256 is
`1890995245cbd859a820f8ab626ebc0551f857fbad902baf8e547fee5baaf0cf`;
tag `offline-freeze-2026-08-26-v2` and a verified source bundle bind only that
snapshot.

The v18 release is authoritative only when annotated tag
`offline-freeze-2026-08-31-v18` and its sibling external manifest both exist
and agree. This tracked matrix alone claims no v18 commit, freeze or external
binding. The working-tree candidate passed 224 tests and 366 subtests in normal
and optimized Python, with five measured fixtures, four invalid fixtures and
zero invalid-fixture false `PASS` results. These pre-freeze values are not
clean-HEAD, fresh-clone or source-bundle evidence. Transfer them only through
the matching tag and manifest binding. The matching readiness report must
record 16 `PASS`, 11 `HOLD`, 0 `UNKNOWN` and overall `HOLD`.

The externally bound v17 release, tag `offline-freeze-2026-08-28-v17`, is
historical. Its clean clone passed 223 tests and 363 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those measurements bind v17 only and cannot be transferred to v18.
The two later `LIVE_RESPONSE_REJECTED` / `PolicyError` attempts are not part of
that freeze, are not a `PASS`, did not validate or execute a plan, and do not
close F06.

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
fresh clone passed 194 tests and 235 subtests plus `pip check`, release checks
and clean-Git verification. The separate Firestore record used the v6 wheel and
real service but model/framework `NONE`; live Gemini, eligible full-stack
evidence, publication and submission remain pending.

Earlier offline v4 commit `ec911c3f808143c6083b420cf419e04d48c7322f`, tag
`offline-freeze-2026-08-27-v4`, passed 151 tests and 186 subtests in a fresh
clone and measured `0/4` invalid release fixtures emitting `PASS`. Its readiness
audit reported 16 `PASS`, 10 `HOLD`, 0 `UNKNOWN` under the retired schema. It is
retained for traceability only and is not the current runtime baseline.

The external v4 Podman record observed local build/runtime health but explicitly
states `container_smoke_verified=false`; it is not official producer, registry,
Gemini or GCP proof.

## Falsifiable checkpoints

| Checkpoint | Pass condition | Current state |
| --- | --- | --- |
| 2026-08-27 12:00 CEST | Executable core, Google SDK integration and ≥3 fixtures; explicit GO/HOLD/KILL | Accumulative checkpoint failed as `HOLD_RESCOPED_ZERO_COST_LIVE_STACK_NOT_OBSERVED`: local core and six fixtures existed, but eligible live Gemini and material GCP were not observed by the cutoff |
| 2026-08-28 | Zero-cost Google E2E plus interruption/restart/resume | `PARTIAL`: real Firestore interruption/same-process resume and Billing API `False` pre/post observed with offline planner; process restart, eligible Gemini, qualifying UI and required qualifying billing checks remain `HOLD` |
| 2026-08-29 | Functional freeze, tests, fresh clone and architecture | Historical v17 is externally bound: 223 tests and 363 subtests in both Python modes, canonical 103/103 source entries, five measured fixtures, four invalid fixtures and zero false `PASS`; readiness remained 16 `PASS`, 11 `HOLD`, 0 `UNKNOWN`, overall `HOLD` |
| 2026-08-30 | Video, repo and Devpost form ready for review | Script/draft only; live/public gates open |
| 2026-08-31 | Final audit before safety margin | `IN_PROGRESS`: v18 working tree passes 224 tests and 366 subtests in both Python modes; freeze/fresh-clone/source-bundle verification and all live/public/human gates remain open |
| 2026-09-01 02:00 CEST | Submission received | `PENDING`; never infer from button click alone |

If live Free Tier/Spark evidence cannot be captured without cost risk, record
`HOLD_ZERO_COST_ROUTE_UNPROVEN`. Do not pivot to a billable service.

## Facts, inferences, hypotheses and gates

### Facts observed

- Local workflow, fixtures, tests, UI and deterministic verdict logic exist.
- The v6 wheel used the real Firestore provider client for F04: one durable
  receipt, forced interruption, same-process resume, one completed-task skip,
  three terminal receipts, ten hash-chained events and final `HOLD`. A second
  client was operator-observed but not bundle-bound; no process restart was
  observed.
- Cloud Billing API returned `False` immediately before and after that bounded
  Firestore run. This is not a universal cost claim.
- The external sanitized record is
  `parent deliverables/zero-cost-firestore-2026-08-27` and labels the planner
  `OFFLINE_DETERMINISTIC_NOT_GEMINI_EVIDENCE`, model `NONE`, framework `NONE`.
- v4 historical clean-clone evidence is exact and scoped as above.
- A bounded manual Podman local smoke exists outside the repository; official
  producer PASS does not.
- The official rules list Firestore as a Google Cloud infrastructure example.
- Two v17 one-call attempts received real Gemini SDK responses and then failed
  closed as `LIVE_RESPONSE_REJECTED` / `PolicyError`; neither validated or
  executed a plan, neither is a `PASS`, and F06 remains `HOLD`.
- No qualifying live Gemini or cumulative-stack record has yet been accepted in
  this matrix; the accepted real Firestore record is deliberately narrower.
- Guard/capture code is not live evidence; the capture helper is limited to
  Firestore/billing-at-capture and cannot prove the earlier run/full stack.
- The retained Cloud Run file cannot deploy: `-Execute` is a code-level hard
  stop before `gcloud`. V17 rejects Vertex before SDK import/client creation;
  historical parsing is not an authorized zero-cost or readiness path.
- No public repository, public video or Devpost confirmation is claimed.

### Inferences — not completion evidence

- Firestore can satisfy the infrastructure requirement only when used
  materially by the real workflow.
- Cloud Shell can make the backend/UI visible but cannot be described as
  production hosting or the sole GCP service.
- Same-project and billing-disabled checks reduce cost/claim risk; by themselves
  they do not prove a model or Firestore operation happened.
- The observed Firestore operation proves provider-backed persistence for that
  exact offline-planner run, not Gemini materiality or general reliability.

### Hypotheses and falsifiers

- Free Tier exposes eligible Gemini model → falsified by paid-only/billing
  prompt, ineligible model or no exact response metadata.
- Spark permits bounded Firestore demo → falsified by billing requirement,
  unavailable database or failed real transaction.
- Firestore resume survives process restart → falsified by lost state,
  duplicate task/receipt or mismatched ledger hash.
- F06 live plan chooses direct verifier → falsified by weak selection, invalid
  plan, retry/replanning or verdict mismatch.

### Single grouped human gate

Human action is still required for:

- Google/Gemini/Firebase account access and terms;
- identity/eligibility and Devpost declarations;
- substantive creative decisions and provenance/license review;
- repository and video publication; and
- final irreversible submission.

No human authorization can override `ZERO_COST_ONLY`. If the only available
technical route is billable or uncertain, the project remains `HOLD`.

## Final transition rule

Do not mark `READY_FOR_SUBMISSION` until all live rows, human decisions, public
URLs, final freeze bindings and Devpost confirmation are exact and cross-bound.
No unresolved `PENDING`, `HOLD`, placeholder or unchecked gate may be hidden by
changing this header. Under the present v2 auditor, the integrated stack and
identity checks remain unconditionally `HOLD`; a future reviewed evidence
binding is required before this transition can exist.
