# BuildProof threat model

**Cut:** 2026-08-31
**Lane:** `ZERO_COST_ONLY` — Gemini Developer API Free Tier + Google GenAI SDK
+ Firestore Firebase Spark + private Cloud Shell/Web Preview.
**Evidence state:**
`PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_LIVE_GEMINI`. The observed
Firestore workflow used model `NONE` and framework `NONE`.

Here `HOLD_LIVE_GEMINI` means no qualifying validated-and-executed Gemini plan;
it does not mean that no provider response occurred. Two v17 responses were
observed and rejected fail-closed.

## Scope and non-goals

BuildProof executes only commands declared by owned synthetic fixtures. It does
not accept arbitrary repositories, patch code, commit, push, publish, deploy,
take credentials through its UI or attest third-party software safety.

The demonstrated idempotency boundary is post-receipt: a completed task is not
repeated after its receipt is durable. A crash after a subprocess effect but
before the receipt commit can repeat that effect. The project does not claim
general exactly-once execution, production availability or immutable evidence.

Firestore is a mutable service. Its material role is shared workflow state; the
application's hash chain makes unexpected changes detectable within the stated
run, but it is not a provider signature.

The sanitized record at
`parent deliverables/zero-cost-firestore-2026-08-27` establishes one bounded
real-provider fact: the v6 wheel ran F04 against Firestore with Billing API
`False` before and after, then followed one durable receipt → interruption →
same-process resume → one completed-task skip → three terminal receipts/ten
events → `HOLD`. Client recreation was operator-observed but not bundle-bound;
no process restart was observed. It is explicitly
`OFFLINE_DETERMINISTIC_NOT_GEMINI_EVIDENCE`, model `NONE`, framework `NONE`.
It does not establish live Gemini, Google GenAI SDK use, universal zero spend,
publication or eligible full-stack operation.

## Assets to protect

- model credential and provider response identifiers;
- raw Google/Firebase project ID and account identity;
- entrant identity and Devpost confirmation data;
- fixture input, accepted plan, receipts, logs, artifact hashes and event chain;
- Spark/free-plan status and zero-cost boundary;
- repository and video publication decisions; and
- truthful separation of local, model, Firestore and public evidence.

## Trust boundaries

1. owned fixture → bounded planner observation;
2. Gemini output → deterministic plan validation;
3. validated plan → bounded subprocess executor;
4. executor output → redaction and receipt hashing;
5. workflow engine → Firestore client and remote ledger;
6. Cloud Shell terminal → private Web Preview UI;
7. provider consoles → sanitized screen capture; and
8. private evidence → repository, video and Devpost publication.

## Security and cost invariants

- Gemini never decides the verdict or expands the executable allowlist.
- Commands use argument arrays with `shell=False`, confined paths, reduced
  environment and short timeouts.
- Missing mandatory evidence never becomes `PASS`.
- The credential and raw project ID never enter source, logs, receipts,
  screenshots, video, Devpost or shell history.
- Jan confirms key/project selection in the provider UI and the guarded runtime
  enforces equal local project values/hash. This is explicitly not provider-
  verified key metadata; ambiguity is `HOLD` and no lookup API is enabled.
- Read-only checks immediately before and after F06 and F04 must each normalize
  to exactly `billingEnabled=false`; `403`, empty, malformed, `true` or
  `UNKNOWN` stops the next call/write.
- Firestore configuration or test doubles never count as live service use. The
  v6 F04 record is real Firestore service evidence, but its offline planner is
  never model/framework evidence.
- The run shown in the UI must correlate to the same Firestore documents and
  one `START_RUN_RETURNED` plus one `RESUME_RUN_RETURNED` event.
- Any request to attach billing, start a paid trial, consume credits or upgrade
  aborts the lane before action.
- Vertex AI, Cloud Run, Cloud Build, Artifact Registry, credits, trials and
  budget-alert safety are `FORBIDDEN_NOT_USED`.
- V17 rejects `vertex` before importing the Google GenAI SDK or creating a
  client. Exact `gemini_api` is the only executable backend, including CLI and
  capture paths; historical Vertex-shaped evidence is parse-only.
- The Web Preview stays private. Private access failure is `HOLD`; it is not a
  reason to expose an unauthenticated public endpoint.
- Only `buildproof.zero_cost_app:create_zero_cost_app --factory` may start the
  qualifying Firestore path. The generic app lacks the billing guard and is
  deliberately ineligible; `503` must not be bypassed.
- The guarded factory requires exact `gemini_api`, `gemini-3.5-flash` and
  `firestore` selections; reviewed Firestore database/namespace values;
  `BUILDPROOF_ENABLE_LIVE_GEMINI=true`; one existing runtime-supported Gemini
  credential injected through a masked channel; exact equality between
  `BUILDPROOF_ZERO_COST_PROJECT_ID` and `GOOGLE_CLOUD_PROJECT`; the exact
  zero-cost runtime acknowledgement; and a 64-character lowercase hexadecimal
  `BUILDPROOF_PROCESS_INSTANCE_NONCE`.
- Every start/restart receives a new independent process nonce. `/api/runtime`
  exposes only different start/resume hashes with binding
  `OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE`; this is not
  provider identity evidence.
- Runtime guard code/tests are safety controls, not evidence they ran. The
  Firestore capture proves billing/Firestore only at capture time; it does not
  prove the prior run, Gemini use or full-stack eligibility.

## Threat register

| ID | Threat | Current control | Residual risk / required action |
| --- | --- | --- | --- |
| T01 | Prompt injection from fixture text | Owned fixtures; bounded observation; strict schema; deterministic validation | Do not accept untrusted repositories in the demo |
| T02 | Arbitrary command execution | Exact command allowlist, `shell=False`, path confinement, timeout | Python subprocesses are not a security sandbox |
| T03 | Path traversal or symlink escape | Resolved paths and confined roots | Revalidate on every implementation change |
| T04 | Secret leakage in output | Secret-shaped output redaction and fail-closed `HOLD` | Screen/terminal capture needs an independent manual review |
| T05 | Model invents coverage | Every mandatory requirement must map to a valid task | One live call proves one run, not planner reliability in general |
| T06 | Missing artifact false-passes | Declared artifact and hash are mandatory | Missing artifact becomes `UNKNOWN` |
| T07 | Duplicate work after resume | Stable idempotency keys and completed-task skip | Pre-receipt side-effect window remains out of scope |
| T08 | Firestore transaction race | Real v6 F04 completed interruption/same-process resume with ten hash-chained events; second-client recreation was operator-observed, not bundle-bound | One bounded run does not establish process restart, race freedom or production reliability |
| T09 | Firestore represented as immutable | Docs and UI state mutability boundary | Never call the ledger a signed attestation |
| T10 | SQLite accidentally selected in live demo | UI must expose ledger backend; final capture checks Firestore docs | Any SQLite live capture is non-qualifying `HOLD` |
| T11 | API key/project ID exposed | Private transient input; alias in public output; pre-publication scan | Cloud Shell history and browser chrome must be reviewed frame by frame |
| T12 | Free Tier silently becomes paid | No billing attachment; stop rules; current-plan visual check | Free-tier availability can change; inability to verify means `HOLD` |
| T13 | Budget alert mistaken for cap | Budget route retired | All billing-enabled routes are forbidden, even with a nominal limit |
| T14 | Cloud Shell overstated as production hosting | Architecture and submission disclose ephemeral private runtime | Hosted-project URL must be omitted unless a truthful free route exists |
| T15 | Public unauthenticated abuse | Web Preview remains private; no public service | Judges see the real execution in the video and reproducible source |
| T16 | Offline/live label confusion | Explicit mode/backend/evidence labels | Never crop labels or present synthetic tests as Gemini/Firestore proof |
| T17 | Fabricated local evidence JSON | Correlate UI, Firestore console, provider response and frozen Git | A local hash is not third-party attestation |
| T18 | Supply-chain compromise | Pinned dependency snapshot and license inventory | Lock lacks package hashes; rerun clean clone and scans before freeze |
| T19 | Publication leaks IP or identity | Publication remains a human gate | Review source, history, screenshots, audio and captions first |
| T20 | Historical evidence borrowed after edits | Every report binds an exact commit; tracked docs defer the current commit to the external release manifest and the Firestore record names its v6 wheel | Never transfer predecessor results without a fresh clone, tag and bundle |
| T21 | Gemini key belongs to another/billable project | Jan UI confirmation plus guarded equality/hash | Not provider-verified; any ambiguity means no call/write |
| T22 | Billing changes between workflows | Four pre/post read-only billing checks | Failed post-check invalidates that capture and blocks the next workflow |
| T23 | Narrow capture overclaimed as full-stack proof | v6 record says offline planner, model/framework `NONE`, and Billing API `False` only before/after that run | Require signed-in Free Tier/Spark UI plus separate eligible Gemini/run evidence |
| T24 | Network exfiltration from the demo process | Owned fixtures, reduced environment, private preview and bounded provider clients | Review live egress/capture; any unexplained destination is `HOLD` |
| T25 | “Free” label mistaken for hard EUR 0 | Initial billing-context project rejected; a separate billing-disabled project and real Firestore database were later observed | Keep the rejected project forbidden; require Jan's Spark/Gemini key/terms confirmation before any model call |
| T26 | Self-asserted process nonce mistaken for provider restart proof | New 32-byte nonce per process; `/api/runtime` exposes distinct hashes and the explicit self-reported binding | Correlate start/resume externally; hashes alone are not provider or cloud evidence |
| T27 | Automatic retry overwrites or duplicates an integrated capture | Repository-wide sidecar moves from `INCOMPLETE_HOLD` to `COMPLETE_LOCKED_NO_AUTOMATIC_RETRY`; retry count is zero | Any existing/incomplete/mismatched sidecar requires manual inspection and recovery, never deletion or automatic retry |
| T28 | Schema-v2 test seams or self-asserted JSON promoted to live evidence | Public readiness keeps injected seams and recomputable self-asserted projections on explicit `HOLD` reasons | A reviewed real adapter and independent provider evidence are still absent |
| T29 | Retired Cloud Run or legacy Vertex compatibility is mistaken for an executable route | V16 removes the Cloud Run deploy branch; V17 rejects `vertex` before Google GenAI SDK import/client creation, and F06 readiness accepts only `gemini_api` | Preserve historical parsing metadata only; any executable or promoted legacy route is `FORBIDDEN_NOT_USED` |

## Fail-closed decisions

- Invalid DAG, unsafe path, unlisted executable or uncovered prerequisite:
  reject before execution.
- Timeout, unexpected exit or secret-shaped output: `HOLD`.
- Missing required execution or artifact: `UNKNOWN`.
- Broken plan/result/event hash or rebound run ID: integrity error and abort.
- Gemini call without provider response metadata: `HOLD`.
- Firestore selected but no correlated real writes/reads: `HOLD`.
- Private Web Preview inaccessible: `HOLD`, never auto-publish.
- Provider page requests billing/trial/credits or zero-cost eligibility is
  unclear: abort without activating anything and keep `HOLD`.
- Raw secret/project identifier appears in a frame or artifact: reject the
  capture, rotate if necessary and do not publish.
- A schema-v2 preflight, injected seam or recomputable self-asserted projection
  remains `HOLD`; structural/hash/timeline consistency is not provider proof.
- `--execute-live` without injected seams rejects before reservation, network
  or provider action because the real integrated runner is not reviewed.
- An existing, incomplete or mismatched integrated-capture sidecar blocks the
  attempt. Preserve it and require manual recovery; never retry automatically.
- Cloud Run `-Execute` exits 64 as `FORBIDDEN_NOT_USED` before `gcloud`;
  `vertex` is rejected before Google GenAI SDK import/client creation, and F06
  readiness accepts only exact `gemini_api`.

## Integrated schema-v2 evidence boundary

The reviewed producer supports a no-network preflight only. Its complete schema
is exercised solely through internal injected seams and is always labelled
`TEST_DOUBLE_INTEGRATED_CAPTURE / TEST_DOUBLE_NOT_EVIDENCE / HOLD`. Public
readiness reports `TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE` for seams and
`RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE` for a structurally
recomputed but self-asserted projection. Neither route can reach `PASS`.

The real adapter remains unreviewed. The `--execute-live` path without seams
rejects with `real integrated runner is not reviewed; no external action was
attempted` before output reservation, network, Gemini, Firestore or any other
external action. No live producer command is supported in this cut.

The exercised path uses the global sidecar
`evidence/live/.integrated_zero_cost_capture.lock.json`. It reserves
`INCOMPLETE_HOLD` and may finalize only as
`COMPLETE_LOCKED_NO_AUTOMATIC_RETRY` with a report-core binding,
`automatic_retry_count=0` and `manual_recovery_required=true`. This state is an
anti-retry safety journal, not independent provider evidence.

## Release provenance and history

The v18 release boundary is authoritative only when the local annotated tag
`offline-freeze-2026-08-31-v18` and its sibling external
`FREEZE_MANIFEST.md` both exist and bind the same exact commit and reports.
Resolve and verify that external pair at review time; this tracked threat model
alone never establishes a freeze, test count, bundle or clean-clone result. The
working-tree candidate passed 224 tests and 366 subtests in normal and optimized
Python, with five measured fixtures, four invalid fixtures and zero
invalid-fixture false `PASS` results. Those pre-freeze measurements are not
clean-HEAD, fresh-clone or source-bundle evidence and are not an authoritative
release until the tag and external manifest exist and agree. The matching
readiness report must record 16 `PASS`, 11 `HOLD`, 0 `UNKNOWN` and overall
`HOLD`.

The externally bound v17 release, tag `offline-freeze-2026-08-28-v17`, is
historical. Its clean clone passed 223 tests and 363 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those facts bind v17 only and cannot be transferred to v18. Two later
v17 one-call Gemini responses failed closed as `LIVE_RESPONSE_REJECTED` /
`PolicyError`; neither is a `PASS`, neither validated or executed a plan, and
neither closes F06.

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
invalid-fixture false `PASS` results. Those facts bind v14 only. Earlier v13,
tag `offline-freeze-2026-08-27-v13`, remains historical with 194 tests and 235
subtests in its correct fresh clone. The separate real Firestore record used the
v6 wheel but no Gemini and does not prove the eligible stack, universal zero
cost, publication or submission.

## Historical evidence and non-transferability

Historical v2 commit
`ca078683a46c1249e846478d5ed225fda7004dc6` installed in 111.667 seconds;
146 tests and 177 subtests passed. Its out-of-tree report SHA-256 is
`1890995245cbd859a820f8ab626ebc0551f857fbad902baf8e547fee5baaf0cf`;
tag `offline-freeze-2026-08-26-v2` and a verified source bundle bind only that
snapshot.

Earlier offline v4 commit `ec911c3f808143c6083b420cf419e04d48c7322f`, tag
`offline-freeze-2026-08-27-v4`, passed 151 tests and 186 subtests in a fresh
clone and measured `0/4` invalid release fixtures emitting `PASS`. An external
manual Podman smoke also observed local build/health/static/pip-check for that
commit, but explicitly did not produce official producer PASS, Gemini or GCP
evidence. It is retained for traceability only and is superseded by v6 above.

## Required controls before the qualifying live capture

- Human accepts only the necessary Gemini/Firebase/Google account terms and
  confirms the currently visible Free Tier/Spark plan; no billing attachment.
- Record Jan's provider-UI confirmation and guarded local equality/hash for one
  dedicated project, explicitly `NOT_PROVIDER_VERIFIED`; record exact
  `billingEnabled=false` before/after both F06 and F04.
- Capture one exact real Gemini response and execute that accepted plan without
  replanning.
- Repeat the now-observed real Firestore write/read/interruption/resume path
  after a real process restart inside the qualifying live-Gemini capture; never
  relabel the same-process offline-planner record as restart evidence.
- Review and implement a real integrated adapter before any live producer use;
  the current schema-v2 preflight and injected seams remain `HOLD`.
- Supply a new process nonce for start and resume, retain only the two distinct
  `/api/runtime` hashes and preserve their self-reported-not-provider-evidence
  label.
- Show only a privacy-safe project alias and sanitized run identifiers.
- Show the real UI in private Cloud Shell Web Preview and corresponding
  Firestore console updates.
- Preserve exact receipt/result/ledger hashes and provider-safe timestamps.
- Scan the repository and every video frame before public release.
- For every release, re-run fresh clone, tests, source bundle and readiness
  audit, then resolve the matching external tag/manifest. Never reuse any
  predecessor's clean-Git claim after further edits.

The tracked source contains a local “Why Gemini mattered” materiality panel,
task rationales and an F04 causal strip. These are implementation only unless
bound by the matching external release tag/manifest and exact evidence; offline or
unknown UI states are not provider proof.

## References

- [Architecture](ARCHITECTURE.md)
- [Official rules summary](OFFICIAL_RULES_SUMMARY.md)
- [Demo runbook](../submission/DEMO_RUNBOOK.md)
- [Human gate checklist](../submission/HUMAN_GATE_CHECKLIST.md)
