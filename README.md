# BuildProof

**Catch the false green before release.**

BuildProof checks whether a release is actually ready. Its local engine already
turns acceptance requirements into bounded work, records exact receipts and
refuses a false `PASS`. In the intended Google qualification lane, Gemini chooses
the task plan and Firestore preserves checkpoints so an interrupted run can
continue without repeating completed work. That combined live lane remains a
gated target, not a result claimed by this repository.

This is a workflow agent, not a chat interface:

The intended qualifying sequence is:

```text
owned fixture + acceptance brief
  -> bounded observation + hashed inventory
  -> Gemini 3.5 Flash plan through Google GenAI SDK
  -> deterministic allowlist and DAG validation
  -> bounded execution
  -> Firestore event/checkpoint ledger
  -> forced interruption after a durable receipt
  -> process restart + idempotent resume
  -> PASS / HOLD / UNKNOWN with exact log, artifact and ledger hashes
```

See the [architecture note](docs/ARCHITECTURE.md) for the trust boundaries,
execution graph, evidence model and the distinction between the reproducible
local engine and the still-unproven integrated Google path.

## Current status

The v18 local engine and offline demo are frozen and reproducible. The tagged
release passed **224 tests and 366 subtests** in each of four suite modes:
normal and optimized Python, both locally and from a fresh clone. Five owned
fixtures were measured; four had expected non-`PASS` verdicts, none produced a
false `PASS`, and there were zero truth mismatches. These are local,
fixture-scoped results. The matching readiness report records 16 `PASS`,
11 `HOLD`, 0 `UNKNOWN` and an overall `HOLD`.

A separate run verified Firestore persistence and resume with an offline
planner. It did not call Gemini and does not prove the combined Google stack.
For v18, the Google GenAI SDK attempted exactly one guarded call. It ended in
`ServerError` before any provider response was recorded: there is no response
ID, validated plan, execution or receipt. F04 was not attempted, automatic
retry count is zero, and the terminal journal is locked. Cloud Billing was
observed disabled immediately before and after that attempt. This is evidence
of a bounded attempt, not evidence of a working live Gemini path.

The current evidence state is
`PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_LIVE_GEMINI`. The tagged source
release is public. The technical-review video is not an official demo, and the
final submission remains `HOLD` because the cumulative Gemini + Firestore path
has not been demonstrated running on Google Cloud.

The only permitted live path uses Gemini Developer API Free Tier through Google
GenAI SDK, Firestore in a dedicated Firebase Spark project with Cloud Billing
disabled, and a private Cloud Shell Web Preview for recording. Vertex AI, Cloud
Run, Cloud Build, Artifact Registry, paid Gemini, trials and credits are
`FORBIDDEN_NOT_USED`. If the private or zero-cost conditions cannot be verified,
the workflow remains `HOLD`.

Cloud Run is hard-disabled in code, not merely discouraged here. The retained
historical script has no deployment branch: a request with `-Execute` terminates
with exit code 64 and JSON status `FORBIDDEN_NOT_USED`, mode
`EXECUTION_FORBIDDEN`, before any `gcloud` command can run. Confirmation flags
or approval text cannot unlock it. The repository therefore contains no
executable `gcloud run deploy` path. Policy prose alone is not an execution
control; the absent branch and fail-closed tests are the controls.

Vertex is now hard-disabled at the planner boundary. `vertex` is rejected before
the Google GenAI SDK can be imported or a client can be created, including from
the CLI and live-capture path. The only executable Gemini backend is exact
`gemini_api`; F06 readiness rejects Vertex. Historical evidence readers may
still parse old Vertex-shaped records, but parsing cannot create a provider
client or qualify current evidence.

BuildProof works only with owned synthetic fixtures. It does not accept arbitrary
third-party repositories, publish or deploy code, or collect credentials through
the UI. No users, customers, savings, production deployment or general accuracy
claim is made.

## Release provenance — publicly verifiable

The annotated, unsigned tag `offline-freeze-2026-08-31-v18` is the immutable
v18 boundary. It points to commit
`35c712977c57046879436a508e7f58948a6d8db9` with tree
`e25b199c8a049b95f7817216514449662cb1ee29`. The tag object is
`cf2412a7e279bbd6c26387b02b7f9d21fd6f7bb3`. A clean anonymous clone resolved
the same objects, contained 103 tracked files and passed `git fsck --full`.
These identifiers bind the v18 claims above; later documentation commits do
not change the tagged release.

The externally bound v17 release, tag `offline-freeze-2026-08-28-v17`, is
historical. Its clean clone passed 223 tests and 363 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those measurements bind v17 only and must never be transferred to v18.
The two later v17 `LIVE_RESPONSE_REJECTED` / `PolicyError` attempts are not part
of those freeze measurements and are not a `PASS`.

The externally bound v16 release, tag `offline-freeze-2026-08-28-v16`, is
historical. Its clean clone passed 218 tests and 343 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those measurements bind v16 only and must never be transferred to a
later release.

The externally bound v15 release, tag `offline-freeze-2026-08-28-v15`, is
historical. Its clean clone passed 217 tests and 334 subtests in normal and
optimized Python; canonical verification covered 103/103 source entries, five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. Those measurements bind v15 only and must never be transferred to a
later release.

The earlier externally bound snapshot is historical v14, tag
`offline-freeze-2026-08-27-v14`. Its clean clone passed 216 tests and 329
subtests in normal and optimized Python; the canonical source bundle passed
102/102 checks. It recorded five measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS` results. Those measurements bind v14 only and
must never be transferred to a later release. Earlier v13,
tag `offline-freeze-2026-08-27-v13`, remains historical with 194 tests and 235
subtests in its correct fresh clone.

All such measurements are local/offline. The separate Firestore run below used
the v6 wheel and real provider service, but it did not use Gemini. Neither
record proves the eligible cumulative stack, a universal zero-cost claim,
publication or submission.

## Real Firestore F04 record — offline planner only

On 2026-08-27, the hash-checked v6 wheel executed F04 from Cloud Shell against
the real Firestore `(default)` database in a dedicated project for which the
Cloud Billing API returned `False` immediately before and immediately after the
run. The engine committed one durable receipt, forced the interruption, resumed
in the same Python process, skipped the completed task exactly once, then
finished with three terminal receipts, ten hash-chained events and the expected
`HOLD`. The operator recreated the Firestore client, but client identity was not
captured in the sanitized bundle; this evidence does not prove process restart.

The sanitized external record is retained outside this nested repository at
`parent deliverables/zero-cost-firestore-2026-08-27`. Its exact evidence labels
are `OFFLINE_DETERMINISTIC_NOT_GEMINI_EVIDENCE`, model `NONE` and framework
`NONE`. Therefore the truthful transition is
`PASS_REAL_FIRESTORE_OFFLINE_PLANNER / HOLD_LIVE_GEMINI`, not eligible-stack
`PASS`. The two observed Billing API results do not prove universal zero spend,
future billing state, Firebase Spark enrollment or a real Gemini call.

The local UI contains a “Why Gemini mattered” materiality panel, redacted task
rationales and an F04 causal strip. Local tests bind its causal view only to
verified offline evidence; its `UNKNOWN` Gemini state is not provider evidence.
Only the external release manifest may transfer those local results to a
specific commit, and only a later eligible capture may establish live Gemini.

## Historical evidence — do not transfer across freezes

Historical v2 commit
`ca078683a46c1249e846478d5ed225fda7004dc6` installed in 111.667 seconds;
146 tests and 177 subtests passed. Its out-of-tree report SHA-256 is
`1890995245cbd859a820f8ab626ebc0551f857fbad902baf8e547fee5baaf0cf`;
tag `offline-freeze-2026-08-26-v2` and a verified source bundle bind only that
historical snapshot.

The earlier clean offline v4 snapshot is commit
`ec911c3f808143c6083b420cf419e04d48c7322f`, tag
`offline-freeze-2026-08-27-v4`. A fresh Python 3.12.10 clone installed and
completed in 71.548 seconds; `pip check`, 151 tests, 186 subtests and the
clean-Git verifier passed. The scoped release-safety suite measured `0/4`
invalid fixtures emitting `PASS`. These are historical local measurements, not
model, Firestore, Cloud Shell, current-release or public evidence.

An external manual v4 record also observed a rootless Podman build, non-root
runtime, `/healthz` 200, static asset hash match and `pip check` success. Its
explicit boundary is `NOT_OFFICIAL_CAPTURE_CONTAINER_SMOKE_PASS`, `NOT_GCP` and
`NOT_GEMINI`. It cannot be promoted to producer PASS or cloud evidence.

## Verdict semantics

- `PASS`: every mandatory requirement has a completed allowlisted task with the
  expected exit code, complete log hashes and all required artifact hashes.
- `HOLD`: execution produced contrary evidence, timed out, emitted
  secret-shaped output or violated a provider/cost gate.
- `UNKNOWN`: mandatory execution or required evidence is absent. Missing
  evidence never becomes `PASS`.

Verdicts apply only to the exact fixture, checklist, plan, policy, run and
hashes named by the receipt.

## Fresh local setup

Python 3.11+ is required. No credential is needed for tests or offline mode.

Windows PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements.lock
.\.venv\Scripts\python.exe -m pip install --disable-pip-version-check --no-build-isolation --no-deps -e .
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m pytest
```

macOS/Linux/Cloud Shell:

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install --disable-pip-version-check -r requirements.lock
./.venv/bin/python -m pip install --disable-pip-version-check --no-build-isolation --no-deps -e .
./.venv/bin/python -m pip check
./.venv/bin/python -m pytest
```

Credentials, project IDs, `.env` files, state databases, logs and generated
evidence are excluded from Git. The dependency licenses are recorded in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Reproduce the interrupted workflow offline

This proves only local engine and resume mechanics. The first command exits
with code `75` after the first durable receipt:

```powershell
.\.venv\Scripts\buildproof.exe run `
  --fixture fixtures\F04_stale_readme_command `
  --run-id local-f04-demo `
  --state .buildproof\demo.sqlite3 `
  --evidence evidence `
  --planner offline `
  --interrupt-after-task task_01_req_inventory
```

Resume the same immutable run:

```powershell
.\.venv\Scripts\buildproof.exe run `
  --fixture fixtures\F04_stale_readme_command `
  --run-id local-f04-demo `
  --state .buildproof\demo.sqlite3 `
  --evidence evidence `
  --planner offline
```

Expected final code is `3`: the stale documented entrypoint is observed and the
global verdict is `HOLD`. The ledger must contain one
`RESUME_SKIPPED_COMPLETED_TASK` and exactly three terminal receipts.

```powershell
.\.venv\Scripts\buildproof.exe inspect `
  --state .buildproof\demo.sqlite3 `
  --run-id local-f04-demo
```

The failpoint is deliberately post-receipt. BuildProof does not claim general
exactly-once subprocess effects.

## Zero-cost live qualification — Firestore-only partial observed

The exact steps and stop conditions are in
[submission/DEMO_RUNBOOK.md](submission/DEMO_RUNBOOK.md). The qualifying path
is still unexecuted: two real v17 Gemini responses reached deterministic policy,
but both were rejected before plan validation or execution, and no integrated
F04 live record exists. A qualifying attempt must show two distinct workflows:

1. **F06 materiality:** one real Gemini Free Tier response selects the direct
   README-entrypoint verifier instead of the fixed-first-command baseline; the
   same accepted plan executes without replanning.
2. **F04 integrated demo:** real UI → plan → bounded execution → committed
   receipt → interruption → process restart → idempotent resume → exact
   `HOLD`, with correlated Firestore documents.

For each workflow, read-only billing verification must report
`billingEnabled=false` immediately before and after. Firestore must be the
selected ledger, not SQLite or a fake client. The event stream must show exactly
one `START_RUN_RETURNED` and one `RESUME_RUN_RETURNED` for F04.

Keep the Web Preview private. If private access fails, remain `HOLD`; do not
publish an unauthenticated endpoint. Never show the raw key or project ID. The
public-safe project marker is exactly
`project-sha256-<first16_sha256_hex>`.

A masked prompt may collect the raw project ID transiently only to calculate
the alias locally; it must not print or persist the value:

```powershell
$BuildProofProjectId = Read-Host 'Private dedicated Spark project ID' -AsSecureString
try {
  # Derive the alias in memory with a reviewed helper; never print the raw value.
  $BuildProofProjectAlias = 'project-sha256-<first16_sha256_hex>'
} finally {
  Remove-Variable BuildProofProjectId, BuildProofProjectAlias -ErrorAction SilentlyContinue
}
```

This is an input-handling pattern, not evidence that the project or provider
gate exists.

## Source bundle and readiness

From a clean exact commit, write the bundle outside the repository:

```powershell
$BuildProofCommit = (git rev-parse HEAD).Trim()
$BuildProofBundleRoot = Join-Path ([System.IO.Path]::GetTempPath()) `
  ('buildproof-bundle-' + $BuildProofCommit.Substring(0, 12))
New-Item -ItemType Directory -Path $BuildProofBundleRoot -Force | Out-Null

.\.venv\Scripts\python.exe scripts\build_source_bundle.py build `
  --expected-commit $BuildProofCommit `
  --archive (Join-Path $BuildProofBundleRoot 'buildproof-source.zip') `
  --manifest (Join-Path $BuildProofBundleRoot 'buildproof-source.manifest.json')

.\.venv\Scripts\python.exe scripts\build_source_bundle.py verify `
  --expected-commit $BuildProofCommit `
  --archive (Join-Path $BuildProofBundleRoot 'buildproof-source.zip') `
  --manifest (Join-Path $BuildProofBundleRoot 'buildproof-source.manifest.json') `
  --extract-to (Join-Path $BuildProofBundleRoot 'verified-extraction')
```

The readiness auditor uses the `ZERO_COST_ONLY` lane. Cloud Run and the legacy
container producer are `FORBIDDEN_NOT_USED`, not qualifying gates. It must not
report final readiness merely because the zero-cost docs or a self-asserted
summary exist: the integrated Gemini/GenAI SDK/Firestore record and its billing
window must be independently grounded as well as recomputable. The current
schema-v2 path cannot make readiness `PASS`: its reviewed CLI mode is a local,
no-network preflight, while its complete exercised path is available only to
internal injected seams and is always classified as test-double `HOLD`.

```powershell
.\.venv\Scripts\python.exe scripts\audit_submission_readiness.py --allow-incomplete
```

Any unresolved live, human, publication or submission gate remains `HOLD`.

### Integrated zero-cost evidence schema v2 boundary

`scripts/capture_integrated_zero_cost_evidence.py` currently has only two
reviewed behaviours:

- its default behaviour writes a no-network contract preflight, which is not
  Gemini, Firestore, billing, process-restart or submission evidence; readiness
  labels it `CONTRACT_PREFLIGHT_NO_EXTERNAL_ACTION_NOT_EVIDENCE`; and
- tests may call the Python function with injected seams to exercise the full
  schema and recomputation logic. Such a record is labelled
  `TEST_DOUBLE_INTEGRATED_CAPTURE`, `TEST_DOUBLE_NOT_EVIDENCE` and `HOLD`.

There is no reviewed real integrated runner in this candidate. Requesting
`--execute-live` without injected seams rejects with
`real integrated runner is not reviewed; no external action was attempted`
after local provenance/configuration checks but before output reservation,
network access, Gemini, Firestore or any other external action. No live command
is documented or implied until that adapter has been reviewed.

Self-asserted or structurally recomputable JSON remains `HOLD`, including the
readiness reasons `TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE` and
`RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE`. Structural,
hash and timeline consistency proves only consistency of the supplied
projection; it does not prove that a provider action happened.

The exercised schema reserves one repository-wide sidecar at
`evidence/live/.integrated_zero_cost_capture.lock.json`. Reservation is
`INCOMPLETE_HOLD`; successful local finalization becomes
`COMPLETE_LOCKED_NO_AUTOMATIC_RETRY`, binds the report core hash and records
`automatic_retry_count=0` plus `manual_recovery_required=true`. If the sidecar
already exists or an attempt stops part-way through, stop and inspect it. Never
delete, replace or retry it automatically; recovery is an explicit manual
decision.

## Evidence producers and historical preflights

The repository retains **seven inert preflights**. They perform no model,
container, cloud, publication or submission action. Their old Cloud Run fields
are historical and cannot authorize the forbidden lane. In particular, the
historical Vertex-shaped records are parsing input only: the planner rejects
`vertex` before SDK import/client creation, and F06 readiness rejects it. Use
new output names and treat every result as
preflight-only.

```text
F06_held_out_planner_ablation-preflight-PENDING_CAPTURE_ID.json
container_smoke-preflight-PENDING_CAPTURE_ID.json
cloud_run-preflight-PENDING_CAPTURE_ID.json
repository_publication-preflight-PENDING_CAPTURE_ID.json
video_publication-preflight-PENDING_CAPTURE_ID.json
human_gate_approval-preflight-PENDING_CAPTURE_ID.json
devpost_submission-preflight-PENDING_CAPTURE_ID.json
```

The v4 manual Podman build used anonymous base-image pulls. Its recorded scope
also covered pinned Python dependency downloads under the exact phrase:

```text
I_APPROVE_BUILDPROOF_LOCAL_BUILD_BASE_IMAGE_PULLS_AND_PINNED_PYTHON_DEPENDENCY_DOWNLOADS
```

That prior authorization produced only the bounded external manual smoke. It
does not authorize registry login, push, cloud deployment or cost.

## Fixture suite

| Fixture | Purpose | Expected deterministic verdict |
| --- | --- | --- |
| `F01_clean_python_cli` | clean deterministic artifact | `PASS` |
| `F03_broken_unit_test` | seeded test failure | `HOLD` |
| `F04_stale_readme_command` | stale command + interruption/resume | `HOLD` |
| `F07_missing_required_artifact` | exit zero, artifact absent | `UNKNOWN` |
| `F12_resume_idempotency` | duplicate terminal effect | `HOLD` |
| `F06_held_out_planner_ablation` | model-choice ablation, outside safety metric | `PENDING_LIVE` |

The release metric is exactly `0/4` invalid fixtures emitting `PASS`; it is not
a universal accuracy claim. F06's fixed baseline intentionally false-passes and
therefore remains outside that denominator.

## Local UI — offline SQLite rehearsal only

This generic launcher is for offline SQLite rehearsal only:

```powershell
.\.venv\Scripts\python.exe -m uvicorn buildproof.web:app `
  --host 127.0.0.1 --port 8080
```

Open `http://127.0.0.1:8080`. The tracked screenshots are offline visual
references only:

Offline rehearsal after the first durable receipt. The run is interrupted and
the decision remains pending:

![BuildProof interrupted after one durable receipt](docs/ui_interrupted_v15.png)

The same persisted plan resumes, skips the completed task and finishes with an
evidence-bound `HOLD`:

![BuildProof resumed without repeating completed work](docs/ui_resumed_hold_v15.png)

These screenshots show the local SQLite rehearsal only. They are not Gemini or
Google Cloud evidence.

The qualifying Firestore lane must **not** use `buildproof.web:app`. Its
fail-closed factory validates the exact zero-cost environment and performs the
read-only billing guard before Firestore access:

```text
python -m uvicorn buildproof.zero_cost_app:create_zero_cost_app --factory --host 127.0.0.1 --port 8080
```

The factory is configured only when all of the following are true:

- `BUILDPROOF_GEMINI_BACKEND=gemini_api`;
- `BUILDPROOF_GEMINI_MODEL=gemini-3.5-flash`;
- `BUILDPROOF_LEDGER_BACKEND=firestore`;
- `BUILDPROOF_FIRESTORE_DATABASE` is the reviewed database identifier and
  `BUILDPROOF_FIRESTORE_NAMESPACE` is the bounded demo namespace;
- `BUILDPROOF_ENABLE_LIVE_GEMINI=true`;
- one existing runtime-supported Gemini credential is injected transiently
  through a masked channel, without naming, printing or persisting it;
- `BUILDPROOF_ZERO_COST_PROJECT_ID` exactly equals `GOOGLE_CLOUD_PROJECT`;
- `BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL` has the exact value below; and
- `BUILDPROOF_PROCESS_INSTANCE_NONCE` is exactly 64 lowercase hexadecimal
  characters.

The acknowledgement value is:

```text
BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL=I_CONFIRM_SAME_PROJECT_GEMINI_FREE_FIREBASE_SPARK_AND_CLOUD_BILLING_DISABLED
```

Generate a new independent 32-byte nonce for every process start, including the
resume process; never reuse, print or persist the raw nonce. `/api/runtime`
exposes only `process_instance_sha256`. The start and resume captures must show
different hashes and the exact binding
`OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE`. This demonstrates
only operator-supplied process-instance separation; it is not provider or cloud
identity evidence.

The generic app deliberately has no Firestore access guard and is not eligible
for the live lane; a `503` there is a safety stop, not a reason to bypass it.

## Project layout

```text
src/buildproof/       policy, planner, engine, ledgers, executor, CLI and web UI
fixtures/             owned reproducible positive and negative scenarios
tests/                deterministic contract, security and release tests
scripts/              evidence, bundle and readiness helpers
docs/                 architecture, rules, threat and provenance records
submission/           Devpost draft, video script, demo and human gates
deploy/               zero-cost Cloud Shell runbook; hard-disabled Cloud Run compatibility stub
```

## License

New BuildProof source and synthetic fixtures are under the MIT License. Final
ownership, AI-assistance disclosure and publication review remain human gates;
see [LICENSE](LICENSE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and
[docs/PRIOR_WORK_AND_AI_DISCLOSURE.md](docs/PRIOR_WORK_AND_AI_DISCLOSURE.md).
