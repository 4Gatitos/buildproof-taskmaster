# Zero-cost Cloud Shell demo preparation — no live provider action performed

**Policy:** `ZERO_COST_ONLY`
**Candidate lane:** Gemini Developer API Free Tier + Google GenAI SDK +
Firestore on Firebase Spark + private Cloud Shell/Web Preview.
**Status:** `HOLD / PENDING_HUMAN_TERMS / REAL_INTEGRATED_RUNNER_NOT_REVIEWED`.

This runbook does not create a project, accept terms, enable billing, create a
Firestore database, call Gemini, publish a URL or submit anything. It describes
the smallest candidate path that can be attempted only after a human confirms
the existing account/terms and the consoles visibly show a no-billing Free
Tier/Spark route.

Vertex AI, Cloud Run, Cloud Build, Artifact Registry, paid trials, credits and
budget-alert controls are `FORBIDDEN_NOT_USED`. The tracked
`deploy_cloud_run.ps1` is retained only as a historical v4 compatibility stub.
It has no deployment branch: invoking it with `-Execute` terminates as
`FORBIDDEN_NOT_USED` / `EXECUTION_FORBIDDEN` on stderr with exit code 64, before
any `gcloud` command can run. Confirmation switches, approval text, resolved
placeholders and an installed CLI cannot unlock it; there is no executable
`gcloud run deploy` path in the repository. Policy prose alone is not an
execution control—the missing branch and fail-closed tests are the controls.

Without `-Execute`, the stub emits historical metadata only:
`HISTORICAL_PREFLIGHT_ONLY`, `ready_to_execute=false`,
`gcloud_resolution=NOT_ATTEMPTED_FORBIDDEN_NOT_USED` and
`legacy_confirmation_inputs_ignored=true`. Those fields are non-action records,
not readiness or provider evidence.

The planner rejects legacy `vertex` before importing the Google GenAI SDK or
creating a client. The only executable Gemini backend is exact `gemini_api`,
including the CLI and capture path, and F06 readiness rejects Vertex. Historical
evidence parsers may still read Vertex-shaped records; that is data parsing,
not an executable provider route or authorization.

## Hard stop rules

Stop before clicking or running anything if any page or command asks to:

- attach or create a billing account;
- enter a card or payment instrument;
- activate a paid or “free” trial backed by billing;
- consume promotional credits;
- upgrade Firebase from Spark;
- enable Vertex AI, Cloud Run, Cloud Build or Artifact Registry; or
- rely on a budget/alert as a spending cap.

If current Free Tier/Spark eligibility or quota is unclear, the correct result
is `HOLD`. Zero observed cost after a run is not equivalent to a guaranteed
zero-cost route.

## Human-only setup gates

The human operator must personally verify and, if acceptable, handle:

1. Google/Gemini/Firebase account access and current terms;
2. Gemini Developer API Free Tier availability for the exact model;
3. Firebase Spark selection with no billing account attached;
4. Firestore database creation/location if not already present; and
5. that Cloud Shell/Web Preview access stays private.

The key and Firestore must belong to the same dedicated Spark project. Jan
confirms the project selection in the provider UI; the guarded runtime enforces
equal local project values and the same derived hash. This is explicitly
`OPERATOR_UI_CONFIRMED_NOT_PROVIDER_VERIFIED`; do not enable a key-lookup API,
and any ambiguity stays `HOLD`. Immediately before and after each of F06 and
F04, an independent billing lookup must return exactly
`billingEnabled=false`. Any `403`, empty, malformed, `true` or `UNKNOWN` stops
before the next call/write; a failed post-check invalidates that capture.

The signed-in provider UI must visibly show the selected key/project on Gemini
Free Tier and the same project on Firebase Spark with billing disabled. Capture
it only after privacy-safe redaction. The local guard is a safety control, not
evidence it ran.

`capture_zero_cost_cloud_evidence.py` performs read-only evidence capture after
an existing F04 run. Its eligible scope is only Firestore state plus billing
disabled immediately around that capture. It performs no Gemini call or cloud
write and cannot prove billing during the earlier run or the complete stack.

Current gate result: the initially visible signed-in AI Studio project is in a
billing context. “Free”/no prepaid balance is not a hard EUR 0 cap, so it is
`FORBIDDEN_CURRENT_PROJECT`. A separate dedicated billing-disabled project and
real Firestore database now exist. Do not use the rejected project; wait for Jan
to confirm Firebase Spark, Gemini Free Tier/key binding to the dedicated project
and relevant terms before any model call.

Do not send credentials, raw project IDs, identity numbers or screenshots of
them to Codex. Record only `project-sha256-<first16_sha256_hex>` in public-safe
evidence.

## Release provenance and local checks

The v18 release boundary is authoritative only when the local annotated tag
`offline-freeze-2026-08-31-v18` and its sibling external
`FREEZE_MANIFEST.md` both exist and agree on the exact commit, source bundle,
clean checkout and reports. Resolve and verify that external pair before any
live attempt; this tracked runbook alone never establishes a freeze.

The v18 working-tree candidate passed 224 tests and 366 subtests in normal and
optimized Python. These are pre-freeze local measurements, not clean-HEAD,
fresh-clone or source-bundle evidence. The release suite still contains five
measured fixtures, four invalid fixtures and zero invalid-fixture false `PASS`
results. The matching readiness report must record 16 `PASS`, 11 `HOLD`, 0
`UNKNOWN` and overall `HOLD`; none of these candidate facts becomes a frozen
release claim without the v18 tag/manifest binding above.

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

The earlier externally bound predecessor is historical v14, tag
`offline-freeze-2026-08-27-v14`; its clean clone passed 216 tests and 329
subtests in normal and optimized Python. Its canonical bundle passed 102/102
checks, with five measured fixtures, four invalid fixtures and zero
invalid-fixture false `PASS` results. Those measurements bind v14 only. Earlier
v13, tag `offline-freeze-2026-08-27-v13`, remains historical with 194 tests and
235 subtests in its correct fresh clone. A separate bounded record establishes
real Firestore persistence with an offline planner, but not Gemini, framework,
process restart, integrated-stack, publication or submission proof.

An external v4 manual record remains historical and observed a rootless Podman build, non-root process,
`/healthz` 200, static asset hash match and `pip check` success. Its official
producer field remains false. It is local container evidence only—not registry,
Gemini, Firestore or Google Cloud evidence.

## Future private Cloud Shell protocol — not an executable v2 runner

Run only after the human gates above pass. Keep terminal history disabled for
the session, capture no credential entry and stop if any billing prompt appears.
The exact credential value and raw project ID are transient private inputs;
they are never copied to evidence.

This sequence is a future operator protocol, not a command supported by the
current integrated schema-v2 producer. The real adapter has not been reviewed;
do not attempt to assemble an ad-hoc replacement from these steps.

Conceptual sequence:

1. Open Cloud Shell in the already-approved no-billing project context.
2. Clone the exact frozen source and verify the commit locally.
3. Create a temporary virtual environment and install the pinned lock.
4. Read the Gemini credential through a masked prompt, export it only for the
   child process, and remove it immediately afterward.
5. Set the exact runtime contract: `BUILDPROOF_GEMINI_BACKEND=gemini_api`,
   `BUILDPROOF_GEMINI_MODEL=gemini-3.5-flash`,
   `BUILDPROOF_LEDGER_BACKEND=firestore`, the reviewed
   `BUILDPROOF_FIRESTORE_DATABASE`, the bounded
   `BUILDPROOF_FIRESTORE_NAMESPACE` and
   `BUILDPROOF_ENABLE_LIVE_GEMINI=true`.
6. Inject one existing runtime-supported Gemini credential transiently through
   a masked channel. Do not name or place it in a command, history, file,
   screenshot or evidence record.
7. Require `BUILDPROOF_ZERO_COST_PROJECT_ID` to equal
   `GOOGLE_CLOUD_PROJECT` and set the exact acknowledgement
   `BUILDPROOF_ZERO_COST_RUNTIME_APPROVAL=I_CONFIRM_SAME_PROJECT_GEMINI_FREE_FIREBASE_SPARK_AND_CLOUD_BILLING_DISABLED`.
8. Generate a fresh independent 32-byte value for this process and set
   `BUILDPROOF_PROCESS_INSTANCE_NONCE` to its exact 64-character lowercase
   hexadecimal encoding. Do not print or persist the raw value.
9. Start only the guarded factory:
   `python -m uvicorn buildproof.zero_cost_app:create_zero_cost_app --factory --host 127.0.0.1 --port 8080`.
10. Open the private Web Preview; never make it public. Capture
    `/api/runtime`; retain only its `process_instance_sha256` and exact binding
    `OPERATOR_NONCE_SHA256_SELF_REPORTED_NOT_PROVIDER_EVIDENCE`.
11. After the v18 tag/manifest pair is verified, make exactly one new v18 F06
    call through the reviewed standalone capture path; preserve and disclose
    the two rejected v17 attempts. Proceed to the separate F04 start →
    interruption → process stop workflow only if that v18 F06 record is
    eligible and a reviewed real integrated F04 adapter exists.
12. For resume, generate a different nonce, start a new process and capture
    `/api/runtime` again. The start/resume hashes must differ. They remain
    self-reported process markers, not provider identity evidence.
13. Show the correlated Firestore documents in the console with project
    identity redacted.
14. Stop the process, unset credential/configuration variables and remove only
    the bounded demo collection/namespace if that cleanup is demonstrably free
    and authorized.

Run the billing-disabled read immediately before and after F06 and immediately
before and after F04. Do not enable an API just to make this probe work. The
four accepted, timestamped results are `F06_PRE`, `F06_POST`, `F04_PRE` and
`F04_POST`, all exact `false` and bound to the same project alias.

Do not paste a concrete key or project ID into a command, Markdown file,
evidence record, screenshot or video. If masked transient injection cannot be
done safely, stop at `HOLD`.

## Integrated evidence schema v2 and anti-retry boundary

`scripts/capture_integrated_zero_cost_evidence.py` has one reviewed public mode:
a no-network preflight. It verifies local contract/provenance shape only and is
not Gemini, Firestore, billing, restart or submission evidence. Tests can invoke
the Python function with injected seams to exercise complete schema-v2
recomputation, but every such record is
`TEST_DOUBLE_INTEGRATED_CAPTURE / TEST_DOUBLE_NOT_EVIDENCE / HOLD`.

There is no reviewed real integrated runner. `--execute-live` without injected
seams rejects with
`real integrated runner is not reviewed; no external action was attempted`
after local provenance/configuration checks and before output reservation,
network access, Gemini, Firestore or any other external action. No live producer
command is authorized by this runbook.

The exercised schema uses one repository-wide sidecar:
`evidence/live/.integrated_zero_cost_capture.lock.json`. It is first reserved as
`INCOMPLETE_HOLD` before the first simulated/external-action boundary. A
complete exercised record finalizes it as
`COMPLETE_LOCKED_NO_AUTOMATIC_RETRY`, binds the report-core hash, sets
`automatic_retry_count=0` and requires `manual_recovery_required=true`. If the
sidecar exists, is incomplete or fails readback, stop. Never delete, overwrite
or retry automatically; inspect and decide recovery manually.

The public readiness auditor cannot reach `PASS` from current v2 output.
Injected seams remain `TEST_DOUBLE_OR_INJECTED_COMPONENT_NOT_EVIDENCE`; a
structurally recomputable self-asserted projection remains
`RECOMPUTABLE_SELF_ASSERTED_NOT_INDEPENDENT_PROVIDER_EVIDENCE`. These labels
describe structural/hash/timeline consistency only, not observed provider use.

## What the qualifying capture must prove

- the provider reports the exact eligible Gemini model and one real response;
- the returned F06 plan selects the direct verifier and that same validated
  plan executes without replanning;
- the UI identifies `gemini_api` and Firestore without revealing private data;
- Firestore receives real plan/checkpoint/event/receipt updates;
- the process is interrupted after a durable receipt and then restarted;
- resume does not repeat the completed task;
- the same run produces exactly one `START_RUN_RETURNED` and one
  `RESUME_RUN_RETURNED` observation;
- the final requirement verdicts and ledger head are visible and hash-bound;
- the Firestore console and UI use the same privacy-safe run ID; and
- the Firebase console visibly remains on Spark/no billing.

A terminal running in Cloud Shell is not enough. A Firestore collection opened
without correlated application writes is not enough. Cloud Shell is not
production hosting and cannot satisfy the infrastructure gate by itself.

## Recording privacy checklist

- Hide browser account/avatar, email, organization and raw project selector.
- Never record credential creation, copying or masked entry.
- Use only a project alias overlay, never the project ID.
- Capture a tight Firestore pane showing collection/document changes and the
  matching run ID, with unrelated data absent.
- Keep the Web Preview private. If private access is unavailable, remain
  `HOLD`; do not change it to public.
- Review every video frame and the audio transcript before publication.

## Retired Cloud Run lane — historical compatibility only

Everything in this section is `FORBIDDEN_NOT_USED` and **must not be executed**.
It preserves the vocabulary of the v4 evidence contracts so reviewers can
understand old records. The retained script is a hard-disabled compatibility
stub, not a deployer or fallback: its `-Execute` path stops before `gcloud`, and
none of the historical approval fields can change that result. The stop is exit
code 64 with `EXECUTION_FORBIDDEN`; the non-execute path remains
`HISTORICAL_PREFLIGHT_ONLY` and permanently `ready_to_execute=false`.

The retired producer accepted transient values and retained only these exact
historical field labels: project alias/hash, image-URI hash plus immutable
digest and service-account alias/hash.
Its old safe-input skeleton was:

```powershell
$BuildProofProjectId = Read-Host 'Retired private project input — DO NOT EXECUTE'
$BuildProofServiceAccount = Read-Host 'Retired private service-account input — DO NOT EXECUTE'
$BuildProofImageUri = Read-Host 'Retired private image input — DO NOT EXECUTE'
$BuildProofImageBase = Read-Host 'Retired private image base — DO NOT EXECUTE'
$BuildProofRevision = 'PENDING_LIVE_CLOUD_RUN_REVISION'
Remove-Variable BuildProofProjectId, BuildProofServiceAccount, BuildProofImageUri, BuildProofImageBase, BuildProofRevision -ErrorAction SilentlyContinue
```

The retired log contract required these structured filters:

```text
jsonPayload.buildproof_event="BUILDPROOF_RUN_OBSERVATION_V1"
jsonPayload.action="START_RUN_RETURNED"
jsonPayload.action="RESUME_RUN_RETURNED"
--order asc
```

No such Cloud Run revision/log capture is planned or allowed now. Keeping the
sentinels in this historical section does not change their status from
`FORBIDDEN_NOT_USED`. Likewise, historical Vertex vocabulary is parse-only;
the planner rejects `vertex` before SDK import or client creation, so it
does not create an authorized provider path; the zero-cost runtime and readiness
audit reject it.

The generic `buildproof.web:app` also remains ineligible for Firestore live
proof because it has no zero-cost access guard. A `503` from that path is a
safety result; never bypass it.

## Claim boundary

Only after the complete qualifying capture may the submission say that the
exact run used Gemini through Google GenAI SDK and materially stored workflow
state in Firestore. Even then it must say:

- Cloud Shell/Web Preview was an ephemeral private demo runtime;
- Firestore, not Cloud Shell, is the claimed GCP infrastructure service;
- no Vertex AI, Cloud Run, paid trial, credits or billing were used;
- the evidence covers one bounded synthetic workflow, not users or production;
  and
- the project remained on the verified zero-cost route for that capture.
