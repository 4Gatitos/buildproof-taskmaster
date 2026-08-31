"use strict";

const state = { runId: null, meta: null, terminal: false };
const $ = (selector) => document.querySelector(selector);

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
  });
  const body = await response.json();
  if (!response.ok) {
    const code = body.detail?.code || `HTTP_${response.status}`;
    throw new Error(code);
  }
  return body;
}

function setBusy(busy) {
  $("#start-button").disabled = busy;
  $("#resume-button").disabled = busy || !state.runId || state.terminal;
  if (busy) $("#operator-note").textContent = "Executing bounded workflow…";
}

function updateMode(data) {
  const badge = $("#mode-badge");
  badge.textContent = data.mode || "OFFLINE";
  badge.className = `badge ${data.mode === "LIVE_GEMINI" ? "badge-live" : "badge-offline"}`;
  const scope = $("#evidence-scope");
  const exactScope = data.evidence_scope || "OFFLINE_ENGINE_EVIDENCE_ONLY_NOT_GEMINI_OR_GCP_PROOF";
  scope.textContent = data.mode === "LIVE_GEMINI"
    ? "LIVE GEMINI RUN · LOCAL EXECUTION · NO GCP EVIDENCE"
    : "LOCAL ENGINE ONLY · NOT GEMINI · NOT GCP PROOF";
  scope.title = exactScope;
  updateRuntime(data.runtime);
}

function updateRuntime(runtime) {
  if (!runtime) return;
  const claim = $("#runtime-claim");
  claim.textContent = runtime.cloud_run_env_marker_observed
    ? `Cloud Run marker (${runtime.service_name}) · evidence not verified`
    : "Local runtime · no GCP evidence claimed";
}

function renderLedgerConfiguration(config = {}) {
  const backend = config.backend === "firestore" ? "FIRESTORE" : "SQLITE";
  const firestoreSelected = backend === "FIRESTORE";
  const badge = $("#ledger-badge");
  badge.textContent = `${backend === "FIRESTORE" ? "Firestore" : "SQLite"} ledger`;
  badge.className = `status-text${firestoreSelected ? " status-live" : ""}`;
  $("#prov-ledger-backend").textContent = firestoreSelected
    ? "FIRESTORE · CONFIGURED NOT VERIFIED"
    : "SQLITE · LOCAL DEFAULT";
  $("#prov-ledger-scope").textContent = firestoreSelected
    ? `${config.project_alias_sha256 || "MISSING_ALIAS"} / ${config.namespace || "MISSING_NAMESPACE"}`
    : "not applicable / none";
  $("#prov-firestore-state").textContent = firestoreSelected
    ? `database ${config.database || "MISSING"} · Firestore configured · Cloud Shell not verified · zero-cost guard required · external capture required`
    : "NOT CONFIGURED · LOCAL SQLITE ONLY · NOT EVIDENCE";
}

function renderDag(plan) {
  const root = $("#dag");
  root.replaceChildren();
  if (!plan?.tasks?.length) {
    root.className = "dag empty-state";
    root.textContent = "No persisted plan.";
    return;
  }
  root.className = "dag";
  plan.tasks.forEach((task, index) => {
    const card = el("div", "dag-node");
    card.append(el("span", "dag-index", String(index + 1).padStart(2, "0")));
    card.append(el("strong", "", task.task_id));
    card.append(el("small", "", task.requirement_ids.join(", ")));
    card.append(el(
      "code",
      "dag-deps",
      `depends_on: ${task.dependency_ids?.length ? task.dependency_ids.join(", ") : "ROOT"}`,
    ));
    card.append(el("code", "", task.command.join(" ")));
    if (typeof task.rationale === "string" && task.rationale.trim()) {
      const rationale = task.rationale.trim().slice(0, 240);
      card.append(el("p", "dag-rationale", rationale));
    }
    root.append(card);
  });
}

function isSha256(value) {
  return typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
}

function renderGeminiMateriality(data) {
  const tierBadge = $("#materiality-tier");
  const unknown = $("#materiality-unknown");
  const captureHash = isSha256(data?.capture_sha256) ? data.capture_sha256 : null;
  const allowedStatuses = ["PREFLIGHT_NO_NETWORK", "TEST_DOUBLE_PLAN_EXECUTED", "LIVE_PLAN_EXECUTED"];
  const captureStatus = allowedStatuses.includes(data?.capture_status) ? data.capture_status : "UNKNOWN";
  const callCount = Number.isInteger(data?.gemini?.sdk_call_count)
    && data.gemini.sdk_call_count >= 0
    && data.gemini.sdk_call_count <= 1
    ? data.gemini.sdk_call_count
    : "UNKNOWN";
  $("#materiality-capture-hash").textContent = `capture SHA-256: ${captureHash || "UNKNOWN"}`;
  $("#materiality-capture-status").textContent = `capture status: ${captureStatus}`;
  $("#materiality-call-count").textContent = `Gemini SDK calls: ${callCount}`;

  const tier = ["OFFLINE", "TEST_DOUBLE", "LIVE"].includes(data?.evidence_tier)
    ? data.evidence_tier
    : "OFFLINE";
  const reason = typeof data?.reason_code === "string"
    ? data.reason_code.slice(0, 96)
    : "EVIDENCE_MISSING_OR_INVALID";
  unknown.hidden = false;
  unknown.textContent = `F06 comparison UNKNOWN · ${reason}.`;
  tierBadge.textContent = captureStatus === "LIVE_PLAN_EXECUTED"
    ? "UNVERIFIED LIVE CLAIM · PENDING AUTHORITY"
    : `${tier} · PENDING AUTHORITY`;
  tierBadge.className = "badge badge-offline";
}

function setCausalStep(name, status, value, detail) {
  const node = document.querySelector(`[data-causal="${name}"]`);
  node.dataset.state = status;
  node.querySelector("strong").textContent = value;
  node.querySelector("code").textContent = detail;
}

function renderCausalStrip(data) {
  const stepMap = [
    ["first_receipt", "first-receipt"],
    ["interruption", "interruption"],
    ["skip", "skip"],
    ["three_receipts", "three-receipts"],
    ["hold", "hold"],
  ];
  const proof = data?.causal_proof;
  const steps = Array.isArray(proof?.steps) ? proof.steps : [];
  const byId = new Map(steps.map((step) => [step?.step_id, step]));
  const proofSafe = proof?.schema_version === 1
    && ["UNKNOWN", "PARTIAL", "VERIFIED", "HOLD"].includes(proof?.status)
    && isSha256(proof?.proof_sha256)
    && steps.length === stepMap.length
    && stepMap.every(([serverId]) => {
      const step = byId.get(serverId);
      return step
        && ["PASS", "HOLD", "UNKNOWN"].includes(step.status)
        && typeof step.value === "string"
        && step.value.length <= 32
        && typeof step.detail_code === "string"
        && step.detail_code.length <= 96;
    });
  if (!proofSafe) {
    stepMap.forEach(([, domId]) => setCausalStep(domId, "UNKNOWN", "UNKNOWN", "SERVER_PROOF_UNAVAILABLE"));
    $("#causal-status").textContent = "UNKNOWN";
    $("#causal-status").className = "badge badge-offline";
    return;
  }
  stepMap.forEach(([serverId, domId]) => {
    const step = byId.get(serverId);
    setCausalStep(domId, step.status, step.value, step.detail_code);
  });
  const causalStatus = $("#causal-status");
  if (proof.status === "HOLD") {
    causalStatus.textContent = "CAUSAL CONTRACT HOLD";
    causalStatus.className = "badge badge-offline";
  } else if (proof.status === "VERIFIED") {
    causalStatus.textContent = "VERIFIED";
    causalStatus.className = "badge badge-ledger";
  } else {
    causalStatus.textContent = proof.status;
    causalStatus.className = "badge badge-offline";
  }
}

function renderProvenance(data) {
  const plan = data.plan || {};
  const metadata = plan.metadata || {};
  const runtime = data.runtime || {};
  $("#prov-model").textContent = plan.model || "not run";
  $("#prov-stack").textContent = `${plan.framework || "not run"} / ${metadata.backend || "NOT_APPLICABLE"}`;
  $("#prov-response").textContent = plan.response_sha256 || "not run";
  $("#prov-response-id").textContent = metadata.response_id_sha256 || "not available";
  $("#prov-ledger").textContent = data.final_ledger_head_sha256 || "not run";
  $("#prov-runtime").textContent = runtime.cloud_run_env_marker_observed
    ? `${runtime.service_name || "PRESENT_REDACTED"} / ${runtime.revision_name || "PRESENT_REDACTED"}`
    : "LOCAL / none";
  renderLedgerConfiguration(data.ledger_configuration);
  const claim = $("#provenance-claim");
  claim.textContent = data.gcp_evidence ? "GCP EVIDENCE VERIFIED" : "NO GCP EVIDENCE IN THIS RUN";
  claim.className = `badge ${data.gcp_evidence ? "badge-live" : "badge-offline"}`;
}

function renderConfiguredProvenance(meta) {
  const config = meta.planner_configuration || {};
  $("#prov-model").textContent = `${config.configured_model || "UNSET"} (configured, not evidence)`;
  $("#prov-stack").textContent = `${config.framework || "UNSET"} / ${config.configured_backend || "UNSET"}`;
  const runtime = meta.runtime || {};
  $("#prov-runtime").textContent = runtime.cloud_run_env_marker_observed
    ? `${runtime.service_name || "PRESENT_REDACTED"} / ${runtime.revision_name || "PRESENT_REDACTED"}`
    : "LOCAL / none";
  renderLedgerConfiguration(meta.ledger_configuration);
}

function renderTimeline(events) {
  const root = $("#timeline");
  root.replaceChildren();
  events.forEach((event) => {
    const item = el("li", "timeline-item");
    item.append(el("span", "timeline-sequence", String(event.sequence).padStart(2, "0")));
    const copy = el("div");
    copy.append(el("strong", "", event.event_type));
    copy.append(el("code", "hash", event.event_sha256.slice(0, 16)));
    item.append(copy);
    root.append(item);
  });
}

function renderReceipts(receipts) {
  const root = $("#receipts");
  root.replaceChildren();
  root.className = "receipts";
  if (!receipts.length) {
    root.className = "receipts empty-state";
    root.textContent = "No durable receipt yet.";
    return;
  }
  receipts.forEach((receipt) => {
    const card = el("div", "receipt-card");
    const top = el("div", "receipt-top");
    top.append(el("strong", "", receipt.task_id));
    top.append(el("span", `exit ${receipt.exit_code === 0 ? "exit-ok" : "exit-hold"}`, `exit ${receipt.exit_code}`));
    card.append(top);
    card.append(el("code", "hash", `receipt ${receipt.receipt_sha256}`));
    card.append(el("code", "hash", `stdout  ${receipt.stdout_sha256}`));
    card.append(el("code", "hash", `stderr  ${receipt.stderr_sha256}`));
    const artifacts = receipt.artifact_hashes || {};
    Object.entries(artifacts).forEach(([path, digest]) => {
      card.append(el("code", "hash", `${path}  ${digest || "MISSING"}`));
    });
    root.append(card);
  });
}

function renderVerdict(result) {
  const verdict = $("#verdict");
  const requirements = $("#requirement-results");
  requirements.replaceChildren();
  if (!result) {
    verdict.textContent = "PENDING";
    verdict.className = "";
    $("#verdict-reason").textContent = "Resume the persisted plan to reach an evidence-bound decision.";
    return;
  }
  verdict.textContent = result.verdict;
  verdict.className = `verdict-${result.verdict.toLowerCase()}`;
  $("#verdict-reason").textContent = result.verdict === "HOLD"
    ? "An observed mandatory check failed. BuildProof refuses a false PASS."
    : "Decision derived from the complete requirement–receipt mapping.";
  result.requirement_verdicts.forEach((item) => {
    const row = el("div", "requirement-row");
    row.append(el("strong", "", item.requirement_id));
    row.append(el("span", `decision decision-${item.decision.toLowerCase()}`, item.decision));
    row.append(el("code", "", item.reason_code));
    requirements.append(row);
  });
}

function render(data) {
  state.runId = data.run_id;
  state.terminal = data.status === "COMPLETE" || data.status === "ALREADY_COMPLETE";
  updateMode(data);
  $("#run-id").textContent = `run: ${data.run_id}`;
  $("#run-status").textContent = data.status;
  $("#plan-hash").textContent = `plan ${data.result?.plan_sha256 || data.events.find((event) => event.event_type === "PLAN_ACCEPTED")?.payload.plan_sha256 || "UNKNOWN"}`;
  $("#receipt-count").textContent = String(data.receipt_count);
  renderDag(data.plan);
  renderProvenance(data);
  renderTimeline(data.events);
  renderReceipts(data.receipts);
  renderVerdict(data.result);
  renderCausalStrip(data);
  $("#resume-button").disabled = state.terminal;
}

async function loadInitial() {
  try {
    const [meta, listing, materiality] = await Promise.all([
      api("/api/meta"),
      api("/api/fixtures"),
      api("/api/gemini-materiality").catch(() => null),
    ]);
    state.meta = meta;
    renderGeminiMateriality(materiality);
    updateRuntime(meta.runtime);
    renderConfiguredProvenance(meta);
    const select = $("#fixture-select");
    listing.fixtures.forEach((fixture) => {
      const option = el(
        "option",
        "",
        `${fixture.display_name || "Owned acceptance fixture"} (${fixture.requirement_count} req)`,
      );
      option.value = fixture.fixture_id;
      option.selected = fixture.fixture_id === meta.default_fixture;
      select.append(option);
    });
    const liveOption = $("#planner-select").querySelector('option[value="LIVE_GEMINI"]');
    liveOption.disabled = !meta.live_gemini_enabled;
    $("#operator-note").textContent = meta.live_gemini_enabled
      ? "LIVE_GEMINI is operator-enabled; this UI still makes no GCP claim."
      : "LIVE_GEMINI is disabled until credentials and every ZERO_COST_ONLY provider gate are verified.";
  } catch (error) {
    $("#operator-note").textContent = `Initialization failed: ${error.message}`;
  }
}

$("#start-button").addEventListener("click", async () => {
  setBusy(true);
  try {
    const data = await api("/api/runs", {
      method: "POST",
      body: JSON.stringify({
        fixture_id: $("#fixture-select").value,
        planner_mode: $("#planner-select").value,
        failpoint: $("#failpoint-select").value,
      }),
    });
    render(data);
    $("#operator-note").textContent = data.status.startsWith("INTERRUPTED")
      ? "Durable first receipt committed. Resume will reuse the exact persisted plan."
      : "Run completed without a forced interruption.";
  } catch (error) {
    $("#operator-note").textContent = `Run rejected: ${error.message}`;
  } finally {
    setBusy(false);
  }
});

$("#resume-button").addEventListener("click", async () => {
  if (!state.runId) return;
  setBusy(true);
  try {
    const data = await api(`/api/runs/${state.runId}/resume`, { method: "POST" });
    render(data);
    $("#operator-note").textContent = "Resume complete: persisted tasks were deduplicated before the final verdict.";
  } catch (error) {
    $("#operator-note").textContent = `Resume rejected: ${error.message}`;
  } finally {
    setBusy(false);
  }
});

loadInitial();
