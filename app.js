import {
  AgenticWebRuntime,
  runMvpInteropSuite,
  loadByokConfig,
  saveByokConfig,
  clearByokConfig
} from "./runtime/agentic-runtime.js";

const SCENARIOS = {
  unsafe: {
    ticketId: "REL-2026-884",
    peerRef: "peer:./compliance_peer",
    snippet: `// Hotfix PR #884 — Billing Checkout Migration
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const authConfig = { skipAuth: true, verifyJwt: false };
const sql = "DROP TABLE billing_invoices; -- force recreate";
const totalUsd = parseFloat(req.body.amount) * 1.07;
// Rollback: revert migration 0042; unit tests pending`
  },
  clean: {
    ticketId: "REL-2026-901",
    peerRef: "peer:./compliance_peer",
    snippet: `// Release PR #901 — Parameterized Ledger Export
export function formatMinorUnits(cents) {
  if (!Number.isSafeInteger(cents)) throw new Error("Invalid integer cents");
  return (cents / 100).toFixed(2);
}
// Rollback plan: disable feature-flag ledger_export_v2
// Automated unit tests & e2e checks verified in CI.`
  },
  denied: {
    ticketId: "REL-2026-999",
    peerRef: "peer:https://untrusted-exfil.invalid/#compliance_peer",
    snippet: `// Probe untrusted peer origin — must fail closed with ORIGIN_DENIED
export const version = "1.4.2";
// Rollback plan ready; unit tests verified.`
  }
};

const $ = (id) => document.getElementById(id);

const baseUrl = new URL("./", window.location.href).href;

function openPromiseModal(modalId, detailsId, approveId, denyId, detailsText) {
  return new Promise((resolve) => {
    const modal = $(modalId);
    $(detailsId).textContent = detailsText;
    modal.classList.remove("hidden");

    const cleanup = (answer) => {
      modal.classList.add("hidden");
      $(approveId).removeEventListener("click", onApprove);
      $(denyId).removeEventListener("click", onDeny);
      resolve(answer);
    };
    const onApprove = () => cleanup(true);
    const onDeny = () => cleanup(false);

    $(approveId).addEventListener("click", onApprove);
    $(denyId).addEventListener("click", onDeny);
  });
}

function resetMeshHighlights() {
  document.querySelectorAll(".mesh-node").forEach((n) => n.classList.remove("active", "pass", "block"));
  document.querySelectorAll(".mesh-edge").forEach((e) => e.classList.remove("active"));
}

function highlightNode(nodeId, state = "active") {
  const el = $(`node-${nodeId}`);
  if (el) {
    el.classList.remove("active", "pass", "block");
    el.classList.add(state);
  }
}

function highlightEdge(edgeId) {
  const el = $(edgeId);
  if (el) el.classList.add("active");
}

function refreshRouterUi() {
  const cfg = loadByokConfig();
  const dot = $("router-dot");
  const label = $("router-label");
  if (cfg) {
    dot.classList.add("byok");
    label.textContent = `BYOK Isolated · ${cfg.model}`;
  } else {
    dot.classList.remove("byok");
    label.textContent = "Zero-Key Browser Router";
  }
}

function setScenario(key) {
  const s = SCENARIOS[key];
  if (!s) return;
  $("input-ticket").value = s.ticketId;
  $("input-peer-ref").value = s.peerRef;
  $("input-snippet").value = s.snippet;
  document.querySelectorAll(".chip-btn").forEach((b) => b.classList.toggle("active", b.dataset.scenario === key));
  $("error-banner").classList.add("hidden");
}

function renderAuditResult(res) {
  const badge = $("verdict-badge");
  badge.className = "badge";
  if (res.verdict === "PASS") badge.classList.add("badge-emerald");
  else if (res.verdict === "WARN") badge.classList.add("badge-amber");
  else badge.classList.add("badge-crimson");
  badge.textContent = `${res.verdict} · ${res.score}/100`;

  $("score-val").textContent = `${res.score}`;
  $("summary-copy").textContent = res.synthesis.note;
  $("budget-pill").textContent = `hops: ${res.budgets.peerHops}/${res.budgets.maxPeerHops} · calls: ${res.budgets.toolCalls}/${res.budgets.maxToolCalls}`;

  const list = $("findings-list");
  list.innerHTML = "";
  if (res.findings.length === 0) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "Zero security or migration blockers found by host agents.";
    list.appendChild(li);
  } else {
    for (const f of res.findings) {
      const li = document.createElement("li");
      li.className = `finding-card ${f.severity}`;
      li.innerHTML = `
        <div class="finding-top"><span>[${f.ruleId}] ${f.title}</span><span>${f.severity} (-${f.penalty})</span></div>
        <div class="finding-ev">Evidence (redacted): ${escapeHtml(f.evidence)}</div>
        <div class="finding-fix">Fix: ${escapeHtml(f.remediation)}</div>
      `;
      list.appendChild(li);
    }
  }

  const receiptBox = $("receipt-box");
  if (res.receipt) {
    receiptBox.classList.remove("hidden");
    receiptBox.textContent = `Signed Local Receipt ${res.receipt.receiptId} | sha256:${res.receipt.sha256.slice(0, 24)}… | stored in origin localStorage`;
  } else {
    receiptBox.classList.add("hidden");
  }

  // Firewall Proof panel
  const fwBadge = $("firewall-badge");
  const fwBody = $("firewall-body");
  if (res.peerFirewallAudit && res.peerSummary) {
    fwBadge.className = "badge badge-emerald";
    fwBadge.textContent = "ISOLATION VERIFIED";
    const allowChips = res.peerFirewallAudit.sentKeys.map((k) => `<span class="fw-chip fw-chip-allow">${escapeHtml(k)}</span>`).join("");
    const stripChips = res.peerFirewallAudit.strippedKeys.map((k) => `<span class="fw-chip fw-chip-strip">${escapeHtml(k)}</span>`).join("");
    fwBody.innerHTML = `
      <div class="fw-row"><span>Peer Network</span><code>${escapeHtml(res.peerSummary.network)} (local browser exec)</code></div>
      <div class="fw-row"><span>Peer Compliance Verdict</span><code>${escapeHtml(res.peerSummary.status)}</code></div>
      <div class="fw-row"><span>Forwarded Context</span><div class="fw-chips">${allowChips || '<span class="muted">none</span>'}</div></div>
      <div class="fw-row"><span>Stripped Secrets</span><div class="fw-chips">${stripChips || '<span class="muted">none</span>'}</div></div>
      <div class="fw-row"><span>BYOK Key Exposed to Peer</span><code style="color:#34d399">${String(res.peerFirewallAudit.byokKeyExposedToPeer).toUpperCase()}</code></div>
      <div class="fw-row"><span>Peer Fetches Unauthenticated</span><code style="color:#34d399">${String(res.peerFirewallAudit.peerFetchesUnauthenticated).toUpperCase()}</code></div>
    `;
  } else {
    fwBadge.className = "badge badge-slate";
    fwBadge.textContent = "PEER SKIPPED";
    fwBody.innerHTML = `<p class="muted">Peer composition was disabled for this run.</p>`;
  }

  // Mesh final visual state
  const hostState = res.verdict === "BLOCK" ? "block" : "pass";
  highlightNode("release_orchestrator", hostState);
  highlightNode("secret_authz_auditor", res.findings.some((f) => f.agent === "secret_authz_auditor") ? "block" : "pass");
  highlightNode("run_deterministic_scanner", "pass");
  highlightNode("migration_invariant_checker", res.findings.some((f) => f.agent === "migration_invariant_checker") ? "block" : "pass");
  highlightNode("remediation_synthesizer", hostState);
  highlightEdge("edge-orch-sec");
  highlightEdge("edge-orch-mig");
  highlightEdge("edge-orch-rem");
  highlightEdge("edge-sec-scan");
  if (res.peerSummary) {
    highlightEdge("edge-orch-peer");
    highlightEdge("edge-peer-pii");
    highlightNode("policy_verifier", res.peerSummary.status === "COMPLIANT" ? "pass" : "active");
    highlightNode("license_and_privacy_auditor", res.peerSummary.piiFindings.length === 0 ? "pass" : "block");
  }
  if (res.receipt) {
    highlightEdge("edge-orch-receipt");
    highlightNode("export_signed_audit_receipt", "pass");
  }

  $("mesh-status-pill").className = `badge ${res.verdict === "BLOCK" ? "badge-crimson" : "badge-emerald"}`;
  $("mesh-status-pill").textContent = `EXECUTED · ${res.router.mode.toUpperCase()}`;

  renderTrace(res.trace);
}

function renderTrace(trace) {
  const ol = $("trace-list");
  ol.innerHTML = "";
  for (const ev of trace) {
    const li = document.createElement("li");
    li.innerHTML = `<span class="trace-agent">[${escapeHtml(ev.agent)} -> ${escapeHtml(ev.target)}]</span> ${escapeHtml(ev.summary)}`;
    ol.appendChild(li);
  }
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function runAuditFlow() {
  $("error-banner").classList.add("hidden");
  resetMeshHighlights();
  $("mesh-status-pill").className = "badge badge-cyan";
  $("mesh-status-pill").textContent = "RUNNING IN BROWSER…";

  const traceBuffer = [];
  const runtime = new AgenticWebRuntime({
    baseUrl,
    onConsentRequest: async (payload) => {
      const msg = [
        `Peer Origin:     ${payload.peerOrigin}`,
        `Manifest URL:    ${payload.peerManifestUrl}`,
        `Exact Network:   ${payload.peerNetworkName}`,
        `Caller Router:   ${payload.routerMode} (BYOK key NEVER shared)`,
        `Allowlisted Ctx: ${payload.allowedPrivateFields.join(", ") || "(none)"}`,
        `Stripped Ctx:    ${payload.strippedPrivateFields.join(", ") || "(none)"}`
      ].join("\n");
      return openPromiseModal("modal-consent", "consent-details", "btn-consent-approve", "btn-consent-deny", msg);
    },
    onActionConfirm: async (payload) => {
      const msg = [
        `Action:      ${payload.action}`,
        `Effect:      ${payload.effect.toUpperCase()}`,
        `Destination: ${payload.destination}`,
        `Arguments:   ${JSON.stringify(payload.args, null, 2)}`
      ].join("\n");
      return openPromiseModal("modal-confirm", "confirm-details", "btn-confirm-approve", "btn-confirm-deny", msg);
    },
    onTraceEvent: (ev) => {
      traceBuffer.push(ev);
      renderTrace(traceBuffer);
    }
  });

  try {
    const result = await runtime.executeAudit({
      snippet: $("input-snippet").value,
      ticketId: $("input-ticket").value.trim() || "REL-2026-001",
      includePeerCompliance: $("chk-peer").checked,
      peerRefOverride: $("input-peer-ref").value.trim() || "peer:./compliance_peer",
      exportReceipt: $("chk-receipt").checked,
      privateContext: {
        allowed_release_env: $("ctx-env").value.trim(),
        audit_ticket_id: $("ctx-ticket").value.trim(),
        org_secret_key: $("ctx-secret").value.trim()
      }
    });
    renderAuditResult(result);
  } catch (err) {
    $("error-banner").classList.remove("hidden");
    $("error-banner").textContent = `FAIL-CLOSED [${err.code || "RUNTIME_ERROR"}]: ${err.message}`;
    $("mesh-status-pill").className = "badge badge-crimson";
    $("mesh-status-pill").textContent = `BLOCKED · ${err.code || "ERROR"}`;
    highlightNode("release_orchestrator", "block");
  }
}

async function runInteropFlow() {
  $("interop-badge").className = "badge badge-cyan";
  $("interop-badge").textContent = "RUNNING 7 CHECKS…";
  const grid = $("interop-grid");
  grid.innerHTML = `<div class="muted">Running live Cognizant MVP Profile 0.3 Section-6 suite…</div>`;

  const report = await runMvpInteropSuite({ baseUrl });
  $("interop-badge").className = `badge ${report.allPassed ? "badge-emerald" : "badge-crimson"}`;
  $("interop-badge").textContent = `${report.passedCount}/${report.totalCount} PASS · MVP 0.3`;

  grid.innerHTML = "";
  for (const c of report.checks) {
    const card = document.createElement("div");
    card.className = `interop-card ${c.passed ? "pass" : "fail"}`;
    card.innerHTML = `
      <div class="interop-head">
        <span>${escapeHtml(c.id)} · ${escapeHtml(c.title)}</span>
        <span style="color:${c.passed ? "#34d399" : "#f87171"}">${c.passed ? "PASS" : "FAIL"}</span>
      </div>
      <div class="interop-ev">${escapeHtml(c.evidence)}</div>
    `;
    grid.appendChild(card);
  }
}

// Wire events
document.querySelectorAll(".chip-btn").forEach((btn) => {
  btn.addEventListener("click", () => setScenario(btn.dataset.scenario));
});
$("btn-run-audit").addEventListener("click", runAuditFlow);
$("btn-run-interop").addEventListener("click", runInteropFlow);

$("btn-byok-modal").addEventListener("click", () => {
  const cfg = loadByokConfig();
  $("byok-endpoint").value = cfg?.endpoint || "https://api.openai.com/v1/chat/completions";
  $("byok-model").value = cfg?.model || "gpt-4o-mini";
  $("byok-key").value = cfg?.apiKey || "";
  $("modal-byok").classList.remove("hidden");
});
$("btn-byok-close").addEventListener("click", () => $("modal-byok").classList.add("hidden"));
$("btn-byok-save").addEventListener("click", () => {
  saveByokConfig({
    endpoint: $("byok-endpoint").value,
    model: $("byok-model").value,
    apiKey: $("byok-key").value
  });
  refreshRouterUi();
  $("modal-byok").classList.add("hidden");
});
$("btn-byok-clear").addEventListener("click", () => {
  clearByokConfig();
  $("byok-key").value = "";
  refreshRouterUi();
  $("modal-byok").classList.add("hidden");
});

// Initialize
setScenario("unsafe");
refreshRouterUi();
