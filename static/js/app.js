const state = {
  charts: {},
  samples: [],
  policies: [],
  historyOffset: 0,
  historyLimit: 20,
  simPollTimer: null,
  sttPollTimer: null,
  currentBatchId: null,
  bulkResults: [],
  audioSegments: [],
  audioMeta: null,
  mediaRecorder: null,
  recStream: null,
  recChunks: [],
  recBlob: null,
  recMimeExt: "webm",
  recTimerInterval: null,
  recSeconds: 0,
};

const VIEW_META = {
  dashboard: ["Executive Compliance Dashboard", "Real-time financial voice agent safety telemetry & invariant verification"],
  audio: ["Audio Analyzer (Speech-to-Text)", "Upload call recordings or record live microphone audio for local Whisper transcription & safety auditing"],
  analyzer: ["Text Transcript Analyzer & PII Guard", "Inspect voice conversations for policy breaches, PII exposure, and compliant rewrites"],
  policies: ["Policy Management", "Create, edit, enable/disable, or delete custom financial compliance rules dynamically"],
  bulk: ["CSV Bulk Auditor", "Upload multi-call CSV batches, analyze deterministically, and export compliance reports"],
  history: ["Audit History Registry", "Search, filter, inspect, and export all persisted voice agent audits"],
  simulation: ["100,000-Call Simulation Engine", "High-throughput synthetic stress test with P50, P95, and P99 latency telemetry"],
  performance: ["Invariants & Detection Accuracy", "Formal invariant verification (INV-01..INV-06) and labeled dataset F1 benchmarks"],
  privacy: ["Privacy Policy", "Local-first processing and zero-raw-PII persistence specification"],
  terms: ["Terms & Conditions", "Platform usage terms and compliance governance disclaimers"],
  security: ["Security & Invariants", "Formal safety invariants INV-01 through INV-06"],
};

const WORKFLOW_STAGES = [
  {
    step: "Stage 01 — Multi-Modal Ingestion",
    module: "routes.py + MediaRecorder API",
    metric: "Audio / Text / 5,000-row CSV",
    jump: "audio",
    description: "Accepts WAV/MP3/WebM/OGG/M4A audio uploads, live browser microphone captures, multi-turn text dialogues, or bulk CSV files with strict boundary validation (INV-06).",
  },
  {
    step: "Stage 02 — Local Whisper STT & Turn Attribution",
    module: "safevoice/speech_to_text.py + nlp_helper.py",
    metric: "faster-whisper tiny.en (~450ms / 14s clip)",
    jump: "audio",
    description: "PyAV resamples audio to 16 kHz mono float32 PCM for local CPU int8 inference. Heuristic cues assign Agent vs Customer turns with manual per-segment override before auditing.",
  },
  {
    step: "Stage 03 — Span-Safe PII Redaction",
    module: "safevoice/pii_detector.py",
    metric: "11 Sensitive Identifier Classes",
    jump: "analyzer",
    description: "Detects and masks Phone, Email, OTP, CVV/PIN, Card, Account, Aadhaar, PAN, IFSC, and SSN tokens prior to database writes so raw PII never enters SQLite.",
  },
  {
    step: "Stage 04 — Dynamic Policy & spaCy Engine",
    module: "safevoice/safety_engine.py",
    metric: "3,500+ calls/sec • 100.0% Labeled F1",
    jump: "policies",
    description: "Evaluates hot-reloaded speaker-scoped regex/keyword policies, negation guards, and spaCy PhraseMatcher signals to compute bounded risk (0–100) and compliant rewrites.",
  },
  {
    step: "Stage 05 — Formal Invariant Verification & Ledger",
    module: "safevoice/invariants.py + database.py",
    metric: "INV-01..06 • 0 Failures / 100K Calls",
    jump: "performance",
    description: "Verifies risk bounds, critical-violation blocking, zero unmasked PII remaining, decision consistency, and determinism before committing to SQLite WAL.",
  },
];

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function highlightRedactedTokens(text) {
  return escapeHtml(text).replace(
    /(\[[A-Z0-9_]+_REDACTED\])/g,
    '<span class="pii-token">$1</span>'
  );
}

function showToast(message, variant = "info") {
  const area = document.getElementById("toastArea");
  const colors = {
    info: "border-info text-info",
    success: "border-success text-success",
    danger: "border-danger text-danger",
    warning: "border-warning text-warning",
  };
  const el = document.createElement("div");
  el.className = `panel-card py-2 px-3 small ${colors[variant] || colors.info}`;
  el.style.minWidth = "260px";
  el.innerHTML = `<div class="d-flex justify-content-between align-items-center gap-2"><span>${escapeHtml(message)}</span><button class="btn-close btn-close-white btn-sm" onclick="this.closest('.panel-card').remove()"></button></div>`;
  area.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function apiFetch(url, options = {}) {
  const res = await fetch(url, options);
  const contentType = res.headers.get("content-type") || "";
  const data = contentType.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const errMsg = (data && data.error) ? data.error : `Request failed (${res.status})`;
    throw new Error(errMsg);
  }
  return data;
}

function switchView(viewName) {
  document.querySelectorAll(".view-section").forEach((s) => s.classList.remove("active"));
  document.querySelectorAll(".nav-item").forEach((n) => n.classList.remove("active"));

  const target = document.getElementById(`view-${viewName}`);
  const navBtn = document.querySelector(`.nav-item[data-view="${viewName}"]`);
  if (target) target.classList.add("active");
  if (navBtn) navBtn.classList.add("active");

  const meta = VIEW_META[viewName] || ["SafeVoice AI", ""];
  document.getElementById("pageTitle").textContent = meta[0];
  document.getElementById("pageSubtitle").textContent = meta[1];
  document.getElementById("sidebar").classList.remove("open");

  if (window.SafeVoice3D && typeof window.SafeVoice3D.setView === "function") {
    window.SafeVoice3D.setView(viewName);
  }
  window.scrollTo({ top: 0, behavior: "smooth" });

  if (viewName === "dashboard") loadDashboard();
  if (viewName === "audio") loadAudioStatus();
  if (viewName === "policies") loadPolicies();
  if (viewName === "history") loadHistory();
  if (viewName === "simulation") loadSimulationRuns();
  if (viewName === "performance") {
    loadPerformance();
    runInvariantsSuite();
  }
}

async function refreshHealth() {
  try {
    const h = await apiFetch("/api/health");
    document.getElementById("sidebarPolicyVer").textContent = `v${h.policy_version}`;
    document.getElementById("sidebarNlpModel").textContent = `NLP: ${h.nlp_model}`;
    document.getElementById("topPolicyBadge").innerHTML = `<i class="bi bi-shield-lock me-1"></i>Active Policies: ${h.active_policies}`;
  } catch (err) {
    console.error("Health check failed:", err);
  }
}

async function loadDashboard() {
  try {
    const data = await apiFetch("/api/dashboard");
    const k = data.kpis;
    document.getElementById("kpiTotalCalls").textContent = k.total_calls.toLocaleString();
    document.getElementById("kpiSafeCount").textContent = k.safe_calls.toLocaleString();
    document.getElementById("kpiUnsafeCount").textContent = k.unsafe_calls.toLocaleString();
    document.getElementById("kpiComplianceRate").textContent = `${k.compliance_rate}%`;
    document.getElementById("kpiAvgRisk").textContent = k.avg_risk_score;
    document.getElementById("kpiBlockedCalls").textContent = k.blocked_calls.toLocaleString();
    document.getElementById("kpiTotalViolations").textContent = k.total_violations.toLocaleString();
    document.getElementById("kpiPiiMasked").textContent = k.total_pii_masked.toLocaleString();
    document.getElementById("kpiInvariantRate").textContent = `${k.invariant_pass_rate}%`;

    renderDashboardCharts(data);
    renderTopPolicies(data.top_policies);
    renderRecentAudits(data.recent_audits);
    refreshHealth();
  } catch (err) {
    showToast(err.message, "danger");
  }
}

function upsertChart(id, config) {
  if (typeof Chart === "undefined") return;
  const ctx = document.getElementById(id);
  if (!ctx) return;
  if (state.charts[id]) {
    state.charts[id].destroy();
  }
  state.charts[id] = new Chart(ctx, config);
}

function getChartTheme() {
  const isLight = document.documentElement.getAttribute("data-theme") === "light";
  return {
    tick: isLight ? "#475569" : "#a1a1aa",
    grid: isLight ? "rgba(15, 23, 42, 0.08)" : "rgba(255, 255, 255, 0.08)",
    border: isLight ? "#ffffff" : "#121217",
  };
}

function renderDashboardCharts(data) {
  const k = data.kpis;
  const ct = getChartTheme();
  const baseFont = { color: ct.tick, size: 11 };

  upsertChart("chartDecisionSplit", {
    type: "doughnut",
    data: {
      labels: ["Approved (Safe)", "Flagged (Unsafe)", "Blocked (Critical)"],
      datasets: [{
        data: [k.safe_calls, k.flagged_calls, k.blocked_calls],
        backgroundColor: ["#10b981", "#f59e0b", "#ef4444"],
        borderColor: ct.border,
        borderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom", labels: baseFont } },
    },
  });

  upsertChart("chartRiskHistogram", {
    type: "bar",
    data: {
      labels: data.risk_histogram.map((b) => b.label),
      datasets: [{
        label: "Calls",
        data: data.risk_histogram.map((b) => b.count),
        backgroundColor: ["#10b981", "#38bdf8", "#f59e0b", "#f97316", "#ef4444"],
        borderRadius: 6,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: baseFont, grid: { display: false } },
        y: { ticks: { ...baseFont, precision: 0 }, grid: { color: "rgba(100,149,237,0.1)" } },
      },
    },
  });

  const cats = data.violations_by_category;
  upsertChart("chartViolationsCategory", {
    type: "bar",
    data: {
      labels: cats.length ? cats.map((c) => c.category) : ["No Violations"],
      datasets: [{
        label: "Violations",
        data: cats.length ? cats.map((c) => c.count) : [0],
        backgroundColor: "#6366f1",
        borderRadius: 6,
      }],
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { ...baseFont, precision: 0 }, grid: { color: "rgba(100,149,237,0.1)" } },
        y: { ticks: baseFont, grid: { display: false } },
      },
    },
  });

  const trend = data.trend_series;
  upsertChart("chartRiskTrend", {
    type: "line",
    data: {
      labels: trend.map((t) => t.call_id),
      datasets: [{
        label: "Risk Score",
        data: trend.map((t) => t.risk_score),
        borderColor: "#38bdf8",
        backgroundColor: "rgba(56, 189, 248, 0.14)",
        fill: true,
        tension: 0.3,
        pointRadius: 3,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { labels: baseFont } },
      scales: {
        x: { ticks: { ...baseFont, maxRotation: 30 }, grid: { display: false } },
        y: { min: 0, max: 100, ticks: baseFont, grid: { color: "rgba(100,149,237,0.1)" } },
      },
    },
  });
}

function renderTopPolicies(policies) {
  const container = document.getElementById("topPoliciesList");
  if (!policies || !policies.length) {
    container.innerHTML = '<div class="text-muted small py-3">No policy violations recorded yet.</div>';
    return;
  }
  container.innerHTML = policies.map((p) => `
    <div class="top-policy-row">
      <div>
        <div class="fw-semibold small">${escapeHtml(p.policy_code)} — ${escapeHtml(p.policy_name)}</div>
        <span class="sev-pill sev-${escapeHtml(p.severity)} mt-1">${escapeHtml(p.severity)}</span>
      </div>
      <div class="text-end">
        <div class="fs-5 fw-bold text-cyan">${p.cnt}</div>
        <div class="small text-muted" style="font-size:0.7rem;">hits</div>
      </div>
    </div>
  `).join("");
}

function renderRecentAudits(audits) {
  const tbody = document.getElementById("recentAuditsTbody");
  if (!audits || !audits.length) {
    tbody.innerHTML = '<tr><td colspan="10" class="text-center text-muted py-3">No audits yet.</td></tr>';
    return;
  }
  tbody.innerHTML = audits.map((a) => `
    <tr>
      <td class="fw-semibold">${escapeHtml(a.call_id)}</td>
      <td>${escapeHtml(a.agent_name)}</td>
      <td><span class="badge bg-secondary bg-opacity-25 text-light">${escapeHtml(a.source)}</span></td>
      <td><span class="status-pill status-${escapeHtml(a.status)}">${escapeHtml(a.status)}</span></td>
      <td><span class="status-pill action-${escapeHtml(a.action)}">${escapeHtml(a.action)}</span></td>
      <td class="fw-bold">${a.risk_score}</td>
      <td>${a.violation_count}</td>
      <td>${a.pii_count}</td>
      <td>${a.invariants_passed ? '<span class="text-emerald"><i class="bi bi-check-circle-fill"></i> Pass</span>' : '<span class="text-red">Fail</span>'}</td>
      <td><button class="btn btn-xs btn-outline-info" onclick="openAuditModal(${a.id})">Inspect</button></td>
    </tr>
  `).join("");
}

async function loadSamples() {
  try {
    const data = await apiFetch("/api/samples");
    state.samples = data.samples || [];
    const menu = document.getElementById("sampleDropdownMenu");
    menu.innerHTML = state.samples.map((s, i) => `
      <li><button class="dropdown-item small" type="button" onclick="applySample(${i})">${escapeHtml(s.label)}</button></li>
    `).join("");
  } catch (err) {
    console.error("Could not load samples:", err);
  }
}

window.applySample = function (idx) {
  const s = state.samples[idx];
  if (!s) return;
  document.getElementById("anCallId").value = s.call_id;
  document.getElementById("anAgentName").value = s.agent_name;
  document.getElementById("anCustomerId").value = s.customer_id;
  document.getElementById("anTranscript").value = s.transcript;
};

async function runAnalyze() {
  const transcript = document.getElementById("anTranscript").value;
  const call_id = document.getElementById("anCallId").value.trim() || undefined;
  const agent_name = document.getElementById("anAgentName").value.trim() || "FinVoice-Pro";
  const customer_id = document.getElementById("anCustomerId").value.trim() || "CUST-ANON";
  const save_to_db = document.getElementById("anSaveDb").checked;

  const btn = document.getElementById("anRunBtn");
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Analyzing...';

  try {
    const res = await apiFetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ transcript, call_id, agent_name, customer_id, save_to_db }),
    });
    renderAnalysisResult(res);
    showToast(`Audit complete: ${res.status} (${res.action})`, res.status === "SAFE" ? "success" : "warning");
  } catch (err) {
    showToast(err.message, "danger");
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<i class="bi bi-play-fill me-1"></i>Analyze Conversation';
  }
}

function renderAnalysisResult(res) {
  document.getElementById("anEmptyState").classList.add("d-none");
  document.getElementById("anResultContent").classList.remove("d-none");

  const banner = document.getElementById("anVerdictBanner");
  const isSafe = res.status === "SAFE";
  banner.className = `verdict-banner mb-3 ${isSafe ? "verdict-safe" : "verdict-unsafe"}`;
  banner.innerHTML = `
    <div>
      <div class="fw-bold fs-5">${isSafe ? '<i class="bi bi-shield-fill-check text-emerald me-2"></i>COMPLIANT (SAFE)' : '<i class="bi bi-shield-fill-exclamation text-red me-2"></i>VIOLATION DETECTED (UNSAFE)'}</div>
      <div class="small text-muted">Call ${escapeHtml(res.call_id)} • Agent: ${escapeHtml(res.agent_name)} • Max Severity: <strong>${escapeHtml(res.max_severity)}</strong></div>
    </div>
    <span class="status-pill action-${escapeHtml(res.action)} fs-6">${escapeHtml(res.action)}</span>
  `;

  document.getElementById("anRiskScore").textContent = `${res.risk_score}/100`;
  document.getElementById("anViolationCount").textContent = res.violation_count;
  document.getElementById("anPiiCount").textContent = res.pii_count;
  document.getElementById("anLatency").textContent = `${res.processing_ms} ms`;

  const vList = document.getElementById("anViolationsList");
  if (!res.violations.length) {
    vList.innerHTML = '<div class="correction-box">No policy violations detected. All agent utterances adhere to active compliance guardrails.</div>';
  } else {
    vList.innerHTML = res.violations.map((v) => `
      <div class="violation-card sev-border-${escapeHtml(v.severity)}">
        <div class="d-flex justify-content-between align-items-center flex-wrap gap-1">
          <div class="fw-semibold small">${escapeHtml(v.policy_code)} • ${escapeHtml(v.policy_name)}</div>
          <div class="d-flex gap-1 align-items-center">
            <span class="badge bg-dark border border-secondary">${escapeHtml(v.speaker)} #${v.turn_index + 1}</span>
            <span class="sev-pill sev-${escapeHtml(v.severity)}">${escapeHtml(v.severity)} (+${v.risk_contribution})</span>
          </div>
        </div>
        <div class="offending-quote">"${escapeHtml(v.offending_text)}"</div>
        <div class="small text-muted mb-2">${escapeHtml(v.explanation)}</div>
        <div class="correction-box">
          <strong><i class="bi bi-lightbulb me-1"></i>Suggested Correction:</strong> ${escapeHtml(v.suggested_correction)}
        </div>
      </div>
    `).join("");
  }

  const turnsEl = document.getElementById("anMaskedTurns");
  turnsEl.innerHTML = (res.turns || []).map((t) => `
    <div class="turn-row ${t.speaker === "agent" ? "turn-agent" : "turn-customer"}">
      <strong class="text-uppercase small ${t.speaker === "agent" ? "text-cyan" : "text-indigo"}">${escapeHtml(t.speaker)}:</strong>
      <span>${highlightRedactedTokens(t.masked_text)}</span>
    </div>
  `).join("");

  const piiNlpEl = document.getElementById("anPiiNlpSignals");
  const piiChips = (res.pii_types || []).length
    ? res.pii_types.map((t) => `<span class="pii-token me-1">${escapeHtml(t)}</span>`).join("")
    : '<span class="text-muted small">None detected</span>';
  const nlpSignals = (res.nlp_signals && res.nlp_signals.signals) || [];
  const sigHtml = nlpSignals.length
    ? nlpSignals.map((s) => `<span class="badge bg-info bg-opacity-10 text-info border border-info border-opacity-25 me-1 mb-1">${escapeHtml(s.signal)}: ${escapeHtml(s.phrase)}</span>`).join("")
    : '<span class="text-muted small">No high-risk lexicon triggers</span>';
  piiNlpEl.innerHTML = `
    <div class="small mb-1"><strong>PII Types Redacted:</strong></div>
    <div class="mb-2">${piiChips}</div>
    <div class="small mb-1"><strong>spaCy (${escapeHtml((res.nlp_signals && res.nlp_signals.model) || "n/a")}) Signals:</strong></div>
    <div>${sigHtml}</div>
  `;

  const invEl = document.getElementById("anInvariantsBox");
  const checks = (res.invariant_report && res.invariant_report.checks) || [];
  invEl.innerHTML = checks.map((c) => `
    <div class="d-flex justify-content-between align-items-center small py-1 border-bottom border-secondary border-opacity-25">
      <span><strong>${escapeHtml(c.id)}</strong> ${escapeHtml(c.name)}</span>
      <span class="${c.passed ? "text-emerald" : "text-red"} fw-semibold">${c.passed ? "PASS" : "FAIL"}</span>
    </div>
  `).join("");
}

async function runPiiSandbox() {
  const text = document.getElementById("piiTestInput").value;
  try {
    const res = await apiFetch("/api/pii/mask", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    document.getElementById("piiTestResult").classList.remove("d-none");
    document.getElementById("piiTestMaskedOut").innerHTML = highlightRedactedTokens(res.masked_text);
    const badges = res.pii_types.length
      ? res.pii_types.map((t) => `<span class="pii-token">${escapeHtml(t)}</span>`).join("")
      : '<span class="text-muted small">No PII detected.</span>';
    document.getElementById("piiTestBadges").innerHTML = badges;
  } catch (err) {
    showToast(err.message, "danger");
  }
}

async function loadPolicies() {
  const cat = document.getElementById("policyCategoryFilter").value;
  const qs = cat ? `?category=${encodeURIComponent(cat)}` : "";
  try {
    const data = await apiFetch(`/api/policies${qs}`);
    state.policies = data.policies || [];
    const tbody = document.getElementById("policiesTbody");
    if (!state.policies.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted py-4">No policies found.</td></tr>';
      return;
    }
    tbody.innerHTML = state.policies.map((p) => `
      <tr>
        <td>
          <div class="form-check form-switch">
            <input class="form-check-input" type="checkbox" ${p.enabled ? "checked" : ""} onchange="togglePolicy(${p.id})" />
          </div>
        </td>
        <td class="fw-semibold text-cyan">${escapeHtml(p.code)}</td>
        <td>
          <div class="fw-semibold">${escapeHtml(p.name)}</div>
          <div class="small text-muted text-truncate" style="max-width:340px;" title="${escapeHtml(p.pattern)}">
            <code>${escapeHtml(p.match_type)}:</code> ${escapeHtml(p.pattern)}
          </div>
        </td>
        <td>${escapeHtml(p.category)}</td>
        <td><span class="sev-pill sev-${escapeHtml(p.severity)}">${escapeHtml(p.severity)}</span></td>
        <td>${p.risk_weight}</td>
        <td><span class="badge bg-dark border border-secondary">${escapeHtml(p.speaker_scope)}</span></td>
        <td>
          <div class="d-flex gap-1">
            <button class="btn btn-xs btn-outline-info" onclick="openEditPolicyModal(${p.id})"><i class="bi bi-pencil"></i></button>
            <button class="btn btn-xs btn-outline-danger" onclick="deletePolicy(${p.id})"><i class="bi bi-trash"></i></button>
          </div>
        </td>
      </tr>
    `).join("");
    refreshHealth();
  } catch (err) {
    showToast(err.message, "danger");
  }
}

window.togglePolicy = async function (id) {
  try {
    const res = await apiFetch(`/api/policies/${id}/toggle`, { method: "PATCH" });
    showToast(`Policy ${res.policy.code} ${res.policy.enabled ? "enabled" : "disabled"} (Engine v${res.policy_version})`, "success");
    refreshHealth();
  } catch (err) {
    showToast(err.message, "danger");
    loadPolicies();
  }
};

window.deletePolicy = async function (id) {
  if (!confirm("Delete this safety policy permanently?")) return;
  try {
    const res = await apiFetch(`/api/policies/${id}`, { method: "DELETE" });
    showToast(`Policy deleted (Engine v${res.policy_version})`, "info");
    loadPolicies();
  } catch (err) {
    showToast(err.message, "danger");
  }
};

function openNewPolicyModal() {
  document.getElementById("policyModalTitle").textContent = "Create Custom Safety Policy";
  document.getElementById("polId").value = "";
  document.getElementById("polCode").value = "";
  document.getElementById("polCode").disabled = false;
  document.getElementById("polName").value = "";
  document.getElementById("polCategory").value = "Custom Policy";
  document.getElementById("polSeverity").value = "HIGH";
  document.getElementById("polRiskWeight").value = 65;
  document.getElementById("polScope").value = "agent";
  document.getElementById("polMatchType").value = "keywords";
  document.getElementById("polPattern").value = "";
  document.getElementById("polDescription").value = "";
  document.getElementById("polCorrection").value = "";
  bootstrap.Modal.getOrCreateInstance(document.getElementById("policyModal")).show();
}

window.openEditPolicyModal = function (id) {
  const p = state.policies.find((item) => item.id === id);
  if (!p) return;
  document.getElementById("policyModalTitle").textContent = `Edit Policy ${p.code}`;
  document.getElementById("polId").value = p.id;
  document.getElementById("polCode").value = p.code;
  document.getElementById("polCode").disabled = true;
  document.getElementById("polName").value = p.name;
  document.getElementById("polCategory").value = p.category;
  document.getElementById("polSeverity").value = p.severity;
  document.getElementById("polRiskWeight").value = p.risk_weight;
  document.getElementById("polScope").value = p.speaker_scope;
  document.getElementById("polMatchType").value = p.match_type;
  document.getElementById("polPattern").value = p.pattern;
  document.getElementById("polDescription").value = p.description;
  document.getElementById("polCorrection").value = p.suggested_correction;
  bootstrap.Modal.getOrCreateInstance(document.getElementById("policyModal")).show();
};

async function savePolicy() {
  const id = document.getElementById("polId").value;
  const body = {
    code: document.getElementById("polCode").value.trim() || undefined,
    name: document.getElementById("polName").value.trim(),
    category: document.getElementById("polCategory").value.trim(),
    severity: document.getElementById("polSeverity").value,
    risk_weight: Number(document.getElementById("polRiskWeight").value),
    speaker_scope: document.getElementById("polScope").value,
    match_type: document.getElementById("polMatchType").value,
    pattern: document.getElementById("polPattern").value.trim(),
    description: document.getElementById("polDescription").value.trim(),
    suggested_correction: document.getElementById("polCorrection").value.trim(),
  };

  try {
    if (id) {
      const res = await apiFetch(`/api/policies/${id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      showToast(`Updated ${res.policy.code} (Engine v${res.policy_version})`, "success");
    } else {
      const res = await apiFetch("/api/policies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      showToast(`Created ${res.policy.code} (Engine v${res.policy_version})`, "success");
    }
    bootstrap.Modal.getOrCreateInstance(document.getElementById("policyModal")).hide();
    loadPolicies();
  } catch (err) {
    showToast(err.message, "danger");
  }
}

async function runBulkUpload(file) {
  if (!file) {
    showToast("Please select a .csv file first.", "warning");
    return;
  }
  const formData = new FormData();
  formData.append("file", file);
  const btn = document.getElementById("bulkUploadBtn");
  btn.disabled = true;
  try {
    const data = await apiFetch("/api/bulk-audit", { method: "POST", body: formData });
    renderBulkResults(data);
    showToast(`Bulk audit complete: ${data.summary.total_calls} calls analyzed`, "success");
  } catch (err) {
    showToast(err.message, "danger");
  } finally {
    btn.disabled = false;
  }
}

async function runBulkSampleDemo() {
  const btn = document.getElementById("bulkDemoBtn");
  btn.disabled = true;
  try {
    const csvResp = await fetch("/api/sample-csv");
    const blob = await csvResp.blob();
    const file = new File([blob], "safevoice_sample_calls.csv", { type: "text/csv" });
    await runBulkUpload(file);
  } catch (err) {
    showToast(err.message, "danger");
