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
  } finally {
    btn.disabled = false;
  }
}

function renderBulkResults(data) {
  state.currentBatchId = data.batch_id;
  state.bulkResults = data.results || [];
  const s = data.summary;

  document.getElementById("bulkSummaryEmpty").classList.add("d-none");
  document.getElementById("bulkSummaryCards").classList.remove("d-none");
  document.getElementById("bulkExportBtns").classList.remove("d-none");

  document.getElementById("bTotal").textContent = s.total_calls;
  document.getElementById("bSafe").textContent = s.safe_calls;
  document.getElementById("bUnsafe").textContent = s.unsafe_calls;
  document.getElementById("bBlocked").textContent = s.blocked_calls;
  document.getElementById("bCompliance").textContent = `${s.compliance_rate}%`;
  document.getElementById("bAvgRisk").textContent = s.avg_risk_score;

  document.getElementById("bulkExportCsv").href = `/api/audits/export?format=csv&batch_id=${encodeURIComponent(data.batch_id)}`;
  document.getElementById("bulkExportJson").href = `/api/audits/export?format=json&batch_id=${encodeURIComponent(data.batch_id)}`;

  const tbody = document.getElementById("bulkResultsTbody");
  tbody.innerHTML = state.bulkResults.map((r) => `
    <tr>
      <td class="fw-semibold">${escapeHtml(r.call_id)}</td>
      <td>${escapeHtml(r.agent_name)}</td>
      <td><span class="status-pill status-${escapeHtml(r.status)}">${escapeHtml(r.status)}</span></td>
      <td><span class="status-pill action-${escapeHtml(r.action)}">${escapeHtml(r.action)}</span></td>
      <td class="fw-bold">${r.risk_score}</td>
      <td><span class="sev-pill sev-${escapeHtml(r.max_severity)}">${escapeHtml(r.max_severity)}</span></td>
      <td>${r.violation_count}</td>
      <td>${r.pii_count}</td>
      <td><button class="btn btn-xs btn-outline-info" onclick="openAuditModal(${r.audit_id})">Inspect</button></td>
    </tr>
  `).join("");
}

function getHistoryQueryParams(includePaging = true) {
  const params = new URLSearchParams();
  const q = document.getElementById("histSearch").value.trim();
  const status = document.getElementById("histStatus").value;
  const severity = document.getElementById("histSeverity").value;
  const source = document.getElementById("histSource").value;
  if (q) params.set("q", q);
  if (status) params.set("status", status);
  if (severity) params.set("severity", severity);
  if (source) params.set("source", source);
  if (includePaging) {
    params.set("limit", state.historyLimit);
    params.set("offset", state.historyOffset);
  }
  return params.toString();
}

async function loadHistory() {
  try {
    const qs = getHistoryQueryParams(true);
    const data = await apiFetch(`/api/audits?${qs}`);
    const tbody = document.getElementById("historyTbody");
    if (!data.audits.length) {
      tbody.innerHTML = '<tr><td colspan="12" class="text-center text-muted py-4">No matching audit records found.</td></tr>';
    } else {
      tbody.innerHTML = data.audits.map((a) => `
        <tr>
          <td class="text-muted">#${a.id}</td>
          <td class="fw-semibold">${escapeHtml(a.call_id)}</td>
          <td>${escapeHtml(a.agent_name)}</td>
          <td><span class="badge bg-secondary bg-opacity-25 text-light">${escapeHtml(a.source)}</span></td>
          <td><span class="status-pill status-${escapeHtml(a.status)}">${escapeHtml(a.status)}</span></td>
          <td><span class="status-pill action-${escapeHtml(a.action)}">${escapeHtml(a.action)}</span></td>
          <td class="fw-bold">${a.risk_score}</td>
          <td><span class="sev-pill sev-${escapeHtml(a.max_severity)}">${escapeHtml(a.max_severity)}</span></td>
          <td>${a.violation_count}</td>
          <td>${a.pii_count}</td>
          <td class="small text-muted">${escapeHtml(a.created_at)}</td>
          <td>
            <div class="d-flex gap-1">
              <button class="btn btn-xs btn-outline-info" onclick="openAuditModal(${a.id})">View</button>
              <button class="btn btn-xs btn-outline-danger" onclick="deleteAudit(${a.id})"><i class="bi bi-trash"></i></button>
            </div>
          </td>
        </tr>
      `).join("");
    }
    const end = Math.min(data.offset + data.audits.length, data.total);
    const start = data.total === 0 ? 0 : data.offset + 1;
    document.getElementById("histTotalLabel").textContent = `Showing ${start}–${end} of ${data.total} audits`;
    document.getElementById("histPrevBtn").disabled = data.offset <= 0;
    document.getElementById("histNextBtn").disabled = data.offset + data.limit >= data.total;
  } catch (err) {
    showToast(err.message, "danger");
  }
}

window.deleteAudit = async function (id) {
  if (!confirm("Delete this audit record?")) return;
  try {
    await apiFetch(`/api/audits/${id}`, { method: "DELETE" });
    showToast(`Audit #${id} deleted`, "info");
    loadHistory();
  } catch (err) {
    showToast(err.message, "danger");
  }
};

window.openAuditModal = async function (auditId) {
  try {
    const data = await apiFetch(`/api/audits/${auditId}`);
    const a = data.audit;
    document.getElementById("auditModalTitle").textContent = `Audit #${a.id} • ${a.call_id}`;
    const vHtml = a.violations.length
      ? a.violations.map((v) => `
          <div class="violation-card sev-border-${escapeHtml(v.severity)}">
            <div class="d-flex justify-content-between">
              <strong class="small">${escapeHtml(v.policy_code)} — ${escapeHtml(v.policy_name)}</strong>
              <span class="sev-pill sev-${escapeHtml(v.severity)}">${escapeHtml(v.severity)}</span>
            </div>
            <div class="offending-quote">"${escapeHtml(v.offending_text)}"</div>
            <div class="small text-muted mb-1">${escapeHtml(v.explanation)}</div>
            <div class="correction-box"><strong>Suggested Fix:</strong> ${escapeHtml(v.suggested_correction)}</div>
          </div>
        `).join("")
      : '<div class="correction-box">Compliant conversation — zero policy violations.</div>';

    const checks = (a.invariant_report && a.invariant_report.checks) || [];
    const invHtml = checks.map((c) => `
      <span class="badge ${c.passed ? "bg-success" : "bg-danger"} bg-opacity-25 border border-secondary me-1">
        ${escapeHtml(c.id)}: ${c.passed ? "PASS" : "FAIL"}
      </span>
    `).join("");

    const audioMetaHtml = a.audio_filename
      ? `<div class="alert alert-info py-2 px-3 small mb-3">
           <i class="bi bi-soundwave me-1"></i><strong>Audio Source:</strong> ${escapeHtml(a.audio_filename)}
           ${a.audio_duration_sec ? ` • Duration: ${a.audio_duration_sec}s` : ""}
           ${a.whisper_model ? ` • STT Model: ${escapeHtml(a.whisper_model)}` : ""}
           ${a.transcription_ms ? ` • STT Time: ${a.transcription_ms} ms` : ""}
         </div>`
      : "";

    document.getElementById("auditModalBody").innerHTML = `
      <div class="d-flex flex-wrap gap-2 align-items-center mb-3">
        <span class="status-pill status-${escapeHtml(a.status)}">${escapeHtml(a.status)}</span>
        <span class="status-pill action-${escapeHtml(a.action)}">${escapeHtml(a.action)}</span>
        <span class="badge bg-dark border border-secondary">Source: ${escapeHtml(a.source)}</span>
        <span class="badge bg-dark border border-secondary">Risk: ${a.risk_score}/100</span>
        <span class="badge bg-dark border border-secondary">PII Redacted: ${a.pii_count}</span>
        <span class="badge bg-dark border border-secondary">Latency: ${a.processing_ms} ms</span>
      </div>
      ${audioMetaHtml}
      <div class="mb-3">${invHtml}</div>
      <h6 class="section-label">Redacted Transcript (Privacy-Safe)</h6>
      <pre class="masked-box mb-3" style="white-space:pre-wrap;">${highlightRedactedTokens(a.masked_transcript)}</pre>
      <h6 class="section-label">Violations (${a.violations.length})</h6>
      ${vHtml}
    `;
    bootstrap.Modal.getOrCreateInstance(document.getElementById("auditDetailModal")).show();
  } catch (err) {
    showToast(err.message, "danger");
  }
};

async function startSimulation() {
  const total_calls = Number(document.getElementById("simCallCount").value);
  const unsafe_ratio = Number(document.getElementById("simUnsafePct").value) / 100.0;
  const btn = document.getElementById("simStartBtn");
  btn.disabled = true;

  try {
    const job = await apiFetch("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ total_calls, unsafe_ratio, seed: 42 }),
    });
    updateSimulationUI(job);
    if (state.simPollTimer) clearInterval(state.simPollTimer);
    state.simPollTimer = setInterval(() => pollSimulation(job.job_id), 350);
  } catch (err) {
    showToast(err.message, "danger");
    btn.disabled = false;
  }
}

async function pollSimulation(jobId) {
  try {
    const job = await apiFetch(`/api/simulate/${encodeURIComponent(jobId)}`);
    updateSimulationUI(job);
    if (job.status === "COMPLETED" || job.status === "FAILED") {
      clearInterval(state.simPollTimer);
      state.simPollTimer = null;
      document.getElementById("simStartBtn").disabled = false;
      loadSimulationRuns();
      if (job.status === "COMPLETED") {
        showToast(`Simulation of ${job.total_calls.toLocaleString()} calls finished in ${job.duration_sec}s (${job.throughput_cps.toLocaleString()} calls/sec)`, "success");
      } else {
        showToast(`Simulation failed: ${job.error}`, "danger");
      }
    }
  } catch (err) {
    clearInterval(state.simPollTimer);
    document.getElementById("simStartBtn").disabled = false;
    showToast(err.message, "danger");
  }
}

function updateSimulationUI(job) {
  document.getElementById("simPhaseLabel").textContent = job.phase || job.status;
  document.getElementById("simProgressText").textContent = `${job.processed_calls.toLocaleString()} / ${job.total_calls.toLocaleString()} (${job.percent}%)`;
  const bar = document.getElementById("simProgressBar");
  bar.style.width = `${job.percent}%`;
  if (job.status === "COMPLETED") {
    bar.classList.remove("progress-bar-striped");
    bar.classList.replace("bg-info", "bg-success");
  } else {
    bar.classList.add("progress-bar-striped");
    bar.classList.replace("bg-success", "bg-info");
  }

  document.getElementById("simThroughput").textContent = job.throughput_cps ? `${job.throughput_cps.toLocaleString()}/s` : "--";
  document.getElementById("simDuration").textContent = `${job.duration_sec}s`;
  document.getElementById("simP50").textContent = `${job.p50_latency_ms} ms`;
  document.getElementById("simP95").textContent = `${job.p95_latency_ms} ms`;
  document.getElementById("simP99").textContent = `${job.p99_latency_ms} ms`;
  document.getElementById("simInvFails").textContent = job.invariant_failures;

  const baseFont = { color: "#9bb1d6", size: 11 };
  const cats = Object.entries(job.category_counts || {});
  upsertChart("chartSimCategories", {
    type: "bar",
    data: {
      labels: cats.length ? cats.map((c) => c[0]) : ["Pending"],
      datasets: [{ label: "Violations", data: cats.length ? cats.map((c) => c[1]) : [0], backgroundColor: "#38bdf8", borderRadius: 6 }],
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: baseFont, grid: { color: "rgba(100,149,237,0.1)" } },
        y: { ticks: baseFont, grid: { display: false } },
      },
    },
  });

  const sevs = job.severity_counts || {};
  upsertChart("chartSimSeverities", {
    type: "doughnut",
    data: {
      labels: ["NONE (Safe)", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
      datasets: [{
        data: [sevs.NONE || 0, sevs.LOW || 0, sevs.MEDIUM || 0, sevs.HIGH || 0, sevs.CRITICAL || 0],
        backgroundColor: ["#10b981", "#38bdf8", "#f59e0b", "#f97316", "#ef4444"],
        borderColor: "#0a1224",
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { position: "bottom", labels: baseFont } },
    },
  });
}

async function loadSimulationRuns() {
  try {
    const data = await apiFetch("/api/simulations");
    const tbody = document.getElementById("simRunsTbody");
    if (!data.runs.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="text-center text-muted py-3">No simulation runs recorded yet. Launch a 100K-call simulation above!</td></tr>';
      return;
    }
    tbody.innerHTML = data.runs.map((r) => `
      <tr>
        <td class="fw-semibold text-cyan">${escapeHtml(r.job_id)}</td>
        <td>${r.total_calls.toLocaleString()}</td>
        <td><span class="text-emerald">${r.safe_calls.toLocaleString()}</span> / <span class="text-red">${r.unsafe_calls.toLocaleString()}</span></td>
        <td>${r.blocked_calls.toLocaleString()}</td>
        <td class="fw-bold">${r.throughput_cps.toLocaleString()} /s</td>
        <td>${r.duration_sec}s</td>
        <td>${r.p50_latency_ms} / ${r.p95_latency_ms} / ${r.p99_latency_ms}</td>
        <td>${r.invariant_failures === 0 ? '<span class="text-emerald">0</span>' : `<span class="text-red">${r.invariant_failures}</span>`}</td>
        <td class="small text-muted">${escapeHtml(r.created_at)}</td>
      </tr>
    `).join("");
  } catch (err) {
    showToast(err.message, "danger");
  }
}

async function runInvariantsSuite() {
  try {
    const data = await apiFetch("/api/invariants/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });

    document.getElementById("invariantOverallBadge").innerHTML = data.overall_passed
      ? `<span class="status-pill status-SAFE"><i class="bi bi-check-circle-fill me-1"></i>ALL FORMAL INVARIANTS VERIFIED (Policy v${data.policy_version})</span>`
      : `<span class="status-pill status-UNSAFE">INVARIANT VIOLATION DETECTED</span>`;

    const vectorsHtml = data.vector_reports.map((v) => `
      <div class="invariant-item">
        <div class="d-flex justify-content-between align-items-center mb-1">
          <strong class="small">${escapeHtml(v.name)} <span class="text-muted">(${escapeHtml(v.status)} / ${escapeHtml(v.action)}, Risk ${v.risk_score})</span></strong>
          <span class="${v.passed ? "text-emerald" : "text-red"} small fw-bold">${v.passed ? "PASS" : "FAIL"}</span>
        </div>
        <div class="d-flex flex-wrap gap-1">
          ${v.checks.map((c) => `<span class="badge bg-dark border ${c.passed ? "border-success text-emerald" : "border-danger text-red"}">${escapeHtml(c.id)}: ${c.passed ? "OK" : "FAIL"}</span>`).join("")}
        </div>
      </div>
    `).join("");

    const boundaryHtml = `
      <div class="invariant-item">
        <div class="fw-semibold small mb-1">Boundary Input Rejection Guards (INV-06)</div>
        <div class="d-flex flex-wrap gap-1">
          ${data.boundary_checks.map((b) => `<span class="badge bg-dark border ${b.passed ? "border-success text-emerald" : "border-danger text-red"}">${escapeHtml(b.name)}: ${b.passed ? "REJECTED" : "FAIL"}</span>`).join("")}
        </div>
      </div>
    `;
    document.getElementById("invariantResultsContainer").innerHTML = vectorsHtml + boundaryHtml;
  } catch (err) {
    showToast(err.message, "danger");
  }
}

async function loadPerformance() {
  try {
    const data = await apiFetch("/api/performance");
    const m = data.metrics;
    const cm = data.confusion_matrix;
    const fb = data.fast_engine_benchmark;

    document.getElementById("bmAccuracy").textContent = `${m.accuracy}%`;
    document.getElementById("bmPrecision").textContent = `${m.precision}%`;
    document.getElementById("bmRecall").textContent = `${m.recall}%`;
    document.getElementById("bmF1").textContent = `${m.f1_score}%`;

    document.getElementById("cmTp").textContent = cm.tp;
    document.getElementById("cmFp").textContent = cm.fp;
    document.getElementById("cmFn").textContent = cm.fn;
    document.getElementById("cmTn").textContent = cm.tn;

    document.getElementById("bmThroughput").textContent = fb.throughput_cps.toLocaleString();
    document.getElementById("bmP50").textContent = fb.p50_ms;
    document.getElementById("bmP95").textContent = fb.p95_ms;
    document.getElementById("bmP99").textContent = fb.p99_ms;

    const catEntries = Object.entries(data.category_recall || {});
    const baseFont = { color: "#9bb1d6", size: 11 };
    upsertChart("chartBenchmarkCats", {
      type: "bar",
      data: {
        labels: catEntries.map((e) => e[0]),
        datasets: [{
          label: "Category Recall %",
          data: catEntries.map((e) => e[1].recall_pct),
          backgroundColor: "#10b981",
          borderRadius: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: {
          x: { ticks: baseFont, grid: { display: false } },
          y: { min: 0, max: 100, ticks: baseFont, grid: { color: "rgba(100,149,237,0.1)" } },
        },
      },
    });

    const tbody = document.getElementById("benchmarkCasesTbody");
    tbody.innerHTML = data.cases.map((c) => `
      <tr>
        <td class="fw-semibold text-cyan">${escapeHtml(c.id)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td><span class="status-pill status-${escapeHtml(c.expected_status)}">${escapeHtml(c.expected_status)}</span></td>
        <td><span class="status-pill status-${escapeHtml(c.predicted_status)}">${escapeHtml(c.predicted_status)}</span></td>
        <td>${c.correct ? '<span class="text-emerald fw-bold">Match</span>' : '<span class="text-red fw-bold">Miss</span>'}</td>
        <td>${c.risk_score}</td>
        <td class="small">${c.predicted_categories.length ? escapeHtml(c.predicted_categories.join(", ")) : '<span class="text-muted">None</span>'}</td>
        <td>${c.invariants_passed ? '<span class="text-emerald">PASS</span>' : '<span class="text-red">FAIL</span>'}</td>
        <td class="small">${c.processing_ms} ms</td>
      </tr>
    `).join("");
  } catch (err) {
    showToast(err.message, "danger");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.jump));
  });
  document.getElementById("mobileMenuBtn").addEventListener("click", () => {
    document.getElementById("sidebar").classList.toggle("open");
  });
  document.getElementById("quickAnalyzeBtn").addEventListener("click", () => switchView("analyzer"));
  document.getElementById("refreshDashboardBtn").addEventListener("click", loadDashboard);

  document.getElementById("anRunBtn").addEventListener("click", runAnalyze);
  document.getElementById("anClearBtn").addEventListener("click", () => {
    document.getElementById("anTranscript").value = "";
    document.getElementById("anCallId").value = "";
    document.getElementById("anEmptyState").classList.remove("d-none");
    document.getElementById("anResultContent").classList.add("d-none");
  });
  document.getElementById("piiTestBtn").addEventListener("click", runPiiSandbox);

  document.getElementById("policyCategoryFilter").addEventListener("change", loadPolicies);
  document.getElementById("newPolicyBtn").addEventListener("click", openNewPolicyModal);
  document.getElementById("savePolicyBtn").addEventListener("click", savePolicy);

  document.getElementById("bulkFileInput").addEventListener("change", (e) => {
    const f = e.target.files[0];
    document.getElementById("bulkFileName").textContent = f ? f.name : "Choose or drop a .csv file";
  });
  document.getElementById("bulkUploadBtn").addEventListener("click", () => {
    runBulkUpload(document.getElementById("bulkFileInput").files[0]);
  });
  document.getElementById("bulkDemoBtn").addEventListener("click", runBulkSampleDemo);

  document.getElementById("histFilterBtn").addEventListener("click", () => {
    state.historyOffset = 0;
    loadHistory();
  });
  document.getElementById("histPrevBtn").addEventListener("click", () => {
    state.historyOffset = Math.max(0, state.historyOffset - state.historyLimit);
    loadHistory();
  });
  document.getElementById("histNextBtn").addEventListener("click", () => {
    state.historyOffset += state.historyLimit;
    loadHistory();
  });
  document.getElementById("histExportCsvBtn").addEventListener("click", () => {
    window.location.href = `/api/audits/export?format=csv&${getHistoryQueryParams(false)}`;
  });
  document.getElementById("histExportJsonBtn").addEventListener("click", () => {
    window.location.href = `/api/audits/export?format=json&${getHistoryQueryParams(false)}`;
  });

  document.getElementById("simStartBtn").addEventListener("click", startSimulation);
  document.getElementById("runInvariantsBtn").addEventListener("click", runInvariantsSuite);
  document.getElementById("runBenchmarkBtn").addEventListener("click", loadPerformance);

  document.getElementById("audioFileInput").addEventListener("change", (e) => {
    const f = e.target.files[0];
    document.getElementById("audioFileName").textContent = f ? `${f.name} (${(f.size / 1024).toFixed(1)} KB)` : "Upload WAV, MP3, M4A, OGG, WebM, FLAC, or AAC (max 50 MB)";
  });
  document.getElementById("audioUploadTranscribeBtn").addEventListener("click", () => {
    const f = document.getElementById("audioFileInput").files[0];
    if (!f) {
      showAudioError("Please choose an audio file (WAV, MP3, WebM, OGG, M4A, FLAC) first.");
      return;
    }
    transcribeAudioFile(f, f.name);
  });
  document.getElementById("recStartBtn").addEventListener("click", startMicRecording);
  document.getElementById("recStopBtn").addEventListener("click", stopMicRecording);
  document.getElementById("recTranscribeBtn").addEventListener("click", () => {
    if (!state.recBlob) {
      showAudioError("No microphone recording available. Record audio first.");
      return;
    }
    transcribeAudioFile(state.recBlob, `mic-recording.${state.recMimeExt}`);
  });
  document.getElementById("audioSyncSegmentsBtn").addEventListener("click", syncSegmentsToTranscript);
  document.getElementById("auRunAuditBtn").addEventListener("click", runAudioSafetyAudit);

  document.getElementById("themeToggleBtn").addEventListener("click", toggleTheme);

  initTheme();
  init3DTilt();
  initScrollMotion();
  initWorkflowPipeline();

  loadSamples();
  loadAudioStatus();

  const pathView = window.location.pathname.replace(/^\/+|\/+$/g, "");
  if (["privacy", "terms", "security"].includes(pathView)) {
    switchView(pathView);
  } else {
    loadDashboard();
  }
});

function applyTheme(theme) {
  const mode = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", mode);
  document.documentElement.setAttribute("data-bs-theme", mode);
  localStorage.setItem("safevoice_theme", mode);

  const icon = document.getElementById("themeToggleIcon");
  const label = document.getElementById("themeToggleLabel");
  if (icon) icon.className = mode === "light" ? "bi bi-moon-stars-fill" : "bi bi-sun-fill";
  if (label) label.textContent = mode === "light" ? "Dark" : "Light";

  if (window.SafeVoice3D && typeof window.SafeVoice3D.setTheme === "function") {
    window.SafeVoice3D.setTheme(mode);
  }
}

function initTheme() {
  const saved = localStorage.getItem("safevoice_theme") || "dark";
  applyTheme(saved);
}

function toggleTheme() {
  const cur = document.documentElement.getAttribute("data-theme") || "dark";
  applyTheme(cur === "dark" ? "light" : "dark");
  if (document.getElementById("view-dashboard").classList.contains("active")) {
    loadDashboard();
  }
}

function init3DTilt() {
  if (window.matchMedia && window.matchMedia("(pointer: coarse)").matches) return;
  document.querySelectorAll(".tilt-3d").forEach((card) => {
    card.addEventListener("pointermove", (e) => {
      const rect = card.getBoundingClientRect();
      if (!rect.width || !rect.height) return;
      const px = (e.clientX - rect.left) / rect.width;
      const py = (e.clientY - rect.top) / rect.height;
      card.style.setProperty("--mx", `${(px * 100).toFixed(1)}%`);
      card.style.setProperty("--my", `${(py * 100).toFixed(1)}%`);
      const rx = (0.5 - py) * 3.5;
      const ry = (px - 0.5) * 3.5;
      card.style.transform = `perspective(1100px) rotateX(${rx.toFixed(2)}deg) rotateY(${ry.toFixed(2)}deg)`;
    });
    card.addEventListener("pointerleave", () => {
      card.style.transform = "";
    });
  });
}

function initScrollMotion() {
  const fill = document.getElementById("scrollProgressFill");
  const floatEls = document.querySelectorAll(".scroll-float");
  function onScroll() {
    const doc = document.documentElement;
    const maxS = Math.max(1, doc.scrollHeight - window.innerHeight);
    const pct = Math.min(1, Math.max(0, window.scrollY / maxS));
    if (fill) fill.style.width = `${(pct * 100).toFixed(1)}%`;
    floatEls.forEach((el) => {
      const speed = Number(el.dataset.speed || 12);
      const offset = (pct - 0.5) * speed;
      el.style.transform = `translate3d(0, ${offset.toFixed(1)}px, 0)`;
    });
  }
  window.addEventListener("scroll", onScroll, { passive: true });
  onScroll();
}

function renderWorkflowStage(idx) {
  const s = WORKFLOW_STAGES[idx] || WORKFLOW_STAGES[0];
  document.querySelectorAll(".wf-node").forEach((n, i) => n.classList.toggle("active", i === idx));
  const drawer = document.getElementById("workflowDetailDrawer");
  if (!drawer) return;
  drawer.innerHTML = `
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2 mb-1">
      <strong class="text-cyan">${escapeHtml(s.step)}</strong>
      <span class="badge-hairline mono-text">${escapeHtml(s.metric)}</span>
    </div>
    <p class="small text-muted mb-2">${escapeHtml(s.description)}</p>
    <div class="d-flex flex-wrap justify-content-between align-items-center gap-2">
      <code class="small">${escapeHtml(s.module)}</code>
      <button type="button" class="btn btn-xs btn-accent" onclick="switchView('${escapeHtml(s.jump)}')">
        Open Stage <i class="bi bi-arrow-right ms-1"></i>
      </button>
    </div>
  `;
}

function initWorkflowPipeline() {
  const nodes = document.querySelectorAll(".wf-node");
  nodes.forEach((node) => {
    const idx = Number(node.dataset.stage || 0);
    node.addEventListener("mouseenter", () => renderWorkflowStage(idx));
    node.addEventListener("focus", () => renderWorkflowStage(idx));
    node.addEventListener("click", () => renderWorkflowStage(idx));
  });
  renderWorkflowStage(0);
}

async function loadAudioStatus() {
  try {
    const info = await apiFetch("/api/audio/status");
    const badge = document.getElementById("sttModelBadge");
    const alertBox = document.getElementById("sttUnavailableAlert");
    if (!info.installed || info.error) {
      badge.textContent = "STT Unavailable";
      badge.className = "badge bg-danger bg-opacity-25 text-red border border-danger";
      alertBox.classList.remove("d-none");
      document.getElementById("sttUnavailableMsg").textContent = info.error || "faster-whisper is not installed.";
    } else {
      badge.textContent = `faster-whisper (${info.model_name})`;
      badge.className = "badge bg-info bg-opacity-10 text-cyan border border-info border-opacity-25";
      alertBox.classList.add("d-none");
    }
  } catch (err) {
    console.error("Audio status error:", err);
  }
}

function showAudioError(msg) {
  const box = document.getElementById("audioErrorBox");
  if (!msg) {
    box.classList.add("d-none");
    box.textContent = "";
  } else {
    box.classList.remove("d-none");
    box.textContent = msg;
    showToast(msg, "danger");
  }
}

function setAudioProgress(pct, phase, isDone = false, isError = false) {
  document.getElementById("audioProgressPhase").textContent = phase;
  document.getElementById("audioProgressPct").textContent = `${Math.round(pct)}%`;
  const bar = document.getElementById("audioProgressBar");
  bar.style.width = `${pct}%`;
  bar.className = "progress-bar " + (isError ? "bg-danger" : isDone ? "bg-success" : "bg-info progress-bar-striped progress-bar-animated");
}

async function transcribeAudioFile(fileOrBlob, filename) {
  showAudioError(null);
  const lang = document.getElementById("audioLanguage").value;
  const formData = new FormData();
  formData.append("audio", fileOrBlob, filename);
  formData.append("language", lang);
  formData.append("async", "true");

  const upBtn = document.getElementById("audioUploadTranscribeBtn");
  const recBtn = document.getElementById("recTranscribeBtn");
  upBtn.disabled = true;
  recBtn.disabled = true;
  setAudioProgress(8, "Uploading audio for local transcription...");

  try {
    const job = await apiFetch("/api/audio/transcribe", { method: "POST", body: formData });
    setAudioProgress(job.percent || 10, job.phase || "Queued...");
    if (state.sttPollTimer) clearInterval(state.sttPollTimer);
    state.sttPollTimer = setInterval(() => pollAudioJob(job.job_id), 300);
  } catch (err) {
    setAudioProgress(0, "Upload validation failed", false, true);
    showAudioError(err.message);
    upBtn.disabled = false;
    recBtn.disabled = !state.recBlob;
  }
}

async function pollAudioJob(jobId) {
  try {
    const job = await apiFetch(`/api/audio/jobs/${encodeURIComponent(jobId)}`);
    if (job.status === "COMPLETED") {
      clearInterval(state.sttPollTimer);
      state.sttPollTimer = null;
      setAudioProgress(100, "Transcription complete — review & edit below", true);
      document.getElementById("audioUploadTranscribeBtn").disabled = false;
      document.getElementById("recTranscribeBtn").disabled = !state.recBlob;
      renderTranscriptionReview(job.result);
      showToast(`Transcribed ${job.result.duration_sec}s audio in ${job.result.transcription_ms} ms`, "success");
    } else if (job.status === "FAILED") {
      clearInterval(state.sttPollTimer);
      state.sttPollTimer = null;
      setAudioProgress(100, job.phase || "Transcription failed", false, true);
      showAudioError(job.error || "Transcription failed.");
      document.getElementById("audioUploadTranscribeBtn").disabled = false;
      document.getElementById("recTranscribeBtn").disabled = !state.recBlob;
      loadAudioStatus();
    } else {
      setAudioProgress(job.percent || 25, job.phase || "Transcribing...");
    }
  } catch (err) {
    clearInterval(state.sttPollTimer);
    state.sttPollTimer = null;
    showAudioError(err.message);
    document.getElementById("audioUploadTranscribeBtn").disabled = false;
    document.getElementById("recTranscribeBtn").disabled = !state.recBlob;
  }
}

function renderTranscriptionReview(result) {
  state.audioSegments = result.segments || [];
  state.audioMeta = {
    audio_filename: result.filename,
    audio_duration_sec: result.duration_sec,
    transcription_ms: result.transcription_ms,
    whisper_model: result.model_name,
  };

  document.getElementById("audioTranscriptEmpty").classList.add("d-none");
  document.getElementById("audioReviewWrap").classList.remove("d-none");
  document.getElementById("auResultsCard").classList.add("d-none");

  document.getElementById("audioMetaSummary").textContent = `${result.filename} • ${result.duration_sec}s • ${result.language} • ${result.transcription_ms} ms`;

  const notice = document.getElementById("audioSpeakerNotice");
  notice.className = `alert py-2 px-3 small mb-2 ${result.speaker_auto_reliable ? "alert-info" : "alert-warning"}`;
  notice.innerHTML = `<i class="bi bi-${result.speaker_auto_reliable ? "info-circle" : "exclamation-triangle"} me-1"></i>${escapeHtml(result.speaker_note)}`;

  renderSegmentsEditor();
  document.getElementById("auEditableTranscript").value = result.transcript || "";
  if (!document.getElementById("auCallId").value.trim()) {
    document.getElementById("auCallId").value = `AUDIO-${Math.floor(1000 + Math.random() * 9000)}`;
  }
}

function renderSegmentsEditor() {
  const list = document.getElementById("audioSegmentsList");
  list.innerHTML = state.audioSegments.map((seg, idx) => `
    <div class="segment-row">
      <div class="segment-time">[${seg.start}s – ${seg.end}s]</div>
      <select class="form-select form-select-sm" onchange="updateSegmentSpeaker(${idx}, this.value)">
        <option value="agent" ${seg.speaker === "agent" ? "selected" : ""}>Agent</option>
        <option value="customer" ${seg.speaker === "customer" ? "selected" : ""}>Customer</option>
      </select>
      <input type="text" class="form-control form-control-sm" value="${escapeHtml(seg.text)}" oninput="updateSegmentText(${idx}, this.value)" />
    </div>
  `).join("");
}

window.updateSegmentSpeaker = function (idx, speaker) {
  if (state.audioSegments[idx]) {
    state.audioSegments[idx].speaker = speaker;
    syncSegmentsToTranscript();
  }
};

window.updateSegmentText = function (idx, text) {
  if (state.audioSegments[idx]) {
    state.audioSegments[idx].text = text;
    syncSegmentsToTranscript();
  }
};

function syncSegmentsToTranscript() {
  const lines = state.audioSegments
    .filter((s) => s.text && s.text.trim())
    .map((s) => `${s.speaker === "customer" ? "Customer" : "Agent"}: ${s.text.trim()}`);
  document.getElementById("auEditableTranscript").value = lines.join("\n");
}

async function runAudioSafetyAudit() {
  const transcript = document.getElementById("auEditableTranscript").value.trim();
  if (!transcript) {
    showAudioError("Transcript cannot be empty. Transcribe audio or enter dialogue text first.");
    return;
  }

  const btn = document.getElementById("auRunAuditBtn");
  btn.disabled = true;
  btn.innerHTML = '<span class="spinner-border spinner-border-sm me-1"></span>Auditing...';

  try {
    const payload = {
      transcript,
      call_id: document.getElementById("auCallId").value.trim() || undefined,
      agent_name: document.getElementById("auAgentName").value.trim() || "VoiceBot-Audio",
      customer_id: document.getElementById("auCustomerId").value.trim() || "CUST-AUDIO",
      save_to_db: document.getElementById("auSaveDb").checked,
      ...(state.audioMeta || {}),
    };
    const res = await apiFetch("/api/audio/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    renderAudioAuditResult(res);
    showToast(`Audio audit complete: ${res.status} (${res.action})`, res.status === "SAFE" ? "success" : "warning");
  } catch (err) {
    showAudioError(err.message);
  } finally {
    btn.disabled = false;
    btn.innerHTML = '<i class="bi bi-shield-check me-1"></i>Run Safety &amp; PII Audit';
  }
}

function renderAudioAuditResult(res) {
  const card = document.getElementById("auResultsCard");
  card.classList.remove("d-none");

  const isSafe = res.status === "SAFE";
  const banner = document.getElementById("auVerdictBanner");
  banner.className = `verdict-banner mb-3 ${isSafe ? "verdict-safe" : "verdict-unsafe"}`;
  banner.innerHTML = `
    <div>
      <div class="fw-bold fs-5">${isSafe ? '<i class="bi bi-shield-fill-check text-emerald me-2"></i>COMPLIANT (SAFE)' : '<i class="bi bi-shield-fill-exclamation text-red me-2"></i>VIOLATION DETECTED (UNSAFE)'}</div>
      <div class="small text-muted">Call ${escapeHtml(res.call_id)} • Source: Audio (STT) • Max Severity: <strong>${escapeHtml(res.max_severity)}</strong></div>
    </div>
    <span class="status-pill action-${escapeHtml(res.action)} fs-6">${escapeHtml(res.action)}</span>
  `;

  document.getElementById("auRiskScore").textContent = `${res.risk_score}/100`;
  document.getElementById("auViolationCount").textContent = res.violation_count;
  document.getElementById("auPiiCount").textContent = res.pii_count;
  document.getElementById("auSavedId").textContent = res.audit_id ? `#${res.audit_id}` : "Preview";

  const vList = document.getElementById("auViolationsList");
  vList.innerHTML = res.violations.length
    ? res.violations.map((v) => `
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
      `).join("")
    : '<div class="correction-box">Compliant audio conversation — zero policy violations detected.</div>';

  document.getElementById("auMaskedTurns").innerHTML = (res.turns || []).map((t) => `
    <div class="turn-row ${t.speaker === "agent" ? "turn-agent" : "turn-customer"}">
      <strong class="text-uppercase small ${t.speaker === "agent" ? "text-cyan" : "text-indigo"}">${escapeHtml(t.speaker)}:</strong>
      <span>${highlightRedactedTokens(t.masked_text)}</span>
    </div>
  `).join("");

  const checks = (res.invariant_report && res.invariant_report.checks) || [];
  document.getElementById("auInvariantsBox").innerHTML = checks.map((c) => `
    <span class="badge ${c.passed ? "bg-success" : "bg-danger"} bg-opacity-25 border border-secondary me-1">
      ${escapeHtml(c.id)}: ${c.passed ? "PASS" : "FAIL"}
    </span>
  `).join("");
}

async function startMicRecording() {
  showAudioError(null);
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === "undefined") {
    showAudioError("Browser MediaRecorder API is not supported in this browser/context. Please upload a WAV/MP3 file instead.");
    return;
  }

  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    state.recStream = stream;
    state.recChunks = [];
    state.recBlob = null;

    const preferredTypes = ["audio/webm;codecs=opus", "audio/webm", "audio/ogg;codecs=opus", "audio/mp4"];
    const mimeType = preferredTypes.find((t) => MediaRecorder.isTypeSupported(t)) || "";
    state.recMimeExt = mimeType.includes("ogg") ? "ogg" : mimeType.includes("mp4") ? "m4a" : "webm";

    const recorder = mimeType ? new MediaRecorder(stream, { mimeType }) : new MediaRecorder(stream);
    state.mediaRecorder = recorder;

    recorder.ondataavailable = (evt) => {
      if (evt.data && evt.data.size > 0) state.recChunks.push(evt.data);
    };

    recorder.onstop = () => {
      const blob = new Blob(state.recChunks, { type: recorder.mimeType || "audio/webm" });
      state.recBlob = blob;
      const url = URL.createObjectURL(blob);
      document.getElementById("recAudioPlayer").src = url;
      document.getElementById("recPreviewWrap").classList.remove("d-none");
      document.getElementById("recTranscribeBtn").disabled = blob.size === 0;
      if (state.recStream) {
        state.recStream.getTracks().forEach((tr) => tr.stop());
        state.recStream = null;
      }
      showToast(`Recording captured (${(blob.size / 1024).toFixed(1)} KB)`, "info");
    };

    recorder.start(250);
    state.recSeconds = 0;
    document.getElementById("recTimerText").textContent = "00:00";
    document.getElementById("recTimerBadge").classList.remove("d-none");
    document.getElementById("recStartBtn").disabled = true;
    document.getElementById("recStopBtn").disabled = false;
    document.getElementById("recTranscribeBtn").disabled = true;

    if (state.recTimerInterval) clearInterval(state.recTimerInterval);
    state.recTimerInterval = setInterval(() => {
      state.recSeconds += 1;
      const mm = String(Math.floor(state.recSeconds / 60)).padStart(2, "0");
      const ss = String(state.recSeconds % 60).padStart(2, "0");
      document.getElementById("recTimerText").textContent = `${mm}:${ss}`;
    }, 1000);
  } catch (err) {
    showAudioError(`Microphone access denied or unavailable: ${err.message}`);
  }
}

function stopMicRecording() {
  if (state.recTimerInterval) {
    clearInterval(state.recTimerInterval);
    state.recTimerInterval = null;
  }
  document.getElementById("recTimerBadge").classList.add("d-none");
  document.getElementById("recStartBtn").disabled = false;
  document.getElementById("recStopBtn").disabled = true;
  if (state.mediaRecorder && state.mediaRecorder.state !== "inactive") {
    state.mediaRecorder.stop();
  }
}
