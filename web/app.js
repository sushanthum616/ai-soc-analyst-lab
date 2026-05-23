const $ = (id) => document.getElementById(id);
const state = { selectedAnalysisId: null, alerts: [], activeAlertId: null, uploadedFile: null, activeSource: null };

const palette = {
  CRITICAL: "#c084fc",
  HIGH: "#fb7185",
  MEDIUM: "#fbbf24",
  LOW: "#60a5fa",
  INFO: "#22d3ee",
  muted: "#93a7b7",
  text: "#e8f0f8",
};

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json();
}

async function apiText(path) {
  const res = await fetch(path);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.text();
}

function severityRank(sev) {
  return { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 }[sev] ?? 9;
}

function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>'"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" }[c]));
}

function formatTime(value) {
  if (!value) return "unknown time";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function switchSection(section) {
  const sections = ["home", "ingest", "overview", "alerts", "case", "reports"];
  const titles = {
    home: "SOC Analyst Workbench",
    ingest: "Ingest Logs",
    overview: "Triage Overview",
    alerts: "Alerts Queue",
    case: "Investigation Case",
    reports: "Incident Reports",
  };
  for (const name of sections) {
    const active = section === name;
    $(`${name}-section`).classList.toggle("active", active);
    $(`${name}-tab`).classList.toggle("active", active);
  }
  $("page-heading").textContent = titles[section] || "SOC Analyst Workbench";
  if (section === "overview") setTimeout(() => renderCharts(state.alerts), 0);
}

function readFileText(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(reader.error || new Error("Could not read file"));
    reader.readAsText(file);
  });
}

function commonPayload() {
  return {
    threshold: Number($("threshold").value || 5),
    year: $("year").value ? Number($("year").value) : null,
    save_report: true,
    persist: true,
    enable_ai: $("enable-ai").checked,
  };
}

function getResponseKey(alertId) {
  return `soclab-response-${state.selectedAnalysisId || "current"}-${alertId}`;
}

function getInvestigationKey(alertId, suffix) {
  return `soclab-investigation-${state.selectedAnalysisId || "current"}-${alertId}-${suffix}`;
}

function getAlertStatus(alertId) {
  return localStorage.getItem(getInvestigationKey(alertId, "status")) || "New";
}

function setAlertStatus(alertId, status) {
  localStorage.setItem(getInvestigationKey(alertId, "status"), status);
  if (status === "Escalated") {
    localStorage.setItem(getInvestigationKey(alertId, "escalated"), new Date().toLocaleString());
  }
  renderStatusMetrics();
}

function getChecklist(alertId) {
  const saved = localStorage.getItem(getResponseKey(alertId));
  return saved ? JSON.parse(saved) : {};
}

function saveChecklist(alertId, checklist) {
  localStorage.setItem(getResponseKey(alertId), JSON.stringify(checklist));
}

function countBy(items, keyFn) {
  return items.reduce((acc, item) => {
    const key = keyFn(item) || "Unknown";
    acc[key] = (acc[key] || 0) + 1;
    return acc;
  }, {});
}

function setMetrics(result) {
  const alerts = result?.alerts || [];
  const highCount = alerts.filter(a => ["CRITICAL", "HIGH"].includes(a.severity)).length;
  const source = result?.uploaded_filename || result?.saved_upload_path || result?.log_source || $("log-path").value;

  state.activeSource = source;
  $("entries-parsed").textContent = result?.entries_parsed ?? "—";
  $("alert-count").textContent = result?.alert_count ?? alerts.length ?? "—";
  $("high-count").textContent = highCount;
  $("latest-id").textContent = result?.analysis_id ?? "—";
  $("home-parsed").textContent = result?.entries_parsed ?? "—";
  $("home-alerts").textContent = result?.alert_count ?? alerts.length ?? "—";
  $("home-high").textContent = highCount;
  $("selected-source").textContent = source || "—";
  $("active-source").textContent = source ? `Showing results for: ${source}` : "No log selected yet.";

  renderSeverityBars(alerts);
  renderStatusMetrics();
  renderCharts(alerts);
}

function renderStatusMetrics() {
  const totals = { New: 0, Investigating: 0, Escalated: 0, Closed: 0 };
  for (const alert of state.alerts) totals[getAlertStatus(alert.alert_id)] = (totals[getAlertStatus(alert.alert_id)] || 0) + 1;
  if ($("status-new")) $("status-new").textContent = totals.New || 0;
  if ($("status-investigating")) $("status-investigating").textContent = totals.Investigating || 0;
  if ($("status-escalated")) $("status-escalated").textContent = totals.Escalated || 0;
  if ($("status-closed")) $("status-closed").textContent = totals.Closed || 0;
}

function renderSeverityBars(alerts) {
  const totals = countBy(alerts, alert => alert.severity);
  const max = Math.max(1, ...Object.values(totals));
  const container = $("severity-bars");
  container.innerHTML = "";

  for (const severity of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) {
    const count = totals[severity] || 0;
    const row = document.createElement("div");
    row.className = "bar-row";
    row.innerHTML = `
      <span>${severity}</span>
      <div class="bar-track"><div class="bar-fill ${severity}" style="width:${(count / max) * 100}%"></div></div>
      <strong>${count}</strong>
    `;
    container.appendChild(row);
  }
}

function setupCanvas(canvas) {
  const ctx = canvas.getContext("2d");
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  canvas.width = rect.width * dpr;
  canvas.height = rect.height * dpr;
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, rect.width, rect.height);
  return { ctx, width: rect.width, height: rect.height };
}

function drawEmpty(canvasId, message) {
  const { ctx, width, height } = setupCanvas($(canvasId));
  ctx.fillStyle = palette.muted;
  ctx.font = "14px system-ui";
  ctx.textAlign = "center";
  ctx.fillText(message, width / 2, height / 2);
}

function drawDonutChart(canvasId, totals) {
  const canvas = $(canvasId);
  const values = Object.entries(totals).filter(([, value]) => value > 0);
  if (!values.length) return drawEmpty(canvasId, "No alerts yet");

  const { ctx, width, height } = setupCanvas(canvas);
  const total = values.reduce((sum, [, value]) => sum + value, 0);
  const cx = width * 0.38;
  const cy = height / 2;
  const radius = Math.min(width, height) * 0.32;
  let start = -Math.PI / 2;

  for (const [label, value] of values) {
    const angle = (value / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, radius, start, start + angle);
    ctx.closePath();
    ctx.fillStyle = palette[label] || palette.muted;
    ctx.fill();
    start += angle;
  }

  ctx.globalCompositeOperation = "destination-out";
  ctx.beginPath();
  ctx.arc(cx, cy, radius * 0.58, 0, Math.PI * 2);
  ctx.fill();
  ctx.globalCompositeOperation = "source-over";

  ctx.fillStyle = palette.text;
  ctx.font = "700 24px system-ui";
  ctx.textAlign = "center";
  ctx.fillText(total, cx, cy + 8);

  let y = 36;
  ctx.textAlign = "left";
  ctx.font = "12px system-ui";
  for (const [label, value] of values) {
    ctx.fillStyle = palette[label] || palette.muted;
    ctx.fillRect(width * 0.68, y - 10, 10, 10);
    ctx.fillStyle = palette.text;
    ctx.fillText(`${label}: ${value}`, width * 0.72, y);
    y += 24;
  }
}

function drawBarChart(canvasId, totals) {
  const values = Object.entries(totals).sort((a, b) => b[1] - a[1]).slice(0, 6);
  if (!values.length) return drawEmpty(canvasId, "No alert types yet");

  const { ctx, width, height } = setupCanvas($(canvasId));
  const max = Math.max(...values.map(([, value]) => value));
  const left = 130;
  const top = 22;
  const rowHeight = Math.min(34, (height - 38) / values.length);

  ctx.font = "12px system-ui";
  values.forEach(([label, value], index) => {
    const y = top + index * rowHeight;
    const barWidth = ((width - left - 44) * value) / max;
    ctx.fillStyle = palette.muted;
    ctx.textAlign = "right";
    ctx.fillText(label.replaceAll("_", " "), left - 12, y + 18);
    ctx.fillStyle = "#38bdf8";
    ctx.fillRect(left, y + 5, barWidth, 16);
    ctx.fillStyle = palette.text;
    ctx.textAlign = "left";
    ctx.fillText(value, left + barWidth + 8, y + 18);
  });
}

function drawActivityChart(canvasId, alerts) {
  const points = [...alerts]
    .sort((a, b) => new Date(a.first_seen || 0) - new Date(b.first_seen || 0))
    .map(alert => ({ label: formatTime(alert.first_seen), value: alert.failed_count || alert.success_count || 1 }));
  if (!points.length) return drawEmpty(canvasId, "No activity yet");

  const { ctx, width, height } = setupCanvas($(canvasId));
  const max = Math.max(...points.map(p => p.value), 1);
  const pad = 34;
  const usableW = width - pad * 2;
  const usableH = height - pad * 2;

  ctx.strokeStyle = "rgba(148, 163, 184, 0.25)";
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(pad, pad);
  ctx.lineTo(pad, height - pad);
  ctx.lineTo(width - pad, height - pad);
  ctx.stroke();

  ctx.strokeStyle = "#34d399";
  ctx.lineWidth = 3;
  ctx.beginPath();
  points.forEach((point, index) => {
    const x = pad + (points.length === 1 ? usableW / 2 : (index / (points.length - 1)) * usableW);
    const y = height - pad - (point.value / max) * usableH;
    if (index === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();

  points.forEach((point, index) => {
    const x = pad + (points.length === 1 ? usableW / 2 : (index / (points.length - 1)) * usableW);
    const y = height - pad - (point.value / max) * usableH;
    ctx.fillStyle = "#34d399";
    ctx.beginPath();
    ctx.arc(x, y, 4, 0, Math.PI * 2);
    ctx.fill();
  });

  ctx.fillStyle = palette.muted;
  ctx.font = "12px system-ui";
  ctx.textAlign = "left";
  ctx.fillText(`max failures: ${max}`, pad, 18);
}

function renderCharts(alerts) {
  drawDonutChart("severity-chart", countBy(alerts, alert => alert.severity));
  drawBarChart("type-chart", countBy(alerts, alert => alert.alert_type));
  drawActivityChart("activity-chart", alerts);
}

function getFilteredAlerts() {
  const severity = $("severity-filter").value;
  const type = $("type-filter").value;
  const status = $("status-filter").value;
  const query = $("alert-search").value.trim().toLowerCase();
  const sort = $("sort-alerts").value;

  const filtered = state.alerts.filter(alert => {
    const haystack = [
      alert.title,
      alert.alert_type,
      alert.severity,
      alert.source_ip,
      ...(alert.target_usernames || []),
      ...(alert.mitre_techniques || []),
      alert.ai_explanation,
    ].join(" ").toLowerCase();
    return (!severity || alert.severity === severity)
      && (!type || alert.alert_type === type)
      && (!status || getAlertStatus(alert.alert_id) === status)
      && (!query || haystack.includes(query));
  });

  return filtered.sort((a, b) => {
    if (sort === "oldest") return new Date(a.first_seen || 0) - new Date(b.first_seen || 0);
    if (sort === "newest") return new Date(b.first_seen || 0) - new Date(a.first_seen || 0);
    if (sort === "failures") return (b.failed_count || 0) - (a.failed_count || 0);
    return severityRank(a.severity) - severityRank(b.severity);
  });
}

function renderFilters(alerts) {
  const typeFilter = $("type-filter");
  const current = typeFilter.value;
  const types = [...new Set(alerts.map(alert => alert.alert_type).filter(Boolean))].sort();
  typeFilter.innerHTML = `<option value="">All alert types</option>${types.map(type => `<option>${escapeHtml(type)}</option>`).join("")}`;
  if (types.includes(current)) typeFilter.value = current;
}

function renderAlerts() {
  const container = $("alerts");
  container.innerHTML = "";
  const filtered = getFilteredAlerts();
  $("visible-alert-count").textContent = filtered.length;

  if (!filtered.length) {
    container.textContent = state.alerts.length ? "No alerts match these filters." : "Run an analysis to see alerts.";
    container.className = "alerts empty";
    renderChecklist(null);
    return;
  }
  container.className = "alerts";

  for (const alert of filtered) {
    const node = $("alert-template").content.cloneNode(true);
    const card = node.querySelector(".alert-card");
    card.dataset.alertId = alert.alert_id;
    if (state.activeAlertId === alert.alert_id) card.classList.add("active");

    const sev = node.querySelector(".severity");
    sev.textContent = alert.severity;
    sev.classList.add(alert.severity);
    node.querySelector(".alert-type").textContent = alert.alert_type;
    const status = getAlertStatus(alert.alert_id);
    const statusTag = node.querySelector(".status-tag");
    statusTag.textContent = status;
    statusTag.classList.add(status.toLowerCase());
    const statusSelect = node.querySelector(".status-select");
    statusSelect.value = status;
    statusSelect.addEventListener("change", () => {
      setAlertStatus(alert.alert_id, statusSelect.value);
      renderAlerts();
      renderInvestigation(state.activeAlertId);
    });
    node.querySelector("h3").textContent = alert.title;
    node.querySelector(".meta").textContent = `${alert.source_ip || "distributed"} • targets: ${(alert.target_usernames || []).join(", ") || "unknown"} • failures: ${alert.failed_count} • ${formatTime(alert.first_seen)}`;
    node.querySelector(".ai").textContent = alert.ai_explanation || "No analyst explanation attached. Run analysis with AI enabled.";

    const mitre = node.querySelector(".mitre");
    for (const technique of alert.mitre_techniques || []) {
      const tag = document.createElement("span");
      tag.className = "tag";
      tag.textContent = technique;
      mitre.appendChild(tag);
    }

    const details = node.querySelector(".details-body");
    details.innerHTML = `
      <strong>Evidence</strong>
      <ul>${(alert.evidence || []).map(e => `<li>${escapeHtml(e)}</li>`).join("")}</ul>
      <strong>Recommended steps</strong>
      <ol>${(alert.recommended_steps || []).map(s => `<li>${escapeHtml(s)}</li>`).join("")}</ol>
    `;

    node.querySelector(".investigate-btn").addEventListener("click", () => openInvestigation(alert.alert_id));
    container.appendChild(node);
  }

  const activeStillVisible = filtered.some(alert => alert.alert_id === state.activeAlertId);
  if (!activeStillVisible) selectAlert(filtered[0].alert_id, { scroll: false });
}

function renderTimeline() {
  const timeline = $("timeline");
  timeline.innerHTML = "";
  const alerts = [...state.alerts].sort((a, b) => new Date(a.first_seen || 0) - new Date(b.first_seen || 0));

  if (!alerts.length) {
    timeline.textContent = "Run an analysis to build the attack timeline.";
    timeline.className = "timeline empty";
    return;
  }

  timeline.className = "timeline";
  for (const alert of alerts) {
    const item = document.createElement("button");
    item.className = `timeline-item ${alert.severity}`;
    if (alert.alert_id === state.activeAlertId) item.classList.add("active");
    item.innerHTML = `
      <span>${formatTime(alert.first_seen)}</span>
      <strong>${escapeHtml(alert.title)}</strong>
      <small>${escapeHtml(alert.source_ip || "distributed")} • ${alert.failed_count || 0} failures</small>
    `;
    item.addEventListener("click", () => openInvestigation(alert.alert_id));
    timeline.appendChild(item);
  }
}

function renderChecklist(alertId) {
  const panel = $("response-panel");
  if (!alertId) {
    panel.innerHTML = `<p class="empty">Select an alert to walk through the response checklist.</p>`;
    return;
  }

  const alert = state.alerts.find(a => a.alert_id === alertId);
  if (!alert) return;
  const checklist = getChecklist(alertId);
  const steps = [
    `Triage severity: ${alert.severity}`,
    `Validate source IP: ${alert.source_ip || "distributed"}`,
    "Review evidence and timeline",
    "Block or rate-limit suspicious source",
    "Check for successful login or lateral movement",
    "Document findings in incident report",
  ];

  panel.innerHTML = `
    <h3>${escapeHtml(alert.title)}</h3>
    <p class="meta">Mini incident workflow for this alert. Progress is saved in your browser.</p>
    <div class="checklist">
      ${steps.map((step, index) => `
        <label class="check-item">
          <input type="checkbox" data-step="${index}" ${checklist[index] ? "checked" : ""}>
          <span>${escapeHtml(step)}</span>
        </label>
      `).join("")}
    </div>
  `;

  panel.querySelectorAll("input[type='checkbox']").forEach(input => {
    input.addEventListener("change", () => {
      const next = getChecklist(alertId);
      next[input.dataset.step] = input.checked;
      saveChecklist(alertId, next);
    });
  });
}

function getActiveAlert() {
  return state.alerts.find(alert => alert.alert_id === state.activeAlertId) || null;
}

function renderInvestigation(alertId) {
  const alert = state.alerts.find(a => a.alert_id === alertId);
  const disabled = !alert;
  $("send-higher-btn").disabled = disabled;
  $("close-case-btn").disabled = disabled;
  $("case-status").disabled = disabled;

  if (!alert) {
    $("investigation-title").textContent = "Select an alert to investigate";
    $("investigation-summary").textContent = "Click Investigate from an alert card or timeline event to open a focused SOC view.";
    $("filtered-log-count").textContent = "0 lines";
    $("filtered-logs").textContent = "No alert selected yet.";
    $("filtered-logs").className = "log-lines empty";
    $("investigation-panel").innerHTML = "";
    $("soc-notes").value = "";
    $("escalation-status").textContent = "No active case";
    $("escalation-status").className = "pill muted";
    return;
  }

  const rawEvents = alert.raw_events || [];
  const logLines = rawEvents.length
    ? rawEvents.map(event => ({
        ts: event.ts || alert.first_seen,
        text: event.raw || event.msg || JSON.stringify(event),
        ip: event.ip || alert.source_ip || "",
        type: event.type || alert.alert_type,
      }))
    : (alert.evidence || []).map(item => ({ ts: alert.first_seen, text: item, ip: alert.source_ip || "", type: "EVIDENCE" }));

  $("investigation-title").textContent = alert.title;
  $("investigation-summary").textContent = `${alert.severity} ${alert.alert_type} • ${alert.source_ip || "distributed"} • ${(alert.target_usernames || []).join(", ") || "unknown users"}`;
  $("filtered-log-count").textContent = `${logLines.length} filtered line${logLines.length === 1 ? "" : "s"}`;
  $("filtered-logs").className = "log-lines";
  $("filtered-logs").innerHTML = logLines.map(line => `
    <article class="log-line">
      <span>${escapeHtml(formatTime(line.ts))}</span>
      <strong>${escapeHtml(line.type)}</strong>
      <code>${escapeHtml(line.ip || "n/a")}</code>
      <p>${escapeHtml(line.text)}</p>
    </article>
  `).join("");

  const status = getAlertStatus(alertId);
  const escalated = localStorage.getItem(getInvestigationKey(alertId, "escalated"));
  $("case-status").value = status;
  $("escalation-status").textContent = status === "Escalated" && escalated ? `Escalated: ${escalated}` : `Status: ${status}`;
  $("escalation-status").className = status === "Escalated" ? "pill ok" : "pill muted";
  $("soc-notes").value = localStorage.getItem(getInvestigationKey(alertId, "notes")) || "";

  $("investigation-panel").innerHTML = `
    <div class="investigation-card">
      <h3>AI Analyst Summary</h3>
      <p class="ai">${escapeHtml(alert.ai_explanation || "No AI analyst explanation attached.")}</p>
      <h3>MITRE Techniques</h3>
      <div class="mitre">${(alert.mitre_techniques || []).map(t => `<span class="tag">${escapeHtml(t)}</span>`).join("") || `<span class="empty">No MITRE mapping.</span>`}</div>
      <h3>SOC Next Steps</h3>
      <ol>${(alert.recommended_steps || []).map(step => `<li>${escapeHtml(step)}</li>`).join("")}</ol>
    </div>
  `;
}

function selectAlert(alertId, options = {}) {
  state.activeAlertId = alertId;
  renderTimeline();
  renderChecklist(alertId);
  renderInvestigation(alertId);
  document.querySelectorAll(".alert-card").forEach(card => {
    card.classList.toggle("active", card.dataset.alertId === alertId);
  });
  if (options.scroll !== false) {
    document.querySelector(`.alert-card[data-alert-id="${CSS.escape(alertId)}"]`)?.scrollIntoView({ behavior: "smooth", block: "center" });
  }
}

function openInvestigation(alertId) {
  selectAlert(alertId, { scroll: false });
  setAlertStatus(alertId, "Investigating");
  switchSection("case");
}

function saveInvestigationNotes() {
  const activeAlert = getActiveAlert();
  if (!activeAlert) return;
  localStorage.setItem(getInvestigationKey(activeAlert.alert_id, "notes"), $("soc-notes").value);
  window.alert("SOC notes saved for this alert.");
}

function escalateActiveAlert() {
  const activeAlert = getActiveAlert();
  if (!activeAlert) return;
  setAlertStatus(activeAlert.alert_id, "Escalated");
  localStorage.setItem(getInvestigationKey(activeAlert.alert_id, "notes"), $("soc-notes").value);
  renderInvestigation(activeAlert.alert_id);
  renderAlerts();
}

function closeActiveCase() {
  const activeAlert = getActiveAlert();
  if (!activeAlert) return;
  setAlertStatus(activeAlert.alert_id, "Closed");
  localStorage.setItem(getInvestigationKey(activeAlert.alert_id, "notes"), $("soc-notes").value);
  renderInvestigation(activeAlert.alert_id);
  renderAlerts();
}

function updateCaseStatus() {
  const activeAlert = getActiveAlert();
  if (!activeAlert) return;
  setAlertStatus(activeAlert.alert_id, $("case-status").value);
  renderInvestigation(activeAlert.alert_id);
  renderAlerts();
}

async function loadAnalyses() {
  const data = await api("/analyses?limit=25");
  const list = $("analysis-list");
  $("analysis-count").textContent = data.analyses.length;
  list.innerHTML = "";

  if (!data.analyses.length) {
    list.textContent = "No analyses yet.";
    list.className = "list empty";
    return;
  }
  list.className = "list";

  for (const run of data.analyses) {
    const item = document.createElement("button");
    item.className = "run-item";
    item.innerHTML = `<strong>#${run.id} • ${run.alert_count} alerts</strong><span>${escapeHtml(run.log_source)}<br>${run.created_at}</span>`;
    item.addEventListener("click", () => loadAnalysis(run.id));
    list.appendChild(item);
  }
}

async function loadAnalysis(id) {
  const data = await api(`/analyses/${id}`);
  state.selectedAnalysisId = id;
  state.alerts = data.alerts || [];
  state.activeAlertId = state.alerts[0]?.alert_id || null;
  renderFilters(state.alerts);
  switchSection("overview");
  setMetrics({ ...data.analysis, analysis_id: id, alerts: state.alerts, log_source: data.analysis?.log_source });
  renderTimeline();
  renderChecklist(state.activeAlertId);
  renderAlerts();
  $("report-btn").disabled = false;
}

async function analyzePath() {
  const btn = $("analyze-sample-btn");
  btn.disabled = true;
  btn.textContent = "Analyzing…";
  try {
    const payload = { log_path: $("log-path").value, ...commonPayload() };
    const result = await api("/analyze", { method: "POST", body: JSON.stringify(payload) });
    applyAnalysisResult(result);
    await loadAnalyses();
  } catch (err) {
    alert(`Analysis failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze Path";
  }
}

async function analyzeUpload() {
  if (!state.uploadedFile) return;
  const btn = $("analyze-upload-btn");
  btn.disabled = true;
  btn.textContent = "Reading…";
  try {
    const content = await readFileText(state.uploadedFile);
    btn.textContent = "Analyzing…";
    const payload = { filename: state.uploadedFile.name, content, ...commonPayload() };
    const result = await api("/analyze-upload", { method: "POST", body: JSON.stringify(payload) });
    applyAnalysisResult(result);
    await loadAnalyses();
  } catch (err) {
    alert(`Upload analysis failed: ${err.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze Upload";
  }
}

function applyAnalysisResult(result) {
  state.selectedAnalysisId = result.analysis_id;
  state.alerts = result.alerts || [];
  state.activeAlertId = state.alerts[0]?.alert_id || null;
  renderFilters(state.alerts);
  switchSection("overview");
  setMetrics(result);
  renderTimeline();
  renderChecklist(state.activeAlertId);
  renderAlerts();
  $("report-btn").disabled = !state.selectedAnalysisId;
}

async function openReport() {
  switchSection("reports");
  const body = $("report-page-body");
  if (!state.selectedAnalysisId) {
    body.textContent = "Run or select an analysis first, then load the report.";
    return;
  }
  body.textContent = "Loading report…";
  try {
    body.textContent = await apiText(`/reports/${state.selectedAnalysisId}`);
  } catch (err) {
    body.textContent = `Could not load report: ${err.message}`;
  }
}

async function openReportModal() {
  if (!state.selectedAnalysisId) return;
  const modal = $("report-modal");
  const body = $("report-body");
  body.textContent = "Loading report…";
  modal.showModal();
  try {
    body.textContent = await apiText(`/reports/${state.selectedAnalysisId}`);
  } catch (err) {
    body.textContent = `Could not load report: ${err.message}`;
  }
}

async function boot() {
  try {
    await api("/health");
    $("api-status").textContent = "API online";
    $("api-status").className = "pill ok";
    await loadAnalyses();
  } catch (err) {
    $("api-status").textContent = "API offline";
    $("api-status").className = "pill muted";
  }
  renderSeverityBars([]);
  renderCharts([]);
  renderTimeline();
  renderChecklist(null);
  renderInvestigation(null);
}

$("home-tab").addEventListener("click", () => switchSection("home"));
$("ingest-tab").addEventListener("click", () => switchSection("ingest"));
$("overview-tab").addEventListener("click", () => switchSection("overview"));
$("alerts-tab").addEventListener("click", () => switchSection("alerts"));
$("reports-tab").addEventListener("click", openReport);
$("case-tab").addEventListener("click", () => {
  renderInvestigation(state.activeAlertId);
  switchSection("case");
});
document.querySelectorAll(".go-ingest").forEach(btn => btn.addEventListener("click", () => switchSection("ingest")));
document.querySelectorAll(".go-overview").forEach(btn => btn.addEventListener("click", () => switchSection("overview")));
document.querySelectorAll(".go-alerts").forEach(btn => btn.addEventListener("click", () => switchSection("alerts")));
document.querySelectorAll(".go-case").forEach(btn => btn.addEventListener("click", () => switchSection("case")));
$("back-dashboard-btn").addEventListener("click", () => switchSection("alerts"));
$("send-higher-btn").addEventListener("click", escalateActiveAlert);
$("close-case-btn").addEventListener("click", closeActiveCase);
$("case-status").addEventListener("change", updateCaseStatus);
$("save-notes-btn").addEventListener("click", saveInvestigationNotes);
$("analyze-sample-btn").addEventListener("click", analyzePath);
$("analyze-upload-btn").addEventListener("click", analyzeUpload);
$("refresh-btn").addEventListener("click", loadAnalyses);
$("report-btn").addEventListener("click", openReport);
$("inline-report-btn").addEventListener("click", openReport);
$("close-report").addEventListener("click", () => $("report-modal").close());
$("severity-filter").addEventListener("change", renderAlerts);
$("type-filter").addEventListener("change", renderAlerts);
$("status-filter").addEventListener("change", renderAlerts);
$("sort-alerts").addEventListener("change", renderAlerts);
$("alert-search").addEventListener("input", renderAlerts);
$("log-path").addEventListener("input", () => { $("selected-source").textContent = $("log-path").value || "—"; });
$("log-upload").addEventListener("change", (event) => {
  state.uploadedFile = event.target.files?.[0] || null;
  $("upload-name").textContent = state.uploadedFile ? `${state.uploadedFile.name} (${Math.ceil(state.uploadedFile.size / 1024)} KB)` : "No file selected yet";
  $("selected-source").textContent = state.uploadedFile?.name || $("log-path").value || "—";
  $("analyze-upload-btn").disabled = !state.uploadedFile;
});
window.addEventListener("resize", () => renderCharts(state.alerts));
boot();
