const state = {
  dashboard: null,
  findings: [],
  components: [],
  selectedTriageId: null
};

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

function escapeHtml(value = "") {
  return String(value).replace(/[&<>"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[char]);
}

async function api(url, options = {}) {
  const response = await fetch(url, {
    ...options,
    headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers }
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(body.error || `Request failed (${response.status})`);
  }
  return response;
}

function toast(message, error = false) {
  const region = $("#toast-region");
  const node = document.createElement("div");
  node.className = `toast${error ? " error" : ""}`;
  node.textContent = message;
  region.append(node);
  window.setTimeout(() => node.remove(), 4000);
}

function relativeTime(value) {
  if (!value) return "—";
  const minutes = Math.max(0, Math.floor((Date.now() - new Date(value).getTime()) / 60000));
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)}h ago`;
  return `${Math.floor(minutes / 1440)}d ago`;
}

function renderDashboard(dashboard) {
  state.dashboard = dashboard;
  const summary = dashboard.summary;
  $("#stat-findings").textContent = summary.openFindings;
  $("#critical-count").textContent = summary.severityCounts.critical;
  $("#high-count").textContent = summary.severityCounts.high;
  $("#stat-risk").textContent = summary.riskScore;
  const hasScan = Boolean(summary.lastScanAt);
  const posture = Math.max(0, 100 - summary.riskScore);
  $("#posture-score").textContent = hasScan ? posture : "—";
  const postureFill = $("#posture-meter-fill");
  postureFill.className = hasScan ? posture >= 80 ? "good" : posture >= 50 ? "watch" : "risk" : "";
  const riskTag = $("#risk-tag");
  riskTag.classList.toggle("clear", hasScan && summary.riskScore === 0);
  $("#risk-label").textContent = !hasScan ? "Not scanned" : summary.riskScore === 0 ? "No findings" : "Needs attention";
  $("#stat-components").textContent = summary.sbomComponents;
  $("#stat-pipeline").textContent = summary.pipelineStatus === "not_run" ? "not run" : summary.pipelineStatus;
  $("#last-run").textContent = relativeTime(summary.lastPipelineAt || summary.lastScanAt);
  $("#run-number").textContent = String(summary.scanCount).padStart(2, "0");
  $("#nav-finding-count").textContent = summary.openFindings;
  $("#chart-total").textContent = summary.openFindings;
  $("#findings-heading-count").textContent = `(${summary.openFindings})`;
  $("#pipeline-last-run").textContent = relativeTime(summary.lastPipelineAt);
  $("#pipeline-status-label").textContent = summary.pipelineStatus.toUpperCase();
  renderActivities(dashboard.activities);
  renderRecentFindings(dashboard.recentFindings);
}

function renderActivities(activities) {
  const icon = { success: "✓", info: "↗", warning: "!" };
  $("#activity-list").innerHTML = activities.length
    ? activities.slice(0, 4).map((activity) => `
      <div class="activity-item">
        <span class="activity-marker ${escapeHtml(activity.kind)}">${icon[activity.kind] || "·"}</span>
        <span class="activity-copy"><strong>${escapeHtml(activity.title)}</strong><small>${escapeHtml(activity.detail)}</small></span>
      </div>`).join("")
    : '<div class="empty-state">No activity yet.</div>';
}

function findingRow(finding, includeAction = false) {
  const severity = escapeHtml(finding.severity);
  const statusLabel = finding.status === "in_progress" ? "in progress" : finding.status;
  const icon = finding.source === "Dependencies" ? "⌘" : finding.source === "IaC" ? "⌂" : finding.source === "Container" ? "▧" : "⌕";
  return `<tr>
    <td><div class="finding-name"><span class="finding-mark ${severity}">${icon}</span><span><span class="finding-title">${escapeHtml(finding.title)}</span><span class="finding-id">${escapeHtml(finding.id)}</span></span></div></td>
    <td><span class="severity-pill ${severity}">${severity}</span></td>
    <td>${escapeHtml(finding.source)}</td>
    <td>${escapeHtml(finding.file)}</td>
    <td><span class="status-pill ${escapeHtml(finding.status)}">${escapeHtml(statusLabel)}</span></td>
    ${includeAction ? `<td><button class="row-action triage-row-action" type="button" data-triage="${escapeHtml(finding.id)}">Triage →</button></td>` : "<td></td>"}
  </tr>`;
}

function renderRecentFindings(findings) {
  $("#findings-table-body").innerHTML = findings.length
    ? findings.slice(0, 4).map((finding) => findingRow(finding)).join("")
    : '<tr><td colspan="6" class="table-loading">No findings to display.</td></tr>';
}

function renderAllFindings(findings) {
  const severity = $("#severity-filter").value;
  const status = $("#status-filter").value;
  const filtered = findings.filter((finding) =>
    (!severity || finding.severity === severity) && (!status || finding.status === status)
  );
  $("#results-count").textContent = `${filtered.length} finding${filtered.length === 1 ? "" : "s"}`;
  $("#all-findings-body").innerHTML = filtered.length
    ? filtered.map((finding) => findingRow(finding, true)).join("")
    : '<tr><td colspan="6" class="table-loading">No findings match these filters.</td></tr>';
}

async function loadFindings() {
  const data = await (await api("/api/findings")).json();
  state.findings = data.findings;
  renderAllFindings(state.findings);
  renderTriageQueue();
}

function renderTriageQueue() {
  const queue = state.findings.filter((finding) => finding.status !== "resolved");
  $("#triage-queue").innerHTML = queue.length ? queue.map((finding) => `
    <button class="triage-queue-item${state.selectedTriageId === finding.id ? " selected" : ""}" type="button" data-select-triage="${escapeHtml(finding.id)}">
      <i class="queue-severity ${escapeHtml(finding.severity)}"></i>
      <span class="queue-copy"><strong>${escapeHtml(finding.title)}</strong><small>${escapeHtml(finding.id)} · ${escapeHtml(finding.source)}</small></span>
      ${finding.triage ? '<span class="queue-label">REVIEWED</span>' : ""}
    </button>`).join("") : '<div class="empty-state">No findings need review.</div>';
}

function showTriageDetail(finding) {
  state.selectedTriageId = finding.id;
  renderTriageQueue();
  const detail = $("#triage-detail");
  if (!finding.triage) {
    detail.innerHTML = `<div class="triage-empty"><div class="empty-sparkle">✳</div><h2>Local review suggestion</h2><p>${escapeHtml(finding.severity)} severity · Human verification required.</p><button class="button button-primary triage-action" data-run-triage="${escapeHtml(finding.id)}" type="button">Generate local suggestion</button></div>`;
    return;
  }
  detail.innerHTML = `<div class="triage-result-top"><div><h2>${escapeHtml(finding.title)}</h2><p>${escapeHtml(finding.id)} · ${escapeHtml(finding.source)} · ${escapeHtml(finding.file)}</p></div><span class="triage-verdict">${escapeHtml(finding.triage.label)}</span></div>
    <div class="triage-result-copy"><h3>Why it was flagged</h3><p>${escapeHtml(finding.triage.rationale)}</p></div>
    <div class="triage-result-copy"><h3>Suggested next step</h3><p>${escapeHtml(finding.triage.recommendation)}</p></div>
    <div class="triage-confidence">Local-rule confidence: <strong>${Math.round(finding.triage.confidence * 100)}%</strong> · Not a security verdict</div>
    <button class="button button-secondary triage-action" data-run-triage="${escapeHtml(finding.id)}" type="button">Refresh suggestion</button>`;
}

async function loadInventory() {
  const sbom = await (await api("/api/sbom")).json();
  state.components = sbom.components;
  $("#inventory-total").textContent = sbom.components.length + 1;
  $("#component-list").innerHTML = `
    <div class="component-item"><span class="package-icon">◈</span><span><span class="package-name">${escapeHtml(sbom.metadata.component.name)}</span><span class="package-purl">Application · root component</span></span><span class="package-version">${escapeHtml(sbom.metadata.component.version)}</span><span class="package-type">application</span></div>
    ${sbom.components.length ? sbom.components.map((component) => `
      <div class="component-item"><span class="package-icon">⌘</span><span><span class="package-name">${escapeHtml(component.name)}</span><span class="package-purl">${escapeHtml(component.purl)}</span></span><span class="package-version">${escapeHtml(component.version)}</span><span class="package-type">library</span></div>`).join("") : '<div class="empty-state">No third-party packages are recorded in the lockfile.</div>'}`;
}

async function refreshDashboard() {
  try {
    const dashboard = await (await api("/api/dashboard")).json();
    renderDashboard(dashboard);
    await loadFindings();
    await loadInventory();
  } catch (error) {
    toast(`Could not load workspace: ${error.message}`, true);
  }
}

function setBusy(button, busy, label) {
  if (busy) {
    button.dataset.originalLabel = button.innerHTML;
    button.disabled = true;
    button.innerHTML = `<span>◌</span> ${label}`;
  } else {
    button.disabled = false;
    button.innerHTML = button.dataset.originalLabel || label;
  }
}

async function runWorkflow(endpoint, button, label) {
  setBusy(button, true, label);
  try {
    const result = await (await api(endpoint, { method: "POST", body: "{}" })).json();
    const message = endpoint === "/api/scans"
      ? `Local scan ${result.status}: ${result.summary.findings} finding(s) from npm audit and source rules.`
      : `Demo pipeline ${result.status}. No deployment was performed.`;
    toast(message);
    await refreshDashboard();
  } catch (error) {
    toast(`Action failed: ${error.message}`, true);
  } finally {
    setBusy(button, false);
  }
}

async function runTriage(findingId, button) {
  if (button) setBusy(button, true, "Reviewing…");
  try {
    const result = await (await api(`/api/findings/${encodeURIComponent(findingId)}/triage`, { method: "POST", body: "{}" })).json();
    const index = state.findings.findIndex((finding) => finding.id === findingId);
    if (index !== -1) state.findings[index] = result.finding;
    renderAllFindings(state.findings);
    showTriageDetail(result.finding);
    toast("Local severity-based suggestion generated. Verify it manually.");
  } catch (error) {
    toast(`Triage failed: ${error.message}`, true);
  } finally {
    if (button) setBusy(button, false);
  }
}

async function downloadSbom() {
  try {
    const response = await api("/api/sbom");
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = "sentinel-sbom.json";
    link.click();
    URL.revokeObjectURL(url);
    toast("CycloneDX SBOM downloaded.");
  } catch (error) {
    toast(`Could not download SBOM: ${error.message}`, true);
  }
}

function renderWebsiteCheck(result) {
  const checks = result.checks.map((check) => {
    let detail = escapeHtml(check.detail || "");
    if (check.headers) {
      detail = `<ul class="website-detail-list">${check.headers.map((header) =>
        `<li><span>${escapeHtml(header.name)}</span><strong>${header.present ? "Present" : "Missing"}</strong></li>`
      ).join("")}</ul>`;
    } else if (check.cookies) {
      const { count, missingSecure, missingHttpOnly, missingSameSite } = check.cookies;
      detail = count
        ? `<p>${count} cookie(s): ${missingSecure} missing Secure, ${missingHttpOnly} missing HttpOnly, ${missingSameSite} missing SameSite.</p>`
        : "<p>No cookies were set by the homepage.</p>";
    } else if (check.paths) {
      detail = check.paths.length
        ? `<ul class="website-link-list">${check.paths.map((path) => `<li>${escapeHtml(path)}</li>`).join("")}</ul>`
        : "<p>No same-origin homepage links were listed.</p>";
    }
    return `<div class="website-result-row"><div><strong>${escapeHtml(check.name)}</strong><span class="website-result-detail">${detail}</span></div><span class="website-status ${escapeHtml(check.status)}">${escapeHtml(check.status.replaceAll("_", " "))}</span></div>`;
  }).join("");
  $("#website-results").innerHTML = `
    <div class="panel-heading"><div><h2>Check results</h2><p>${escapeHtml(result.target)} · ${escapeHtml(new Date(result.checkedAt).toLocaleString())}</p></div><span class="local-chip">PASSIVE CHECK</span></div>
    ${checks}
    <p class="website-limits">${escapeHtml(result.limits)}</p>`;
}

async function runWebsiteCheck(event) {
  event.preventDefault();
  const button = $("#website-check-button");
  setBusy(button, true, "Checking…");
  $("#website-results").innerHTML = '<div class="empty-state">Checking authorized HTTPS endpoints…</div>';
  try {
    const result = await (await api("/api/website-check", {
      method: "POST",
      body: JSON.stringify({ url: $("#website-url").value.trim(), authorized: $("#website-authorized").checked })
    })).json();
    renderWebsiteCheck(result);
    toast("Safe website check completed. Review results manually.");
  } catch (error) {
    const message = error.message.replace(/^Website check failed:\s*/, "");
    $("#website-results").innerHTML = `<div class="empty-state website-error">${escapeHtml(message)}</div>`;
    toast(`Website check failed: ${message}`, true);
  } finally {
    setBusy(button, false);
  }
}

function openReport() {
  const summary = state.dashboard?.summary;
  if (!summary) return toast("Dashboard data is not available yet.", true);
  $("#modal-body").textContent = `This workspace contains ${summary.openFindings} open findings and ${summary.sbomComponents} manifest-based components. Run a local scan to check npm advisories and source rules. Triage remains a local heuristic, not an AI verdict.`;
  $("#modal-backdrop").hidden = false;
}

function downloadReport() {
  const report = {
    generatedAt: new Date().toISOString(),
    mode: "local-scan",
    disclaimer: "Findings come from npm audit and limited local source rules after a scan is run. Triage is heuristic; the pipeline view remains simulated.",
    summary: state.dashboard.summary,
    findings: state.findings,
    activities: state.dashboard.activities
  };
  const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "sentinel-security-report.json";
  link.click();
  URL.revokeObjectURL(url);
  $("#modal-backdrop").hidden = true;
  toast("Local workspace report downloaded.");
}

function navigate(page) {
  const section = $(`#page-${page}`);
  if (!section) return;
  $$(".page-section").forEach((item) => item.classList.toggle("current-page", item === section));
  $$(".nav-link").forEach((item) => item.classList.toggle("active", item.dataset.page === page));
  $("#breadcrumb-current").textContent = section.dataset.title;
  window.location.hash = page;
  $("#sidebar").classList.remove("open");
  if (page === "findings") renderAllFindings(state.findings);
}

function initialize() {
  $("#current-date").textContent = new Intl.DateTimeFormat("en", { month: "short", day: "2-digit", year: "numeric" }).format(new Date()).toUpperCase();
  const initialPage = window.location.hash.slice(1);
  navigate(["overview", "findings", "website-check", "inventory", "pipeline", "triage"].includes(initialPage) ? initialPage : "overview");
  refreshDashboard();
  $("#scan-button").addEventListener("click", (event) => runWorkflow("/api/scans", event.currentTarget, "Scanning…"));
  $("#findings-scan-button").addEventListener("click", (event) => runWorkflow("/api/scans", event.currentTarget, "Scanning…"));
  $("#website-check-form").addEventListener("submit", runWebsiteCheck);
  $("#pipeline-run-button").addEventListener("click", (event) => runWorkflow("/api/pipeline", event.currentTarget, "Running…"));
  $("#refresh-button").addEventListener("click", refreshDashboard);
  $("#export-button").addEventListener("click", openReport);
  $("#download-sbom-button").addEventListener("click", downloadSbom);
  $("#modal-confirm").addEventListener("click", downloadReport);
  $("#modal-close").addEventListener("click", () => { $("#modal-backdrop").hidden = true; });
  $("#modal-cancel").addEventListener("click", () => { $("#modal-backdrop").hidden = true; });
  $("#modal-backdrop").addEventListener("click", (event) => {
    if (event.target === $("#modal-backdrop")) $("#modal-backdrop").hidden = true;
  });
  $("#dismiss-notice").addEventListener("click", (event) => event.currentTarget.closest(".demo-notice").remove());
  $("#mobile-menu").addEventListener("click", () => $("#sidebar").classList.toggle("open"));
  $("#severity-filter").addEventListener("change", () => renderAllFindings(state.findings));
  $("#status-filter").addEventListener("change", () => renderAllFindings(state.findings));
  document.addEventListener("click", (event) => {
    const nav = event.target.closest("[data-page]");
    if (nav) {
      event.preventDefault();
      navigate(nav.dataset.page);
    }
    const route = event.target.closest("[data-go]");
    if (route) navigate(route.dataset.go);
    const triage = event.target.closest("[data-triage]");
    if (triage) {
      navigate("triage");
      const finding = state.findings.find((item) => item.id === triage.dataset.triage);
      if (finding) showTriageDetail(finding);
    }
    const queueItem = event.target.closest("[data-select-triage]");
    if (queueItem) {
      const finding = state.findings.find((item) => item.id === queueItem.dataset.selectTriage);
      if (finding) showTriageDetail(finding);
    }
    const runTriageButton = event.target.closest("[data-run-triage]");
    if (runTriageButton) runTriage(runTriageButton.dataset.runTriage, runTriageButton);
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") {
      $("#modal-backdrop").hidden = true;
      $("#sidebar").classList.remove("open");
    }
  });
}

initialize();
