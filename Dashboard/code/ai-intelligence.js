(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
  const state = { selectedIndex: null, search: "", severity: "", status: null, analyzing: false };
  const pageParams = new URLSearchParams(window.location.search);
  let autoAnalyzeRequested = pageParams.get("analyze") === "1";
  let shared;
  let source = [];
  let reviewRows = [];

  const evidenceText = (value) => {
    if (typeof value === "string") return value;
    if (value == null) return "";
    try { return JSON.stringify(value, null, 2); } catch { return String(value); }
  };
  const severityOf = (finding) => shared.normalizeSeverity(typeof finding.severity === "string" ? finding.severity : "");
  const statusOf = (finding) => shared.normalizeStatus(typeof finding.status === "string" ? finding.status : "");
  const cloudOf = (finding) => {
    const value = finding.cloud == null ? "" : String(finding.cloud).trim();
    return value ? shared.normalizeCloud(value) : "Not recorded";
  };
  const domainOf = (finding) => String(shared.normalizeDomain({
    domain: typeof finding.domain === "string" ? finding.domain : "",
    category: typeof finding.category === "string" ? finding.category : "",
  }) || "Unspecified");
  const resourceOf = (finding) => [finding.resource_type, finding.resource_id].filter(Boolean).join(" · ") || "Not recorded";
  const displayValue = (value) => value === 0 ? "0" : value ? String(value) : "Not recorded";

  function getReviewRows(findings) {
    return (Array.isArray(findings) ? findings : [])
      .map((finding, index) => ({ finding, index }))
      .filter(({ finding }) => finding && typeof finding === "object"
        && shared.isRiskFinding({ ...finding, severity: severityOf(finding) })
        && !["PASS", "INFO", "RESOLVED"].includes(statusOf(finding)));
  }

  function selectedFinding() {
    const item = source.find(({ index }) => index === state.selectedIndex);
    return item && item.finding;
  }

  function requestedFinding() {
    const findingId = pageParams.get("finding_id");
    if (findingId) {
      return source.find(({ finding }) => String(finding.finding_id || "") === findingId) || null;
    }
    const indexParam = pageParams.get("finding_index");
    const index = indexParam === null ? NaN : Number(indexParam);
    return Number.isInteger(index) ? source.find((item) => item.index === index) : null;
  }

  function providerFor(finding) {
    const provider = String(finding.cloud || finding.provider || "").trim().toUpperCase();
    if (["AWS", "AZURE", "GCP"].includes(provider)) return provider;
    if (provider === "GOOGLE CLOUD" || provider === "GOOGLE CLOUD PLATFORM") return "GCP";
    if (provider === "MICROSOFT AZURE") return "AZURE";
    return "";
  }

  function serviceFor(finding) {
    if (typeof finding.service === "string" && finding.service.trim()) return finding.service.trim();
    const type = String(finding.resource_type || "").trim();
    if (providerFor(finding) === "AWS" && ["IAMUser", "IAMRole", "RootAccount"].includes(type)) return "IAM";
    return "";
  }

  function analysisInput(finding) {
    const provider = providerFor(finding);
    const service = serviceFor(finding);
    const resourceType = typeof finding.resource_type === "string" ? finding.resource_type.trim() : "";
    if (!provider || !service || !resourceType) return null;

    const input = {
      provider,
      service,
      resource_type: resourceType,
      finding_id: typeof finding.finding_id === "string" ? finding.finding_id : undefined,
      finding_title: typeof finding.finding === "string" ? finding.finding : undefined,
      finding_description: typeof finding.description === "string" ? finding.description : undefined,
      observed_pattern: typeof finding.evidence === "string" ? finding.evidence : undefined,
      finding_category: typeof finding.category === "string" ? finding.category : undefined,
      evidence: finding.evidence && typeof finding.evidence === "object" && !Array.isArray(finding.evidence)
        ? finding.evidence
        : typeof finding.evidence === "string" ? { summary: finding.evidence } : {},
    };
    for (const field of [
      "public_access", "internet_accessible", "encryption_enabled", "logging_enabled",
      "mfa_enforced", "least_privilege_enforced", "sensitive_data_present",
      "production_environment", "exploitability_1_to_5", "asset_criticality_1_to_5",
      "attack_path_reachable", "internet_facing", "privilege_level",
      "data_sensitivity_1_to_5", "backup_enabled",
    ]) {
      if (finding[field] !== undefined && finding[field] !== null) input[field] = finding[field];
    }
    return input;
  }

  function renderFindingDetails() {
    const finding = selectedFinding();
    if (!finding || typeof finding !== "object") {
      $("aiSelectedFinding").innerHTML = `<div class="ai-no-selection"><span data-cspm-icon="findings" aria-hidden="true"></span><strong>${source.length ? "No finding selected" : "No security findings available"}</strong><span>${source.length ? "Choose a finding from the selector or review table." : "The shared CSPM source contains no finding records."}</span></div>`;
      $("aiAnalysisInputs").innerHTML = `<span class="ai-input-placeholder">Select a finding to inspect its available fields.</span>`;
      $("aiAnalyzeButton").disabled = true;
      return;
    }
    const severity = severityOf(finding);
    const mapped = analysisInput(finding);
    $("aiSelectedFinding").innerHTML = `<div class="ai-selected-heading"><div><span class="ai-eyebrow">SOURCE RECORD</span><h3>${esc(finding.finding || finding.finding_id || "Untitled finding")}</h3></div><span class="ai-severity-pill" data-severity="${esc(severity.toLowerCase())}">${esc(severity)}</span></div><dl class="ai-finding-fields"><div><dt>Finding ID</dt><dd>${esc(displayValue(finding.finding_id))}</dd></div><div><dt>Cloud</dt><dd>${esc(cloudOf(finding))}</dd></div><div><dt>Domain</dt><dd>${esc(domainOf(finding))}</dd></div><div><dt>Resource</dt><dd>${esc(resourceOf(finding))}</dd></div><div><dt>Current status</dt><dd>${esc(statusOf(finding))}</dd></div><div><dt>Source score</dt><dd>${esc(displayValue(finding.risk_score))}</dd></div></dl><div class="ai-source-evidence"><strong>Recorded evidence</strong><p>${esc(evidenceText(finding.evidence) || "No evidence recorded for this finding.")}</p></div>`;

    const inputs = [
      ["Provider", mapped?.provider],
      ["Service", mapped?.service],
      ["Resource type", mapped?.resource_type],
      ["Finding", mapped?.finding_title],
      ["Observed pattern", mapped?.observed_pattern],
      ["Evidence", mapped?.evidence && evidenceText(mapped.evidence)],
      ...["public_access", "encryption_enabled", "logging_enabled", "mfa_enforced", "least_privilege_enforced"]
        .filter((field) => mapped?.[field] !== undefined)
        .map((field) => [field.replaceAll("_", " "), String(mapped[field])]),
    ].filter(([, value]) => value !== undefined && value !== "");
    $("aiAnalysisInputs").innerHTML = inputs.length
      ? inputs.map(([label, value]) => `<div><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`).join("")
      : `<span class="ai-input-placeholder">Required model features (provider, service, and resource type) are missing.</span>`;
    $("aiAnalyzeButton").disabled = state.analyzing || !state.status?.models_available || !mapped;
  }

  function readinessRow(label, value, available) {
    return `<div><span class="ai-readiness-dot ${available ? "ai-ready" : "ai-pending"}"></span><span>${esc(label)}</span><strong>${esc(value)}</strong></div>`;
  }

  function renderReadiness() {
    const total = source.length;
    const review = reviewRows.length;
    const status = state.status;
    const modelRows = status ? [
      ["CSPM classifier", status.models?.cspm_binary],
      ["Category classifier", status.models?.cspm_category],
      ["Contextual risk model", status.models?.risk_regressor],
      ["IAM classifier", status.models?.iam_classifier],
    ].map(([label, available]) => readinessRow(label, available ? "Available" : "Unavailable", Boolean(available))).join("")
      : readinessRow("AIML backend", "Status unavailable", false);
    const rag = status?.rag_available
      ? `Available · ${Number(status.rag?.record_count || 0)} records (${esc(status.rag?.backend || "retrieval backend")})`
      : "Unavailable";
    const llmStatus = status?.llm?.status === "available"
      ? "Verified by successful request"
      : status?.llm?.status === "configured_not_verified"
        ? "Configured · not yet verified"
        : "Unavailable";

    $("aiReadinessList").innerHTML = [
      readinessRow("Shared CSPM source records", `${total} records`, total > 0),
      readinessRow("Open risk records", `${review} records`, review > 0),
      modelRows,
      readinessRow("RAG knowledge base", rag, Boolean(status?.rag_available)),
      readinessRow("Gemini", llmStatus, status?.llm?.status === "available"),
      readinessRow("Cloud execution", "Disabled", false),
    ].join("");
    $("aiReviewCount").textContent = String(review);
    $("aiReviewSummary").textContent = review === 1
      ? "Open risk record available for review"
      : "Open risk records available for review";
  }

  function renderSeverityOptions() {
    const select = $("aiSeverityFilter");
    const current = state.severity;
    const order = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };
    const values = [...new Set(reviewRows.map(({ finding }) => severityOf(finding)))]
      .sort((a, b) => (order[b] || 0) - (order[a] || 0));
    select.innerHTML = `<option value="">All severities</option>${values.map((value) => `<option value="${esc(value)}">${esc(value)}</option>`).join("")}`;
    state.severity = values.includes(current) ? current : "";
    select.value = state.severity;
  }

  function matches({ finding }) {
    const query = state.search.trim().toLocaleLowerCase();
    const haystack = [
      finding.finding_id, finding.finding, finding.cloud, finding.domain,
      finding.category, finding.resource_type, finding.resource_id, evidenceText(finding.evidence),
    ].filter((value) => value != null).join(" ").toLocaleLowerCase();
    return (!query || haystack.includes(query))
      && (!state.severity || severityOf(finding) === state.severity);
  }

  function renderTable() {
    const filtered = reviewRows.filter(matches);
    $("aiFindingsBody").innerHTML = filtered.map(({ finding, index }) => `<tr tabindex="0" data-index="${index}" aria-selected="${state.selectedIndex === index}"><td><span class="ai-severity-pill" data-severity="${esc(severityOf(finding).toLowerCase())}">${esc(severityOf(finding))}</span></td><td><strong class="ai-finding-name">${esc(finding.finding || finding.finding_id || "Untitled finding")}</strong><small class="ai-finding-id">${esc(finding.finding_id || "ID unavailable")}</small></td><td>${esc(cloudOf(finding))}</td><td>${esc(domainOf(finding))}</td><td><span class="ai-resource-cell">${esc(resourceOf(finding))}</span></td><td>${esc(displayValue(finding.risk_score))}</td><td>${esc(statusOf(finding))}</td></tr>`).join("");
    $("aiFilteredCount").textContent = `${filtered.length} / ${reviewRows.length}`;
    $("aiFindingsEmpty").hidden = filtered.length > 0;
    let title = "No records match the current search or severity filter.";
    let detail = "Clear or adjust the filters to review other records.";
    if (!source.length) {
      title = "No security records are available.";
      detail = "No finding records were returned by the shared CSPM source.";
    } else if (!reviewRows.length) {
      title = "No open risk records are available for review.";
      detail = "PASS, INFO, and RESOLVED records are excluded from this review list.";
    }
    $("aiFindingsEmpty").innerHTML = `<strong>${esc(title)}</strong><span>${esc(detail)}</span>`;
    $("aiClearFilters").hidden = !(state.search || state.severity);
  }

  function renderAll() {
    const rawFindings = shared.getFindings();
    source = (Array.isArray(rawFindings) ? rawFindings : [])
      .map((finding, index) => ({ finding, index }))
      .filter(({ finding }) => finding && typeof finding === "object");
    reviewRows = getReviewRows(rawFindings);
    const selector = $("aiFindingSelect");
    const previous = state.selectedIndex;
    selector.innerHTML = `<option value="">Select a security finding</option>${source.map(({ finding, index }) => `<option value="${index}">${esc(severityOf(finding))} · ${esc(finding.finding_id || `Record ${index + 1}`)} — ${esc(finding.finding || "Untitled finding")}</option>`).join("")}`;
    const requested = requestedFinding();
    const hasRequestedFinding = pageParams.has("finding_id") || pageParams.has("finding_index");
    if (requested) {
      state.selectedIndex = requested.index;
    } else if (hasRequestedFinding) {
      state.selectedIndex = null;
    } else if (!source.some(({ index }) => index === previous)) {
      state.selectedIndex = reviewRows[0]?.index ?? source[0]?.index ?? null;
    }
    selector.value = state.selectedIndex == null ? "" : String(state.selectedIndex);
    renderSeverityOptions();
    renderReadiness();
    renderFindingDetails();
    renderTable();
  }

  function selectFinding(index) {
    state.selectedIndex = Number.isInteger(index) ? index : null;
    $("aiFindingSelect").value = state.selectedIndex == null ? "" : String(state.selectedIndex);
    $("aiAnalysisResult").hidden = true;
    renderFindingDetails();
    renderTable();
    const finding = selectedFinding();
    $("aiLive").textContent = finding
      ? `Selected finding ${finding.finding_id || finding.finding || "record"}.`
      : "No finding selected.";
  }

  function clearFilters() {
    state.search = "";
    state.severity = "";
    $("aiFindingSearch").value = "";
    $("aiSeverityFilter").value = "";
    renderTable();
  }

  function apiUrl(path) {
    const apiOrigin = new URL(window.location.origin);
    apiOrigin.port = "8765";
    return new URL(path, apiOrigin);
  }

  async function fetchJson(path, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 40000);
    try {
      const response = await fetch(apiUrl(path), {
        ...options,
        credentials: "include",
        cache: "no-store",
        signal: controller.signal,
      });
      let payload;
      try { payload = await response.json(); } catch { throw new Error("The SPIDY service returned an invalid response."); }
      if (!response.ok) {
        const detail = payload.detail && typeof payload.detail === "object" ? payload.detail : {};
        throw new Error(detail.message || payload.error || "The SPIDY service could not complete the request.");
      }
      return payload;
    } finally {
      clearTimeout(timer);
    }
  }

  function showAnalysis(result) {
    const classification = result.classification || {};
    const risk = result.risk_assessment || {};
    const retrieval = result.retrieval || {};
    const comparison = result.remediation_comparison || {};
    const alternatives = comparison.comparison?.alternatives || [];
    const records = Array.isArray(retrieval.results) ? retrieval.results : [];
    const modelNotice = classification.model_notice || risk.model_notice || "";
    const evidence = records.length
      ? `<ul>${records.map((record) => `<li><strong>${esc(record.kb_id || "Retrieved record")}</strong> · ${esc(record.provider || "Provider unspecified")} / ${esc(record.category || "Category unspecified")} / ${esc(record.service || "Service unspecified")}<p>${esc(record.recommended_remediation || "No remediation text in this record.")}</p><small>${esc(record.finding_title_pattern || "")}</small></li>`).join("")}</ul>`
      : `<p>${esc(retrieval.notice || "No matching evidence was returned.")}</p>`;
    $("aiAnalysisContent").innerHTML = `
      <div class="ai-result-grid">
        <div><span>Misconfiguration classification</span><strong>${esc(classification.status || "Unavailable")} · probability ${esc(classification.misconfiguration_probability ?? "not returned")}</strong></div>
        <div><span>Predicted category</span><strong>${esc(classification.predicted_category || "Not returned")} · confidence ${esc(classification.category_confidence ?? "not returned")}</strong></div>
        <div><span>Synthetic risk score</span><strong>${esc(risk.synthetic_risk_score ?? "Not returned")} / 100</strong></div>
        <div><span>Missing optional features</span><strong>${esc((risk.missing_optional_features || classification.missing_optional_features || []).join(", ") || "None reported")}</strong></div>
      </div>
      <p class="ai-result-notice">${esc(modelNotice || result.safety_message || "Advisory output only; validate against scanner evidence.")}</p>
      <div class="ai-result-evidence"><h4>Retrieved remediation evidence · ${esc(retrieval.status || (retrieval.available ? "available" : "unavailable"))}</h4>${evidence}<p class="ai-result-notice">${esc(retrieval.notice || "Retrieved records are candidate references only.")}</p></div>
      <div class="ai-result-evidence"><h4>Remediation strategy comparison · heuristic estimates</h4>${alternatives.length
        ? `<ul>${alternatives.map((option) => `<li><strong>${esc(option.title || option.alternative_id)}</strong> · score ${esc(option.score ?? "not scored")} · ${esc(option.eligible ? "passes supplied hard constraints" : "blocked / review required")}<p>${esc(option.description || "")}</p>${option.blockers?.length ? `<small>Blockers: ${esc(option.blockers.join("; "))}</small>` : ""}</li>`).join("")}</ul>`
        : `<p>${esc(comparison.comparison?.recommendation_reason || "No comparison options were generated.")}</p>`}
        <p class="ai-result-notice">${esc(comparison.scoring_caveat || "Scores are heuristic estimates, not measured outcomes.")}</p></div>
      <p class="ai-result-safety">Execution status: ${esc(result.execution_allowed === false ? "not executed; cloud execution is disabled" : "not executed")}. Recommendations require human review and approval.</p>`;
    $("aiAnalysisResult").hidden = false;
  }

  async function analyzeSelected() {
    const finding = selectedFinding();
    const input = finding && analysisInput(finding);
    if (!input || state.analyzing) return;
    state.analyzing = true;
    $("aiAnalyzeButton").disabled = true;
    $("aiAnalyzeButton").textContent = "Analyzing…";
    $("aiProviderNoticeTitle").textContent = "Requesting backend analysis.";
    $("aiProviderNoticeText").textContent = "Model predictions and RAG retrieval are advisory and do not perform a scan or remediation.";
    $("aiAnalysisResult").hidden = true;
    try {
      const response = await fetchJson("/api/aiml/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(input),
      });
      showAnalysis(response.result || {});
      $("aiLive").textContent = "Backend analysis completed. Results are advisory.";
    } catch (error) {
      $("aiAnalysisResult").hidden = false;
      $("aiAnalysisContent").textContent = error.name === "AbortError"
        ? "The analysis request timed out. No result was received."
        : error.message || "Analysis could not be completed.";
      $("aiLive").textContent = "Backend analysis failed.";
    } finally {
      state.analyzing = false;
      $("aiAnalyzeButton").innerHTML = `<span data-cspm-icon="ai" aria-hidden="true"></span>Analyze Finding`;
      renderFindingDetails();
    }
  }

  async function loadStatus() {
    const statusBadge = $("aiProviderStatus");
    try {
      state.status = await fetchJson("/api/aiml/status");
      const ready = Boolean(state.status.models_available);
      statusBadge.dataset.state = ready ? "available" : "partial";
      statusBadge.querySelector("span").textContent = ready ? "Models available" : "Models unavailable";
      $("aiProviderNoticeTitle").textContent = ready ? "Backend models are available." : "Model analysis is unavailable.";
      $("aiProviderNoticeText").textContent = ready
        ? "Predictions are advisory; retrieved templates are synthetic and cloud execution is disabled."
        : state.status.model_error || "The selected model artifacts are not available.";
    } catch (error) {
      state.status = null;
      statusBadge.dataset.state = "unavailable";
      statusBadge.querySelector("span").textContent = "Backend unavailable";
      $("aiProviderNoticeTitle").textContent = "AIML backend status is unavailable.";
      $("aiProviderNoticeText").textContent = error.message || "Could not read the authenticated SPIDY backend status.";
    }
    renderReadiness();
    renderFindingDetails();
    if (autoAnalyzeRequested) {
      autoAnalyzeRequested = false;
      const finding = selectedFinding();
      if (!finding) {
        $("aiLive").textContent = "The selected dashboard finding is not available in the AI review dataset.";
      } else if (state.status?.models_available && analysisInput(finding)) {
        await analyzeSelected();
      } else {
        $("aiLive").textContent = "AI remediation is unavailable for this finding because the model or required finding details are unavailable.";
      }
    }
  }

  function init() {
    shared = window.CSPMShared;
    if (!shared || typeof shared.getFindings !== "function") {
      $("aiReviewCount").textContent = "—";
      $("aiReviewSummary").textContent = "Shared CSPM findings source unavailable";
      $("aiFindingsEmpty").hidden = false;
      $("aiFindingsEmpty").innerHTML = `<strong>Finding data unavailable.</strong><span>The shared finding source could not be read.</span>`;
      $("aiAnalyzeButton").disabled = true;
      void loadStatus();
      return;
    }
    $("aiFindingSelect").addEventListener("change", (event) => selectFinding(event.target.value === "" ? null : Number(event.target.value)));
    $("aiFindingSearch").addEventListener("input", (event) => { state.search = event.target.value; renderTable(); });
    $("aiSeverityFilter").addEventListener("change", (event) => { state.severity = event.target.value; renderTable(); });
    $("aiClearFilters").addEventListener("click", clearFilters);
    $("aiFindingsBody").addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-index]");
      if (row) selectFinding(Number(row.dataset.index));
    });
    $("aiFindingsBody").addEventListener("keydown", (event) => {
      if (["Enter", " "].includes(event.key) && event.target.matches("tr[data-index]")) {
        event.preventDefault();
        selectFinding(Number(event.target.dataset.index));
      }
    });
    $("aiAnalyzeButton").addEventListener("click", analyzeSelected);
    renderAll();
    void loadStatus();
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init, { once: true });
  else init();
  window.CSPMAIIntelligence = Object.freeze({ getReviewRows });
})();
