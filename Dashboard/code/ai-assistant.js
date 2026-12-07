(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (character) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[character]);
  const state = {
    findings: [],
    selected: null,
    search: "",
    provider: "",
    severity: "",
    status: "",
    analyzing: false,
    sending: false,
  };
  let sessionId = sessionStorage.getItem("spidy-assistant-session");

  function apiUrl(path) {
    const origin = new URL(window.location.origin);
    origin.port = "8765";
    return new URL(path, origin);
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
      try {
        payload = await response.json();
      } catch {
        throw new Error("The SPIDY service returned an invalid response.");
      }
      if (!response.ok) {
        const detail = payload.detail && typeof payload.detail === "object" ? payload.detail : {};
        throw new Error(detail.message || payload.error || "The SPIDY service could not complete the request.");
      }
      return payload;
    } finally {
      clearTimeout(timer);
    }
  }

  function evidenceText(value) {
    if (typeof value === "string") return value;
    if (value == null) return "";
    try { return JSON.stringify(value, null, 2); } catch { return String(value); }
  }

  function normalizeProvider(value) {
    const provider = String(value || "").trim().toUpperCase();
    if (provider === "AWS" || provider === "AMAZON WEB SERVICES") return "AWS";
    if (provider === "AZURE" || provider === "MICROSOFT AZURE") return "AZURE";
    if (provider === "GCP" || provider === "GOOGLE CLOUD" || provider === "GOOGLE CLOUD PLATFORM") return "GCP";
    return provider || "UNKNOWN";
  }

  function normalizeSeverity(value) {
    const severity = String(value || "").trim().toUpperCase();
    return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "PASS", "INFO"].includes(severity) ? severity : "UNKNOWN";
  }

  function findingInput(finding) {
    if (!finding) return null;
    const provider = normalizeProvider(finding.cloud || finding.provider);
    let service = typeof finding.service === "string" ? finding.service : "";
    if (!service) {
      const resourceType = String(finding.resource_type || "");
      if (provider === "AWS" && ["IAMUser", "IAMRole", "RootAccount"].includes(resourceType)) service = "IAM";
      if (provider === "AWS" && /S3|Bucket/i.test(resourceType)) service = "S3";
      if (/SecurityGroup|Firewall|Network/i.test(resourceType)) service = provider === "AWS" ? "EC2" : "NETWORK";
    }
    const resourceType = typeof finding.resource_type === "string" ? finding.resource_type : "";
    if (!["AWS", "AZURE", "GCP"].includes(provider) || !service || !resourceType) return null;
    return {
      provider,
      service,
      resource_type: resourceType,
      finding_id: finding.finding_id || undefined,
      resource_id: finding.resource_id || undefined,
      finding_title: finding.finding || finding.title || finding.description || undefined,
      finding_description: finding.description || finding.finding || undefined,
      observed_pattern: evidenceText(finding.evidence) || undefined,
      evidence: finding.evidence && typeof finding.evidence === "object" && !Array.isArray(finding.evidence)
        ? finding.evidence
        : finding.evidence ? { summary: evidenceText(finding.evidence) } : {},
      finding_category: finding.category || finding.domain || undefined,
    };
  }

  function setStatus(text, stateName) {
    $("assistantStatus").textContent = text;
    $("assistantStatus").dataset.state = stateName || "ready";
  }

  function showError(message) {
    $("assistantError").textContent = message;
    $("assistantError").hidden = false;
  }

  function clearError() {
    $("assistantError").hidden = true;
  }

  function normalizeFindingRecord(record, source) {
    if (!record || typeof record !== "object") return null;
    const finding = { ...record };
    finding._source = source;
    finding.cloud = finding.cloud || finding.provider || source;
    finding.status = String(finding.status || "OPEN").toUpperCase();
    finding.severity = normalizeSeverity(finding.severity);
    if (!finding.resource_type) {
      if (source === "iam") finding.resource_type = "IAMUser";
      if (source === "data") finding.resource_type = "S3Bucket";
      if (source === "network") finding.resource_type = "NetworkResource";
    }
    if (!finding.finding) finding.finding = finding.description || finding.title || finding.finding_id || "Untitled finding";
    return finding;
  }

  async function loadFindings() {
    setStatus("Loading findings", "loading");
    clearError();
    try {
      const [iam, network, data] = await Promise.all([
        fetchJson("/api/iam/results"),
        fetchJson("/api/network/results"),
        fetchJson("/api/data/results"),
      ]);
      const records = [
        ...((iam.findings || iam.latest?.findings || []).map((item) => normalizeFindingRecord(item, "AWS"))),
        ...((network.findings || network.latest?.findings || []).map((item) => normalizeFindingRecord(item, "AWS"))),
        ...((data.findings || data.latest?.findings || []).map((item) => normalizeFindingRecord(item, "AWS"))),
      ].filter(Boolean);

      const deduplicated = new Map();
      records.forEach((finding) => {
        const key = [
          finding.finding_id || "",
          finding.resource_id || "",
          finding.resource_type || "",
          finding.finding || "",
        ].join("|");
        if (!deduplicated.has(key)) deduplicated.set(key, finding);
      });
      state.findings = [...deduplicated.values()];
      state.selected = state.findings[0] || null;
      renderFindings();
      renderSelected();
      setStatus("Ready", "ready");
      await restoreConversation();
    } catch (error) {
      state.findings = [];
      renderFindings();
      renderSelected();
      showError(error.message || "Security findings could not be loaded.");
      setStatus("Unavailable", "ready");
    }
  }

  function matchesFinding(finding) {
    const haystack = [
      finding.finding_id, finding.finding, finding.description, finding.resource_id,
      finding.resource_type, finding.category, finding.domain, finding.severity,
      finding.status, evidenceText(finding.evidence),
    ].join(" ").toLowerCase();
    const query = state.search.trim().toLowerCase();
    return (!query || haystack.includes(query))
      && (!state.provider || normalizeProvider(finding.cloud) === state.provider)
      && (!state.severity || finding.severity === state.severity)
      && (!state.status || String(finding.status).toUpperCase() === state.status);
  }

  function renderFindings() {
    const filtered = state.findings.filter(matchesFinding);
    const list = $("assistantFindingsList");
    list.replaceChildren();
    $("assistantFindingsEmpty").hidden = filtered.length > 0;
    if (!filtered.length) {
      $("assistantFindingsEmpty").textContent = "No security findings match the current filters.";
      return;
    }
    filtered.forEach((finding) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "assistant-finding-card";
      button.setAttribute("role", "option");
      button.setAttribute("aria-selected", state.selected === finding ? "true" : "false");
      button.innerHTML = `
        <strong>${esc(finding.finding)}</strong>
        <small>${esc(finding.finding_id || "Finding ID unavailable")}</small>
        <div class="assistant-finding-meta">
          <span>${esc(normalizeProvider(finding.cloud))}</span>
          <span>${esc(finding.severity)}</span>
          <span>${esc(finding.status)}</span>
        </div>`;
      button.addEventListener("click", () => {
        state.selected = finding;
        $("assistantAnalysisResult").hidden = true;
        clearError();
        renderFindings();
        renderSelected();
      });
      list.append(button);
    });
  }

  function renderSelected() {
    const finding = state.selected;
    const input = findingInput(finding);
    if (!finding) {
      $("assistantSelectedFinding").innerHTML = "<strong>No finding selected</strong><p>Select an actual security finding to request an advisory analysis.</p>";
      $("assistantAnalyze").disabled = true;
      $("assistantSend").disabled = true;
      return;
    }
    $("assistantSelectedFinding").innerHTML = `
      <strong>${esc(finding.finding)}</strong>
      <dl>
        <div><dt>Finding ID</dt><dd>${esc(finding.finding_id || "Unavailable")}</dd></div>
        <div><dt>Cloud</dt><dd>${esc(normalizeProvider(finding.cloud))}</dd></div>
        <div><dt>Resource</dt><dd>${esc(finding.resource_id || finding.resource_type || "Unavailable")}</dd></div>
        <div><dt>Severity / status</dt><dd>${esc(finding.severity)} / ${esc(finding.status)}</dd></div>
      </dl>`;
    $("assistantAnalyze").disabled = state.analyzing || !input;
    $("assistantSend").disabled = state.sending || !input;
  }

  function addMessage(role, content) {
    const message = document.createElement("div");
    message.className = "assistant-message";
    message.dataset.role = role;
    message.textContent = content;
    $("assistantMessages").append(message);
    $("assistantMessages").scrollTop = $("assistantMessages").scrollHeight;
  }

  async function restoreConversation() {
    if (!sessionId) return;
    try {
      const payload = await fetchJson("/api/assistant/history", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ session_id: sessionId }),
      });
      $("assistantMessages").replaceChildren();
      (payload.messages || []).forEach((message) => {
        if (message && ["user", "assistant"].includes(message.role) && typeof message.content === "string") {
          addMessage(message.role, message.content);
        }
      });
    } catch (error) {
      showError(error.message || "The conversation could not be restored.");
    }
  }

  function renderMlSummary(result) {
    const classification = result.classification || {};
    const risk = result.risk_assessment || {};
    $("assistantMlSummary").innerHTML = `
      <h3>ML and risk analysis</h3>
      <div class="assistant-result-grid">
        <div><span>Classification</span><strong>${esc(classification.status || "Unavailable")}</strong></div>
        <div><span>Predicted category</span><strong>${esc(classification.predicted_category || "Unavailable")}</strong></div>
        <div><span>Misconfiguration probability</span><strong>${esc(classification.misconfiguration_probability ?? "Not returned")}</strong></div>
        <div><span>Advisory synthetic risk</span><strong>${esc(risk.synthetic_risk_score ?? "Not returned")} / 100</strong></div>
      </div>
      <p class="assistant-result-notice">${esc(classification.model_notice || risk.model_notice || "Predictions are advisory and must be independently reviewed.")}</p>
      <p class="assistant-result-notice"><strong>Execution Status: Not Executed</strong></p>`;
  }

  function renderExplanation(payload) {
    const response = payload.assistant_response || payload;
    const finding = response.finding_analysis || {};
    const risk = response.risk_assessment || {};
    const summary = response.summary || payload.reply || "No validated explanation was returned.";
    $("assistantExplanation").innerHTML = `
      <h3>What happened and why it matters</h3>
      <p><strong>${esc(summary)}</strong></p>
      ${finding.issue ? `<p><strong>Issue:</strong> ${esc(finding.issue)}</p>` : ""}
      ${risk.score_interpretation ? `<p><strong>Risk interpretation:</strong> ${esc(risk.score_interpretation)}</p>` : ""}
      ${(response.limitations || []).length ? `<p class="assistant-result-notice">${esc((response.limitations || []).join(" "))}</p>` : ""}`;
  }

  function renderRagSources(retrieval) {
    const records = Array.isArray(retrieval.results) ? retrieval.results : [];
    if (!records.length) {
      $("assistantRagSources").innerHTML = `<h3>RAG knowledge sources</h3><p>No suitable evidence was returned. No official provider documentation was confirmed.</p><p class="assistant-result-notice">${esc(retrieval.notice || "Retrieved records are synthetic curated templates.")}</p>`;
      return;
    }
    $("assistantRagSources").innerHTML = `
      <h3>RAG knowledge sources</h3>
      <ul class="assistant-result-list">${records.map((record) => `
        <li><strong>${esc(record.kb_id || "Record")}</strong> · ${esc(record.provider || "Provider unspecified")} / ${esc(record.category || "Category unspecified")}
          <div>${esc(record.recommended_remediation || "No remediation text returned.")}</div>
          <small>Synthetic curated template · validation status: unverified</small>
        </li>`).join("")}</ul>
      <p class="assistant-result-notice">${esc(retrieval.notice || "Similarity scores are not probabilities.")}</p>`;
  }

  function renderRemediation(result, assistantPayload) {
    const comparison = result.remediation_comparison?.comparison?.alternatives || [];
    const actions = assistantPayload.assistant_response?.recommended_actions || [];
    const items = actions.length
      ? actions.map((action) => `<li><strong>${esc(action.title)}</strong><div>${esc(action.rationale)}</div>${action.safety_notes?.length ? `<small>${esc(action.safety_notes.join(" "))}</small>` : ""}</li>`)
      : comparison.map((option) => `<li><strong>${esc(option.title || option.alternative_id)}</strong><div>${esc(option.description || "Review this candidate alternative manually.")}</div><small>${esc(option.eligible ? "Eligible only after validation and human approval" : "Review required")}</small></li>`);
    $("assistantRemediation").innerHTML = `
      <h3>Remediation recommendations</h3>
      ${items.length ? `<ol class="assistant-result-list">${items.join("")}</ol>` : "<p>No recommendation was generated. Verify the finding evidence and provider configuration.</p>"}
      <p class="assistant-result-notice"><strong>AI recommendations are advisory. Review and verify every proposed change before taking action.</strong></p>`;
  }

  async function analyzeSelected() {
    const finding = state.selected;
    const input = findingInput(finding);
    if (!finding || !input || state.analyzing) return;
    state.analyzing = true;
    clearError();
    $("assistantAnalyze").disabled = true;
    $("assistantAnalyze").textContent = "Analyzing…";
    setStatus("Analyzing", "loading");
    $("assistantAnalysisResult").hidden = true;
    try {
      const analysis = await fetchJson("/api/aiml/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(input),
      });
      const result = analysis.result || {};
      let assistantPayload = {};
      try {
        assistantPayload = await fetchJson("/api/assistant/chat", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            session_id: sessionId,
            message: "Explain this selected security finding, its impact, root cause, and safe next checks. Do not claim that a scan or remediation was performed.",
            finding: input,
            top_k: 5,
          }),
        });
        sessionId = assistantPayload.session_id || sessionId;
        if (sessionId) sessionStorage.setItem("spidy-assistant-session", sessionId);
      } catch (error) {
        assistantPayload = {
          reply: "The validated AI explanation is unavailable. The ML and RAG analysis remains visible below.",
          assistant_error: error.message,
        };
      }
      renderMlSummary(result);
      renderExplanation(assistantPayload);
      renderRagSources(result.retrieval || assistantPayload.rag_metadata || {});
      renderRemediation(result, assistantPayload);
      $("assistantAnalysisResult").hidden = false;
      setStatus(assistantPayload.assistant_error ? "ML/RAG analyzed · LLM unavailable" : "Analysis complete", "ready");
    } catch (error) {
      showError(error.name === "AbortError"
        ? "The analysis request timed out. No result was received."
        : error.message || "AI analysis could not be completed.");
      setStatus("Unavailable", "ready");
    } finally {
      state.analyzing = false;
      $("assistantAnalyze").textContent = "Analyze Finding";
      renderSelected();
    }
  }

  async function sendFollowUp(content) {
    const finding = state.selected;
    const input = findingInput(finding);
    if (!finding || !input || state.sending || !content.trim()) return;
    state.sending = true;
    clearError();
    addMessage("user", content);
    $("assistantInput").value = "";
    $("assistantSend").disabled = true;
    setStatus("Thinking", "loading");
    try {
      const payload = await fetchJson("/api/assistant/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          session_id: sessionId,
          message: content,
          finding: input,
          top_k: 5,
        }),
      });
      sessionId = payload.session_id || sessionId;
      if (sessionId) sessionStorage.setItem("spidy-assistant-session", sessionId);
      addMessage("assistant", payload.reply || "No validated response was returned.");
      setStatus(payload.status === "needs_clarification" ? "Needs clarification" : "Ready", "ready");
    } catch (error) {
      showError(error.message || "Unable to contact the assistant service.");
      setStatus("Unavailable", "ready");
    } finally {
      state.sending = false;
      renderSelected();
      $("assistantInput").focus();
    }
  }

  function bindEvents() {
    $("assistantFindingSearch").addEventListener("input", (event) => {
      state.search = event.target.value;
      renderFindings();
    });
    $("assistantProviderFilter").addEventListener("change", (event) => {
      state.provider = event.target.value;
      renderFindings();
    });
    $("assistantSeverityFilter").addEventListener("change", (event) => {
      state.severity = event.target.value;
      renderFindings();
    });
    $("assistantStatusFilter").addEventListener("change", (event) => {
      state.status = event.target.value;
      renderFindings();
    });
    $("assistantRefresh").addEventListener("click", loadFindings);
    $("assistantAnalyze").addEventListener("click", analyzeSelected);
    $("assistantForm").addEventListener("submit", (event) => {
      event.preventDefault();
      sendFollowUp($("assistantInput").value);
    });
    $("assistantInput").addEventListener("keydown", (event) => {
      if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        $("assistantForm").requestSubmit();
      }
    });
    $("clearConversation").addEventListener("click", async () => {
      if (state.sending || !sessionId) {
        $("assistantMessages").replaceChildren();
        sessionId = null;
        sessionStorage.removeItem("spidy-assistant-session");
        return;
      }
      try {
        await fetchJson("/api/assistant/clear", {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({ session_id: sessionId }),
        });
        $("assistantMessages").replaceChildren();
        sessionId = null;
        sessionStorage.removeItem("spidy-assistant-session");
      } catch (error) {
        showError(error.message || "The conversation could not be cleared.");
      }
    });
  }

  bindEvents();
  void loadFindings();
})();
