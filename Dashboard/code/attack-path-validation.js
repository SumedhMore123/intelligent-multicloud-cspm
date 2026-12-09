(() => {
  "use strict";
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const apiOrigin = window.cspmApiOrigin();
  let profiles = [];
  let assessment = null;

  async function apiGet(path) {
    const response = await fetch(new URL(path, apiOrigin), { credentials: "include", cache: "no-store" });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "APVI information could not be loaded.");
    return payload;
  }

  async function apiPost(path, body) {
    const response = await fetch(new URL(path, apiOrigin), {
      credentials: "include",
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "APVI validation could not run.");
    return payload;
  }

  function renderMetrics(summary) {
    const items = [
      ["Findings evaluated", summary.total_findings_evaluated],
      ["Validated", summary.validated_findings],
      ["Not validated", summary.not_validated_findings],
      ["Inconclusive", summary.inconclusive_findings],
      ["Not applicable", summary.not_applicable_findings],
      ["Paths evaluated", summary.total_attack_paths_evaluated],
    ];
    document.getElementById("apviMetrics").innerHTML = items.map(([label, value]) =>
      `<article class="cri-metric"><span>${esc(label)}</span><strong>${esc(value)}</strong></article>`
    ).join("");
  }

  function renderGraph(graph) {
    const nodes = graph?.nodes || [];
    if (!nodes.length) return '<div class="cri-empty">No graph nodes are available from the current findings and inventory.</div>';
    const width = 760;
    const height = 300;
    const entry = nodes.find((node) => node.type === "internet_entry");
    const others = nodes.filter((node) => node.id !== entry?.id);
    const positions = new Map(entry ? [[entry.id, { x: 70, y: 150 }]] : []);
    others.forEach((node, index) => positions.set(node.id, { x: 220 + (index % 3) * 175, y: 70 + (Math.floor(index / 3) % 3) * 85 }));
    const edges = (graph.edges || []).map((edge) => {
      const source = positions.get(edge.source);
      const target = positions.get(edge.target);
      if (!source || !target) return "";
      return `<line x1="${source.x}" y1="${source.y}" x2="${target.x}" y2="${target.y}" class="cri-edge-${esc(edge.type)}"><title>${esc(edge.type)}</title></line>`;
    }).join("");
    const nodeSvg = nodes.map((node) => {
      const pos = positions.get(node.id);
      if (!pos) return "";
      const label = node.id.length > 18 ? node.id.slice(0, 16) + "…" : node.id;
      return `<g class="cri-node cri-node-${esc(node.type)}" transform="translate(${pos.x},${pos.y})"><circle r="22"/><text y="38">${esc(label)}</text></g>`;
    }).join("");
    return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Attack path validation graph">${edges}${nodeSvg}</svg>`;
  }

  function renderProfileDetails(profile) {
    if (!profile) {
      document.getElementById("apviProfileDetails").innerHTML = "";
      return;
    }
    document.getElementById("apviProfileDetails").innerHTML =
      `<strong>${esc(profile.initial_access_level)}</strong><div>${profile.capabilities.map((item) => `<span>${esc(item)}</span>`).join("")}</div><small>Limitations: ${profile.limitations.map(esc).join("; ")}</small>`;
  }

  function renderCoverage(summary) {
    const missing = summary.data_completeness_indicators || [];
    document.getElementById("apviCoverage").innerHTML =
      `<div class="apvi-coverage-score"><span>Validation coverage</span><strong>${Math.round((summary.validation_coverage || 0) * 100)}%</strong></div>` +
      (missing.length
        ? `<div class="cri-warnings">${missing.map((item) => `<span>${esc(item)}</span>`).join("")}</div>`
        : '<div class="cri-warnings"><span>No missing-data indicators were reported for the supported findings.</span></div>');
  }

  function renderResults(results) {
    const target = document.getElementById("apviResults");
    if (!results.length) {
      target.innerHTML = '<div class="cri-empty">No supported findings are available for validation.</div>';
      return;
    }
    target.innerHTML = results.map((result) =>
      `<article class="apvi-result">
        <button type="button" class="apvi-result-heading" data-validation-id="${esc(result.validation_id)}">
          <span><strong>${esc(result.finding_id || "Unknown finding")}</strong><small>Path: ${esc(result.attack_path_id || "No associated potential path")}</small></span>
          <span class="apvi-status apvi-status-${esc(result.validation_status.toLowerCase().replace("_", "-"))}">${esc(result.validation_status)}</span>
        </button>
        <div class="apvi-result-detail">
          <p>${esc(result.explanation)}</p>
          <dl><dt>Confidence</dt><dd>${esc(result.confidence.level)} (${esc(result.confidence.score)})</dd><dt>Satisfied</dt><dd>${esc(result.conditions_satisfied.join(", ") || "None")}</dd><dt>Failed</dt><dd>${esc(result.conditions_failed.join(", ") || "None")}</dd><dt>Missing evidence</dt><dd>${esc(result.missing_evidence.join(", ") || "None")}</dd></dl>
          <h3>Evaluated conditions</h3>
          <div class="apvi-condition-list">${result.conditions_evaluated.map((condition) => `<div><strong>${esc(condition.name)}</strong><span>${esc(condition.result)}</span><p>${esc(condition.explanation)}</p><small>${esc(condition.source)} · ${esc(JSON.stringify(condition.evidence))}</small></div>`).join("")}</div>
          <small>${esc(result.known_limitations.join(" · "))}</small>
          <button type="button" class="btn btn-primary apvi-run" data-finding-id="${esc(result.finding_id)}" data-path-id="${esc(result.attack_path_id)}">Run selected profile validation</button>
        </div>
      </article>`
    ).join("");
    target.querySelectorAll(".apvi-run").forEach((button) => button.addEventListener("click", () => runValidation(button.dataset.findingId, button.dataset.pathId)));
  }

  async function runValidation(findingId, attackPathId) {
    try {
      const profileId = document.getElementById("apviProfile").value;
      const result = await apiPost("/api/cri/validation/run", {
        attacker_profile: profileId,
        finding_id: findingId,
        attack_path_id: attackPathId || null,
      });
      assessment = {
        summary: result.summary,
        graph: result.graph,
        attack_paths: result.attack_paths,
        validation_results: result.items,
      };
      renderMetrics(result.summary);
      renderCoverage(result.summary);
      renderGraph(result.graph);
      renderResults(result.items);
      await loadHistory();
    } catch (error) {
      document.getElementById("apviResults").innerHTML = `<div class="cri-empty state-error">${esc(error.message)}</div>`;
    }
  }

  async function loadHistory() {
    try {
      const history = await apiGet("/api/cri/validation/results");
      const target = document.getElementById("apviHistory");
      if (!history.items.length) {
        target.innerHTML = '<div class="cri-empty">No validation history has been recorded yet.</div>';
        return;
      }
      target.innerHTML = history.items.map((item) =>
        `<div class="apvi-history-row"><strong>${esc(item.finding_id)}</strong><span class="apvi-status apvi-status-${esc(item.validation_status.toLowerCase().replace("_", "-"))}">${esc(item.validation_status)}</span><span>${esc(item.attacker_profile.name)}</span><small>${esc(item.recorded_at || "")}</small></div>`
      ).join("");
    } catch (error) {
      document.getElementById("apviHistory").innerHTML = `<div class="cri-empty state-error">${esc(error.message)}</div>`;
    }
  }

  async function load() {
    try {
      const profileId = document.getElementById("apviProfile").value || "external-unauthenticated";
      assessment = await apiGet(`/api/cri/validation/assessment?attacker_profile=${encodeURIComponent(profileId)}`);
      renderMetrics(assessment.summary);
      renderCoverage(assessment.summary);
      document.getElementById("apviGraph").innerHTML = renderGraph(assessment.graph);
      renderResults(assessment.validation_results);
      renderProfileDetails(profiles.find((profile) => profile.id === profileId));
      await loadHistory();
    } catch (error) {
      ["apviMetrics", "apviGraph", "apviCoverage", "apviResults", "apviHistory"].forEach((id) => {
        document.getElementById(id).innerHTML = `<div class="cri-empty state-error">${esc(error.message)}</div>`;
      });
    }
  }

  async function initialize() {
    try {
      const payload = await apiGet("/api/cri/validation/profiles");
      profiles = payload.profiles;
      const select = document.getElementById("apviProfile");
      select.innerHTML = profiles.map((profile) => `<option value="${esc(profile.id)}">${esc(profile.name)}</option>`).join("");
      select.addEventListener("change", () => load());
      await load();
    } catch (error) {
      document.getElementById("apviProfileDetails").innerHTML = `<span class="state-error">${esc(error.message)}</span>`;
    }
  }

  document.getElementById("apviRefresh").addEventListener("click", load);
  initialize();
})();
