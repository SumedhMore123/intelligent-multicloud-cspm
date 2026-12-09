(() => {
  "use strict";
  const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const apiOrigin = window.cspmApiOrigin();
  let assessment = null;

  async function fetchAssessment() {
    const response = await fetch(new URL("/api/cri/assessment", apiOrigin), { credentials: "include", cache: "no-store" });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "CRI assessment could not be loaded.");
    return payload;
  }

  function renderGraph(graph) {
    const nodes = graph.nodes || [];
    if (!nodes.length) return '<div class="cri-empty">No supported graph nodes are available from current inventory data.</div>';
    const width = 760;
    const height = 300;
    const positions = new Map();
    const entry = nodes.find((node) => node.type === "internet_entry");
    const others = nodes.filter((node) => node.id !== entry?.id);
    positions.set(entry?.id, { x: 70, y: 150 });
    others.forEach((node, index) => {
      positions.set(node.id, {
        x: 230 + ((index % 3) * 170),
        y: 70 + (Math.floor(index / 3) % 3) * 85,
      });
    });
    const edgeSvg = (graph.edges || []).map((edge) => {
      const a = positions.get(edge.source);
      const b = positions.get(edge.target);
      if (!a || !b) return "";
      return `<line x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" class="cri-edge-${esc(edge.type)}"><title>${esc(edge.type)}</title></line>`;
    }).join("");
    const nodeSvg = nodes.map((node) => {
      const pos = positions.get(node.id);
      if (!pos) return "";
      const label = node.id.length > 18 ? node.id.slice(0, 16) + "…" : node.id;
      return `<g class="cri-node cri-node-${esc(node.type)}" transform="translate(${pos.x},${pos.y})"><circle r="22"/><text y="38">${esc(label)}</text></g>`;
    }).join("");
    return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Potential cloud attack path graph">${edgeSvg}${nodeSvg}</svg>`;
  }

  function renderMetrics(summary) {
    const items = [
      ["Potential attack paths", summary.total_paths],
      ["Critical paths", summary.critical_paths],
      ["High paths", summary.high_paths],
      ["Resources involved", summary.resources_involved],
    ];
    document.getElementById("criMetrics").innerHTML = items.map(([label, value]) =>
      `<article class="cri-metric"><span>${esc(label)}</span><strong>${esc(value)}</strong></article>`
    ).join("");
  }

  function renderCoverage(summary) {
    const coverage = summary.data_coverage || {};
    const missing = summary.missing_data_indicators || [];
    document.getElementById("criCoverage").innerHTML =
      `<div class="cri-confidence"><span>Confidence</span><strong>${esc(summary.confidence)}</strong></div>` +
      `<dl><dt>Network resources</dt><dd>${esc(coverage.network_resources || 0)}</dd><dt>Network coverage warnings</dt><dd>${esc((coverage.network_coverage_errors || []).length)}</dd><dt>Data findings</dt><dd>${esc(coverage.data_findings || 0)}</dd><dt>IAM findings</dt><dd>${esc(coverage.iam_findings || 0)}</dd></dl>` +
      (missing.length ? `<div class="cri-warnings">${missing.map((item) => `<span>${esc(item)}</span>`).join("")}</div>` : '<div class="cri-warnings"><span>No missing-data indicators for the supported graph inputs.</span></div>');
  }

  function renderCandidates(candidates) {
    const target = document.getElementById("criCandidates");
    if (!candidates.length) {
      target.innerHTML = '<div class="cri-empty">No remediation candidates could be justified by inspected findings and available evidence.</div>';
      return;
    }
    target.innerHTML = candidates.map((candidate) =>
      `<article class="cri-candidate">
        <div class="cri-candidate-title"><span>Priority ${candidate.priority}</span><strong>${esc(candidate.proposed_configuration_change)}</strong></div>
        <dl><dt>Utility</dt><dd>${esc(candidate.utility_score)}</dd><dt>Security effectiveness</dt><dd>${esc(candidate.security_effectiveness)}</dd><dt>Operational disruption</dt><dd>${esc(candidate.operational_disruption)} (${esc(candidate.operational_disruption_level)})</dd><dt>Paths eliminated</dt><dd>${esc(candidate.attack_paths_eliminated)}</dd><dt>Paths remaining</dt><dd>${esc(candidate.attack_paths_remaining)}</dd><dt>Findings addressed</dt><dd>${esc(candidate.findings_addressed.join(", ") || "None deterministically demonstrated")}</dd></dl>
        <p>${esc(candidate.expected_security_benefit)}<br><small>Complexity: ${esc(candidate.implementation_complexity)} · Reversible: ${candidate.reversible ? "Yes" : "No"} · Pareto dominated: ${candidate.pareto_dominated ? "Yes" : "No"}</small></p>
        <button class="btn btn-primary cri-simulate" type="button" data-candidate-id="${esc(candidate.id)}">Run simulation</button>
      </article>`
    ).join("");
    target.querySelectorAll(".cri-simulate").forEach((button) => button.addEventListener("click", () => simulate(button.dataset.candidateId)));
  }

  function renderPaths(paths) {
    const target = document.getElementById("criPaths");
    if (!paths.length) {
      target.innerHTML = '<div class="cri-empty">No potential attack paths can be demonstrated with the available inventory and findings.</div>';
      return;
    }
    target.innerHTML = paths.map((path) =>
      `<article class="cri-path"><div><strong>${esc(path.id)}</strong><span class="badge">${esc(path.risk_classification)}</span></div><p>${esc(path.resources.join(" → "))}</p><dl><dt>Entry</dt><dd>${esc(path.entry_point)}</dd><dt>Target</dt><dd>${esc(path.target)}</dd><dt>Risk</dt><dd>${esc(path.risk_score)}</dd><dt>Confidence</dt><dd>${esc(path.confidence)}</dd></dl></article>`
    ).join("");
  }

  function renderPlan(candidates) {
    const target = document.getElementById("criPlan");
    if (!candidates.length) {
      target.innerHTML = '<div class="cri-empty">No ranked remediation plan is available.</div>';
      return;
    }
    target.innerHTML = candidates.map((candidate) =>
      `<div class="cri-plan-row"><b>${candidate.priority}. ${esc(candidate.proposed_configuration_change)}</b><span>Utility ${esc(candidate.utility_score)} · ${esc(candidate.attack_paths_eliminated)} paths eliminated · disruption ${esc(candidate.operational_disruption)}</span><small>${candidate.pareto_dominated ? "Dominated by another option in the displayed trade-off comparison." : "Not dominated in the displayed effectiveness/disruption comparison."}</small></div>`
    ).join("");
  }

  async function simulate(candidateId) {
    const target = document.getElementById("criSimulation");
    target.innerHTML = '<div class="cri-empty">Running deterministic graph simulation...</div>';
    try {
      const response = await fetch(new URL("/api/cri/simulate", apiOrigin), {
        credentials: "include",
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ candidate_id: candidateId }),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(result.error || "Simulation could not run.");
      target.innerHTML =
        `<div class="cri-sim-summary"><strong>${esc(result.candidate.proposed_configuration_change)}</strong><span>${result.eliminated_paths.length} paths eliminated · ${result.remaining_paths.length} paths remain · Non-destructive</span></div>` +
        `<div class="cri-before-after"><article><h3>Before</h3>${result.original_paths.map((path) => `<span>${esc(path.resources.join(" → "))}</span>`).join("") || '<span>No potential paths</span>'}</article><article><h3>After</h3>${result.remaining_paths.map((path) => `<span>${esc(path.resources.join(" → "))}</span>`).join("") || '<span>No remaining potential paths</span>'}</article></div>`;
    } catch (error) {
      target.innerHTML = `<div class="cri-empty state-error">${esc(error.message)}</div>`;
    }
  }

  async function load() {
    try {
      assessment = await fetchAssessment();
      renderMetrics(assessment.summary);
      document.getElementById("criGraph").innerHTML = renderGraph(assessment.graph);
      renderCoverage(assessment.summary);
      renderCandidates(assessment.remediation_candidates);
      renderPlan(assessment.recommended_plan);
      renderPaths(assessment.attack_paths);
    } catch (error) {
      ["criMetrics", "criGraph", "criCoverage", "criCandidates", "criSimulation", "criPlan", "criPaths"].forEach((id) => {
        document.getElementById(id).innerHTML = `<div class="cri-empty state-error">${esc(error.message)}</div>`;
      });
    }
  }

  document.getElementById("criRefresh").addEventListener("click", load);
  load();
})();
