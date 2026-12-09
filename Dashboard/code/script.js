// ============================================================
// CSPM MAIN DASHBOARD
// script.js
//
// Responsibilities:
//   1. Theme toggle (preserved from original)
//   2. Data aggregation layer
//   3. KPI calculation functions
//   4. Dashboard KPI card renderer
//   5. Header action button handlers
//   6. Severity distribution calculation + renderer
//   7. Findings Trend chart aggregation + SVG renderer
//   8. Top Findings prioritization + list renderer
//   9. Cloud distribution calculation + bar renderer
//  10. Compliance by Standard processing + renderer
//  11. Recent Activity timeline processing + renderer
//  12. Latest Findings operational table + filters + pagination
//  13. Security Modules dynamic cards
//
// IAM functionality is NOT here.
// IAM functionality is handled by iam.js (iam.html).


// ============================================================
// SHARED SEMANTIC DEFINITIONS & HELPERS
// ============================================================
/*
  Definitions:
  - TOTAL FINDINGS: all actual finding records.
  - RISK FINDINGS: CRITICAL/HIGH/MEDIUM/LOW (excludes PASS and INFO).
  - MONITORED RESOURCES: unique resource_type + resource_id combinations.
  - COMPLIANCE SCORE: passing findings / evaluated checks.
  - OPEN FINDINGS: status === OPEN.
*/

const DASH_SEV_WEIGHT = {
  "CRITICAL": 6,
  "HIGH": 5,
  "MEDIUM": 4,
  "LOW": 3,
  "INFO": 2,
  "PASS": 1
};

function normalizeSeverity(sev) {
  const s = (sev || "").toUpperCase();
  return DASH_SEV_WEIGHT[s] ? s : "MEDIUM";
}

function normalizeStatus(status) {
  const s = (status || "").toUpperCase();
  return ["OPEN", "PASS", "INFO", "RESOLVED"].includes(s) ? s : "OPEN";
}

function normalizeCloud(cloudName) {
  const c = (cloudName || "").trim().toUpperCase();
  if (c.includes("AMAZON") || c === "AWS") return "AWS";
  if (c.includes("MICROSOFT") || c.includes("AZURE")) return "Azure";
  if (c.includes("GOOGLE") || c === "GCP") return "GCP";
  return "Other";
}

function normalizeDomain(finding) {
  return (finding.domain || finding.category || "").toUpperCase();
}

function isRiskFinding(finding) {
  const sev = normalizeSeverity(finding.severity);
  return sev !== "PASS" && sev !== "INFO";
}

function isOpenFinding(finding) {
  return normalizeStatus(finding.status) === "OPEN";
}

// ============================================================





// ============================================================
// DATA SOURCE
//
// SAMPLE_FINDINGS is declared in data.js which is loaded before
// this script. Using a local alias keeps future wiring clean:
// swap CSPM_FINDINGS to any aggregated multi-domain array later.
// ============================================================

const CSPM_DATA_AVAILABLE = typeof SAMPLE_FINDINGS !== "undefined" && Array.isArray(SAMPLE_FINDINGS);
const CSPM_FINDINGS = CSPM_DATA_AVAILABLE ? SAMPLE_FINDINGS : [];

// Table control handlers use the shared browser global; keep it bound to
// the same canonical array used by the dashboard renderers.
window.CSPM_FINDINGS = CSPM_FINDINGS;



// ============================================================
// AGGREGATION HELPERS
// All calculations are case-insensitive on severity/status.
// ============================================================

/**
 * Total number of findings in the current dataset.
 */
function calcTotalFindings(findings) {
  return findings.length;
}

/** Count findings currently marked OPEN using the shared status normalizer. */
function calcOpenFindings(findings) {
  return findings.filter(isOpenFinding).length;
}


/**
 * Count findings where severity === 'CRITICAL' (case-insensitive).
 * IAM-only data has no CRITICAL entries; this will correctly show 0
 * until network/data-security findings are added to CSPM_FINDINGS.
 */
function calcCriticalFindings(findings) {
  return findings.filter(
    f => (f.severity || "").toUpperCase() === "CRITICAL"
  ).length;
}


/**
 * Count findings where severity === 'HIGH' (case-insensitive)
 * and status === 'OPEN'.
 */
function calcHighFindings(findings) {
  return findings.filter(
    f =>
      (f.severity || "").toUpperCase() === "HIGH" &&
      (f.status  || "").toUpperCase() === "OPEN"
  ).length;
}


/**
 * Count unique monitored resources using resource_id.
 * Combines resource_type + resource_id to avoid collisions
 * across different resource types that may share names.
 */
function calcMonitoredResources(findings) {
  const seen = new Set(
    findings.map(f => `${f.resource_type || ""}::${f.resource_id || ""}`)
  );
  return seen.size;
}


/**
 * Compliance Score — proportion of PASS findings as a percentage.
 *
 * Rationale: each IAM check either PASSes (compliant) or produces
 * an OPEN finding (non-compliant). PASS rate across all checks is a
 * meaningful, data-driven proxy for compliance posture.
 *
 * Formula: (PASS findings / total findings) × 100, rounded.
 *
 * Returns 0 when the dataset is empty.
 * Returns a value 0–100 as an integer.
 *
 * This function is intentionally isolated so that future scans
 * (e.g. CIS-benchmark results) can be piped in as the denominator.
 */
function calcComplianceScore(findings) {
  return getComplianceData(findings).generic.score;
}


/**
 * Count OPEN findings that are HIGH severity — used as the
 * notification badge count (capped at 99 for display).
 */
function calcNotificationCount(findings) {
  const count = findings.filter(
    f =>
      (f.status  || "").toUpperCase() === "OPEN" &&
      (f.severity || "").toUpperCase() === "HIGH"
  ).length;

  return Math.min(count, 99);
}



// ============================================================
// SEVERITY DISTRIBUTION
//
// Aggregates CRITICAL / HIGH / MEDIUM / LOW counts from the
// finding dataset. INFO and PASS are intentionally excluded:
// they are compliance metrics, not risk-severity categories,
// and should not appear in the risk donut.
// ============================================================

/**
 * getSeverityDistribution(findings)
 *
 * Returns { critical, high, medium, low, total } where:
 *   total = critical + high + medium + low
 *
 * All severity comparisons are case-insensitive.
 * Unknown/unsupported severities (e.g. INFO, PASS) are silently skipped.
 */
function getSeverityDistribution(findings) {
  let critical = 0, high = 0, medium = 0, low = 0;
  findings.forEach(f => {
    if (isRiskFinding(f)) {
      const sev = normalizeSeverity(f.severity);
      if (sev === "CRITICAL") critical++;
      else if (sev === "HIGH") high++;
      else if (sev === "MEDIUM") medium++;
      else if (sev === "LOW") low++;
    }
  });
  return { critical, high, medium, low, total: critical + high + medium + low };
}



// ============================================================
// SEVERITY COLORS
// Resolved from the CSS custom properties defined in styles.css.
// Kept here so the JS renderer and the CSS variables stay in sync.
// ============================================================

const SEVERITY_COLORS = {
  critical : "#E5484D",   // semantic critical red
  high     : "#F97316",   // semantic high orange
  medium   : "#F5A623",   // semantic medium amber
  low      : "#2EBD7A",   // semantic low teal green
};

const SEVERITY_DOT_CLASSES = {
  critical : "critical-dot",
  high     : "high-dot",
  medium   : "medium-dot",
  low      : "low-dot",
};



// ============================================================
// SEVERITY DISTRIBUTION RENDERER
// ============================================================

/**
 * renderSeverityDistribution(findings)
 *
 * Calculates the severity distribution and updates:
 *   #severityTotal      — total active risk findings
 *   #severityLegend     — horizontal severity bars with counts / %
 *
 * Handles edge cases:
 *   - zero risk findings: all bars remain empty
 *   - bars scale to the largest severity count
 */
function renderSeverityDistribution(findings) {
  const statsEl = document.getElementById("severityStats");
  const chartEl = document.getElementById("severityLegend");
  if (!statsEl || !chartEl) return;

  const dist = getSeverityDistribution(findings);
  const subtitle = document.getElementById("severitySubtitle");
  if (subtitle) subtitle.textContent = dist.total + " active of " + findings.length + " total";

  const rows = [
    { key: "critical", label: "Critical" },
    { key: "high", label: "High" },
    { key: "medium", label: "Medium" },
    { key: "low", label: "Low" },
  ];
  const maxCount = Math.max(0, ...rows.map(row => dist[row.key]));
  const axisMax = maxCount ? maxCount / 0.9 : 5;
  const formatTick = value => value >= 1000
    ? (value % 1000 === 0 ? value / 1000 : Number((value / 1000).toFixed(1))) + "K"
    : String(Math.round(value));

  statsEl.innerHTML = rows.map(function(row) {
    return [
      '<div class="severity-stat">',
      '  <span>' + row.label + '</span>',
      '  <strong>' + dist[row.key] + '<small> findings</small></strong>',
      '</div>',
    ].join("\n");
  }).join("\n");

  const bars = rows.map(function(row) {
    const count = dist[row.key];
    const width = axisMax ? count / axisMax * 100 : 0;
    return [
      '<div class="severity-item severity-item-' + row.key + '">',
      '  <div class="severity-item-label">' + row.label + '</div>',
      '  <div class="severity-bar-track" role="img" aria-label="' + row.label + ': ' + count + ' findings">',
      '    <span class="severity-bar-fill" style="--bar-width:' + width + '%"></span>',
      '  </div>',
      '</div>',
    ].join("\n");
  }).join("\n");
  const ticks = Array.from({ length: 5 }, (_, index) => '<span>' + formatTick(axisMax * index / 4) + '</span>').join("");
  chartEl.innerHTML = bars + '<div class="severity-axis" aria-hidden="true">' + ticks + '</div>';
}

// Reference-style concentric severity graph. This is kept separate from
// the existing Findings by Severity bar chart.
function renderSeverityMix(findings) {
  const chartEl = document.getElementById("severityMixChart");
  const legendEl = document.getElementById("severityMixLegend");
  const subtitleEl = document.getElementById("severityMixSubtitle");
  if (!chartEl || !legendEl) return;

  const dist = getSeverityDistribution(findings);
  const rows = [
    { key: "critical", label: "Critical" },
    { key: "high", label: "High" },
    { key: "medium", label: "Medium" },
    { key: "low", label: "Low" },
  ];
  const percent = key => dist.total ? Math.round(dist[key] / dist.total * 100) : 0;
  const centerLabel = dist.total.toLocaleString();
  const centerFontSize = centerLabel.length > 5 ? 18 : centerLabel.length > 3 ? 23 : 30;

  const arcPath = radius => {
    const center = 150;
    const point = angle => {
      const radians = angle * Math.PI / 180;
      return {
        x: (center + radius * Math.cos(radians)).toFixed(2),
        y: (center + radius * Math.sin(radians)).toFixed(2),
      };
    };
    const start = point(135);
    const end = point(405);
    return "M " + start.x + " " + start.y +
      " A " + radius + " " + radius + " 0 1 1 " + end.x + " " + end.y;
  };

  const rings = rows.map((row, index) => {
    const path = arcPath(126 - index * 25);
    const value = dist[row.key];
    return [
      '<g class="severity-mix-ring severity-mix-ring-' + row.key + '" aria-hidden="true">',
      '  <path class="severity-mix-track" d="' + path + '" pathLength="100"></path>',
      value ? '  <path class="severity-mix-value" d="' + path + '" pathLength="100" stroke-dasharray="' + percent(row.key) + ' 100"></path>' : "",
      '</g>',
    ].join("");
  }).join("");

  const description = rows.map(row =>
    row.label + " " + dist[row.key] + " (" + percent(row.key) + "%)"
  ).join(", ");

  chartEl.innerHTML = [
    '<svg class="severity-mix-svg" viewBox="0 0 300 300" role="img" aria-labelledby="severityMixTitle severityMixDescription">',
    '  <title id="severityMixTitle">Active findings severity mix</title>',
    '  <desc id="severityMixDescription">' + dist.total + " active findings. " + description + '.</desc>',
    rings,
    '  <text class="severity-mix-total" x="150" y="143" style="font-size:' + centerFontSize + 'px">' + centerLabel + '</text>',
    '  <text class="severity-mix-caption" x="150" y="168">ACTIVE FINDINGS</text>',
    '</svg>',
  ].join("");

  legendEl.innerHTML = rows.map(row => [
    '<div class="severity-mix-item severity-mix-item-' + row.key + '" role="listitem">',
    '  <div class="severity-mix-label"><span class="severity-mix-dot"></span><span>' + row.label + '</span></div>',
    '  <div class="severity-mix-value"><strong>' + dist[row.key] + '</strong><small>' + percent(row.key) + '%</small></div>',
    '</div>',
  ].join("")).join("");

  if (subtitleEl) subtitleEl.textContent = dist.total + " active of " + findings.length + " total";
}

// ============================================================
// FINDINGS TREND RENDERER
// ============================================================

/**
 * Aggregates recent finding dates into 30 daily or 12 weekly buckets.
 * Missing buckets remain zero so gaps are represented in the trend.
 */
function getTrendSeverityKey(finding) {
  const severity = String(finding && finding.severity || "").toUpperCase();
  if (severity === "INFORMATIONAL") return "info";
  return ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].includes(severity)
    ? severity.toLowerCase()
    : null;
}

function aggregateFindingsTrend(findings, period, now = new Date()) {
  const isWeekly = period === "Weekly";
  const bucketSize = isWeekly ? 7 : 1;
  const bucketCount = isWeekly ? 12 : 30;
  const dayMs = 24 * 60 * 60 * 1000;
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const daysSinceMonday = (new Date(today).getUTCDay() + 6) % 7;
  const firstBucket = isWeekly
    ? today - daysSinceMonday * dayMs - (bucketCount - 1) * bucketSize * dayMs
    : today - (bucketCount - 1) * dayMs;
  const periodMs = bucketSize * dayMs;
  const data = Array.from({ length: bucketCount }, function(_, index) {
    const timestamp = firstBucket + index * periodMs;
    const date = new Date(timestamp);
    return {
      key: date.toISOString().slice(0, 10),
      label: date.toLocaleString("en-US", { month: "short", day: "numeric", timeZone: "UTC" }),
      timestamp: timestamp,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
      total: 0,
    };
  });

  (Array.isArray(findings) ? findings : []).forEach(function(f) {
    const severityKey = getTrendSeverityKey(f);
    if (!severityKey || ["PASS", "RESOLVED"].includes(String(f && f.status || "").toUpperCase())) return;
    if (!f || !f.detected_at) return;

    const date = new Date(f.detected_at);
    if (isNaN(date.getTime())) return;
    const findingDay = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
    const index = Math.floor((findingDay - firstBucket) / periodMs);
    if (index < 0 || index >= bucketCount || findingDay > today) return;

    data[index][severityKey]++;
    data[index].total++;
  });

  return data;
}

function buildIllustrativeTrend(period, now = new Date()) {
  const data = aggregateFindingsTrend([], period, now);
  const lastIndex = Math.max(1, data.length - 1);
  data.forEach(function(point, index) {
    const progress = index / lastIndex;
    const criticalWave = (Math.sin(progress * Math.PI * 3 - 0.8) + 1) / 2;
    const highWave = (Math.sin(progress * Math.PI * 2 + 0.5) + 1) / 2;
    const mediumWave = (Math.sin(progress * Math.PI * 2.5 - 1.1) + 1) / 2;
    const lowWave = (Math.sin(progress * Math.PI * 1.5 + 0.9) + 1) / 2;
    const infoWave = (Math.sin(progress * Math.PI * 2.2 + 1.3) + 1) / 2;
    point.critical = 1 + Math.round(criticalWave * 3);
    point.high = 3 + Math.round(highWave * 5);
    point.medium = 4 + Math.round(mediumWave * 4);
    point.low = 6 + Math.round(lowWave * 6);
    point.info = 1 + Math.round(infoWave * 2);
    point.total = point.critical + point.high + point.medium + point.low + point.info;
  });
  return data;
}


function buildRadialSegmentPath(cx, cy, innerRadius, outerRadius, startAngle, endAngle) {
  const toPoint = function(radius, angle) {
    const radians = angle * Math.PI / 180;
    return [
      (cx + Math.cos(radians) * radius).toFixed(2),
      (cy + Math.sin(radians) * radius).toFixed(2),
    ];
  };
  const outerStart = toPoint(outerRadius, startAngle);
  const outerEnd = toPoint(outerRadius, endAngle);
  const innerEnd = toPoint(innerRadius, endAngle);
  const innerStart = toPoint(innerRadius, startAngle);
  const largeArc = endAngle - startAngle > 180 ? 1 : 0;

  return "M " + outerStart[0] + " " + outerStart[1] +
    " A " + outerRadius + " " + outerRadius + " 0 " + largeArc + " 1 " + outerEnd[0] + " " + outerEnd[1] +
    " L " + innerEnd[0] + " " + innerEnd[1] +
    " A " + innerRadius + " " + innerRadius + " 0 " + largeArc + " 0 " + innerStart[0] + " " + innerStart[1] +
    " Z";
}

let focusedTrendSeverity = null;

const TREND_SEVERITIES = [
  { key: "critical", label: "Critical", color: "#ff2a4b" },
  { key: "high", label: "High", color: "#ff7300" },
  { key: "medium", label: "Medium", color: "#ffb700" },
  { key: "low", label: "Low", color: "#00d2ff" },
  { key: "info", label: "Informational", color: "#6366f1" },
];

function escapeTrendText(value) {
  return String(value).replace(/[&<>"']/g, function(character) {
    return {
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[character];
  });
}

function splitTrendCount(total, weights) {
  let assigned = 0;
  return weights.map(function(weight, index) {
    const count = index === weights.length - 1 ? total - assigned : Math.floor(total * weight);
    assigned += count;
    return count;
  });
}

function groupTrendRecords(records, getLabel) {
  const groups = new Map();
  records.forEach(function(record) {
    const label = String(getLabel(record) || "Unspecified").trim() || "Unspecified";
    if (!groups.has(label)) groups.set(label, { label: label, count: 0, records: [] });
    const group = groups.get(label);
    group.count++;
    group.records.push(record);
  });
  return Array.from(groups.values()).sort(function(a, b) {
    return b.count - a.count || a.label.localeCompare(b.label);
  });
}

function limitTrendGroups(groups, limit, otherLabel) {
  if (groups.length <= limit) return groups;
  const visible = groups.slice(0, limit - 1);
  const overflow = groups.slice(limit - 1);
  const other = { label: otherLabel, count: 0, records: [] };
  overflow.forEach(function(group) {
    other.count += group.count;
    other.records = other.records.concat(group.records);
  });
  visible.push(other);
  return visible;
}

function getFindingsInTrendWindow(findings, data, period, now = new Date()) {
  const dayMs = 24 * 60 * 60 * 1000;
  const bucketMs = (period === "Weekly" ? 7 : 1) * dayMs;
  const firstBucket = data.length ? data[0].timestamp : 0;
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());

  return (Array.isArray(findings) ? findings : []).filter(function(finding) {
    const severityKey = getTrendSeverityKey(finding);
    if (!severityKey || ["PASS", "RESOLVED"].includes(String(finding && finding.status || "").toUpperCase())) return false;
    if (!finding || !finding.detected_at) return false;
    const date = new Date(finding.detected_at);
    if (isNaN(date.getTime())) return false;
    const findingDay = Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate());
    const index = Math.floor((findingDay - firstBucket) / bucketMs);
    return index >= 0 && index < data.length && findingDay <= today;
  });
}

const ILLUSTRATIVE_TREND_BRANCHES = [
  [
    { label: "Public exposure", value: 350, children: [
      { label: "Storage controls", value: 180, children: [
        { label: "Bucket policies", value: 90, children: [
          { label: "Access rules", value: 50, children: [
            { label: "Policy details", value: 30 },
          ] },
          { label: "Encryption", value: 40 },
        ] },
        { label: "Public access blocks", value: 90 },
      ] },
      { label: "Identity controls", value: 170, children: [
        { label: "Role permissions", value: 100, children: [
          { label: "Admin access", value: 60 },
          { label: "Trust policy", value: 40 },
        ] },
        { label: "Credential rules", value: 70 },
      ] },
    ] },
    { label: "Data protection", value: 262, children: [
      { label: "Encryption settings", value: 160, children: [
        { label: "Key policies", value: 100 },
        { label: "Rotation settings", value: 60 },
      ] },
    ] },
  ],
  [
    { label: "Network controls", value: 240, children: [
      { label: "Security groups", value: 140, children: [
        { label: "Ingress rules", value: 80, children: [
          { label: "Open ports", value: 50 },
        ] },
        { label: "Egress rules", value: 60 },
      ] },
      { label: "Network ACLs", value: 100 },
    ] },
    { label: "Configuration", value: 144, children: [
      { label: "Service settings", value: 90, children: [
        { label: "Logging", value: 50 },
        { label: "Encryption", value: 40 },
      ] },
    ] },
  ],
  [
    { label: "Patch management", value: 160, children: [
      { label: "Operating systems", value: 100, children: [
        { label: "Package versions", value: 60, children: [
          { label: "Pending patches", value: 35 },
        ] },
        { label: "Kernel updates", value: 40 },
      ] },
      { label: "Runtime packages", value: 60 },
    ] },
    { label: "Audit logging", value: 88 },
  ],
  [
    { label: "Network inventory", value: 110, children: [
      { label: "Network tags", value: 70, children: [
        { label: "Unclassified assets", value: 45 },
        { label: "Ownership tags", value: 25 },
      ] },
      { label: "Route tables", value: 40 },
    ] },
    { label: "Asset metadata", value: 46 },
  ],
  [
    { label: "Audit trail", value: 82, children: [
      { label: "Event history", value: 50, children: [
        { label: "Retention", value: 30 },
        { label: "Delivery", value: 20 },
      ] },
      { label: "Access history", value: 32 },
    ] },
  ],
];

function scaleIllustrativeTrendBranches(total, parentValue, branches) {
  const branchTotal = branches.reduce(function(sum, branch) {
    return sum + branch.value;
  }, 0);
  let assigned = 0;
  return branches.map(function(branch, index) {
    const fillsParent = Math.abs(branchTotal - parentValue) < 0.000001;
    const count = fillsParent && index === branches.length - 1
      ? total - assigned
      : Math.floor(total * branch.value / parentValue);
    assigned += count;
    return {
      label: branch.label,
      count: count,
      children: count && branch.children
        ? scaleIllustrativeTrendBranches(count, branch.value, branch.children)
        : [],
    };
  }).filter(function(branch) { return branch.count > 0; });
}

function buildTrendDimensionNodes(records, dimensions) {
  if (!dimensions.length) return [];
  const dimension = dimensions[0];
  const matchingRecords = records.filter(function(record) {
    return String(record[dimension.field] || "").trim();
  });
  const groups = limitTrendGroups(
    groupTrendRecords(matchingRecords, function(record) {
      return String(record[dimension.field]).trim();
    }),
    dimension.limit,
    dimension.otherLabel
  );
  return groups.map(function(group) {
    return {
      label: group.label,
      count: group.count,
      children: buildTrendDimensionNodes(group.records, dimensions.slice(1)),
    };
  });
}

function buildTrendComposition(data, findings, period, isIllustrative) {
  const totals = {};
  TREND_SEVERITIES.forEach(function(severity) {
    totals[severity.key] = data.reduce(function(sum, point) {
      return sum + point[severity.key];
    }, 0);
  });

  if (isIllustrative) {
    return TREND_SEVERITIES.map(function(severity, index) {
      const count = totals[severity.key];
      const sampleValue = ILLUSTRATIVE_TREND_BRANCHES[index].reduce(function(sum, branch) {
        return sum + branch.value;
      }, 0);
      return Object.assign({}, severity, {
        count: count,
        children: scaleIllustrativeTrendBranches(count, sampleValue, ILLUSTRATIVE_TREND_BRANCHES[index]),
      });
    });
  }

  const windowFindings = getFindingsInTrendWindow(findings, data, period);
  return TREND_SEVERITIES.map(function(severity) {
    const severityFindings = windowFindings.filter(function(finding) {
      return getTrendSeverityKey(finding) === severity.key;
    });
    const categories = limitTrendGroups(groupTrendRecords(severityFindings, function(finding) {
      return finding.category || "Uncategorized";
    }), 6, "Other categories").map(function(category) {
      return {
        label: category.label,
        count: category.count,
        children: buildTrendDimensionNodes(category.records, [
          { field: "resource_type", limit: 5, otherLabel: "Other resource types" },
          { field: "resource_id", limit: 5, otherLabel: "Other resources" },
          { field: "rule_id", limit: 4, otherLabel: "Other rules" },
          { field: "region", limit: 4, otherLabel: "Other regions" },
        ]),
      };
    });
    return Object.assign({}, severity, {
      count: totals[severity.key],
      children: categories,
    });
  });
}

function trendColorWithOpacity(hex, opacity) {
  const value = parseInt(hex.slice(1), 16);
  const red = (value >> 16) & 255;
  const green = (value >> 8) & 255;
  const blue = value & 255;
  return "rgba(" + red + ", " + green + ", " + blue + ", " + opacity + ")";
}

function updateTrendLegend(data) {
  const legend = document.getElementById("trendChartLegend");
  if (!legend) return;
  const totals = {};
  TREND_SEVERITIES.forEach(function(severity) {
    totals[severity.key] = data.reduce(function(sum, point) {
      return sum + point[severity.key];
    }, 0);
  });
  const grandTotal = TREND_SEVERITIES.reduce(function(total, severity) {
    return total + totals[severity.key];
  }, 0);
  const percentages = {};
  let roundedPercentages = 0;
  let lastNonzeroSeverity = null;
  TREND_SEVERITIES.forEach(function(severity) {
    const percentage = grandTotal ? Math.round((totals[severity.key] / grandTotal) * 1000) / 10 : 0;
    percentages[severity.key] = percentage;
    roundedPercentages += percentage;
    if (totals[severity.key] > 0) lastNonzeroSeverity = severity.key;
  });
  if (lastNonzeroSeverity) {
    percentages[lastNonzeroSeverity] = Number(
      (percentages[lastNonzeroSeverity] + 100 - roundedPercentages).toFixed(1)
    );
  }
  const totalElement = document.getElementById("trendTotalCount");
  if (totalElement) totalElement.textContent = grandTotal.toLocaleString();

  legend.querySelectorAll("[data-trend-severity]").forEach(function(button) {
    const key = button.getAttribute("data-trend-severity");
    const severity = TREND_SEVERITIES.find(function(item) { return item.key === key; });
    const count = totals[key];
    const countElement = button.querySelector("[data-trend-count]");
    const percentElement = button.querySelector("[data-trend-percent]");
    const percentage = percentages[key] || 0;
    if (countElement) countElement.textContent = count.toLocaleString();
    if (percentElement) percentElement.textContent = "(" + percentage.toFixed(1) + "%)";
    if (severity) {
      button.setAttribute(
        "aria-label",
        severity.label + ": " + count + " findings, " + percentage.toFixed(1) +
          " percent. Click to highlight this severity; click again to show all severities."
      );
    }
  });

  const changeBadge = document.getElementById("trendChangeBadge");
  const periodSelect = document.getElementById("trendPeriodSelect");
  if (changeBadge && periodSelect) {
    const isWeekly = periodSelect.value === "Weekly";
    const currentWindow = isWeekly ? data.slice(-1) : data.slice(-7);
    const previousWindow = isWeekly ? data.slice(-2, -1) : data.slice(-14, -7);
    const currentCount = currentWindow.reduce(function(sum, point) { return sum + point.total; }, 0);
    const previousCount = previousWindow.reduce(function(sum, point) { return sum + point.total; }, 0);
    changeBadge.classList.remove("is-positive", "is-negative", "is-neutral");
    if (previousCount > 0) {
      const change = Math.round(((currentCount - previousCount) / previousCount) * 100);
      changeBadge.textContent = (change > 0 ? "+" : "") + change + "% vs last week";
      changeBadge.classList.add(change > 0 ? "is-positive" : change < 0 ? "is-negative" : "is-neutral");
    } else {
      changeBadge.textContent = "No prior-week baseline";
      changeBadge.classList.add("is-neutral");
    }
  }
}

function applyTrendSeverityFocus() {
  const legend = document.getElementById("trendChartLegend");
  if (legend) {
    legend.querySelectorAll("[data-trend-severity]").forEach(function(button) {
      const selected = button.getAttribute("data-trend-severity") === focusedTrendSeverity;
      button.setAttribute("aria-pressed", String(selected));
      button.classList.toggle("is-selected", selected);
    });
  }
  document.querySelectorAll("#trendChartWrapper .trend-series").forEach(function(series) {
    const selected = !focusedTrendSeverity ||
      series.classList.contains("trend-series-" + focusedTrendSeverity);
    series.style.opacity = selected ? "1" : "0.15";
  });
}

/**
 * Renders a 270-degree sunburst with severity, category, and asset rings.
 */
function renderFindingsTrend(findings) {
  const wrapper = document.getElementById("trendChartWrapper");
  const periodSelect = document.getElementById("trendPeriodSelect");
  if (!wrapper || !periodSelect) return;

  const period = periodSelect.value || "Daily";
  let data = aggregateFindingsTrend(findings, period);
  const observedPeriods = data.filter(function(point) { return point.total > 0; }).length;
  const isIllustrative = observedPeriods < 2;
  const dataNotice = document.getElementById("trendDataNotice");
  if (dataNotice) {
    dataNotice.hidden = !isIllustrative;
    dataNotice.textContent = isIllustrative
      ? "Illustrative sample only — branch labels and structure are synthetic; counts are not from your cloud scans."
      : "";
  }
  if (isIllustrative) data = buildIllustrativeTrend(period);
  updateTrendLegend(data);
  const composition = buildTrendComposition(data, findings, period, isIllustrative);

  let tooltip = document.getElementById("trendChartTooltip");
  if (!tooltip) {
    tooltip = document.createElement("div");
    tooltip.className = "chart-tooltip";
    tooltip.id = "trendChartTooltip";
    wrapper.appendChild(tooltip);
  }
  tooltip.style.opacity = "0";

  const width = 420;
  const height = 420;
  const centerX = 210;
  const centerY = 210;
  const startAngle = -135;
  const sweepAngle = 270;
  const ringRadii = [
    { inner: 45, outer: 70 },
    { inner: 73, outer: 98 },
    { inner: 101, outer: 126 },
    { inner: 129, outer: 154 },
    { inner: 157, outer: 182 },
    { inner: 185, outer: 205 },
  ];
  const totalFindings = data.reduce(function(total, point) {
    return total + point.total;
  }, 0);
  const tooltipItems = [];

  let angleCursor = startAngle;
  const ringMarkup = composition.map(function(severity) {
    if (!severity.count || !totalFindings) return "";
    const severitySpan = (severity.count / totalFindings) * sweepAngle;
    const severityStart = angleCursor;
    const severityEnd = severityStart + severitySpan;
    function drawNode(node, depth, start, end, categoryLabel) {
      if (depth > ringRadii.length || node.count <= 0 || end <= start) return "";
      const ringIndex = depth - 1;
      const radii = ringRadii[ringIndex];
      const padding = Math.min(0.46, (end - start) * 0.08);
      const path = buildRadialSegmentPath(
        centerX,
        centerY,
        radii.inner,
        radii.outer,
        start + padding,
        end - padding
      );
      const tier = ["Severity", "Category", "Resource type", "Resource", "Rule", "Region"][ringIndex];
      const currentCategory = depth === 2 ? node.label : categoryLabel;
      const tooltipIndex = tooltipItems.push({
        severity: severity.label,
        severityKey: severity.key,
        label: node.label,
        count: node.count,
        tier: tier,
        category: currentCategory || "",
      }) - 1;
      const opacity = Math.max(0.35, 1 - ringIndex * 0.15);
      const title = [severity.label, tier, currentCategory, node.label, node.count + " findings"]
        .filter(Boolean)
        .join(" · ");
      let markup = '<path class="trend-radial-segment trend-ring-' + ringIndex +
        '" data-depth="' + depth + '" d="' + path + '" fill="' +
        trendColorWithOpacity(severity.color, opacity) + '" data-tooltip-index="' + tooltipIndex +
        '" stroke="var(--bg-panel)" stroke-width="1.5">' +
        '<title>' + escapeTrendText(title) + '</title>' +
      '</path>';
      let childCursor = start;
      node.children.forEach(function(child) {
        const childSpan = (end - start) * child.count / node.count;
        const childEnd = childCursor + childSpan;
        markup += drawNode(child, depth + 1, childCursor, childEnd, currentCategory);
        childCursor = childEnd;
      });
      return markup;
    }

    const markup = drawNode(severity, 1, severityStart, severityEnd, "");
    angleCursor = severityEnd;
    return '<g class="trend-series trend-series-' + severity.key + '">' + markup + '</g>';
  }).join("");

  const periodLabel = period === "Weekly" ? "LAST 12 WEEKS" : "LAST 30 DAYS";
  const svg =
    '<svg viewBox="0 0 ' + width + ' ' + height + '" preserveAspectRatio="xMidYMid meet" style="width:100%; height:100%; display:block;" role="img" aria-label="Severity, category, and asset composition for ' + periodLabel.toLowerCase() + '">' +
      ringMarkup +
    '</svg>';

  wrapper.innerHTML = svg;
  wrapper.appendChild(tooltip);
  applyTrendSeverityFocus();

  function showTooltip(segment, event) {
    const trend = tooltipItems[Number(segment.getAttribute("data-tooltip-index"))];
    if (!trend) return;
    const severity = TREND_SEVERITIES.find(function(item) {
      return item.key === trend.severityKey;
    });
    const percent = totalFindings ? (trend.count / totalFindings * 100).toFixed(1) : "0.0";
    const details = trend.tier !== "Category" && trend.category
      ? escapeTrendText(trend.category) + " · " + escapeTrendText(trend.label) + " · " + percent + "% of total"
      : trend.tier === "Category"
        ? escapeTrendText(trend.label) + " · " + percent + "% of total"
        : percent + "% of total";
    tooltip.innerHTML =
      '<div class="chart-tooltip-date">' + escapeTrendText(trend.tier) + '</div>' +
      '<div class="chart-tooltip-row"><span style="color:' + (severity ? severity.color : "inherit") + '">' +
        escapeTrendText(trend.severity) + '</span><span>' + trend.count.toLocaleString() + '</span></div>' +
      '<div class="chart-tooltip-meta">' + details + '</div>';

    const rect = wrapper.getBoundingClientRect();
    const tooltipWidth = tooltip.offsetWidth;
    const tooltipHeight = tooltip.offsetHeight;
    let left = event.clientX - rect.left + 12;
    let top = event.clientY - rect.top + 12;
    if (left + tooltipWidth > rect.width) left = event.clientX - rect.left - tooltipWidth - 12;
    if (top + tooltipHeight > rect.height) top = event.clientY - rect.top - tooltipHeight - 12;
    tooltip.style.left = Math.max(8, left) + "px";
    tooltip.style.top = Math.max(8, top) + "px";
    tooltip.style.transform = "none";
    tooltip.style.opacity = "1";
  }

  wrapper.querySelectorAll(".trend-radial-segment").forEach(function(segment) {
    segment.addEventListener("mouseenter", function(event) {
      showTooltip(this, event);
    });
    segment.addEventListener("mousemove", function(event) {
      showTooltip(this, event);
    });
    segment.addEventListener("mouseleave", function() {
      tooltip.style.opacity = "0";
    });
  });
}



// ============================================================
// TOP FINDINGS
// ============================================================

/**
 * Prioritizes findings based on:
 * 1. Severity (CRITICAL > HIGH > MEDIUM > LOW)
 * 2. Risk Score (Descending)
 * 3. Status (OPEN first)
 * 4. Timestamp (Newer first)
 * Excludes PASS, INFO, and RESOLVED.
 */
function getTopFindings(findings, limit) {
  const filtered = findings.filter(f => isOpenFinding(f) && isRiskFinding(f));

  filtered.sort(function(a, b) {
    // 1. Severity ordering using semantic weights
    const weightA = DASH_SEV_WEIGHT[normalizeSeverity(a.severity)] || 0;
    const weightB = DASH_SEV_WEIGHT[normalizeSeverity(b.severity)] || 0;
    if (weightA !== weightB) {
      return weightB - weightA;
    }

    // 2. Risk Score (descending)
    const riskA = parseFloat(a.risk_score) || 0;
    const riskB = parseFloat(b.risk_score) || 0;
    if (riskA !== riskB) {
      return riskB - riskA;
    }

    // 3. Status OPEN preferred
    const isOpenA = (a.status || "").toUpperCase() === "OPEN";
    const isOpenB = (b.status || "").toUpperCase() === "OPEN";
    if (isOpenA !== isOpenB) {
      return isOpenA ? -1 : 1; // True (-1) before False (1)
    }

    // 4. Newer detected_at first
    const timeA = a.detected_at ? new Date(a.detected_at).getTime() : 0;
    const timeB = b.detected_at ? new Date(b.detected_at).getTime() : 0;
    
    const validTimeA = isNaN(timeA) ? 0 : timeA;
    const validTimeB = isNaN(timeB) ? 0 : timeB;
    
    return validTimeB - validTimeA;
  });

  return filtered.slice(0, limit || 5);
}


/**
 * Renders the top findings list into the DOM.
 */
function renderTopFindings(findings) {
  const listEl = document.getElementById("topFindingsList");
  if (!listEl) return;

  const top = getTopFindings(findings, 5);

  if (top.length === 0) {
    listEl.innerHTML = '<div class="top-findings-empty">No open findings</div>';
    return;
  }

  const maxRisk = Math.max(10, ...top.map(f => parseFloat(f.risk_score) || 0));
  let html = "";

  top.forEach(function(f) {
    const sev = (f.severity || "").toUpperCase();
    const sevLower = sev.toLowerCase();

    let badgeClass = "badge-sev-" + sevLower;
    if (!["critical", "high", "medium", "low"].includes(sevLower)) {
      badgeClass = "badge-sev-medium";
    }

    const title = f.finding || "Unknown Finding";
    const status = (f.status || "").toUpperCase();
    const riskNum = (f.risk_score !== undefined && f.risk_score !== null) ? parseFloat(f.risk_score) : null;
    const riskPct = riskNum !== null && !isNaN(riskNum) ? Math.max(8, Math.min(100, Math.round((riskNum / maxRisk) * 100))) : 0;
    const avatarText = ((f.cloud || "CS").slice(0, 2)).toUpperCase();

    let resourceInfo = "";
    if (f.resource_type && f.resource_id) {
      resourceInfo = f.resource_type + " &bull; " + f.resource_id;
    } else if (f.resource_id) {
      resourceInfo = f.resource_id;
    } else if (f.resource_type) {
      resourceInfo = f.resource_type;
    }

    let cloudDomainInfo = [];
    if (f.cloud) cloudDomainInfo.push(f.cloud);
    if (f.category || f.domain) cloudDomainInfo.push(f.category || f.domain);
    const cloudMeta = cloudDomainInfo.join(" &bull; ");

    const findingIndex = (window.CSPM_FINDINGS || []).indexOf(f);
    html += '<div class="top-finding-item" role="button" tabindex="0" data-dashboard-finding-index="' + findingIndex + '" aria-label="Open details for ' + title.replace(/"/g, '&quot;') + '">';
    html +=   '<div class="top-finding-left">';
    html +=     '<div class="top-finding-avatar top-finding-avatar-' + (["critical", "high", "medium", "low"].includes(sevLower) ? sevLower : "medium") + '" aria-hidden="true">' + avatarText + '</div>';
    html +=     '<div class="top-finding-content">';
    html +=       '<div class="top-finding-title-row">';
    html +=         '<div class="top-finding-title" title="' + title.replace(/"/g, '&quot;') + '">' + title + '</div>';
    html +=         '<span class="finding-badge ' + badgeClass + '">' + sev + '</span>';
    html +=       '</div>';
    if (resourceInfo || cloudMeta) {
      html +=     '<div class="top-finding-meta">' + [resourceInfo, cloudMeta].filter(Boolean).join(" &middot; ") + '</div>';
    }
    if (riskNum !== null && !isNaN(riskNum)) {
      html +=     '<div class="top-finding-bar-track" aria-hidden="true"><span class="top-finding-bar-fill top-finding-bar-' + (["critical", "high", "medium", "low"].includes(sevLower) ? sevLower : "medium") + '" style="width:' + riskPct + '%"></span></div>';
    }
    html +=     '</div>';
    html +=   '</div>';

    html +=   '<div class="top-finding-right">';
    if (f.risk_score !== undefined && f.risk_score !== null) {
      html +=   '<div class="top-finding-risk">Risk ' + f.risk_score + '</div>';
    }
    if (status === "OPEN") {
      html +=   '<div class="badge-status-open">' + status + '</div>';
    } else if (status) {
      html +=   '<div class="top-finding-meta" style="font-size:10px;text-transform:uppercase;">' + status + '</div>';
    }
    html +=   '</div>';

    html += '</div>';
  });

  listEl.innerHTML = html;
}



// ============================================================
// FINDINGS BY CLOUD
// ============================================================

/**
 * Aggregates all findings by Cloud Provider.
 * Preserves AWS, Azure, GCP even if zero. Maps unknowns to 'Other'.
 */
function getFindingsByCloud(findings) {
  const counts = { "AWS": 0, "Azure": 0, "GCP": 0 };
  findings.forEach(f => {
    if (!f.cloud) return;
    const cloud = normalizeCloud(f.cloud);
    if (counts[cloud] === undefined) counts[cloud] = 0;
    counts[cloud]++;
  });
  return counts;
}

/**
 * Renders the Findings by Cloud distribution as horizontal bars.
 */
function renderFindingsByCloud(findings) {
  const container = document.getElementById("cloudFindingsList");
  if (!container) return;

  if (findings.length === 0) {
    container.innerHTML = '<div style="display:flex; height:120px; align-items:center; justify-content:center; color:var(--muted); font-size:13px;">No cloud findings available</div>';
    return;
  }

  const cloudCounts = getFindingsByCloud(findings);
  
  // Find maximum count to scale the bars
  let maxCount = 0;
  for (const key in cloudCounts) {
    if (cloudCounts[key] > maxCount) {
      maxCount = cloudCounts[key];
    }
  }

  let html = "";
  
  // Convert to array to render
  const cloudsToRender = Object.keys(cloudCounts).map(function(key) {
    return { name: key, count: cloudCounts[key] };
  });

  cloudsToRender.forEach(function(item) {
    const width = maxCount > 0 ? (item.count / maxCount) * 100 : 0;
    const provider = (item.name || "").toLowerCase();
    const providerIcon = ICONS[provider] || ICONS.cloud;
    
    html += '<div class="dashboard-bar-row" data-cloud="' + item.name + '">';
    html +=   '<div class="dashboard-bar-header">';
    html +=     '<div class="dashboard-bar-label">';
    html +=       '<span class="cloud-provider-mark" data-provider="' + item.name + '" aria-hidden="true">' + providerIcon + '</span>';
    html +=       '<span>' + item.name + '</span>';
    html +=     '</div>';
    html +=     '<strong class="dashboard-bar-count">' + item.count + '</strong>';
    html +=   '</div>';
    
    html +=   '<div class="dashboard-bar-track">';
    html +=     '<div class="dashboard-bar-fill" style="width: ' + width + '%; background-color: var(--accent);"></div>';
    html +=   '</div>';
    html += '</div>';
  });

  container.innerHTML = html;
}



// ============================================================
// COMPLIANCE BY STANDARD
// ============================================================

/**
 * Extracts generic compliance posture from findings and checks for
 * specific compliance framework data if available.
 */
function getComplianceData(findings) {
  let evaluated = 0;
  let passed = 0;
  let hasFrameworks = false;
  
  findings.forEach(function(f) {
    if (f.framework || f.compliance_standard) {
      hasFrameworks = true;
    }

    const status = (f.status || "").toUpperCase();
    const severity = (f.severity || "").toUpperCase();
    
    // Ignore purely informational records; they are not evaluative checks
    if (status === "INFO" || severity === "INFO") return;
    
    evaluated++;
    if (status === "PASS" || severity === "PASS") {
      passed++;
    }
  });

  const score = evaluated > 0 ? Math.round((passed / evaluated) * 100) : 0;
  
  return {
    hasFrameworks: hasFrameworks,
    frameworks: [], // Reserved for future use when mappings exist
    generic: {
      evaluated: evaluated,
      passed: passed,
      score: score
    }
  };
}

/**
 * Renders the Compliance by Standard panel.
 */
function renderComplianceByStandard(findings) {
  const container = document.getElementById("complianceList");
  if (!container) return;

  const standards = [
    { name: "CIS AWS Foundations", scope: "AWS" },
    { name: "ISO 27001", scope: "Multi-Cloud" },
    { name: "SOC 2 Type II", scope: "Multi-Cloud" },
    { name: "NIST CSF", scope: "Multi-Cloud" }
  ];

  let html = '<table class="compliance-table"><thead><tr><th>Standard</th><th>Scope</th><th>Status</th><th style="text-align:right;">Pass Rate</th></tr></thead><tbody>';
  standards.forEach(function(std) {
    html += '<tr>';
    html +=   '<td style="font-weight:600;color:var(--ink-strong);">' + std.name + '</td>';
    html +=   '<td style="color:var(--muted);">' + std.scope + '</td>';
    html +=   '<td><span class="compliance-status-badge">Awaiting Mapping</span></td>';
    html +=   '<td style="text-align:right;color:var(--muted);">—</td>';
    html += '</tr>';
  });
  html += '</tbody></table>';
  container.innerHTML = html;
}

function renderOverallPosture(findings) {
  const container = document.getElementById("overallPostureContent");
  if (!container) return;

  const data = getComplianceData(findings);
  const deg = Math.round((data.generic.score / 100) * 360);
  container.innerHTML =
    '<div class="compliance-ring-wrap">' +
      '<div class="compliance-mini-ring" style="background:conic-gradient(#2EBD7A ' + deg + 'deg, rgba(255,255,255,0.16) ' + deg + 'deg 360deg);">' +
        '<div class="compliance-mini-ring-inner">' + data.generic.score + '%</div>' +
      '</div>' +
      '<div>' +
        '<div style="font-size:14px;font-weight:700;color:var(--ink-strong);">Overall: ' + data.generic.score + '% compliant</div>' +
        '<div style="font-size:12.5px;color:var(--muted);margin-top:2px;">' + data.generic.passed + ' passed / ' + data.generic.evaluated + ' evaluated checks (INFO excluded)</div>' +
      '</div>' +
    '</div>';
}



// ============================================================
// RECENT ACTIVITY
// ============================================================

/**
 * Safely parses and formats a relative time string.
 */
function formatRelativeTime(isoString) {
  if (!isoString) return 'Recently detected';
  
  const timestamp = new Date(isoString).getTime();
  if (isNaN(timestamp)) return 'Recently detected';
  
  const now = new Date().getTime();
  const diffInSeconds = Math.floor((now - timestamp) / 1000);
  
  // Future dates (bad data or time sync issues) shouldn't show negative ago
  if (diffInSeconds < 0) return 'Recently detected';
  
  if (diffInSeconds < 60) return 'Just now';
  
  const minutes = Math.floor(diffInSeconds / 60);
  if (minutes < 60) return minutes + (minutes === 1 ? ' minute ago' : ' minutes ago');
  
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return hours + (hours === 1 ? ' hour ago' : ' hours ago');
  
  const days = Math.floor(hours / 24);
  return days + (days === 1 ? ' day ago' : ' days ago');
}

/**
 * Extracts and sorts the most recent activity events from findings.
 */
function getRecentActivity(findings, limit) {
  // Convert findings into unified event objects to support 
  // future event types beyond just 'finding_detected'
  const events = [];
  
  findings.forEach(function(f) {
    if (!f.detected_at) return;
    
    events.push({
      type: "finding_detected",
      timestamp: f.detected_at,
      title: f.finding || "Unknown Finding",
      cloud: f.cloud,
      domain: normalizeDomain(f),
      severity: f.severity,
      resource_type: f.resource_type,
      resource_id: f.resource_id,
      // For sorting
      _time: new Date(f.detected_at).getTime()
    });
  });
  
  // Sort descending (newest first)
  events.sort(function(a, b) {
    const timeA = isNaN(a._time) ? 0 : a._time;
    const timeB = isNaN(b._time) ? 0 : b._time;
    return timeB - timeA;
  });
  
  return events.slice(0, limit || 5);
}

/**
 * Renders the Recent Activity timeline.
 */
function renderRecentActivity(findings) {
  const container = document.getElementById("recentActivityList");
  if (!container) return;

  const events = getRecentActivity(findings, 5);

  if (events.length === 0) {
    container.innerHTML = '<div class="activity-empty">No recent activity</div>';
    return;
  }

  let html = "";
  
  events.forEach(function(evt) {
    // Resource formatting
    let resourceInfo = "";
    if (evt.resource_type && evt.resource_id) {
      resourceInfo = evt.resource_type + " &bull; " + evt.resource_id;
    } else if (evt.resource_id) {
      resourceInfo = evt.resource_id;
    } else if (evt.resource_type) {
      resourceInfo = evt.resource_type;
    }

    // Cloud / Domain formatting
    let cloudDomainInfo = [];
    if (evt.cloud) cloudDomainInfo.push(evt.cloud);
    if (evt.domain) cloudDomainInfo.push(evt.domain);
    const cloudMeta = cloudDomainInfo.join(" &bull; ");
    
    // Event type label and icon
    let typeLabel = "System Event";
    let iconSvg = ICONS.activity || "";
    if (evt.type === "finding_detected") {
      typeLabel = "Finding detected";
    }
    
    // Severity badge (optional)
    let sevBadgeHtml = "";
    if (evt.severity) {
      const sev = normalizeSeverity(evt.severity);
      const sevLower = sev.toLowerCase();
      const badgeClass = "badge-sev-" + sevLower;
      // Reusing the badge system from Top Findings
      sevBadgeHtml = '<span class="finding-badge ' + badgeClass + '" style="font-size:9px; padding:2px 6px;">' + sev + '</span>';
    }

    html += '<div class="activity-item">';
    
    // Timeline column
    html += '  <div class="activity-timeline">';
    html += '    <div class="activity-marker">' + iconSvg + '</div>';
    html += '    <div class="activity-line"></div>';
    html += '  </div>';
    
    // Content column
    html += '  <div class="activity-content">';
    html += '    <div class="activity-header">';
    html += '      <div style="display:flex; align-items:center; gap:8px;">';
    html += '        <div class="activity-type">' + typeLabel + '</div>';
    html +=          sevBadgeHtml;
    html += '      </div>';
    html += '      <div class="activity-time">' + formatRelativeTime(evt.timestamp) + '</div>';
    html += '    </div>';
    
    html += '    <div class="activity-title" title="' + evt.title.replace(/"/g, '&quot;') + '">' + evt.title + '</div>';
    
    if (resourceInfo) {
      html += '    <div class="activity-meta">' + resourceInfo + '</div>';
    }
    if (cloudMeta) {
      html += '    <div class="activity-meta" style="margin-top:2px;">' + cloudMeta + '</div>';
    }
    
    html += '  </div>';
    html += '</div>';
  });

  container.innerHTML = html;
}




// ============================================================
// LATEST FINDINGS TABLE
// ============================================================

const dashState = {
  search: "",
  cloudFilter: "ALL",
  severityFilter: "ALL",
  statusFilter: "ALL",
  sortKey: "detected_at",
  sortDir: "desc", // "asc" or "desc"
  currentPage: 1,
  itemsPerPage: 8,
  filteredFindings: []
};


function formatDashDate(isoString) {
  if (!isoString) return "-";
  const d = new Date(isoString);
  if (isNaN(d.getTime())) return "-";
  
  const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const m = months[d.getUTCMonth()];
  const day = d.getUTCDate();
  const hr = String(d.getUTCHours()).padStart(2, '0');
  const min = String(d.getUTCMinutes()).padStart(2, '0');
  
  // Compact absolute date: Sep 5, 11:15
  return m + " " + day + ", " + hr + ":" + min;
}

function processDashFindings(allFindings) {
  // 1. Filter
  let filtered = allFindings.filter(function(f) {
    if (dashState.cloudFilter !== "ALL") {
      let c = normalizeCloud(f.cloud);
      if (dashState.cloudFilter === "Other" && c !== "Other") return false;
      if (dashState.cloudFilter !== "Other" && c.toUpperCase() !== dashState.cloudFilter.toUpperCase()) return false;
    }
    
    if (dashState.severityFilter !== "ALL") {
      if ((f.severity || "").toUpperCase() !== dashState.severityFilter) return false;
    }
    
    if (dashState.statusFilter !== "ALL") {
      if ((f.status || "").toUpperCase() !== dashState.statusFilter) return false;
    }
    
    if (dashState.search) {
      const q = dashState.search.toLowerCase();
      const hay = [
        f.finding,
        f.finding_id,
        f.resource_id,
        f.resource_type,
        f.cloud,
        f.domain,
        f.category
      ].join(" ").toLowerCase();
      
      if (!hay.includes(q)) return false;
    }
    
    return true;
  });
  
  // 2. Sort
  filtered.sort(function(a, b) {
    let av, bv;
    
    if (dashState.sortKey === "detected_at") {
      av = new Date(a.detected_at || 0).getTime();
      bv = new Date(b.detected_at || 0).getTime();
      if (isNaN(av)) av = 0;
      if (isNaN(bv)) bv = 0;
    } else if (dashState.sortKey === "risk_score") {
      av = parseFloat(a.risk_score) || 0;
      bv = parseFloat(b.risk_score) || 0;
    } else if (dashState.sortKey === "severity") {
      av = DASH_SEV_WEIGHT[(a.severity || "").toUpperCase()] || 0;
      bv = DASH_SEV_WEIGHT[(b.severity || "").toUpperCase()] || 0;
    } else {
      // String fallback (though we only have specific sorts)
      av = (a[dashState.sortKey] || "").toString().toLowerCase();
      bv = (b[dashState.sortKey] || "").toString().toLowerCase();
    }
    
    if (av < bv) return dashState.sortDir === "asc" ? -1 : 1;
    if (av > bv) return dashState.sortDir === "asc" ? 1 : -1;
    return 0;
  });
  
  dashState.filteredFindings = filtered;
  
  // Ensure valid page
  const maxPage = Math.ceil(filtered.length / dashState.itemsPerPage) || 1;
  if (dashState.currentPage > maxPage) {
    dashState.currentPage = 1;
  }
}

function renderDashTable() {
  const tbody = document.getElementById("dashTableBody");
  if (!tbody) return;
  
  const rows = dashState.filteredFindings;
  const startIdx = (dashState.currentPage - 1) * dashState.itemsPerPage;
  const pageRows = rows.slice(startIdx, startIdx + dashState.itemsPerPage);
  
  if (rows.length === 0) {
    // Determine if dataset is empty or filtered
    const msg = window.CSPM_FINDINGS && window.CSPM_FINDINGS.length === 0 
      ? "No findings available" 
      : "No findings match the current filters";
      
    tbody.innerHTML = '<tr><td colspan="9" style="text-align:center; padding:40px; color:var(--muted);">' + msg + '</td></tr>';
  } else {
    let html = "";
    pageRows.forEach(function(f) {
      // Formatting
      const sev = normalizeSeverity(f.severity);
      const sevLower = sev.toLowerCase();
      const badgeClass = "badge-sev-" + sevLower;
      
      const title = f.finding || "-";
      const cloud = f.cloud || "-";
      const domain = f.domain || f.category || "-";
      
      let resource = "-";
      if (f.resource_type && f.resource_id) {
        resource = f.resource_type + " &bull; " + f.resource_id;
      } else if (f.resource_id) {
        resource = f.resource_id;
      }
      
      const risk = (f.risk_score !== undefined && f.risk_score !== null) ? f.risk_score : "-";
      const status = (f.status || "").toUpperCase();
      const dateStr = formatDashDate(f.detected_at);
      const findingIndex = (window.CSPM_FINDINGS || []).indexOf(f);
      const remediationParams = new URLSearchParams({ analyze: "1" });
      if (findingIndex >= 0) remediationParams.set("finding_index", String(findingIndex));
      if (f.finding_id) remediationParams.set("finding_id", String(f.finding_id));
      
      html += '<tr class="dashboard-table-row" tabindex="0" data-dashboard-finding-index="' + findingIndex + '" title="' + (f.evidence ? f.evidence.replace(/"/g, '&quot;') : title.replace(/"/g, '&quot;')) + '">';
      html +=   '<td><span class="finding-badge ' + badgeClass + '">' + sev + '</span></td>';
      
      html +=   '<td>';
      html +=     '<div style="font-weight:500; color:var(--ink-strong); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:300px;">' + title + '</div>';
      if (f.finding_id) {
        html +=   '<div style="font-size:10.5px; color:var(--muted-light); margin-top:2px;">' + f.finding_id + '</div>';
      }
      html +=   '</td>';
      
      html +=   '<td>' + cloud + '</td>';
      html +=   '<td>' + domain + '</td>';
      
      html +=   '<td class="mono" style="max-width:200px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">' + resource + '</td>';
      
      html +=   '<td><span class="' + (risk > 50 ? 'risk-score high-score' : 'risk-score') + '" style="font-size:12px; padding:2px 6px;">' + risk + '</span></td>';
      
      if (status === "OPEN") {
        html += '<td><span class="badge-status-open">' + status + '</span></td>';
      } else {
        html += '<td><span style="font-size:10px; text-transform:uppercase; color:var(--muted);">' + status + '</span></td>';
      }
      
      html +=   '<td style="white-space:nowrap; color:var(--muted); font-size:12px;">' + dateStr + '</td>';
      html +=   '<td><a class="dashboard-ai-remediation" href="ai.html?' + remediationParams.toString() + '">View AI remediation</a></td>';
      html += '</tr>';
    });
    tbody.innerHTML = html;
  }
  
  // Pagination Update
  const maxPage = Math.ceil(rows.length / dashState.itemsPerPage) || 1;
  const indicator = document.getElementById("dashPageIndicator");
  const label = document.getElementById("dashPaginationLabel");
  const prevBtn = document.getElementById("dashPrevPage");
  const nextBtn = document.getElementById("dashNextPage");
  
  if (indicator) indicator.textContent = dashState.currentPage + " / " + maxPage;
  if (label) {
    const startRange = rows.length === 0 ? 0 : startIdx + 1;
    const endRange = Math.min(startIdx + dashState.itemsPerPage, rows.length);
    label.textContent = "Showing " + startRange + " - " + endRange + " of " + rows.length;
  }
  
  if (prevBtn) prevBtn.disabled = dashState.currentPage === 1;
  if (nextBtn) nextBtn.disabled = dashState.currentPage === maxPage;
  
  // Sort Arrows Update
  document.querySelectorAll("th[data-dash-sort]").forEach(function(th) {
    th.classList.remove("sort-asc", "sort-desc");
    if (th.getAttribute("data-dash-sort") === dashState.sortKey) {
      th.classList.add(dashState.sortDir === "asc" ? "sort-asc" : "sort-desc");
    }
  });
}

function initDashTableControls() {
  const searchInput = document.getElementById("dashSearchInput");
  const topbarSearchInput = document.getElementById("topbarSearchInput");
  const cloudFilter = document.getElementById("dashCloudFilter");
  const sevFilter = document.getElementById("dashSeverityFilter");
  const statusFilter = document.getElementById("dashStatusFilter");
  const prevBtn = document.getElementById("dashPrevPage");
  const nextBtn = document.getElementById("dashNextPage");

  function applySearchValue(val, source) {
    dashState.search = val;
    dashState.currentPage = 1;
    if (searchInput && source !== searchInput) searchInput.value = val;
    if (topbarSearchInput && source !== topbarSearchInput) topbarSearchInput.value = val;
    processDashFindings(window.CSPM_FINDINGS || []);
    renderDashTable();
  }

  if (searchInput && !searchInput.dataset.initialized) {
    searchInput.dataset.initialized = "true";
    searchInput.addEventListener("input", function(e) {
      applySearchValue(e.target.value, searchInput);
    });
  }

  if (topbarSearchInput && !topbarSearchInput.dataset.initialized) {
    topbarSearchInput.dataset.initialized = "true";
    topbarSearchInput.addEventListener("input", function(e) {
      applySearchValue(e.target.value, topbarSearchInput);
    });
    topbarSearchInput.addEventListener("keydown", function(e) {
      if (e.key === "Enter") {
        const tablePanel = document.getElementById("latestFindingsPanel");
        if (tablePanel) tablePanel.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
    document.addEventListener("keydown", function(e) {
      if (e.key === "/" && !e.metaKey && !e.ctrlKey && !e.altKey) {
        const tag = (document.activeElement && document.activeElement.tagName) || "";
        if (!["INPUT", "TEXTAREA", "SELECT"].includes(tag)) {
          e.preventDefault();
          topbarSearchInput.focus();
        }
      }
    });
  }

  if (cloudFilter && !cloudFilter.dataset.initialized) {
    cloudFilter.dataset.initialized = "true";
    cloudFilter.addEventListener("change", function(e) {
      dashState.cloudFilter = e.target.value;
      dashState.currentPage = 1;
      processDashFindings(window.CSPM_FINDINGS || []);
      renderDashTable();
    });
  }

  if (sevFilter && !sevFilter.dataset.initialized) {
    sevFilter.dataset.initialized = "true";
    sevFilter.addEventListener("change", function(e) {
      dashState.severityFilter = e.target.value;
      dashState.currentPage = 1;
      processDashFindings(window.CSPM_FINDINGS || []);
      renderDashTable();
    });
  }

  if (statusFilter && !statusFilter.dataset.initialized) {
    statusFilter.dataset.initialized = "true";
    statusFilter.addEventListener("change", function(e) {
      dashState.statusFilter = e.target.value;
      dashState.currentPage = 1;
      processDashFindings(window.CSPM_FINDINGS || []);
      renderDashTable();
    });
  }

  if (prevBtn && !prevBtn.dataset.initialized) {
    prevBtn.dataset.initialized = "true";
    prevBtn.addEventListener("click", function() {
      if (dashState.currentPage > 1) {
        dashState.currentPage--;
        renderDashTable();
      }
    });
  }

  if (nextBtn && !nextBtn.dataset.initialized) {
    nextBtn.dataset.initialized = "true";
    nextBtn.addEventListener("click", function() {
      const maxPage = Math.ceil(dashState.filteredFindings.length / dashState.itemsPerPage) || 1;
      if (dashState.currentPage < maxPage) {
        dashState.currentPage++;
        renderDashTable();
      }
    });
  }

  document.querySelectorAll("th[data-dash-sort]").forEach(function(th) {
    if (!th.dataset.initialized) {
      th.dataset.initialized = "true";
      th.addEventListener("click", function() {
        const key = th.getAttribute("data-dash-sort");
        if (dashState.sortKey === key) {
          dashState.sortDir = dashState.sortDir === "asc" ? "desc" : "asc";
        } else {
          dashState.sortKey = key;
          dashState.sortDir = key === "detected_at" ? "desc" : "asc";
        }
        processDashFindings(window.CSPM_FINDINGS || []);
        renderDashTable();
      });
    }
  });
}

function refreshDashTable(findings) {
  processDashFindings(findings);
  renderDashTable();
  initDashTableControls();
}



// ============================================================
// SECURITY MODULES
// ============================================================

/**
 * Calculates basic finding statistics for a given domain.
 */
function getModuleStats(findings, targetDomain) {
  let count = 0;
  let openCount = 0;
  
  findings.forEach(f => {
    const domain = normalizeDomain(f);
    if (domain.includes(targetDomain.toUpperCase()) || 
        (targetDomain === "IAM" && domain.includes("IDENTITY"))) {
      count++;
      if (isOpenFinding(f)) openCount++;
    }
  });
  
  return {
    findingCount: count,
    openCount: openCount,
    status: count > 0 ? "Monitoring" : "Awaiting Scan Data"
  };
}

/**
 * Renders the Security Modules cards with dynamic status and metrics.
 */
function renderSecurityModules(findings) {
  const container = document.getElementById("securityModulesList");
  if (!container) return;

  const iam = getModuleStats(findings, "IAM");
  const net = getModuleStats(findings, "NETWORK");
  const dataMod = getModuleStats(findings, "DATA");
  
  // Compliance leverages the robust Step 6 generic calculation
  const compData = getComplianceData(findings);
  const compScore = compData.generic.score;
  const compCount = compData.generic.evaluated;
  
  let html = "";
  
  // 1. IAM Security
  html += '<a href="iam.html" class="module-card">';
  html += '  <div class="module-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M5 21v-2a7 7 0 0 1 14 0v2"/></svg></div>';
  html += '  <div class="module-info">';
  html += '    <strong>IAM Security</strong>';
  html += '    <span>Identity, access and privilege analysis</span>';
  if (iam.findingCount > 0) {
    html += '    <div style="font-size:12.5px; color:var(--ink-soft); margin-top:4px; font-weight:500;">' + iam.openCount + ' open findings</div>';
  }
  html += '  </div>';
  html += '  <div class="module-status ' + (iam.findingCount > 0 ? 'active-module' : '') + '">' + iam.status + '</div>';
  html += '</a>';
  
  // 2. Network Security
  html += '<div class="module-card ' + (net.findingCount > 0 ? '' : 'disabled-module') + '" style="cursor:default;">';
  html += '  <div class="module-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="5" cy="12" r="2"/><circle cx="19" cy="5" r="2"/><circle cx="19" cy="19" r="2"/><path d="m7 11 10-5M7 13l10 5"/></svg></div>';
  html += '  <div class="module-info">';
  html += '    <strong>Network Security</strong>';
  html += '    <span>Compute, firewall and exposure analysis</span>';
  if (net.findingCount > 0) {
    html += '    <div style="font-size:12.5px; color:var(--ink-soft); margin-top:4px; font-weight:500;">' + net.openCount + ' open findings</div>';
  }
  html += '  </div>';
  html += '  <div class="module-status">' + net.status + '</div>';
  html += '</div>';
  
  // 3. Data Security
  html += '<div class="module-card ' + (dataMod.findingCount > 0 ? '' : 'disabled-module') + '" style="cursor:default;">';
  html += '  <div class="module-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/></svg></div>';
  html += '  <div class="module-info">';
  html += '    <strong>Data Security</strong>';
  html += '    <span>Storage, encryption and classification</span>';
  if (dataMod.findingCount > 0) {
    html += '    <div style="font-size:12.5px; color:var(--ink-soft); margin-top:4px; font-weight:500;">' + dataMod.openCount + ' open findings</div>';
  }
  html += '  </div>';
  html += '  <div class="module-status">' + dataMod.status + '</div>';
  html += '</div>';
  
  // 4. Compliance
  html += '<div class="module-card ' + (compCount > 0 ? '' : 'disabled-module') + '" style="cursor:default;">';
  html += '  <div class="module-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M8 4H6a2 2 0 0 0-2 2v14h16V6a2 2 0 0 0-2-2h-2"/><rect x="8" y="2" width="8" height="4" rx="1"/><path d="m8 13 2.5 2.5L16 10"/></svg></div>';
  html += '  <div class="module-info">';
  html += '    <strong>Compliance</strong>';
  html += '    <span>Framework adherence and posture</span>';
  if (compCount > 0) {
    html += '    <div style="font-size:12.5px; color:var(--ink-soft); margin-top:4px; font-weight:500;">Overall Posture: ' + compScore + '%</div>';
  }
  html += '  </div>';
  html += '  <div class="module-status">' + (compCount > 0 ? 'Monitoring' : 'Awaiting Scan Data') + '</div>';
  html += '</div>';
  
  // 5. AI Intelligence
  html += '<div class="module-card disabled-module" style="cursor:default;">';
  html += '  <div class="module-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="m12 3 1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8L12 3Z"/><path d="m19 16 .9 2.1L22 19l-2.1.9L19 22l-.9-2.1L16 19l2.1-.9L19 16Z"/></svg></div>';
  html += '  <div class="module-info">';
  html += '    <strong>AI Intelligence</strong>';
  html += '    <span>Risk prioritization and attack-path analysis</span>';
  html += '  </div>';
  html += '  <div class="module-status">Coming soon</div>';
  html += '</div>';

  container.innerHTML = html;
}


// ============================================================
// SVG ICON STRINGS

// Inline SVG keeps zero external dependencies.
// Each returns a full <svg>…</svg> string at 16×16.
// ============================================================

const ICONS = window.CSPM_ICONS;



// ============================================================
// KPI CARD BUILDER
// Returns an HTML string for one KPI card.
// ============================================================

function buildKpiCard({
  iconHtml,
  iconClass,
  label,
  value,
  valueClass,
  trendLabel,
}) {
  return `
    <div class="dashboard-kpi-card">
      <div class="dashboard-kpi-header">
        <div class="kpi-icon-wrap ${iconClass}">
          ${iconHtml}
        </div>
        <div class="dashboard-kpi-title">${label}</div>
      </div>
      <div class="dashboard-kpi-value ${valueClass || ""}">
        ${value}
      </div>
      <div class="dashboard-kpi-sub">${trendLabel}</div>
    </div>
  `;
}

function renderDashboardGreeting() {
  const greetingEl = document.getElementById("dashGreeting");
  const dateEl = document.getElementById("dashDateLabel");
  if (!greetingEl && !dateEl) return;

  const now = new Date();
  const hour = now.getHours();
  const timeGreeting = hour < 12 ? "Good morning" : hour < 17 ? "Good afternoon" : "Good evening";

  if (greetingEl) {
    greetingEl.textContent = timeGreeting + ", Admin";
  }
  if (dateEl) {
    const formatted = now.toLocaleDateString("en-US", {
      weekday: "long",
      month: "short",
      day: "numeric",
    });
    dateEl.textContent = "Dashboard \u00B7 " + formatted;
  }
}




// ============================================================
// RENDER DASHBOARD KPIs
//
// Calculates all five metrics, builds card markup, and injects
// into #dashboardKpiRow. Call this whenever the data changes.
// ============================================================

function renderDashboardKPIs() {

  const container = document.getElementById("dashboardKpiRow");
  if (!container) return;

  const findings = window.CSPM_FINDINGS || CSPM_FINDINGS;

  // --- calculations ---
  const total       = calcTotalFindings(findings);
  const critical    = calcCriticalFindings(findings);
  const high        = calcHighFindings(findings);
  const resources   = calcMonitoredResources(findings);
  const compliance  = calcComplianceScore(findings);

  // --- build cards ---
  const cards = [

    buildKpiCard({
      iconHtml   : ICONS.total,
      iconClass  : "kpi-icon-total",
      label      : "Total Findings",
      value      : total,
      valueClass : "",
      trendLabel : "Across all checks",
      trendClass : "kpi-trend-neutral",
    }),

    buildKpiCard({
      iconHtml   : ICONS.critical,
      iconClass  : "kpi-icon-critical",
      label      : "Critical Findings",
      value      : critical,
      valueClass : critical > 0 ? "critical-text" : "",
      trendLabel : "From current scan",
      trendClass : critical > 0 ? "kpi-trend-down" : "kpi-trend-neutral",
    }),

    buildKpiCard({
      iconHtml   : ICONS.high,
      iconClass  : "kpi-icon-high",
      label      : "High Findings",
      value      : high,
      valueClass : high > 0 ? "high-text" : "",
      trendLabel : "Open findings",
      trendClass : high > 0 ? "kpi-trend-down" : "kpi-trend-neutral",
    }),

    buildKpiCard({
      iconHtml   : ICONS.resources,
      iconClass  : "kpi-icon-resources",
      label      : "Monitored Resources",
      value      : resources,
      valueClass : "",
      trendLabel : "Unique resources in scan",
      trendClass : "kpi-trend-neutral",
    }),

    buildKpiCard({
      iconHtml   : ICONS.compliance,
      iconClass  : "kpi-icon-compliance",
      label      : "Compliance Score",
      value      : compliance + "%",
      valueClass : "posture-text",
      trendLabel : "Pass rate · current scan",
      trendClass : compliance >= 70
                     ? "kpi-trend-up"
                     : compliance >= 50
                       ? "kpi-trend-neutral"
                       : "kpi-trend-down",
    }),

  ];

  container.innerHTML = cards.join("");
  animateKpiNumbers(container);
}

/**
 * Smoothly counts up numeric KPI values using requestAnimationFrame.
 */
function animateKpiNumbers(container) {
  if (!container) return;
  const reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (reducedMotion || typeof window.requestAnimationFrame !== "function") return;

  const valueEls = container.querySelectorAll(".dashboard-kpi-value");
  valueEls.forEach(function(el) {
    const raw = (el.textContent || "").trim();
    const match = raw.match(/^(\d+(?:\.\d+)?)(%?)$/);
    if (!match) return;

    const target = parseFloat(match[1]);
    const suffix = match[2] || "";
    if (!isFinite(target) || target === 0) return;

    const duration = 620;
    const startTime = performance.now();
    const isFloat = match[1].includes(".");

    el.textContent = "0" + suffix;

    function tick(now) {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / duration);
      // Ease-out cubic for calm deceleration
      const eased = 1 - Math.pow(1 - progress, 3);
      const current = target * eased;
      el.textContent = (isFloat ? current.toFixed(1) : Math.round(current)) + suffix;
      if (progress < 1) {
        requestAnimationFrame(tick);
      } else {
        el.textContent = raw;
      }
    }

    requestAnimationFrame(tick);
  });
}



// ============================================================
// NOTIFICATION BADGE
// Reflects count of open HIGH-severity findings.
// ============================================================

function renderNotifBadge() {
  const badge = document.getElementById("notifBadge");
  if (!badge) return;

  const settings = window.CSPMSettings?.getCSPMSettings?.();
  if (settings?.showNotificationBadge === false) {
    badge.style.display = "none";
    return;
  }

  const count = calcNotificationCount(window.CSPM_FINDINGS || CSPM_FINDINGS);
  badge.textContent = count;

  // Hide badge when nothing needs attention
  badge.style.display = count === 0 ? "none" : "flex";
}



// ============================================================
// FULL DASHBOARD REFRESH
// Single entry point to re-render all dynamic sections.
// Later steps can add their own render calls here.
// ============================================================

function refreshDashboard() {
  renderDashboardGreeting();
  renderDashboardKPIs();
  renderNotifBadge();
  const findings = window.CSPM_FINDINGS || CSPM_FINDINGS;
  renderSeverityDistribution(findings);
  renderSeverityMix(findings);
  renderFindingsTrend(findings);
  renderTopFindings(findings);
  renderRecentActivity(findings);
  renderFindingsByCloud(findings);
  renderComplianceByStandard(findings);
  renderOverallPosture(findings);
  renderSecurityModules(findings);
  refreshDashTable(findings);
}

const dashboardScanApiOrigin = window.cspmApiOrigin();

async function dashboardScanApi(path, options = {}) {
  const response = await fetch(new URL(path, dashboardScanApiOrigin), {
    credentials: "include",
    cache: "no-store",
    ...options
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status}).`);
  return payload;
}

function applyDashboardScanResult(kind, payload) {
  const sources = {
    iam: { source: "live-iam-scan", domain: "IAM", storageKey: "cspm-live-iam-scan" },
    network: { source: "live-network-scan", domain: "NETWORK", storageKey: "cspm-live-network-scan" },
    data: { source: "live-data-scan", domain: "DATA", storageKey: "cspm-live-data-scan" }
  };
  const source = sources[kind];
  if (!source || payload?.source !== source.source || !Array.isArray(payload.findings)) {
    throw new Error(`The ${kind} scan returned an invalid result.`);
  }
  const findings = window.CSPMShared.getFindings();
  for (let index = findings.length - 1; index >= 0; index -= 1) {
    const domain = String(findings[index].domain || findings[index].category || "").toUpperCase();
    if (domain.includes(source.domain)) findings.splice(index, 1);
  }
  payload.findings.forEach((finding) => findings.push(finding));
  try {
    window.localStorage.setItem(source.storageKey, JSON.stringify(payload));
  } catch (error) {
    console.error(`Unable to persist the live ${kind} scan in browser storage:`, error);
    return ` ${kind} results will remain visible only until this page is reloaded.`;
  }
  return "";
}

async function startDashboardScan(task) {
  const options = { method: "POST" };
  if (task.body) {
    options.headers = { "Content-Type": "application/json" };
    options.body = JSON.stringify(task.body);
  }
  const payload = await dashboardScanApi(`/api/${task.kind}/scans`, options);
  return { ...task, status: payload.status };
}

async function waitForDashboardScan(task) {
  let status = task.status;
  while (status?.state === "RUNNING") {
    await new Promise((resolve) => window.setTimeout(resolve, 1000));
    const payload = await dashboardScanApi(`/api/${task.kind}/status`);
    status = payload.status;
  }
  const successfulStates = task.kind === "network" ? ["SUCCEEDED", "PARTIAL"] : ["SUCCEEDED"];
  if (!successfulStates.includes(status?.state)) {
    throw new Error(status?.error || `${task.label} scan failed.`);
  }
  const result = await dashboardScanApi(`/api/${task.kind}/results`);
  return { task, status, result };
}

async function runAllDashboardScans() {
  const button = document.getElementById("scanAllResourcesBtn");
  const statusNode = document.getElementById("scanAllResourcesStatus");
  if (!button || !statusNode || button.disabled) return;
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  statusNode.dataset.state = "running";
  statusNode.textContent = "Preparing scans...";

  try {
    const cloudState = await dashboardScanApi("/api/auth/cloud-config");
    const configurations = cloudState.configurations || {};
    const connectedProviders = ["aws", "azure", "gcp"].filter((provider) => configurations[provider]);
    if (!connectedProviders.length) {
      throw new Error("Connect a cloud account in Settings > Cloud Connections before scanning.");
    }

    const awsReady = configurations.aws &&
      (configurations.aws.credential_mode !== "direct" || cloudState.aws_credentials_available === true);
    const scanProviders = connectedProviders.filter((provider) => provider !== "aws" || awsReady);
    const tasks = [];
    const notices = [];
    if (configurations.aws && awsReady) {
      tasks.push({ kind: "iam", label: "IAM" }, { kind: "data", label: "Data" });
    } else if (configurations.aws) {
      notices.push("AWS scans skipped: re-enter the direct AWS keys in Settings.");
    }
    if (scanProviders.length) {
      tasks.push({
        kind: "network",
        label: "Network",
        body: { provider: scanProviders.length === 1 ? scanProviders[0] : "all" }
      });
    }
    if (!tasks.length) {
      throw new Error(notices.join(" ") || "No configured cloud scans are available.");
    }

    statusNode.textContent = `Starting ${tasks.map((task) => task.label).join(", ")} scans...`;
    const starts = await Promise.all(tasks.map(async (task) => {
      try {
        return await startDashboardScan(task);
      } catch (error) {
        return { ...task, error: error instanceof Error ? error.message : `${task.label} scan could not start.` };
      }
    }));
    const started = starts.filter((task) => !task.error);
    if (started.length) {
      statusNode.textContent = `Scanning ${started.map((task) => task.label).join(", ")}...`;
    }
    const outcomes = await Promise.all(started.map(async (task) => {
      try {
        return await waitForDashboardScan(task);
      } catch (error) {
        return { task, error: error instanceof Error ? error.message : `${task.label} scan failed.` };
      }
    }));

    const messages = notices.slice();
    let hasIssue = notices.length > 0;
    for (const task of starts.filter((item) => item.error)) {
      messages.push(`${task.label}: ${task.error}`);
      hasIssue = true;
    }
    for (const outcome of outcomes) {
      if (outcome.error) {
        messages.push(`${outcome.task.label}: ${outcome.error}`);
        hasIssue = true;
        continue;
      }
      let persistenceNotice;
      try {
        persistenceNotice = applyDashboardScanResult(outcome.task.kind, outcome.result);
      } catch (error) {
        messages.push(`${outcome.task.label}: ${error instanceof Error ? error.message : "Could not apply scan results."}`);
        hasIssue = true;
        continue;
      }
      const findingCount = outcome.result.findings.length;
      if (outcome.status.state === "PARTIAL") {
        messages.push(`${outcome.task.label} partial (${findingCount} findings): ${outcome.status.error || "limited coverage"}.${persistenceNotice}`);
        hasIssue = true;
      } else {
        messages.push(`${outcome.task.label} complete (${findingCount} findings).${persistenceNotice}`);
        if (persistenceNotice) hasIssue = true;
      }
    }
    refreshDashboard();
    statusNode.dataset.state = hasIssue ? "warning" : "ready";
    statusNode.textContent = messages.join(" ");
  } catch (error) {
    statusNode.dataset.state = "error";
    statusNode.textContent = error instanceof Error ? error.message : "Unable to run cloud scans.";
  } finally {
    button.disabled = false;
    button.removeAttribute("aria-busy");
  }
}


// ============================================================
// THEME
// Preserved exactly from original script.js
// ============================================================

function updateThemeButton() {

  const button = document.getElementById("themeToggle");

  if (!button) {
    return;
  }

  const dark = document.body.classList.contains("dark-mode");

  button.innerHTML = (dark ? ICONS.sun : ICONS.moon) + '<span>' + (dark ? "Light" : "Dark") + '</span>';

}


function loadTheme() {
  if (window.CSPMSettings) window.CSPMSettings.applyCSPMTheme(window.CSPMSettings.getCSPMSettings().theme);
  else if (localStorage.getItem("cspm-theme") === "dark") document.body.classList.add("dark-mode");
  updateThemeButton();

}


function toggleTheme() {
  const dark = document.body.classList.contains("dark-mode");
  const theme = dark ? "light" : "dark";
  if (window.CSPMSettings) {
    window.CSPMSettings.saveCSPMSettings({ theme });
    window.CSPMSettings.applyCSPMTheme(theme);
  } else {
    document.body.classList.toggle("dark-mode");
    localStorage.setItem("cspm-theme", theme);
  }
  updateThemeButton();

}



// ============================================================
// HEADER BUTTON EVENTS
// ============================================================

// Theme toggle
const themeButton = document.getElementById("themeToggle");
if (themeButton) {
  themeButton.addEventListener("click", toggleTheme);
}


// Refresh — re-renders all KPIs and plays spin animation
const refreshBtn = document.getElementById("refreshBtn");
if (refreshBtn) {
  refreshBtn.addEventListener("click", () => {
    refreshBtn.classList.add("refreshing");

    // Remove class after animation completes (0.55 s defined in CSS)
    refreshBtn.addEventListener(
      "animationend",
      () => refreshBtn.classList.remove("refreshing"),
      { once: true }
    );

    refreshDashboard();
  });
}

const scanAllResourcesBtn = document.getElementById("scanAllResourcesBtn");
if (scanAllResourcesBtn) {
  scanAllResourcesBtn.addEventListener("click", runAllDashboardScans);
}


// Settings and Alerts are real page links in the dashboard header.
// Help remains disabled until a help surface is implemented.

const trendSelect = document.getElementById("trendPeriodSelect");
if (trendSelect) {
  trendSelect.addEventListener("change", () => {
    renderFindingsTrend(CSPM_FINDINGS);
  });
}
const trendLegend = document.getElementById("trendChartLegend");
if (trendLegend) {
  trendLegend.addEventListener("click", (event) => {
    const button = event.target.closest("[data-trend-severity]");
    if (!button) return;
    const severity = button.getAttribute("data-trend-severity");
    focusedTrendSeverity = focusedTrendSeverity === severity ? null : severity;
    applyTrendSeverityFocus();
  });
}



// ============================================================
// INITIALIZE
// ============================================================

// Public read-only API for pages that share the dashboard data and metrics.
window.CSPMShared = Object.freeze({
  getFindings: () => window.CSPM_FINDINGS || CSPM_FINDINGS,
  hasDataSource: () => CSPM_DATA_AVAILABLE,
  calcTotalFindings,
  calcOpenFindings,
  calcCriticalFindings,
  calcHighFindings,
  calcMonitoredResources,
  calcNotificationCount,
  calcComplianceScore,
  getComplianceData,
  getSeverityDistribution,
  getFindingsByCloud,
  getModuleStats,
  normalizeDomain,
  normalizeCloud,
  normalizeSeverity,
  normalizeStatus,
  isRiskFinding,
  isOpenFinding,
  getCSPMSettings: () => window.CSPMSettings?.getCSPMSettings?.() || { theme: "light", tablePageSize: 20, showNotificationBadge: true },
  saveCSPMSettings: (changes) => window.CSPMSettings?.saveCSPMSettings?.(changes) || false,
  resetCSPMSettings: () => window.CSPMSettings?.resetCSPMSettings?.() || false,
});

function evidenceText(value) {
  if (typeof value === "string") return value;
  if (value == null) return "";
  try { return JSON.stringify(value, null, 2); } catch (_) { return String(value); }
}

function fallbackFindingRemediation(finding) {
  const title = String(finding.finding || "").toLower();
  if (/mfa|multi-factor/.test(title)) return "Require MFA for the affected identity, verify recovery factors, and review sign-in activity.";
  if (/wildcard|excessive permission|administrative/.test(title)) return "Replace wildcard or excessive permissions with the least-privilege actions and resources required for the workload.";
  if (/public|internet|ssh|inbound|security group/.test(title)) return "Restrict public exposure to approved sources, remove direct administrative access, and verify network policy changes.";
  if (/encrypt|encryption/.test(title)) return "Enable encryption with an approved key policy, validate existing data at rest, and review key access.";
  if (/logging|cloudtrail|audit/.test(title)) return "Enable centralized audit logging, protect log storage from modification, and verify alert delivery.";
  if (/access key|credential|rotation/.test(title)) return "Rotate or deactivate the affected credential, update dependent workloads, and review key usage history.";
  return "Validate the finding evidence, apply the least-privilege or configuration correction for the affected resource, and re-run the relevant scan.";
}

async function openDashboardFindingDrawer(finding) {
  if (!finding) return;
  const drawer = document.getElementById("dashboardFindingDrawer");
  const backdrop = document.getElementById("dashboardDrawerBackdrop");
  if (!drawer || !backdrop) return;
  const evidence = evidenceText(finding.evidence) || "No evidence recorded.";
  const impact = `${normalizeSeverity(finding.severity)} severity risk on ${finding.resource_type || "the affected resource"} ${finding.resource_id || ""}.`;
  const fallback = fallbackFindingRemediation(finding);
  document.getElementById("dashboardDrawerTitle").textContent = finding.finding || finding.finding_id || "Finding";
  document.getElementById("dashboardDrawerContent").innerHTML =
    `<dl class="dashboard-drawer-meta">
      <div><dt>Finding ID</dt><dd>${String(finding.finding_id || "Not recorded").replace(/</g, "&lt;")}</dd></div>
      <div><dt>Affected resource</dt><dd>${String(finding.resource_id || "Not recorded").replace(/</g, "&lt;")}</dd></div>
      <div><dt>Security domain</dt><dd>${String(normalizeDomain(finding) || "Unspecified").replace(/</g, "&lt;")}</dd></div>
      <div><dt>Category</dt><dd>${String(finding.category || "Not recorded").replace(/</g, "&lt;")}</dd></div>
      <div><dt>Severity</dt><dd><span class="finding-badge badge-sev-${normalizeSeverity(finding.severity).toLowerCase()}">${normalizeSeverity(finding.severity)}</span></dd></div>
      <div><dt>Status</dt><dd>${String(normalizeStatus(finding.status)).replace(/</g, "&lt;")}</dd></div>
    </dl>
    <section class="dashboard-drawer-section"><h3>Description</h3><p>${String(finding.description || finding.finding || "No description recorded").replace(/</g, "&lt;")}</p></section>
    <section class="dashboard-drawer-section"><h3>Evidence and technical details</h3><pre>${evidence.replace(/</g, "&lt;")}</pre></section>
    <section class="dashboard-drawer-section"><h3>Potential security impact</h3><p>${impact.replace(/</g, "&lt;")}</p></section>
    <section class="dashboard-drawer-section"><h3>Recommended remediation</h3><p>${fallback.replace(/</g, "&lt;")}</p></section>
    <section class="dashboard-drawer-section ai-remediation-section"><h3>Spidy AI recommendation</h3><div id="dashboardAiRecommendation" role="status"><span class="dashboard-ai-loading">Requesting finding-specific guidance…</span></div></section>`;
  drawer.classList.add("is-open");
  drawer.setAttribute("aria-hidden", "false");
  drawer.inert = false;
  backdrop.hidden = false;
  document.body.classList.add("drawer-open");
  document.getElementById("dashboardDrawerClose").focus();

  const apiOrigin = window.cspmApiOrigin();
  try {
    const response = await fetch(new URL("/api/aiml/retrieve-remediation", apiOrigin), {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        provider: finding.cloud || "Unknown",
        service: finding.service || finding.resource_type || "CSPM",
        resource_type: finding.resource_type || "Unknown",
        finding_id: finding.finding_id || null,
        resource_id: finding.resource_id || null,
        finding_title: finding.finding || null,
        finding_description: finding.description || finding.finding || null,
        observed_pattern: evidenceText(finding.evidence).slice(0, 4000),
        evidence: typeof finding.evidence === "object" && finding.evidence ? finding.evidence : { evidence: evidenceText(finding.evidence) },
        finding_category: finding.category || normalizeDomain(finding),
        top_k: 5
      })
    });
    const payload = await response.json();
    if (!response.ok) throw new Error(payload.error || "AI remediation unavailable");
    const result = payload.result || payload;
    const records = Array.isArray(result.results) ? result.results : [];
    const target = document.getElementById("dashboardAiRecommendation");
    if (!target) return;
    if (records.length) {
      target.innerHTML = `<p class="ai-recommendation-label">AI-generated, advisory only — verify before use</p>` +
        records.slice(0, 3).map((item) => `<article><strong>${String(item.title || item.action || "Recommended action").replace(/</g,"&lt;")}</strong><p>${String(item.remediation || item.description || item.text || item.content || JSON.stringify(item)).replace(/</g,"&lt;")}</p></article>`).join("");
    } else {
      target.innerHTML = `<p class="ai-recommendation-label">AI service returned no matching recommendation. Verified fallback:</p><p>${fallback.replace(/</g,"&lt;")}</p>`;
    }
  } catch (error) {
    const target = document.getElementById("dashboardAiRecommendation");
    if (target) target.innerHTML = `<p class="ai-recommendation-label">AI unavailable or timed out. Verified fallback:</p><p>${fallback.replace(/</g,"&lt;")}</p>`;
  }
}

function closeDashboardFindingDrawer() {
  const drawer = document.getElementById("dashboardFindingDrawer");
  const backdrop = document.getElementById("dashboardDrawerBackdrop");
  if (!drawer || !drawer.classList.contains("is-open")) return;
  drawer.classList.remove("is-open");
  drawer.setAttribute("aria-hidden", "true");
  drawer.inert = true;
  if (backdrop) backdrop.hidden = true;
  document.body.classList.remove("drawer-open");
}

document.addEventListener("click", function(event) {
  const target = event.target.closest("[data-dashboard-finding-index]");
  if (target) {
    const index = Number(target.dataset.dashboardFindingIndex);
    const finding = (window.CSPM_FINDINGS || [])[index];
    if (finding) openDashboardFindingDrawer(finding);
  }
});
document.addEventListener("keydown", function(event) {
  if (event.key === "Escape") {
    closeDashboardFindingDrawer();
    return;
  }
  if (event.key !== "Enter" && event.key !== " ") return;
  const target = event.target.closest("[data-dashboard-finding-index]");
  if (target) {
    event.preventDefault();
    const index = Number(target.dataset.dashboardFindingIndex);
    const finding = (window.CSPM_FINDINGS || [])[index];
    if (finding) openDashboardFindingDrawer(finding);
  }
});
document.addEventListener("DOMContentLoaded", function() {
  document.getElementById("dashboardDrawerClose")?.addEventListener("click", closeDashboardFindingDrawer);
  document.getElementById("dashboardDrawerBackdrop")?.addEventListener("click", closeDashboardFindingDrawer);
});

loadTheme();
if (document.getElementById("dashboardKpiRow")) refreshDashboard();



// ============================================================
// PREMIUM VISUAL ENHANCEMENTS
// Added by premium upgrade. Does NOT modify any data logic.
// ============================================================


// ------------------------------------------------------------
// COUNT-UP ANIMATION
// Animates numeric KPI values from 0 to their actual value
// on page load and after refresh. Uses CSS custom property
// for duration so reduced-motion is respected via CSS.
// ------------------------------------------------------------

function animateCountUp(el, targetValue, suffix, duration) {
  if (!el) return;

  // Respect reduced-motion preference
  var prefersReduced = window.matchMedia &&
    window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  if (prefersReduced || isNaN(targetValue) || targetValue === 0) {
    el.textContent = targetValue + (suffix || '');
    return;
  }

  var start     = 0;
  var startTime = null;
  var dur       = duration || 600;

  function step(timestamp) {
    if (!startTime) startTime = timestamp;
    var progress = Math.min((timestamp - startTime) / dur, 1);
    // Ease-out cubic
    var eased = 1 - Math.pow(1 - progress, 3);
    var current = Math.round(eased * targetValue);
    el.textContent = current + (suffix || '');
    if (progress < 1) {
      requestAnimationFrame(step);
    }
  }

  requestAnimationFrame(step);
}


// Patch renderDashboardKPIs to trigger count-up after injection
var _origRenderKPIs = renderDashboardKPIs;
renderDashboardKPIs = function() {
  _origRenderKPIs();

  // Run count-up on each .dashboard-kpi-value element
  var container = document.getElementById('dashboardKpiRow');
  if (!container) return;

  var valueEls = container.querySelectorAll('.dashboard-kpi-value');
  valueEls.forEach(function(el) {
    var raw = el.textContent.trim();
    var isPercent = raw.indexOf('%') !== -1;
    var numStr = raw.replace('%', '').replace(/,/g, '');
    var num = parseFloat(numStr);

    if (!isNaN(num) && num > 0 && document.visibilityState === "visible") {
      el.textContent = '0' + (isPercent ? '%' : '');
      animateCountUp(el, num, isPercent ? '%' : '', 700);
    }
  });
};


// ------------------------------------------------------------
// CLOUD BAR ACCENT COLORS
// Adds provider-specific gradient class to each bar fill
// after renderFindingsByCloud injects HTML.
// ------------------------------------------------------------

var _origRenderCloud = renderFindingsByCloud;
renderFindingsByCloud = function(findings) {
  _origRenderCloud(findings);

  var container = document.getElementById('cloudFindingsList');
  if (!container) return;

  var fills = container.querySelectorAll('.dashboard-bar-fill');
  fills.forEach(function(fill, i) {
    var row = fill.closest('.dashboard-bar-row');
    if (!row) return;

    var name = (row.dataset.cloud || '').trim().toUpperCase();
    var width = fill.style.width;
    var isEmpty = !width || width === '0%' || width === '0';

    // Remove any existing bar-fill classes
    fill.classList.remove('bar-fill-aws', 'bar-fill-azure', 'bar-fill-gcp', 'bar-fill-other', 'bar-fill-zero');

    if (isEmpty) {
      fill.classList.add('bar-fill-zero');
    } else if (name === 'AWS') {
      fill.classList.add('bar-fill-aws');
    } else if (name === 'AZURE') {
      fill.classList.add('bar-fill-azure');
    } else if (name === 'GCP') {
      fill.classList.add('bar-fill-gcp');
    } else {
      fill.classList.add('bar-fill-other');
    }

    // Animate bar from 0 to its target width
    var target = fill.style.width;
    fill.style.width = '0%';
    requestAnimationFrame(function() {
      requestAnimationFrame(function() {
        fill.style.width = target;
      });
    });
  });
};


// ------------------------------------------------------------
// TOP FINDINGS SEVERITY LEFT INDICATOR
// Adds .finding-left-{severity} to each .top-finding-item
// so the ::before pseudo-element picks up the correct color.
// ------------------------------------------------------------

var _origRenderTopFindings = renderTopFindings;
renderTopFindings = function(findings) {
  _origRenderTopFindings(findings);

  var listEl = document.getElementById('topFindingsList');
  if (!listEl) return;

  var items = listEl.querySelectorAll('.top-finding-item');
  items.forEach(function(item) {
    var badge = item.querySelector('.finding-badge');
    if (!badge) return;

    var sev = badge.textContent.trim().toLowerCase();
    item.classList.remove('finding-left-critical', 'finding-left-high', 'finding-left-medium', 'finding-left-low');

    if (['critical', 'high', 'medium', 'low'].indexOf(sev) !== -1) {
      item.classList.add('finding-left-' + sev);
    }
  });
};


// ------------------------------------------------------------
// OVERALL POSTURE — ENHANCED VISUAL RING
// Replaces the plain percentage text with an SVG arc ring
// that fills to the actual compliance percentage.
// Data comes from the existing getComplianceData() function.
// ------------------------------------------------------------

var _origRenderOverallPosture = renderOverallPosture;
renderOverallPosture = function(findings) {
  var container = document.getElementById('overallPostureContent');
  if (!container) return;

  var data      = getComplianceData(findings);
  var score     = data.generic.score;
  var passed    = data.generic.passed;
  var evaluated = data.generic.evaluated;

  var color = score >= 70 ? 'var(--pass)' : score >= 50 ? 'var(--medium)' : 'var(--high)';

  // Compact inline posture summary — no giant ring
  var html =
    '<div style="display:flex; align-items:center; gap:12px;">' +
      // Small circular score
      '<div style="width:52px; height:52px; border-radius:50%; background:conic-gradient(' + color + ' ' + (score * 3.6) + 'deg, var(--border-soft) 0deg); display:flex; align-items:center; justify-content:center; flex-shrink:0;">' +
        '<div style="width:38px; height:38px; border-radius:50%; background:var(--surface); display:flex; align-items:center; justify-content:center;">' +
          '<span style="font-size:11px; font-weight:750; color:' + color + ';">' + score + '%</span>' +
        '</div>' +
      '</div>' +
      // Text
      '<div style="display:flex; flex-direction:column; gap:2px;">' +
        '<span style="font-size:12.5px; font-weight:700; color:var(--ink-strong);">Overall: ' + score + '% compliant</span>' +
        '<span style="font-size:11px; color:var(--muted);">' + passed + ' passed of ' + evaluated + ' evaluated</span>' +
        '<span style="font-size:10.5px; color:var(--muted-light);">Based on current scan</span>' +
      '</div>' +
    '</div>';

  container.innerHTML = html;
};


// The enhanced posture renderer is installed after the base initializer.
// Run it once now so the initial load uses the compact gauge presentation.
renderOverallPosture(CSPM_FINDINGS);


// ============================================================
// 60FPS SCROLL REVEAL OBSERVER (Glassy V24 Choreography)
// ============================================================
(function initScrollReveal() {
  if (typeof window === "undefined" || !("IntersectionObserver" in window)) return;
  const setup = () => {
    const targets = document.querySelectorAll(".content > section, .content > .panel");
    if (!targets.length) return;
    const io = new IntersectionObserver((entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          io.unobserve(entry.target);
        }
      });
    }, { threshold: 0.06, rootMargin: "0px 0px -24px 0px" });

    targets.forEach((el, idx) => {
      // Keep above-the-fold sections visible immediately
      if (idx < 2) {
        el.classList.add("is-visible");
      } else {
        el.classList.add("scroll-reveal");
        io.observe(el);
      }
    });
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", setup, { once: true });
  } else {
    setup();
  }
})();
