// SPDX-License-Identifier: GPL-3.0-or-later
/* === Overview workspace dashboard ===
   A compact operational read of the report already in memory: system facts,
   assessment completeness, module summaries, priority findings and activity.
   All numbers come from the report's own assessment/checkOutcomes/findings;
   a missing score or empty findings list is never presented as clean. */

let overviewBound = false;

function fmtOverviewWhen(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

function overviewCatalogEntry(checkId) {
  try {
    if (Array.isArray(checkCatalog)) {
      const hit = checkCatalog.find((c) => c && c.id === checkId);
      if (hit) return hit;
    }
  } catch {}
  const fb = DIAG_CHECK_FALLBACK[checkId];
  return fb ? { id: checkId, title: fb.title, category: fb.category } : null;
}

function overviewCategoryLabel(checkId) {
  let cat = null;
  try { cat = checksCategoryMap && checksCategoryMap.get(checkId); } catch {}
  if (!cat) {
    const meta = overviewCatalogEntry(checkId);
    if (meta && meta.category) cat = meta.category;
  }
  return cat ? (CATEGORY_LABELS[cat] || cat) : null;
}

/* === Plain-language health verdict ===
   The first thing on Overview: does this machine have a problem, and if the
   score is withheld, why — without requiring the user to decode outcome codes. */
function overviewVerdictModel(data) {
  const d = data || {};
  const findings = Array.isArray(d.findings) ? d.findings.filter((f) => f && typeof f === "object") : [];
  const high = findings.filter((f) => f.severity === "high");
  const medium = findings.filter((f) => f.severity === "medium");
  const info = findings.filter((f) => f.severity === "info");
  const complete = assessmentComplete(d);
  const auth = complete && d.scoreStatus === "AUTHORITATIVE" &&
    typeof d.score === "number" && Number.isFinite(d.score);
  const hasOutcomes = Array.isArray(d.checkOutcomes);
  const attention = overviewAttentionItems(d);
  const stateCounts = {};
  for (const item of attention) stateCounts[item.state] = (stateCounts[item.state] || 0) + 1;
  const unknownCount = stateCounts.UNKNOWN || 0;
  const incomplete = !complete || !auth || attention.length > 0 || !hasOutcomes;

  let tone, title, text;
  if (high.length > 0) {
    tone = "critical";
    title = "Needs attention now";
    text = high.length + " high-priority issue" + (high.length === 1 ? "" : "s") +
      " and " + medium.length + " warning" + (medium.length === 1 ? "" : "s") + " found.";
  } else if (medium.length > 0) {
    tone = "warn";
    title = "Issues need review";
    text = medium.length + " warning" + (medium.length === 1 ? "" : "s") +
      " found, with no high-priority issues.";
  } else if (incomplete) {
    tone = "warn";
    title = "Cannot confirm the machine is healthy";
    text = "No high or medium findings are listed, but the evidence is incomplete — this is not a clean result.";
  } else if (info.length > 0) {
    tone = "ok";
    title = "No high or medium issues";
    text = info.length + " informational note" + (info.length === 1 ? "" : "s") + " only" +
      (auth ? " · score " + d.score + "/100." : ".");
  } else {
    tone = "ok";
    title = "No problems found";
    text = "All checks completed with complete evidence" + (auth ? " · score " + d.score + "/100." : ".");
  }

  const evidenceParts = [];
  if (stateCounts.PARTIAL) evidenceParts.push(stateCounts.PARTIAL + " partial");
  if (stateCounts.UNAVAILABLE) evidenceParts.push(stateCounts.UNAVAILABLE + " unavailable");
  if (unknownCount) evidenceParts.push(unknownCount + " unknown/legacy");
  if (stateCounts.INVALID_RESULT) evidenceParts.push(stateCounts.INVALID_RESULT + " invalid");
  if (stateCounts.ERROR) evidenceParts.push(stateCounts.ERROR + " errored");
  if (stateCounts.TIMEOUT) evidenceParts.push(stateCounts.TIMEOUT + " timed out");
  if (stateCounts.ABORTED) evidenceParts.push(stateCounts.ABORTED + " aborted");

  let evidence = "";
  if (!hasOutcomes || (hasOutcomes && d.checkOutcomes.length === 0)) {
    evidence = "Check outcomes are missing from this report, so completeness cannot be verified.";
  } else if (incomplete) {
    const why = evidenceParts.length ? " (" + evidenceParts.join(" · ") + ")" : "";
    evidence = "Evidence is incomplete" + why + "; the health score is withheld instead of showing a misleading number." +
      (unknownCount ? " UNKNOWN/legacy means an older check format without completeness metadata — not a failure." : "");
  } else if (auth) {
    evidence = "Assessment complete · coverage " + String((d.assessment && d.assessment.coverage) || "FULL").toLowerCase() +
      " · score " + d.score + "/100.";
  }
  return {
    tone, title, text, evidence,
    attention: attention.length > 0,
    incomplete,
    score: auth ? d.score : null,
    scoreStatus: auth ? "AUTHORITATIVE" : String(d.scoreStatus || (typeof d.score === "number" ? "UNVERIFIED" : "UNAVAILABLE")).toUpperCase(),
  };
}

function overviewVerdictHtml(data) {
  const m = overviewVerdictModel(data);
  const scoreBlock = m.score !== null
    ? '<div class="ov-verdict-score" aria-label="Health score ' + esc(String(m.score)) + ' of 100">' +
        '<span class="ov-verdict-score-num">' + esc(String(m.score)) + '</span><span class="ov-verdict-score-out">/100</span>' +
        '<span class="ov-verdict-score-k">Health score</span></div>'
    : '<div class="ov-verdict-score is-withheld" aria-label="Health score withheld">' +
        '<span class="ov-withheld">' + esc(m.scoreStatus) + '</span>' +
        '<span class="ov-verdict-score-k">Not authoritative</span></div>';
  return '<section class="ov-verdict tone-' + esc(m.tone) + '" aria-label="Health summary" data-verdict="' + esc(m.tone) + '">' +
    '<div class="ov-verdict-main">' +
      '<div class="ov-verdict-kicker">Health summary</div>' +
      '<h2 class="ov-verdict-title">' + esc(m.title) + "</h2>" +
      '<p class="ov-verdict-text">' + esc(m.text) + "</p>" +
      (m.evidence ? '<p class="ov-verdict-evidence">' + esc(m.evidence) + "</p>" : "") +
      '<div class="ov-verdict-instruments">' +
        severityMeterHtml((data || {}).findings, { label: "Finding severity while reading this report" }) +
        outcomeCoverageHtml((data || {}).checkOutcomes) +
      "</div>" +
    "</div>" +
    '<div class="ov-verdict-side">' +
      scoreBlock +
      '<div class="ov-verdict-actions"><button type="button" class="toolbtn" data-goto-view="checks">' +
        (m.attention ? "Review findings" : "Open Diagnostics") + "</button></div>" +
    "</div>" +
  "</section>";
}

/* === System summary === */

function overviewSystemSummaryHtml(data) {
  const d = data || {};
  const sys = d.system && typeof d.system === "object" ? d.system : {};
  const osRelease = sys.osRelease && typeof sys.osRelease === "object" ? sys.osRelease : {};
  const osName = sys.distro ||
    [osRelease.NAME, osRelease.VERSION_ID].filter(Boolean).join(" ") ||
    "Not reported";
  const hostname = sys.hostname || "Not reported";
  const kernel = sys.kernel || "Not reported";
  const arch = sys.arch || "Not reported";
  const profile = sys.kind || (d.identity && d.identity.profileId) || "Not reported";
  const hw = [];
  if (sys.cpuModel) hw.push(String(sys.cpuModel));
  if (sys.cores != null && sys.cores !== "" && sys.cores !== "unknown") hw.push(String(sys.cores) + " cores");
  const mem = typeof fmtGB === "function" ? fmtGB(sys.memTotalBytes) : null;
  if (mem) hw.push(mem);
  const session = [sys.desktop, sys.sessionType].filter(Boolean).join(" · ");
  const lastRun = d.generatedAt || null;
  const row = (label, value, title) =>
    '<div class="ov-fact"><span class="ov-fact-k">' + esc(label) + '</span>' +
    '<span class="ov-fact-v"' + (title ? ' title="' + esc(title) + '"' : "") + ">" + esc(value) + "</span></div>";
  return '<section class="ov-panel ov-system" aria-label="System summary">' +
    '<div class="ov-sec-head"><h2>System</h2>' +
    '<button type="button" class="ov-link" data-goto-view="system">System details</button></div>' +
    '<div class="ov-facts">' +
      row("Hostname", String(hostname)) +
      row("Operating system", String(osName)) +
      row("Kernel", String(kernel)) +
      row("Architecture", String(arch)) +
      row("Profile", String(profile)) +
      row("Hardware", hw.length ? hw.join(" · ") : "Not reported") +
      (session ? row("Session", session) : "") +
      row("Last diagnostic", lastRun ? fmtOverviewWhen(lastRun) : "Not reported", lastRun ? String(lastRun) : "") +
    "</div></section>";
}

/* === Assessment summary (numeric score only when AUTHORITATIVE) === */

function overviewAssessmentBodyHtml(data) {
  const d = data || {};
  const a = d.assessment && typeof d.assessment === "object" ? d.assessment : null;
  const complete = !!(a && a.status === "COMPLETE");
  const authoritative = complete && d.scoreStatus === "AUTHORITATIVE" &&
    typeof d.score === "number" && Number.isFinite(d.score);
  const status = a && a.status ? String(a.status) : "Not reported";
  const coverage = a && a.coverage ? String(a.coverage) : "Not reported";
  const scopeKind = a && a.scopeKind ? String(a.scopeKind) : "Not reported";
  const scoreStatus = d.scoreStatus ? String(d.scoreStatus) : "Not reported";
  let scoreLabel;
  if (d.scoreStatus && d.scoreStatus !== "AUTHORITATIVE") scoreLabel = String(d.scoreStatus);
  else if (typeof d.score === "number") scoreLabel = "UNVERIFIED";
  else scoreLabel = "UNAVAILABLE";
  const scoreBlock = authoritative
    ? '<div class="ov-score"><span class="ov-score-num">' + esc(String(d.score)) + '</span><span class="ov-score-out">/100</span></div>'
    : '<div class="ov-score withheld"><span class="ov-withheld">' + esc(scoreLabel) + "</span></div>";

  const countsHtml = a && a.counts
    ? assessmentCountsLine(a.counts) || '<span class="ab-muted">not reported</span>'
    : '<span class="ab-muted">not reported</span>';
  const reasons = Array.isArray(d.scoreReasons) ? d.scoreReasons : [];
  const reasonsHtml = reasons.length
    ? reasons.map((r) => scoreReasonChip(typeof r === "string" ? r : r && r.code)).join("")
    : '<span class="ab-muted">none supplied</span>';
  // The banner (when shown) already carries the reasons and counts; keep the
  // summary rows only when the banner is hidden so nothing is duplicated.
  const bannerHidden = complete && String(d.scoreStatus || "") === "AUTHORITATIVE";

  const identity = d.identity && typeof d.identity === "object" ? d.identity : null;
  let identityHtml;
  if (identity) {
    if (identity.available === false) {
      identityHtml = '<span class="ov-id unavailable">Unavailable' +
        (identity.reason ? " — " + esc(String(identity.reason)) : "") + "</span>";
    } else if (identity.evidenceIdentity) {
      identityHtml = '<code class="ov-hash">' + esc(String(identity.evidenceIdentity)) + "</code>";
    } else {
      identityHtml = '<span class="ab-muted">not reported</span>';
    }
  } else {
    identityHtml = '<span class="ab-muted">not reported</span>';
  }
  const catalogHtml = d.catalogVersion
    ? '<code class="ov-hash">' + esc(String(d.catalogVersion)) + "</code>"
    : '<span class="ab-muted">not reported</span>';

  const row = (label, value) =>
    '<div class="ov-fact"><span class="ov-fact-k">' + esc(label) + '</span><span class="ov-fact-v">' + value + "</span></div>";
  return '<div class="ov-sec-head"><h2>Assessment</h2>' +
    '<button type="button" class="ov-link" data-goto-view="history">History</button></div>' +
    '<div class="ov-assessment-top">' + scoreBlock +
      '<div class="ov-assessment-badges"><span class="ov-pill" data-assessment="' + esc(status.toLowerCase()) + '">Assessment ' + esc(status) + "</span>" +
      '<span class="ov-pill">Score ' + esc(scoreStatus) + "</span></div></div>" +
    '<div class="ov-facts ov-assessment-facts">' +
      row("Coverage", esc(coverage)) +
      row("Scope", esc(scopeKind)) +
      (bannerHidden ? row("Assessment counts", countsHtml) : "") +
      (bannerHidden ? row("Score reasons", reasonsHtml) : "") +
    "</div>" +
    '<details class="ov-provenance-details"><summary>Identity &amp; provenance</summary>' +
      '<div class="ov-facts ov-provenance-facts">' +
        row("Evidence identity", identityHtml) +
        row("Catalog provenance", catalogHtml) +
      "</div>" +
    "</details>";
}

/* === Module summaries === */

const OVERVIEW_MODULE_DEFS = [
  { key: "security", label: "Security", view: "security", moduleId: "security", action: "Open Security" },
  { key: "infrastructure", label: "Infrastructure", view: "infrastructure", moduleId: "infrastructure", action: "Open Infrastructure" },
  {
    key: "performance", label: "Performance", view: "performance", action: "Open Performance",
    checks: ["memory", "load", "disk", "inodes", "fs", "raid", "containerdisk", "cache", "zram", "oom", "processes", "thermal", "gpu", "gpu-errors", "gpu-usage", "max-map-count", "fds", "performance"],
    categories: ["performance"],
  },
  {
    key: "network", label: "Network", view: "network", action: "Open Network",
    checks: ["network", "ntp", "wifi", "ports"], categories: ["network"],
  },
  { key: "diagnostics", label: "Diagnostics", view: "checks", allChecks: true, action: "Open Diagnostics" },
];

function overviewSummarizeRecords(records) {
  const stateCounts = {};
  const severityCounts = { high: 0, medium: 0, info: 0 };
  for (const rec of records) {
    const state = rec.outcome && rec.outcome.state ? rec.outcome.state : "UNKNOWN";
    stateCounts[state] = (stateCounts[state] || 0) + 1;
    for (const f of rec.findings || []) {
      if (f && f.severity in severityCounts) severityCounts[f.severity] += 1;
    }
  }
  const applicable = records.filter((r) => !r.outcome || r.outcome.state !== "NOT_APPLICABLE");
  const allPass = applicable.length > 0 && applicable.every((r) =>
    r.outcome && r.outcome.state === "PASS" && r.outcome.evidenceComplete === true);
  const allComplete = applicable.length > 0 && applicable.every((r) =>
    r.outcome && (r.outcome.state === "PASS" || r.outcome.state === "FINDINGS") && r.outcome.evidenceComplete === true);
  const allNotApplicable = records.length > 0 && records.every((r) => r.outcome && r.outcome.state === "NOT_APPLICABLE");
  const allSkippedOrNa = records.length > 0 && records.every((r) =>
    r.outcome && (r.outcome.state === "SKIPPED" || r.outcome.state === "NOT_APPLICABLE"));
  const hasIncomplete = records.some((r) => outcomeNeedsAttention(r.outcome));
  const reportedWithoutFindings = records.some((r) => r.outcome && r.outcome.state === "FINDINGS" && (!r.findings || r.findings.length === 0));
  const hasHighMedium = severityCounts.high + severityCounts.medium > 0;
  const totalFindings = records.reduce((n, r) => n + (r.findings ? r.findings.length : 0), 0);
  let status = "unknown";
  if (records.length === 0) status = "unknown";
  else if (hasHighMedium) status = "attention";
  else if (allNotApplicable || allSkippedOrNa) status = "not-applicable";
  else if (allPass) status = "pass";
  else if (allComplete) status = "complete";
  else if (hasIncomplete || !allComplete) status = "incomplete";
  return {
    totalChecks: records.length,
    applicableChecks: applicable.length,
    stateCounts,
    severityCounts,
    totalFindings,
    reportedWithoutFindings,
    hasHighMedium,
    hasIncomplete,
    allComplete,
    allPass,
    noData: records.length === 0,
    legacy: records.some((r) => r.legacy),
    status,
    checks: records.map((r) => ({ id: r.id, state: r.outcome && r.outcome.state ? r.outcome.state : "UNKNOWN" })),
  };
}

function overviewFindingCheckIds(data) {
  const ids = new Set();
  for (const f of (data && data.findings) || []) {
    if (!f || typeof f !== "object") continue;
    if (f.check) ids.add(f.check);
    if (Array.isArray(f.children)) {
      for (const child of f.children) if (child && child.check) ids.add(child.check);
    }
  }
  return ids;
}

function overviewGenericModule(def, data) {
  const d = data || {};
  const hasOutcomes = Array.isArray(d.checkOutcomes);
  const outcomes = hasOutcomes ? d.checkOutcomes.filter((o) => o && typeof o.check === "string") : [];
  const errorMap = new Map();
  for (const e of d.checkErrors || []) if (e && typeof e.check === "string") errorMap.set(e.check, e);
  const skippedMap = new Map();
  for (const s of d.skippedChecks || []) if (s && typeof s.id === "string") skippedMap.set(s.id, s);
  const matches = (id) => {
    if (def.allChecks) return true;
    if (Array.isArray(def.checks) && def.checks.includes(id)) return true;
    const meta = overviewCatalogEntry(id);
    return !!(meta && Array.isArray(def.categories) && def.categories.includes(meta.category));
  };
  const records = [];
  const seen = new Set();
  for (const o of outcomes) {
    if (!matches(o.check) || seen.has(o.check)) continue;
    seen.add(o.check);
    records.push({
      id: o.check,
      outcome: o,
      findings: sortFindingsBySeverity(collectModuleFindingsForCheck(d, o.check)),
      legacy: false,
    });
  }
  for (const id of overviewFindingCheckIds(d)) {
    if (seen.has(id) || !matches(id)) continue;
    seen.add(id);
    const findings = sortFindingsBySeverity(collectModuleFindingsForCheck(d, id));
    records.push({
      id,
      outcome: {
        check: id,
        state: "UNKNOWN",
        reasons: [{ code: hasOutcomes ? "OUTCOME_NOT_IN_REPORT" : "LEGACY_NO_COMPLETENESS_CLAIM" }],
        findings: [],
        findingsCount: 0,
        invalidFindingCount: 0,
        evidenceComplete: null,
        synthetic: true,
      },
      findings,
      legacy: !hasOutcomes,
    });
  }
  for (const [id, err] of errorMap) {
    if (seen.has(id) || !matches(id)) continue;
    seen.add(id);
    const reasonCode = err.reasonCode || "CHECK_THREW";
    records.push({
      id,
      outcome: {
        check: id,
        state: reasonCode === "CHECK_DEADLINE" ? "TIMEOUT" : "ERROR",
        reasons: [{ code: reasonCode }],
        findings: [],
        findingsCount: 0,
        invalidFindingCount: 0,
        evidenceComplete: false,
        synthetic: true,
      },
      findings: [],
      legacy: false,
      errorText: String(err.error || ""),
    });
  }
  for (const [id] of skippedMap) {
    if (seen.has(id) || !matches(id)) continue;
    seen.add(id);
    records.push({
      id,
      outcome: {
        check: id,
        state: "SKIPPED",
        reasons: [{ code: "SKIPPED_ON_ATOMIC" }],
        findings: [],
        findingsCount: 0,
        invalidFindingCount: 0,
        evidenceComplete: false,
        synthetic: true,
      },
      findings: [],
      legacy: false,
    });
  }
  const summary = overviewSummarizeRecords(records);
  if (!hasOutcomes && records.length === 0) summary.legacy = true;
  return { key: def.key, label: def.label, view: def.view, action: def.action, summary, noData: summary.noData, legacy: summary.legacy, source: "generic" };
}

function buildOverviewModuleModels(data) {
  return OVERVIEW_MODULE_DEFS.map((def) => {
    if (def.moduleId) {
      const model = buildModuleModel(def.moduleId, data || {});
      if (!model) return null;
      return {
        key: def.key, label: def.label, view: def.view, action: def.action,
        summary: model.summary, checks: model.checks, noData: false,
        legacy: model.summary.legacy, source: "module",
      };
    }
    return overviewGenericModule(def, data || {});
  }).filter(Boolean);
}

function overviewModuleStatusText(summary) {
  if (summary.noData) return "No outcome data in this report";
  if (summary.status === "attention") return "Needs attention — high/medium findings";
  if (summary.status === "pass") return "All applicable checks returned PASS";
  if (summary.status === "complete") {
    if (summary.reportedWithoutFindings) return "Complete evidence — check reports findings not shown here";
    if (summary.severityCounts.info > 0) return "Complete evidence — informational findings only";
    return "Complete evidence — no findings listed";
  }
  if (summary.status === "not-applicable") return "Not applicable / skipped on this system";
  if (summary.legacy) return "Legacy report — outcome completeness unavailable";
  return "Evidence incomplete or unavailable";
}

function overviewModulesHtml(data) {
  const modules = buildOverviewModuleModels(data);
  const stateOrder = ["FINDINGS", "PARTIAL", "UNAVAILABLE", "SKIPPED", "NOT_APPLICABLE", "UNKNOWN", "INVALID_RESULT", "ERROR", "TIMEOUT", "ABORTED", "PASS"];
  const cards = modules.map((m) => {
    const s = m.summary;
    const stateBits = stateOrder.filter((st) => s.stateCounts[st] > 0).map((st) =>
      '<span class="ov-mod-state state-' + esc(outcomeMeta(st).cls) + '"><b>' + esc(outcomeMeta(st).label) + "</b> " + esc(String(s.stateCounts[st])) + "</span>").join("");
    const sev = s.totalFindings > 0
      ? '<div class="ov-mod-sev"><span class="high">' + esc(String(s.severityCounts.high)) + " high</span> · " +
        '<span class="medium">' + esc(String(s.severityCounts.medium)) + " medium</span> · " +
        '<span class="info">' + esc(String(s.severityCounts.info)) + " info</span></div>"
      : '<div class="ov-mod-sev muted">' + (s.noData ? "No checks reported" : "No findings attached to checks") + "</div>";
    return '<article class="ov-module tone-' + esc(s.status) + '" data-module="' + esc(m.key) + '" data-status="' + esc(s.status) + '">' +
      '<div class="ov-module-head"><span class="ov-module-kicker">' + esc(m.label) + "</span>" +
      '<span class="ov-module-n">' + esc(String(s.totalChecks)) + " check" + (s.totalChecks === 1 ? "" : "s") + "</span></div>" +
      '<div class="ov-module-status">' + esc(overviewModuleStatusText(s)) + "</div>" +
      '<div class="ov-module-states">' + (stateBits || '<span class="ov-mod-state">No outcome data</span>') + "</div>" + sev +
      '<div class="ov-module-foot"><button type="button" class="ov-link" data-goto-view="' + esc(m.view) + '">' + esc(m.action) + "</button></div>" +
      "</article>";
  }).join("");
  return '<section class="ov-sec ov-modules" aria-label="Module summaries">' +
    '<div class="ov-sec-head"><h2>Modules</h2><span class="ov-sec-sub">Derived from check outcomes and findings</span></div>' +
    '<div class="ov-modules-grid">' + cards + "</div></section>";
}

/* === Priority findings === */

function overviewPriorityFindings(data) {
  const findings = Array.isArray(data && data.findings) ? data.findings.filter((f) => f && typeof f === "object") : [];
  return findings.slice().sort((a, b) => {
    const ar = DIAG_SEV_RANK[a.severity] ?? 9;
    const br = DIAG_SEV_RANK[b.severity] ?? 9;
    return ar - br || String(a.title || "").localeCompare(String(b.title || ""));
  });
}

function overviewFindingsEmptyText(data) {
  const d = data || {};
  const outcomes = Array.isArray(d.checkOutcomes) ? d.checkOutcomes : null;
  if (!assessmentComplete(d) || !outcomes) {
    return "No findings listed — assessment or outcome completeness is unavailable; this is not a clean result.";
  }
  const attention = outcomes.filter((o) => o && outcomeNeedsAttention(o)).length;
  if (attention > 0) {
    return "No findings listed — " + attention + " check" + (attention === 1 ? "" : "s") + " incomplete or unavailable; this is not a clean result.";
  }
  if (outcomes.length === 0) return "No findings listed — no check outcomes were reported; completeness is unknown.";
  return "No findings reported in this complete assessment.";
}

function overviewPriorityHtml(data) {
  const d = data || {};
  const all = overviewPriorityFindings(d);
  const priority = all.filter((f) => f.severity === "high" || f.severity === "medium");
  const LIMIT = 4;
  const shown = priority.slice(0, LIMIT);
  let html = '<section class="ov-panel ov-priority" aria-label="Priority findings">' +
    '<div class="ov-sec-head"><h2>Priority findings</h2>' +
    '<span class="ov-sec-sub">' + esc(String(all.length)) + " finding" + (all.length === 1 ? "" : "s") + '</span>' +
    '<button type="button" class="ov-link" data-goto-view="checks">Open Diagnostics</button></div>';
  if (all.length === 0) {
    const text = overviewFindingsEmptyText(d);
    html += '<div class="ov-empty' + (assessmentComplete(d) && Array.isArray(d.checkOutcomes) && d.checkOutcomes.length > 0 && !d.checkOutcomes.some((o) => o && outcomeNeedsAttention(o)) ? "" : " warn") + '">' + esc(text) + "</div>";
  } else if (shown.length === 0) {
    const info = all.filter((f) => f.severity === "info").length;
    html += '<div class="ov-empty">No high or medium findings. ' + esc(String(info)) + " informational observation" + (info === 1 ? "" : "s") + " in Diagnostics.</div>";
    html += '<div class="ov-more"><button type="button" class="ov-link" data-goto-view="checks">View all ' + esc(String(all.length)) + " findings in Diagnostics</button></div>";
  } else {
    html += '<div class="ov-priority-list">' + shown.map((f) => {
      const sev = f.severity in DIAG_SEV_RANK ? f.severity : "info";
      const cat = overviewCategoryLabel(f.check);
      const explain = f.detail ? firstSentence(f.detail) : "No explanation supplied.";
      return '<article class="ov-priority-row" data-severity="' + esc(sev) + '">' +
        '<span class="sevicon ov-priority-sev" aria-hidden="true">' + (SEV_ICONS[sev] || "") + "</span>" +
        '<div class="ov-priority-main">' +
          '<div class="ov-priority-title">' + esc(f.title || f.code || "Finding") + " " + provenanceBadge(f) + "</div>" +
          '<div class="ov-priority-meta"><span class="co-id">' + esc(f.check || "unknown check") + "</span>" +
            (cat ? '<span class="ov-priority-cat">' + esc(cat) + "</span>" : "") +
            '<span class="ov-priority-sevlabel">' + esc(SEV_NAMES[sev] || sev) + "</span></div>" +
          '<div class="ov-priority-explain">' + esc(explain) + "</div>" +
        "</div>" +
        '<button type="button" class="ov-link" data-ov-detail-check="' + esc(f.check || "") + '" data-ov-detail-code="' + esc(f.code || "") + '">Inspect</button>' +
      "</article>";
    }).join("") + "</div>";
    if (all.length > shown.length) {
      html += '<div class="ov-more"><button type="button" class="ov-link" data-goto-view="checks">View all ' + esc(String(all.length)) + " findings in Diagnostics</button></div>";
    }
  }
  return html + "</section>";
}

/* === System activity === */

function overviewAttentionItems(data) {
  const d = data || {};
  const items = [];
  const seen = new Set();
  for (const o of (Array.isArray(d.checkOutcomes) ? d.checkOutcomes : [])) {
    if (!o || !o.check || seen.has(o.check)) continue;
    if (outcomeNeedsAttention(o)) {
      seen.add(o.check);
      items.push({ check: o.check, state: o.state || "UNKNOWN", outcome: o });
    }
  }
  for (const e of d.checkErrors || []) {
    if (!e || !e.check || seen.has(e.check)) continue;
    seen.add(e.check);
    const reasonCode = e.reasonCode || "CHECK_THREW";
    items.push({
      check: e.check,
      state: reasonCode === "CHECK_DEADLINE" ? "TIMEOUT" : "ERROR",
      outcome: { check: e.check, state: reasonCode === "CHECK_DEADLINE" ? "TIMEOUT" : "ERROR", reasons: [{ code: reasonCode }], evidenceComplete: false },
      error: String(e.error || ""),
    });
  }
  return items;
}

function overviewHistoryLine(data) {
  const d = data || {};
  if (d.historyDisabled) return "History is disabled for this run.";
  if (d.diffSinceLast && d.diffSinceLast.firstRun) return "First run — no comparable baseline to compare against.";
  const parts = [];
  const hasBaseline = typeof d.scoreDelta === "number" && Number.isFinite(d.scoreDelta) ||
    typeof d.previousScore === "number" || !!d.lastRunAt;
  if (hasBaseline && typeof d.scoreDelta === "number" && Number.isFinite(d.scoreDelta)) {
    const sign = d.scoreDelta > 0 ? "+" : "";
    parts.push(sign + d.scoreDelta + " since the previous comparable run" +
      (typeof d.previousScore === "number" ? " (previous " + d.previousScore + "/100)" : ""));
  }
  const diff = d.diffSinceLast && typeof d.diffSinceLast === "object" ? d.diffSinceLast : null;
  const hasDiff = !!diff && ((Array.isArray(diff.added) && diff.added.length > 0) ||
    (Array.isArray(diff.fixed) && diff.fixed.length > 0) ||
    (typeof diff.unchanged === "number" && diff.unchanged > 0));
  if (hasBaseline || hasDiff) {
    if (typeof d.newCount === "number" || typeof d.fixedCount === "number" || typeof d.unchanged === "number") {
      parts.push((typeof d.newCount === "number" ? d.newCount : 0) + " new · " +
        (typeof d.fixedCount === "number" ? d.fixedCount : 0) + " fixed · " +
        (typeof d.unchanged === "number" ? d.unchanged : 0) + " unchanged");
    }
  }
  if (d.changeMessage) parts.push(String(d.changeMessage));
  return parts.length ? parts.join(" · ") : "No comparable history for this assessment.";
}

function overviewActivityHtml(data) {
  const d = data || {};
  const a = d.assessment && typeof d.assessment === "object" ? d.assessment : null;
  const lastAssessment = (a ? String(a.status || "UNKNOWN") : "Not reported") +
    (a && a.coverage ? " · coverage " + String(a.coverage) : "") +
    (a && a.scopeKind ? " · " + String(a.scopeKind) : "") +
    (d.generatedAt ? " · " + fmtOverviewWhen(d.generatedAt) : "");
  const items = overviewAttentionItems(d);
  const hasOutcomes = Array.isArray(d.checkOutcomes);
  let attentionHtml;
  if (items.length > 0) {
    const stateCounts = {};
    for (const item of items) stateCounts[item.state] = (stateCounts[item.state] || 0) + 1;
    const summary = Object.keys(stateCounts).map((state) =>
      '<span class="ov-mod-state state-' + esc(outcomeMeta(state).cls) + '"><b>' + esc(outcomeMeta(state).label) + "</b> " + esc(String(stateCounts[state])) + "</span>").join("");
    const MAX_ROWS = 3;
    attentionHtml = '<div class="ov-attention-summary">' + summary + "</div>" +
      '<div class="ov-attention-list">' + items.slice(0, MAX_ROWS).map((item) => {
        const state = item.state;
        const reasonCodes = outcomeReasonCodes(item.outcome);
        const fallback = (state === "PASS" || state === "FINDINGS") && item.outcome.evidenceComplete !== true
          ? "evidence completeness not confirmed"
          : outcomeMeta(state).desc;
        return '<button type="button" class="ov-attention-row" data-ov-detail-check="' + esc(item.check) + '">' +
          outcomeBadge(state) +
          '<span class="co-id">' + esc(item.check) + "</span>" +
          '<span class="ov-attention-reason">' + esc(item.error || reasonCodes.map(outcomeReasonLabel).join("; ") || fallback) + "</span>" +
          "</button>";
      }).join("") + "</div>" +
      (items.length > MAX_ROWS ? '<div class="ov-more"><button type="button" class="ov-link" data-goto-view="checks">View all ' + esc(String(items.length)) + " checks needing attention in Diagnostics</button></div>" : "");
  } else if (!hasOutcomes) {
    attentionHtml = '<div class="ov-empty warn">Check outcomes are unavailable in this payload — completeness unknown, not a clean result.</div>';
  } else if (d.checkOutcomes.length === 0) {
    attentionHtml = '<div class="ov-empty warn">No check outcomes were reported — completeness is unknown.</div>';
  } else {
    const skipped = d.checkOutcomes.filter((o) => o && (o.state === "SKIPPED" || o.state === "NOT_APPLICABLE")).length;
    attentionHtml = '<div class="ov-empty">No incomplete or unavailable checks' +
      (skipped ? " (" + skipped + " skipped / not applicable)" : "") + ".</div>";
  }
  return '<section class="ov-panel ov-activity" aria-label="System activity">' +
    '<div class="ov-sec-head"><h2>System activity</h2>' +
    '<button type="button" class="ov-link" data-goto-view="history">History</button></div>' +
    '<div class="ov-activity-grid">' +
      '<div class="ov-activity-block"><div class="ov-activity-label">Last assessment</div><div class="ov-activity-value">' + esc(lastAssessment) + "</div></div>" +
      '<div class="ov-activity-block"><div class="ov-activity-label">History changes</div><div class="ov-activity-value">' + esc(overviewHistoryLine(d)) + "</div></div>" +
      '<div class="ov-activity-block ov-activity-wide"><div class="ov-activity-label">Checks needing attention</div>' + attentionHtml + "</div>" +
    "</div></section>";
}

function overviewDashboardHtml(data) {
  const banner = assessmentBannerHtml(data, { hideComplete: true });
  return overviewVerdictHtml(data) +
    overviewSystemSummaryHtml(data) +
    '<div class="ov-panel ov-assessment"><div id="assessment-banner" class="assessment-banner-slot"' +
      (banner ? "" : " hidden") + ">" + banner + "</div>" +
    overviewAssessmentBodyHtml(data) + "</div>" +
    overviewModulesHtml(data) +
    overviewPriorityHtml(data) +
    overviewActivityHtml(data);
}

function renderOverviewDashboard(data) {
  const report = data || {};
  const verdict = $("#ov-verdict");
  if (verdict) verdict.innerHTML = overviewVerdictHtml(report);
  const sys = $("#ov-system");
  if (sys) sys.innerHTML = overviewSystemSummaryHtml(report);
  const ab = $("#ov-assessment-body");
  if (ab) ab.innerHTML = overviewAssessmentBodyHtml(report);
  const mods = $("#ov-modules");
  if (mods) mods.innerHTML = overviewModulesHtml(report);
  const pr = $("#ov-priority");
  if (pr) pr.innerHTML = overviewPriorityHtml(report);
  const act = $("#ov-activity");
  if (act) act.innerHTML = overviewActivityHtml(report);
  const fullCount = $("#ov-full-count");
  if (fullCount) {
    const n = Array.isArray(report.findings) ? report.findings.length : 0;
    fullCount.textContent = "· " + n + " finding" + (n === 1 ? "" : "s") + " · click to expand";
  }
}

function setupOverviewDashboard() {
  if (overviewBound) return;
  overviewBound = true;
  document.addEventListener("click", (e) => {
    const detailBtn = e.target.closest("[data-ov-detail-check]");
    if (detailBtn) {
      e.preventDefault();
      openDiagnosticDetail(detailBtn.dataset.ovDetailCheck || "", detailBtn.dataset.ovDetailCode || "");
      return;
    }
    const exportBtn = e.target.closest("[data-open-export]");
    if (exportBtn) {
      e.preventDefault();
      const trigger = $("#export-trigger");
      if (trigger) trigger.click();
      return;
    }
    const navBtn = e.target.closest("[data-goto-view]");
    if (navBtn) {
      e.preventDefault();
      switchView(navBtn.dataset.gotoView);
    }
  });
}
