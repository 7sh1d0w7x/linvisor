// SPDX-License-Identifier: GPL-3.0-or-later
/* === Diagnostics workspace ===
   The central diagnostic explorer. It merges the live check catalog with the
   report's checkOutcomes/findings and never turns an absent outcome into PASS:
   every check keeps one explicit terminal state, grouped by category, with
   search/filter/sort and an in-place detail pane built from the shared
   evidence/provenance/remediation components. */

const DIAG_OUTCOME_STATES = [
  "PASS", "FINDINGS", "PARTIAL", "UNAVAILABLE", "SKIPPED", "NOT_APPLICABLE",
  "UNKNOWN", "INVALID_RESULT", "ERROR", "TIMEOUT", "ABORTED",
];

const DIAG_STATE_RANK = {
  ERROR: 0, TIMEOUT: 1, ABORTED: 2, INVALID_RESULT: 3, UNAVAILABLE: 4,
  PARTIAL: 5, UNKNOWN: 6, FINDINGS: 7, PASS: 8, SKIPPED: 9, NOT_APPLICABLE: 10,
};

const DIAG_SEV_RANK = { high: 0, medium: 1, info: 2 };

/* Built-in catalog metadata used only when /checks is unreachable or the page
   is a static export. It never adds a check to the report: entries are shown
   only when the id appears in the catalog, outcomes, findings or skipped/error
   records. */
const DIAG_CHECK_FALLBACK = {
  "memory": { title: "Memory pressure", category: "system" },
  "load": { title: "CPU load", category: "system" },
  "disk": { title: "Disk space", category: "system" },
  "inodes": { title: "Inode usage", category: "system" },
  "fs": { title: "Filesystem errors", category: "system" },
  "raid": { title: "RAID array health", category: "storage" },
  "oom": { title: "Out-of-memory kills", category: "system" },
  "processes": { title: "Top memory consumers", category: "system" },
  "thermal": { title: "Temperatures and throttling", category: "system" },
  "journald": { title: "Journal (systemd log) size", category: "system" },
  "zram": { title: "Swap and zram health", category: "system" },
  "locales": { title: "Locale configuration", category: "system" },
  "kernel": { title: "Kernel taint flags", category: "system" },
  "inotify": { title: "File watcher limits (inotify)", category: "system" },
  "max-map-count": { title: "Memory-map limit (vm.max_map_count)", category: "performance" },
  "fds": { title: "File descriptor pressure", category: "system" },
  "services": { title: "Failed services", category: "software" },
  "timers": { title: "Scheduled tasks (systemd timers)", category: "software" },
  "journal": { title: "System log errors (last 24 hours)", category: "software" },
  "suspend": { title: "Suspend / resume", category: "software" },
  "containers": { title: "Container runtimes", category: "software" },
  "containerdisk": { title: "Container storage", category: "system" },
  "crash": { title: "Crash and reboot history", category: "system" },
  "security": { title: "Basic security posture", category: "security" },
  "secureboot": { title: "Secure Boot and TPM", category: "security" },
  "luks": { title: "Disk encryption (LUKS)", category: "security" },
  "ssh": { title: "SSH server configuration", category: "security" },
  "autologin": { title: "Automatic login", category: "security" },
  "certs": { title: "TLS certificate expiry", category: "security" },
  "ports": { title: "Exposed network services", category: "security" },
  "network": { title: "Network connectivity and DNS", category: "network" },
  "ntp": { title: "Time synchronization", category: "network" },
  "wifi": { title: "WiFi", category: "network" },
  "updates": { title: "Pending updates", category: "updates" },
  "ostree": { title: "Image deployment health", category: "updates" },
  "snap": { title: "Snap updates and refresh timer", category: "updates" },
  "firmware": { title: "Firmware updates (fwupd)", category: "updates" },
  "flatpak": { title: "Flatpak app updates", category: "updates" },
  "reboot": { title: "Reboot required / kernel updates", category: "updates" },
  "packages": { title: "Package manager health", category: "system" },
  "battery": { title: "Battery", category: "hardware" },
  "gpu": { title: "Graphics / GPU", category: "hardware" },
  "gpu-errors": { title: "GPU errors in the log", category: "graphics" },
  "gpu-usage": { title: "GPU memory pressure", category: "graphics" },
  "bluetooth": { title: "Bluetooth", category: "hardware" },
  "wayland": { title: "Wayland / display session", category: "hardware" },
  "smart": { title: "Disk health (SMART)", category: "hardware" },
  "hardware": { title: "Hardware errors (MCE/ECC)", category: "hardware" },
  "bringup": { title: "Hardware bring-up (firmware, drivers, USB)", category: "hardware" },
  "audio": { title: "Audio (PipeWire / PulseAudio)", category: "hardware" },
  "backup": { title: "Backups and snapshots", category: "data" },
  "fstrim": { title: "SSD TRIM (fstrim)", category: "data" },
  "orphans": { title: "Orphaned packages", category: "system" },
  "boot": { title: "Boot partition", category: "system" },
  "cache": { title: "Cache and trash", category: "system" },
};

let diagCatalog = [];
let diagCatalogLoaded = false;
let diagQuery = "";
let diagSeverity = "all";
let diagOutcome = "all";
let diagSort = "severity";
let diagSelected = null;

function diagnosticCatalog() {
  try {
    if (Array.isArray(diagCatalog) && diagCatalog.length) return diagCatalog;
    if (Array.isArray(checkCatalog) && checkCatalog.length) return checkCatalog;
  } catch {}
  return [];
}

function diagnosticFallbackMeta(id) {
  const hit = DIAG_CHECK_FALLBACK[id];
  return hit ? { id, title: hit.title, category: hit.category } : null;
}

function diagnosticCategoryOf(checkId, meta) {
  if (meta && meta.category) return String(meta.category);
  const fallback = DIAG_CHECK_FALLBACK[checkId];
  return fallback ? fallback.category : "other";
}

function diagnosticCategoryLabel(category) {
  return CATEGORY_LABELS[category] || String(category || "other");
}

function diagnosticCategoryRank(category) {
  if (category === "other") return 900;
  const i = CATEGORY_ORDER.indexOf(category);
  return i < 0 ? 800 : i;
}

function syntheticDiagnosticOutcome(checkId, state, reasonCode, evidenceComplete = false) {
  return {
    check: checkId,
    state,
    reasons: reasonCode ? [{ code: reasonCode }] : [],
    findings: [],
    findingsCount: 0,
    invalidFindingCount: 0,
    evidenceComplete,
    synthetic: true,
  };
}

function diagnosticFindingsByCheck(data) {
  const map = new Map();
  const add = (checkId, finding) => {
    if (!checkId || !finding) return;
    if (!map.has(checkId)) map.set(checkId, []);
    map.get(checkId).push(finding);
  };
  for (const f of (data && data.findings) || []) {
    if (!f || typeof f !== "object") continue;
    if (Array.isArray(f.children) && f.children.length > 0) {
      for (const child of f.children) add(child && child.check, child);
      if (!f.children.some((child) => child && child.check === f.check)) add(f.check, f);
    } else {
      add(f.check, f);
    }
  }
  return map;
}

function diagnosticFindingText(f) {
  return [f.code, f.title, f.detail, f.evidence, f.fix].filter(Boolean).join(" ");
}

function buildDiagnosticModel(data, catalog) {
  const d = data || {};
  const catList = Array.isArray(catalog) ? catalog : diagnosticCatalog();
  const metaById = new Map();
  for (const c of catList) if (c && typeof c.id === "string") metaById.set(c.id, c);
  const outcomeMap = checkOutcomeMap(d);
  const errorMap = new Map();
  for (const e of d.checkErrors || []) {
    if (e && typeof e.check === "string") errorMap.set(e.check, e);
  }
  const skipMap = new Map();
  for (const s of d.skippedChecks || []) {
    if (s && typeof s.id === "string") skipMap.set(s.id, s);
  }
  const findingsByCheck = diagnosticFindingsByCheck(d);
  const ids = new Set();
  for (const c of catList) if (c && typeof c.id === "string") ids.add(c.id);
  for (const id of outcomeMap.keys()) ids.add(id);
  for (const id of errorMap.keys()) ids.add(id);
  for (const id of skipMap.keys()) ids.add(id);
  for (const id of findingsByCheck.keys()) ids.add(id);

  const hasOutcomes = Array.isArray(d.checkOutcomes);
  const checks = [];
  for (const id of ids) {
    const meta = metaById.get(id) || diagnosticFallbackMeta(id);
    const findings = sortFindingsBySeverity(findingsByCheck.get(id) || []);
    const actual = outcomeMap.get(id) || null;
    const error = errorMap.get(id) || null;
    const skip = skipMap.get(id) || null;
    let outcome = actual;
    let legacy = false;
    let errorText = error ? String(error.error || "") : "";

    if (!outcome) {
      if (error) {
        const reasonCode = error.reasonCode || "CHECK_THREW";
        outcome = syntheticDiagnosticOutcome(id, reasonCode === "CHECK_DEADLINE" ? "TIMEOUT" : "ERROR", reasonCode, false);
      } else if (meta && meta.appliesHere === false) {
        outcome = syntheticDiagnosticOutcome(id, "NOT_APPLICABLE", "NOT_APPLICABLE_PROFILE", false);
      } else if (skip || (meta && meta.skipOnAtomic && d.system && d.system.immutable)) {
        outcome = syntheticDiagnosticOutcome(id, "SKIPPED", "SKIPPED_ON_ATOMIC", false);
        if (skip && skip.reason) errorText = ""; // skip reason is captured in uiNote below
      } else if (hasOutcomes) {
        outcome = syntheticDiagnosticOutcome(id, "UNKNOWN", "OUTCOME_NOT_IN_REPORT", null);
      } else {
        outcome = syntheticDiagnosticOutcome(id, "UNKNOWN", "LEGACY_NO_COMPLETENESS_CLAIM", null);
        legacy = true;
      }
    }
    if (skip && skip.reason && outcome && outcome.synthetic) outcome.uiNote = String(skip.reason);
    if (error && outcome && !errorText) errorText = String(error.error || "");
    if (outcome && outcome === actual && errorText === "" && error) {
      const rc = error.reasonCode || "CHECK_THREW";
      outcome = { ...outcome, localError: String(error.error || ""), localErrorCode: rc };
    }

    const state = outcome && outcome.state ? String(outcome.state) : "UNKNOWN";
    const category = diagnosticCategoryOf(id, meta);
    const title = (meta && meta.title) || id;
    const categoryLabel = diagnosticCategoryLabel(category);
    const worstSeverity = findings.length ? findings[0].severity : null;
    const checkSearch = [
      id, title, category, categoryLabel,
      ...findings.map(diagnosticFindingText),
    ].filter(Boolean).join(" ").toLowerCase();
    checks.push({
      id, title, category, categoryLabel, meta: meta || null,
      outcome, state, findings, worstSeverity, legacy, errorText,
      searchText: checkSearch,
    });
  }

  const checkById = new Map(checks.map((c) => [c.id, c]));
  const findings = ((Array.isArray(d.findings) ? d.findings : [])).filter((f) => f && typeof f === "object");
  const stateCounts = {};
  for (const c of checks) stateCounts[c.state] = (stateCounts[c.state] || 0) + 1;
  return { checks, checkById, findings, stateCounts, totalChecks: checks.length };
}

function diagCheckFromModel(model, id) {
  const lookup = model && model.checkById;
  if (!lookup) return null;
  if (typeof lookup.get === "function") return lookup.get(id) || null;
  return Object.prototype.hasOwnProperty.call(lookup, id) ? lookup[id] : null;
}

function diagFindingMatches(finding, terms, severity, outcome, checkById) {
  if (!finding) return false;
  if (severity && severity !== "all" && finding.severity !== severity) return false;
  const check = checkById && typeof checkById.get === "function"
    ? checkById.get(finding.check)
    : (checkById && checkById[finding.check]);
  if (outcome && outcome !== "all") {
    const state = check ? check.state : "UNKNOWN";
    if (state !== outcome) return false;
  }
  if (!terms.length) return true;
  const hay = [
    finding.code, finding.title, finding.detail, finding.evidence, finding.fix,
    finding.check, check && check.title,
  ].filter(Boolean).join(" ").toLowerCase();
  return terms.every((term) => hay.includes(term));
}

function compareDiagChecks(a, b, sort) {
  if (sort === "category") {
    const cat = diagnosticCategoryRank(a.category) - diagnosticCategoryRank(b.category) ||
      String(a.category).localeCompare(String(b.category));
    return cat || String(a.id).localeCompare(String(b.id));
  }
  if (sort === "status") {
    const sa = a.state in DIAG_STATE_RANK ? DIAG_STATE_RANK[a.state] : 99;
    const sb = b.state in DIAG_STATE_RANK ? DIAG_STATE_RANK[b.state] : 99;
    const sr = a.worstSeverity != null ? DIAG_SEV_RANK[a.worstSeverity] : 9;
    const sbv = b.worstSeverity != null ? DIAG_SEV_RANK[b.worstSeverity] : 9;
    return (sa - sb) || (sr - sbv) || String(a.id).localeCompare(String(b.id));
  }
  const sevA = a.worstSeverity != null ? DIAG_SEV_RANK[a.worstSeverity] : 9;
  const sevB = b.worstSeverity != null ? DIAG_SEV_RANK[b.worstSeverity] : 9;
  const ra = a.state in DIAG_STATE_RANK ? DIAG_STATE_RANK[a.state] : 99;
  const rb = b.state in DIAG_STATE_RANK ? DIAG_STATE_RANK[b.state] : 99;
  return (sevA - sevB) || (ra - rb) || String(a.id).localeCompare(String(b.id));
}

function filterDiagnosticModel(model, opts = {}) {
  const query = String(opts.query || "").trim().toLowerCase();
  const terms = query ? query.split(/\s+/).filter(Boolean) : [];
  const severity = opts.severity || "all";
  const outcome = opts.outcome || "all";
  const sort = opts.sort || "severity";

  const filteredChecks = [];
  for (const check of model.checks) {
    if (outcome !== "all" && check.state !== outcome) continue;
    if (severity !== "all" && !check.findings.some((f) => f.severity === severity)) continue;
    if (terms.length && !terms.every((t) => check.searchText.includes(t))) continue;
    filteredChecks.push(check);
  }

  const groups = new Map();
  for (const check of filteredChecks) {
    if (!groups.has(check.category)) groups.set(check.category, []);
    groups.get(check.category).push(check);
  }
  const groupList = [...groups.entries()].map(([category, list]) => {
    list.sort((a, b) => compareDiagChecks(a, b, sort === "category" ? "category" : sort));
    return { category, label: diagnosticCategoryLabel(category), checks: list };
  });
  if (sort === "category") {
    groupList.sort((a, b) => diagnosticCategoryRank(a.category) - diagnosticCategoryRank(b.category) ||
      String(a.category).localeCompare(String(b.category)));
  } else {
    groupList.sort((a, b) => compareDiagChecks(a.checks[0], b.checks[0], sort) ||
      diagnosticCategoryRank(a.category) - diagnosticCategoryRank(b.category));
  }
  const checks = groupList.flatMap((g) => g.checks);
  const findings = model.findings
    .filter((f) => diagFindingMatches(f, terms, severity, outcome, model.checkById))
    .slice()
    .sort((a, b) => (DIAG_SEV_RANK[a.severity] ?? 9) - (DIAG_SEV_RANK[b.severity] ?? 9));
  return { groups: groupList, checks, findings };
}

function diagnosticCompleteness(outcome) {
  if (outcome && outcome.state === "UNKNOWN") return { text: "Completeness not reported", cls: "incomplete" };
  if (outcome && outcome.evidenceComplete === true) return { text: "Evidence complete", cls: "complete" };
  if (outcome && outcome.evidenceComplete === false) return { text: "Evidence incomplete", cls: "incomplete" };
  return { text: "Completeness unknown", cls: "incomplete" };
}

function diagnosticStateReasonsHtml(outcome) {
  const codes = [...new Set(outcomeReasonCodes(outcome))];
  if (!codes.length) return "";
  return '<span class="diag-reasons">' + codes.map((code) =>
    '<span class="diag-reason">' + esc(outcomeReasonLabel(code)) + "</span>").join("") + "</span>";
}

function diagnosticsCoverageHtml(data, model) {
  const d = data || {};
  const assessment = d.assessment && typeof d.assessment === "object" ? d.assessment : null;
  const counts = assessment && assessment.counts ? assessmentCountsLine(assessment.counts) : "";
  const actualOutcomes = model.checks.filter((c) => c.outcome && !c.outcome.synthetic).length;
  const meta = [];
  meta.push('<span class="diag-meta-item"><b>Checks listed</b> ' + esc(String(model.totalChecks)) + "</span>");
  meta.push('<span class="diag-meta-item"><b>Outcomes in report</b> ' + esc(String(actualOutcomes)) + "</span>");
  if (assessment) {
    meta.push('<span class="diag-meta-item"><b>Assessment</b> ' + esc(String(assessment.status || "UNKNOWN")) + "</span>");
    meta.push('<span class="diag-meta-item"><b>Coverage</b> ' + esc(String(assessment.coverage || "UNKNOWN")) + "</span>");
    meta.push('<span class="diag-meta-item"><b>Scope</b> ' + esc(String(assessment.scopeKind || "UNKNOWN")) + "</span>");
  }
  const outcomeList = model.checks.map((c) => c.outcome).filter(Boolean);
  return '<section class="diag-coverage" id="diag-sec-coverage" aria-label="Assessment coverage">' +
    '<div class="diag-coverage-head"><h2>All checks</h2>' +
    '<span class="diag-coverage-sub">' + esc(String(model.totalChecks)) + " diagnostic check" + (model.totalChecks === 1 ? "" : "s") +
    " · " + esc(String(actualOutcomes)) + " outcomes in report</span></div>" +
    assessmentBannerHtml(d, { compact: true }) +
    '<div class="diag-coverage-meter">' + outcomeCoverageHtml(outcomeList) + "</div>" +
    '<details class="diag-coverage-more"><summary>Coverage, scope &amp; assessment metadata</summary>' +
      '<div class="diag-meta">' + meta.join("") + "</div>" +
      (counts ? '<div class="diag-counts"><span class="ab-label">Assessment counts</span>' + counts + "</div>" : "") +
    "</details>" +
    "</section>";
}

function diagnosticsOutcomesHtml(model, filtered, selected, opts = {}) {
  const filtering = !!(String(opts.query || "").trim() ||
    (opts.severity && opts.severity !== "all") ||
    (opts.outcome && opts.outcome !== "all"));
  let html = '<section class="diag-section diag-outcomes" id="diag-sec-outcomes" aria-label="Check outcomes">' +
    '<div class="diag-sec-head"><h2>Check outcomes</h2>' +
    '<span class="diag-sec-sub">how each check ran — non-PASS is not always a failure</span>' +
    '<span class="diag-sec-count">' + esc(String(filtered.checks.length)) + " of " + esc(String(model.checks.length)) + " checks</span></div>";
  if (model.checks.length === 0) {
    html += '<div class="diag-empty">No registered diagnostic checks are available in this report (no catalog or outcomes supplied).</div>';
  } else if (filtered.checks.length === 0) {
    html += '<div class="diag-empty">No checks match the current search or filters.</div>';
  } else {
    for (const group of filtered.groups) {
      const hasAttention = group.checks.some((c) => !["PASS", "SKIPPED", "NOT_APPLICABLE"].includes(c.state));
      const open = filtering || hasAttention || filtered.groups.length === 1;
      html += '<details class="diag-group" data-category="' + esc(group.category) + '"' + (open ? " open" : "") + ">" +
        '<summary class="diag-group-head"><span class="diag-group-ic" aria-hidden="true">' + catIcon(group.category, 12) + "</span>" +
        "<span>" + esc(group.label) + '</span><span class="diag-group-n">' + esc(String(group.checks.length)) + "</span></summary>" +
        '<div class="diag-outcome-list">';
      for (const check of group.checks) {
        const comp = diagnosticCompleteness(check.outcome);
        const sevCounts = { high: 0, medium: 0, info: 0 };
        for (const f of check.findings) if (f.severity in sevCounts) sevCounts[f.severity] += 1;
        const findingBits = [];
        if (check.findings.length) {
          findingBits.push(check.findings.length + " finding" + (check.findings.length === 1 ? "" : "s"));
          for (const sev of SEV_ORDER) if (sevCounts[sev]) findingBits.push(sevCounts[sev] + " " + sev);
        } else if (check.state === "FINDINGS") {
          findingBits.push("Outcome reports findings (none attached here)");
        }
        const isSel = selected && selected.check === check.id;
        const reasonCodes = [...new Set(outcomeReasonCodes(check.outcome))];
        const duplicateUnknownReason = check.state === "UNKNOWN"
          && reasonCodes.length > 0
          && reasonCodes.every((c) => c === "LEGACY_NO_COMPLETENESS_CLAIM" || c === "OUTCOME_NOT_IN_REPORT");
        html += '<div class="diag-outcome-row state-' + esc(outcomeMeta(check.state).cls) + (isSel ? " selected" : "") + '"' +
          ' role="button" tabindex="0" data-diag-check="' + esc(check.id) + '"' +
          ' title="Inspect ' + esc(check.title) + ' (' + esc(check.id) + ')">' +
          '<div class="diag-row-main">' +
            '<div class="diag-row-title"><span class="diag-row-name">' + esc(check.title) + "</span>" +
            '<span class="co-id">' + esc(check.id) + "</span>" +
            (check.legacy ? '<span class="diag-legacy">legacy</span>' : "") + "</div>" +
            '<div class="diag-row-sub">' + esc(check.categoryLabel) +
              (findingBits.length ? " · " + esc(findingBits.join(" · ")) : "") +
              (check.errorText ? ' · <span class="diag-error-inline">' + esc(check.errorText) + "</span>" : "") +
            "</div>" +
            (duplicateUnknownReason ? "" : diagnosticStateReasonsHtml(check.outcome)) +
          "</div>" +
          '<div class="diag-row-status">' + outcomeBadge(check.state) +
            '<span class="evidence-flag ' + comp.cls + '">' + esc(comp.text) + "</span>" +
          "</div>" +
        "</div>";
      }
      html += "</div></details>";
    }
  }
  return html + "</section>";
}

function diagnosticsFindingsEmptyText(data, model, filtered, opts) {
  if (filtered.findings.length > 0) return "";
  const hasFilters = !!(String(opts.query || "").trim() || (opts.severity && opts.severity !== "all") || (opts.outcome && opts.outcome !== "all"));
  if (hasFilters) return "No findings match the current search or filters.";
  const d = data || {};
  const outcomes = Array.isArray(d.checkOutcomes) ? d.checkOutcomes : null;
  const attention = outcomes ? outcomes.filter((o) => o && outcomeNeedsAttention(o)).length : 0;
  if (!outcomes || !assessmentComplete(d) || attention > 0) {
    return "No findings listed — assessment or check evidence is incomplete or unavailable; this is not a clean result.";
  }
  if (outcomes.length === 0) return "No findings listed — no check outcomes were reported.";
  if (model.findings.length === 0) return "No findings reported in this complete assessment.";
  return "No findings listed.";
}

function diagFindingRowHtml(f, model, selected) {
  const check = diagCheckFromModel(model, f.check);
  const sev = f.severity || "info";
  const isSel = selected && selected.code === f.code && (!f.check || selected.check === f.check);
  const explain = f.detail ? firstSentence(f.detail) : (f.evidence ? String(f.evidence).split("\n")[0] : "No explanation supplied.");
  return '<article class="diag-finding-row' + (isSel ? " selected" : "") + '" data-severity="' + esc(sev) + '">' +
    '<div class="diag-finding-main">' +
      '<div class="diag-finding-head">' +
        '<span class="sevicon" aria-hidden="true">' + (SEV_ICONS[sev] || "") + "</span>" +
        '<span class="diag-finding-sev">' + esc((SEV_NAMES[sev] || sev).replace(/ severity$/, "")) + "</span>" +
        provenanceBadge(f) +
        '<span class="co-id">' + esc(f.check || "unknown") + "</span>" +
        (check && check.title ? '<span class="diag-finding-check">' + esc(check.title) + "</span>" : "") +
      "</div>" +
      '<div class="diag-finding-title">' + esc(f.title || f.code || "Finding") + "</div>" +
      '<div class="diag-finding-explain">' + esc(explain) + "</div>" +
    "</div>" +
    '<button type="button" class="ov-link diag-finding-open" data-diag-finding="' + esc(f.code || "") + '" data-diag-check="' + esc(f.check || "") + '">Inspect</button>' +
  "</article>";
}

function diagnosticsFindingsHtml(data, model, filtered, opts, selected) {
  const count = filtered.findings.length;
  let html = '<section class="diag-section diag-findings" id="diag-sec-findings" aria-label="Findings">' +
    '<div class="diag-sec-head"><h2>Findings</h2>' +
    '<span class="diag-sec-sub">problems found on this machine</span>' +
    '<span class="diag-sec-count">' + esc(String(count)) + " of " + esc(String(model.findings.length)) + " findings</span></div>";
  if (count === 0) {
    html += '<div class="diag-empty">' + esc(diagnosticsFindingsEmptyText(data, model, filtered, opts)) + "</div>";
  } else {
    const hasActiveFilter = !!(String(opts.query || "").trim() ||
      (opts.severity && opts.severity !== "all") || (opts.outcome && opts.outcome !== "all"));
    const actionable = filtered.findings.filter((f) => (f.severity || "info") !== "info");
    const info = filtered.findings.filter((f) => (f.severity || "info") === "info");
    if (!hasActiveFilter && actionable.length > 0 && info.length > 0) {
      html += '<div class="diag-finding-list">' + actionable.map((f) => diagFindingRowHtml(f, model, selected)).join("") + "</div>";
      const selectedInfo = !!(selected && selected.code && info.some((f) => f.code === selected.code));
      html += '<details class="diag-info-group"' + (selectedInfo ? " open" : "") + ">" +
        '<summary><span class="diag-info-title">Informational findings</span>' +
        '<span class="diag-info-count">' + info.length + "</span>" +
        '<span class="diag-info-hint">observations — not necessarily action items</span></summary>' +
        '<div class="diag-finding-list diag-finding-list-info">' + info.map((f) => diagFindingRowHtml(f, model, selected)).join("") + "</div>" +
      "</details>";
    } else {
      html += '<div class="diag-finding-list">' + filtered.findings.map((f) => diagFindingRowHtml(f, model, selected)).join("") + "</div>";
    }
  }
  return html + "</section>";
}

function diagnosticsHtml(data, catalog, opts = {}) {
  const model = buildDiagnosticModel(data, catalog);
  const filtered = filterDiagnosticModel(model, opts);
  const selected = opts.selected || null;
  const jumpNav = viewJumpNavHtml([
    { id: "diag-sec-coverage", label: "Coverage" },
    { id: "diag-sec-findings", label: "Findings" },
    { id: "diag-sec-outcomes", label: "Check outcomes" },
  ], "Diagnostics sections");
  return jumpNav +
    diagnosticsCoverageHtml(data, model) +
    '<div class="diag-columns">' +
      diagnosticsFindingsHtml(data, model, filtered, opts, selected) +
      diagnosticsOutcomesHtml(model, filtered, selected, opts) +
    "</div>";
}

/* === Diagnostic detail (shared evidence / provenance / remediation) === */

function diagDetailSection(title, body) {
  return '<section class="diag-detail-section"><div class="diag-detail-label">' + title + "</div>" + body + "</section>";
}

function diagnosticDetailHtml(data, checkId, findingCode, catalog) {
  const model = buildDiagnosticModel(data || {}, catalog);
  const check = model.checkById.get(checkId);
  if (!check) {
    return '<div class="diag-detail-empty">Select a diagnostic check or finding to inspect.</div>';
  }
  const requested = findingCode ? check.findings.find((f) => f.code === findingCode) : null;
  const finding = requested || check.findings[0] || null;
  const outcome = check.outcome || {};
  const state = check.state;
  const meta = outcomeMeta(state);
  const comp = diagnosticCompleteness(outcome);
  const categoryLabel = check.categoryLabel;

  let applicability = "Applicability not reported.";
  if (check.meta) {
    if (check.meta.appliesHere === false) {
      applicability = "Not applicable to this profile" +
        (Array.isArray(check.meta.appliesTo) && check.meta.appliesTo.length ? " (runs on: " + check.meta.appliesTo.join(", ") + ")" : "") + ".";
    } else if (Array.isArray(check.meta.appliesTo) && check.meta.appliesTo.length) {
      applicability = "Applies here · runs on: " + check.meta.appliesTo.join(", ") + ".";
    } else if (check.meta.appliesHere === true) {
      applicability = "Applies to this system.";
    }
  }

  let html = '<div class="dp-kicker"><span class="dp-tag">Diagnostic detail</span>' +
    '<span class="diag-detail-state">' + outcomeBadge(state) + "</span>" +
    '<button type="button" class="diag-detail-close" data-diag-detail-close aria-label="Close diagnostic detail">×</button></div>';
  html += '<div class="dp-head"><h3>' + esc(check.title) + '</h3><span class="co-id">' + esc(check.id) + "</span>" +
    (finding ? provenanceBadge(finding) : "") + "</div>";

  if (check.findings.length > 1) {
    html += '<div class="diag-detail-findings"><div class="diag-detail-label">Findings from this check</div>' +
      '<div class="diag-detail-finding-list">' + check.findings.map((f) => {
        const on = finding && f.code === finding.code && f.title === finding.title;
        const sev = f.severity || "info";
        return '<button type="button" class="diag-detail-finding-btn' + (on ? " selected" : "") + '"' +
          ' data-diag-finding="' + esc(f.code || "") + '" data-diag-check="' + esc(check.id) + '">' +
          '<span class="sev-dot ' + esc(sev) + '" aria-hidden="true"></span>' +
          esc(f.title || f.code || "Finding") + "</button>";
      }).join("") + "</div></div>";
  }

  html += diagDetailSection("1. What was checked",
    '<div class="dp-body">' +
      '<div class="detail"><b>Check:</b> ' + esc(check.title) + ' <span class="co-id">' + esc(check.id) + "</span></div>" +
      '<div class="detail"><b>Category:</b> ' + esc(categoryLabel) + "</div>" +
      (check.meta && check.meta.appliesTo ? '<div class="detail"><b>Applicability:</b> ' + esc(applicability) + "</div>" : "") +
      (!check.meta && applicability ? '<div class="diag-muted">' + esc(applicability) + "</div>" : "") +
    "</div>");

  let observed = '<div class="dp-body">' +
    '<div class="detail"><b>Outcome:</b> ' + esc(meta.label) + " — " + esc(meta.desc) + "</div>" +
    '<div class="detail"><b>Reasons:</b> ' + (outcomeReasonCodes(outcome).length ? outcomeReasonsHtml(outcome) : '<span class="diag-muted">No reasons supplied.</span>') + "</div>";
  if (check.errorText) observed += '<div class="diag-error">' + esc(check.errorText) + "</div>";
  if (outcome.uiNote) observed += '<div class="diag-muted">' + esc(outcome.uiNote) + "</div>";
  if (finding) {
    observed += '<div class="detail"><b>Finding:</b> ' + esc(finding.title || finding.code || "Finding") + "</div>" +
      '<div class="detail">' + esc(finding.detail || "No detail supplied.") + "</div>";
  } else if (check.state === "FINDINGS") {
    observed += '<div class="detail">Outcome reports findings, but none are attached in this report view.</div>';
  } else {
    observed += '<div class="detail">No findings attached to this check outcome.</div>';
  }
  observed += "</div>";
  html += diagDetailSection("2. What was observed", observed);

  let evidence = "";
  if (finding) {
    evidence = finding.evidence
      ? '<div class="dp-body">' + evidenceDisclosureHtml(finding, { idPrefix: "diag", open: true }) + "</div>"
      : '<div class="dp-body"><div class="diag-muted">No evidence supplied for this finding.</div></div>';
  } else {
    evidence = '<div class="dp-body"><div class="diag-muted">No finding selected for this check outcome; no evidence text is reported at check level.</div></div>';
  }
  html += diagDetailSection("3. Evidence", evidence);

  const findingInterp = finding && finding.interpretation && typeof finding.interpretation === "object"
    ? finding.interpretation : null;
  html += diagDetailSection("4. Evidence completeness",
    '<div class="dp-body"><div class="detail">' +
      '<span class="evidence-flag ' + comp.cls + '">' + esc(comp.text) + "</span>" +
      (outcome.evidenceComplete === true
        ? " The check reported complete evidence."
        : outcome.evidenceComplete === false
          ? " The check did not report complete evidence; this result is not treated as clean."
          : " Completeness metadata was not supplied; no completeness claim is made.") +
    "</div>" +
    (findingInterp && findingInterp.evidenceStatus
      ? '<div class="detail"><b>Evidence status:</b> <span class="intel-chip intel-status">' + esc(findingInterp.evidenceStatus) + "</span></div>"
      : "") +
    "</div>");

  let provenanceBody;
  if (finding) {
    const prov = finding.provenance;
    const missing = prov !== "VERIFIED" && prov !== "UNVERIFIED";
    provenanceBody = '<div class="dp-body"><div class="detail">' + provenanceBadge(finding) + " " +
      (prov === "VERIFIED"
        ? "Evidence is explicitly VERIFIED."
        : missing
          ? "Provenance is missing (legacy finding); treated as UNVERIFIED."
          : "Evidence is explicitly UNVERIFIED.") +
      "</div></div>";
  } else {
    provenanceBody = '<div class="dp-body"><div class="diag-muted">No finding attached — provenance is reported per finding, not per check outcome.</div></div>';
  }
  html += diagDetailSection("5. Provenance", provenanceBody);

  let severityBody;
  if (finding) {
    const sev = finding.severity || "info";
    severityBody = '<div class="dp-body">' +
      '<div class="detail"><b>Severity:</b> ' + esc(SEV_NAMES[sev] || sev) + "</div>" +
      (finding.urgency ? '<div class="detail"><b>Urgency:</b> ' + esc(String(finding.urgency)) + "</div>" : "") +
      (finding.confidence ? '<div class="detail"><b>Confidence:</b> ' + esc(String(finding.confidence)) + "</div>" : "") +
      (findingInterp && findingInterp.expected ? '<div class="detail"><b>Expected state:</b> ' + esc(findingInterp.expected) + "</div>" : "") +
      (findingInterp && findingInterp.impact ? '<div class="detail"><b>Why it matters:</b> ' + esc(findingInterp.impact) + "</div>" : "") +
      (!finding.urgency && !finding.confidence ? '<div class="diag-muted">No urgency or confidence metadata supplied.</div>' : "") +
      "</div>";
  } else {
    severityBody = '<div class="dp-body"><div class="detail"><b>Severity:</b> No finding-level severity. Outcome state: ' + esc(meta.label) + ".</div></div>";
  }
  html += diagDetailSection("6. Severity and impact", severityBody);

  html += diagDetailSection("7. Recommended action",
    '<div class="dp-body">' +
      (finding
        ? remediationHtml(finding, { ignore: true, report: true })
        : '<div class="diag-muted">No finding selected; recommended action is attached to each finding.</div>') +
    "</div>");

  let availability;
  if (!finding) availability = "No finding selected; remediation availability is reported per finding.";
  else if (finding.fix) {
    availability = isVerifiedFinding(finding)
      ? "A verified remediation suggestion is available (copy only; LinVisor does not apply fixes)."
      : "A copy-only suggestion is available; evidence is unverified, so it is not presented as a verified fix.";
  } else availability = "No automated remediation was supplied for this finding.";
  html += diagDetailSection("8. Remediation availability",
    '<div class="dp-body"><div class="detail">' + esc(availability) + "</div></div>");

  if (findingInterp) {
    html += diagDetailSection("9. Verification",
      '<div class="dp-body"><div class="detail">' + esc(findingInterp.verification || "No verification guidance supplied.") + "</div></div>");
    const limits = Array.isArray(findingInterp.limitations) ? findingInterp.limitations : [];
    html += diagDetailSection("10. Known limitations",
      '<div class="dp-body">' +
        (limits.length
          ? '<ul class="intel-limits">' + limits.map((x) => "<li>" + esc(x) + "</li>").join("") + "</ul>"
          : '<div class="diag-muted">No additional limitations were supplied.</div>') +
      "</div>");
    const related = typeof findingRelatedSignalsHtml === "function" ? findingRelatedSignalsHtml(finding, data) : "";
    if (related) html += diagDetailSection("11. Related findings", '<div class="dp-body">' + related + "</div>");
  }

  return html;
}

/* === Live workspace wiring === */

function syncDiagnosticControls() {
  const search = $("#diag-search");
  if (search) search.value = diagQuery;
  const sev = $("#diag-severity");
  if (sev) sev.value = diagSeverity;
  const out = $("#diag-outcome");
  if (out) out.value = diagOutcome;
  const sort = $("#diag-sort");
  if (sort) sort.value = diagSort;
}

function diagnosticOptions() {
  return { query: diagQuery, severity: diagSeverity, outcome: diagOutcome, sort: diagSort };
}

function paintDiagnosticsView(data) {
  const box = $("#checksview");
  if (!box) return;
  const report = data || (typeof lastReportData !== "undefined" && lastReportData) || {};
  const catalog = diagnosticCatalog();
  box.innerHTML = diagnosticsHtml(report, catalog, { ...diagnosticOptions(), selected: diagSelected });
  const detail = $("#diagdetail");
  const layout = $(".diag-layout");
  const hasDetail = !!(diagSelected && diagSelected.check);
  if (layout) layout.classList.toggle("has-detail", hasDetail);
  if (detail) {
    if (hasDetail) {
      const html = diagnosticDetailHtml(report, diagSelected.check, diagSelected.code || "", catalog);
      detail.innerHTML = html;
      detail.hidden = !html;
    } else {
      detail.innerHTML = "";
      detail.hidden = true;
    }
  }
}

function renderDiagnosticsData(data) {
  if (!diagCatalog.length) {
    try {
      if (Array.isArray(checkCatalog) && checkCatalog.length) diagCatalog = checkCatalog;
    } catch {}
  }
  if ($("#checksview")) paintDiagnosticsView(data);
}

async function renderDiagnosticsView() {
  const box = $("#checksview");
  if (box && !box.innerHTML) box.innerHTML = '<div class="diag-empty">Loading diagnostic checks…</div>';
  if (!STATIC_DATA && !diagCatalogLoaded) {
    if (Array.isArray(checkCatalog) && checkCatalog.length) {
      diagCatalog = checkCatalog;
      diagCatalogLoaded = true;
    } else {
      try {
        const list = await fetchChecks();
        diagCatalog = Array.isArray(list) ? list : [];
      } catch {
        diagCatalog = [];
      }
      diagCatalogLoaded = true;
    }
  }
  paintDiagnosticsView();
}

function openDiagnosticDetail(checkId, findingCode) {
  diagSelected = { check: checkId || "", code: findingCode || "" };
  diagQuery = "";
  diagSeverity = "all";
  diagOutcome = "all";
  diagSort = "severity";
  syncDiagnosticControls();
  if (activeView === "checks") {
    paintDiagnosticsView();
  } else {
    switchView("checks");
  }
}

function setupDiagnosticsView() {
  const view = $("#view-checks");
  if (!view || view.dataset.diagBound) return;
  view.dataset.diagBound = "1";

  const search = $("#diag-search");
  if (search) search.addEventListener("input", (e) => {
    diagQuery = e.target.value || "";
    paintDiagnosticsView();
  });
  const sev = $("#diag-severity");
  if (sev) sev.addEventListener("change", (e) => {
    diagSeverity = e.target.value || "all";
    paintDiagnosticsView();
  });
  const out = $("#diag-outcome");
  if (out) out.addEventListener("change", (e) => {
    diagOutcome = e.target.value || "all";
    paintDiagnosticsView();
  });
  const sort = $("#diag-sort");
  if (sort) sort.addEventListener("change", (e) => {
    diagSort = e.target.value || "severity";
    paintDiagnosticsView();
  });
  const clear = $("#diag-clear");
  if (clear) clear.addEventListener("click", () => {
    diagQuery = "";
    diagSeverity = "all";
    diagOutcome = "all";
    diagSort = "severity";
    syncDiagnosticControls();
    paintDiagnosticsView();
  });

  view.addEventListener("click", (e) => {
    const close = e.target.closest("[data-diag-detail-close]");
    if (close) {
      diagSelected = null;
      paintDiagnosticsView();
      return;
    }
    const findingBtn = e.target.closest("[data-diag-finding]");
    if (findingBtn) {
      diagSelected = {
        check: findingBtn.dataset.diagCheck || "",
        code: findingBtn.dataset.diagFinding || "",
      };
      paintDiagnosticsView();
      return;
    }
    const row = e.target.closest("[data-diag-check]");
    if (row) {
      diagSelected = { check: row.dataset.diagCheck || "", code: "" };
      paintDiagnosticsView();
    }
  });
  view.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const row = e.target.closest("[data-diag-check][role='button'], [data-diag-finding]");
    if (!row) return;
    e.preventDefault();
    row.click();
  });
}
