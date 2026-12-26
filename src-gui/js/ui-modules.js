// SPDX-License-Identifier: GPL-3.0-or-later
/* === Domain workspaces: Security and Infrastructure ===
   Declarative module registry + evidence-aware renderers on top of the existing
   report payload (findings, checkOutcomes, assessment, provenance). No new
   backend endpoints or inferred evidence: a check without a readable outcome
   remains UNKNOWN/unavailable, never clean or verified. */

const MODULE_REGISTRY = Object.freeze({
  security: Object.freeze({
    id: "security",
    label: "Security",
    viewTitle: "Security",
    subtitle: "SSH, firewall and security posture from observed checks",
    checks: ["ssh", "security"],
    fallbackTitles: { ssh: "SSH server configuration", security: "Basic security posture" },
    note: "Security findings and evidence are shown as reported by the selected checks. Firewall policy effectiveness and backend coverage are limited to what those checks inspected; this view does not independently validate them.",
  }),
  infrastructure: Object.freeze({
    id: "infrastructure",
    label: "Infrastructure",
    viewTitle: "Infrastructure",
    subtitle: "Services and infrastructure diagnostics from observed checks",
    checks: ["services"],
    fallbackTitles: { services: "Failed services" },
    note: "Service outcomes and findings are shown as reported. System/user scope is displayed only when present in the finding detail or evidence; counts and scope are never inferred.",
  }),
  performance: Object.freeze({
    id: "performance",
    label: "Performance",
    viewTitle: "Performance",
    subtitle: "Snapshot resource observability from CPU, memory, storage, thermal and GPU checks",
    checks: ["memory", "load", "disk", "inodes", "fs", "raid", "containerdisk", "cache", "zram", "oom", "processes", "thermal", "gpu", "gpu-errors", "gpu-usage", "max-map-count", "fds"],
    fallbackTitles: {
      memory: "Memory pressure", load: "CPU load", disk: "Disk space", inodes: "Inode usage",
      fs: "Filesystem errors", raid: "RAID array health", containerdisk: "Container storage",
      cache: "Cache and trash", zram: "Swap and zram health", oom: "Out-of-memory kills",
      processes: "Top memory consumers", thermal: "Temperatures and throttling",
      gpu: "Graphics / GPU", "gpu-errors": "GPU errors in the log", "gpu-usage": "GPU memory pressure",
      "max-map-count": "Memory-map limit (vm.max_map_count)", fds: "File descriptor pressure",
    },
    note: "Metrics are snapshot readings extracted from this report and its check evidence. Missing values are marked not reported, never zero; this view is not continuous monitoring. Findings keep their provenance and remediation rules.",
  }),
  network: Object.freeze({
    id: "network",
    label: "Network",
    viewTitle: "Network",
    subtitle: "Structured network observability from connectivity, DNS, time, WiFi and port checks",
    checks: ["network", "ntp", "wifi", "ports"],
    fallbackTitles: { network: "Network connectivity and DNS", ntp: "Time synchronization", wifi: "WiFi", ports: "Exposed network services" },
    note: "Network facts are read from this report and its check evidence. Unreported interfaces, resolvers or listeners are unavailable, never inferred. Listening sockets are labelled by their reported bind address only; they are never claimed to be publicly exposed without evidence.",
  }),
});

const MODULE_VIEW_IDS = Object.keys(MODULE_REGISTRY);
const MODULE_INCOMPLETE_STATES = new Set([
  "PARTIAL", "UNAVAILABLE", "UNKNOWN", "INVALID_RESULT", "ERROR", "TIMEOUT", "ABORTED",
]);

function checkCatalogEntry(checkId) {
  try {
    if (Array.isArray(checkCatalog)) return checkCatalog.find((c) => c && c.id === checkId) || null;
  } catch {}
  return null;
}

function resolveCheckOutcome(checkId, meta, data) {
  const map = checkOutcomeMap(data);
  if (map.has(checkId)) return map.get(checkId);
  if (meta && meta.appliesHere === false) {
    return {
      check: checkId,
      state: "NOT_APPLICABLE",
      reasons: [{ code: "NOT_APPLICABLE_PROFILE" }],
      findings: [],
      findingsCount: 0,
      invalidFindingCount: 0,
      evidenceComplete: false,
      synthetic: true,
    };
  }
  const atomicSkipped = data && data.system && data.system.immutable
    && Array.isArray(data.skippedChecks)
    && data.skippedChecks.some((s) => s && s.id === checkId);
  if (atomicSkipped) {
    return {
      check: checkId,
      state: "NOT_APPLICABLE",
      reasons: [{ code: "NOT_APPLICABLE_ATOMIC" }],
      findings: [],
      findingsCount: 0,
      invalidFindingCount: 0,
      evidenceComplete: false,
      synthetic: true,
    };
  }
  return {
    check: checkId,
    state: "UNKNOWN",
    reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }],
    findings: [],
    findingsCount: 0,
    invalidFindingCount: 0,
    evidenceComplete: false,
    legacyFallback: true,
    synthetic: true,
  };
}

function collectModuleFindingsForCheck(data, checkId) {
  const all = Array.isArray(data && data.findings) ? data.findings : [];
  const out = [];
  for (const f of all) {
    if (!f || typeof f !== "object") continue;
    if (Array.isArray(f.children) && f.children.length > 0) {
      const matching = f.children.filter((child) => child && child.check === checkId);
      if (matching.length > 0) {
        out.push(...matching);
        continue;
      }
    }
    if (f.check === checkId) out.push(f);
  }
  return sortFindingsBySeverity(out);
}

function buildModuleModel(moduleId, data) {
  const def = MODULE_REGISTRY[moduleId];
  if (!def) return null;
  const report = data || {};
  const checks = def.checks.map((id) => {
    const catalog = checkCatalogEntry(id);
    const meta = catalog || {
      id,
      title: (def.fallbackTitles && def.fallbackTitles[id]) || id,
      appliesHere: true,
    };
    const outcome = resolveCheckOutcome(id, meta, report);
    const findings = collectModuleFindingsForCheck(report, id);
    return {
      id,
      title: meta.title || (def.fallbackTitles && def.fallbackTitles[id]) || id,
      meta,
      outcome,
      findings,
    };
  });
  const allFindings = sortFindingsBySeverity(checks.flatMap((c) => c.findings));
  const severityCounts = { high: 0, medium: 0, info: 0 };
  for (const f of allFindings) if (f.severity in severityCounts) severityCounts[f.severity] += 1;
  const stateCounts = {};
  for (const c of checks) {
    const state = c.outcome && c.outcome.state ? c.outcome.state : "UNKNOWN";
    stateCounts[state] = (stateCounts[state] || 0) + 1;
  }
  const applicable = checks.filter((c) => !c.outcome || c.outcome.state !== "NOT_APPLICABLE");
  const allPass = applicable.length > 0 && applicable.every((c) =>
    c.outcome && c.outcome.state === "PASS" && c.outcome.evidenceComplete === true);
  const allComplete = applicable.length > 0 && applicable.every((c) =>
    c.outcome
      && (c.outcome.state === "PASS" || c.outcome.state === "FINDINGS")
      && c.outcome.evidenceComplete === true);
  const allNotApplicable = checks.length > 0 && checks.every((c) => c.outcome && c.outcome.state === "NOT_APPLICABLE");
  const allSkippedOrNa = checks.length > 0 && checks.every((c) =>
    c.outcome && (c.outcome.state === "SKIPPED" || c.outcome.state === "NOT_APPLICABLE"));
  const hasIncomplete = checks.some((c) => c.outcome && MODULE_INCOMPLETE_STATES.has(c.outcome.state));
  const reportedWithoutFindings = checks.some((c) => c.outcome && c.outcome.state === "FINDINGS" && c.findings.length === 0);
  const hasHighMedium = severityCounts.high + severityCounts.medium > 0;
  let status = "unknown";
  if (hasHighMedium) status = "attention";
  else if (allNotApplicable || allSkippedOrNa) status = "not-applicable";
  else if (allPass) status = "pass";
  else if (allComplete) status = "complete";
  else if (hasIncomplete || !allComplete) status = "incomplete";

  const model = {
    id: moduleId,
    definition: def,
    checks,
    findings: allFindings,
    severityCounts,
    stateCounts,
    summary: {
      moduleId,
      totalChecks: checks.length,
      applicableChecks: applicable.length,
      stateCounts,
      severityCounts,
      totalFindings: allFindings.length,
      hasHighMedium,
      allComplete,
      allPass,
      hasIncomplete,
      reportedWithoutFindings,
      legacy: checks.some((c) => c.outcome && c.outcome.legacyFallback),
      status,
      checks: checks.map((c) => ({ id: c.id, state: c.outcome && c.outcome.state ? c.outcome.state : "UNKNOWN" })),
    },
  };
  return model;
}

function moduleOutcomeSummary(moduleId, data) {
  const model = buildModuleModel(moduleId, data);
  return model ? model.summary : null;
}

function moduleSummaryHtml(model) {
  const s = model.summary;
  const order = ["FINDINGS", "PARTIAL", "UNAVAILABLE", "SKIPPED", "NOT_APPLICABLE", "UNKNOWN", "INVALID_RESULT", "ERROR", "TIMEOUT", "ABORTED", "PASS"];
  const stateBits = order
    .filter((state) => s.stateCounts[state] > 0)
    .map((state) => '<span class="ms-outcome"><span class="outcome-badge ' + esc(outcomeMeta(state).cls) + '">' +
      esc(outcomeMeta(state).label) + '</span><span class="ms-count">' + s.stateCounts[state] + "</span></span>")
    .join("");
  let statusText;
  if (s.status === "attention") statusText = "Needs attention — high/medium findings present";
  else if (s.status === "pass") statusText = "All applicable checks returned PASS";
  else if (s.status === "complete") {
    if (s.reportedWithoutFindings) statusText = "Complete evidence — check reports findings not shown in this view";
    else if (s.severityCounts.info > 0) statusText = "Complete evidence with informational findings only";
    else statusText = "Complete evidence — no findings";
  } else if (s.status === "not-applicable") statusText = "Check is not applicable / skipped on this system";
  else statusText = "Evidence incomplete or unavailable — not a clean result";
  const incompleteNote = s.status !== "incomplete" && (s.hasIncomplete || !s.allComplete)
    ? '<span class="ms-warning"> · some evidence is incomplete/unavailable</span>'
    : "";
  return '<section class="module-summary tone-' + esc(s.status) + '" data-module="' + esc(s.moduleId) +
    '" data-status="' + esc(s.status) + '">' +
    '<div class="ms-head"><span class="ms-kicker">Module outcome</span>' +
    '<span class="ms-status">' + esc(statusText) + incompleteNote + "</span></div>" +
    '<div class="ms-grid">' +
      '<div class="ms-states">' + (stateBits || '<span class="ms-muted">No outcome data</span>') + "</div>" +
      '<div class="ms-sev">' +
        '<span class="ms-sev-item high"><b>' + s.severityCounts.high + "</b> high</span>" +
        '<span class="ms-sev-item medium"><b>' + s.severityCounts.medium + "</b> medium</span>" +
        '<span class="ms-sev-item info"><b>' + s.severityCounts.info + "</b> info</span>" +
      "</div>" +
    "</div>" +
    (s.legacy ? '<div class="ms-legacy">Legacy payload: outcome completeness metadata is missing; unknown states are not clean results.</div>' : "") +
    "</section>";
}

function checkOutcomeCardHtml(check, opts = {}) {
  const outcome = check.outcome || {};
  const state = outcome.state || "UNKNOWN";
  const meta = outcomeMeta(state);
  const completeFlag = typeof outcome.evidenceComplete === "boolean"
    ? (outcome.evidenceComplete ? "Evidence complete" : "Evidence incomplete")
    : "Completeness unknown";
  const completeCls = outcome.evidenceComplete === true ? "complete" : "incomplete";
  let html = '<article class="check-outcome state-' + esc(meta.cls) + '" data-check="' + esc(check.id) + '">';
  if (opts.head !== false) {
    html += '<div class="co-head"><div class="co-title"><h3>' + esc(check.title) + "</h3>" +
      '<span class="co-id">' + esc(check.id) + "</span></div>" +
      '<div class="co-badges">' + outcomeBadge(state) +
      '<span class="evidence-flag ' + completeCls + '">' + esc(completeFlag) + "</span></div></div>";
  }
  if (check.meta && check.meta.appliesHere === false) {
    html += '<div class="co-note co-applicability">Not applicable for this profile' +
      (Array.isArray(check.meta.appliesTo) && check.meta.appliesTo.length ? " (runs on: " + esc(check.meta.appliesTo.join(", ")) + ")" : "") + ".</div>";
  }
  html += outcomeReasonsHtml(outcome);
  if (outcome.uiNote) html += '<div class="co-note">' + esc(outcome.uiNote) + "</div>";

  if (state === "PASS" && check.findings.length === 0) {
    html += '<div class="co-note co-empty">' + (outcome.evidenceComplete === true
      ? "Complete evidence checked; no findings reported."
      : "PASS outcome without complete-evidence confirmation; not treated as clean.") + "</div>";
  } else if (state === "FINDINGS" && check.findings.length === 0) {
    html += '<div class="co-note co-empty">Outcome reports findings, but no matching findings are present in this report view.</div>';
  } else if (!["PASS", "FINDINGS"].includes(state) && check.findings.length === 0) {
    html += '<div class="co-note co-empty">' + esc(meta.desc) + ". No supported findings are available for this check.</div>";
  }

  if (check.findings.length > 0) {
    html += '<div class="co-findings">' +
      check.findings.map((f, i) => renderCard(f, f.severity || "info", {
        idPrefix: (opts.idPrefix || "m") + "-" + check.id,
        index: i,
      })).join("") +
      "</div>";
  }
  html += "</article>";
  return html;
}

const MODULE_DOMAIN_LABELS = {
  security: {
    ssh: { key: "remote-access", label: "Remote access", sub: "SSH daemon configuration" },
    security: { key: "host-hardening", label: "Host hardening", sub: "Firewall, SELinux/AppArmor and baseline policy signals" },
  },
  infrastructure: {
    services: { key: "service-runtime", label: "Service runtime", sub: "Failed units and restart-loop evidence" },
  },
};

function moduleProvenanceCounts(findings) {
  const list = Array.isArray(findings) ? findings : [];
  const verified = list.filter((f) => f && f.provenance === "VERIFIED").length;
  return { total: list.length, verified, unverified: list.length - verified };
}

function moduleRiskMetricsHtml(model, extraRows) {
  const s = model.summary;
  const sev = s.severityCounts || {};
  const prov = moduleProvenanceCounts(model.findings);
  const tiles = [
    ["high", "High", sev.high || 0],
    ["medium", "Medium", sev.medium || 0],
    ["info", "Info", sev.info || 0],
  ].map(([tone, label, n]) =>
    '<div class="mod-risk-tile tone-' + tone + '" data-risk="' + tone + '"><b>' + esc(String(n)) + "</b><span>" + esc(label) + "</span></div>"
  ).join("");
  const sevTotal = (sev.high || 0) + (sev.medium || 0) + (sev.info || 0);
  const sevSeg = (tone, n) => n > 0 && sevTotal > 0
    ? '<span class="mod-seg mod-seg-' + tone + '" style="width:' + ((n / sevTotal) * 100).toFixed(2) + '%"></span>'
    : "";
  const sevBar = '<div class="mod-risk-meter" role="img" aria-label="Severity distribution: ' +
    (sev.high || 0) + ' high, ' + (sev.medium || 0) + ' medium, ' + (sev.info || 0) + ' info">' +
    (sevTotal > 0
      ? sevSeg("high", sev.high || 0) + sevSeg("medium", sev.medium || 0) + sevSeg("info", sev.info || 0)
      : '<span class="mod-seg-empty"></span>') + "</div>";
  const provTotal = prov.total;
  const provBar = '<div class="mod-prov-meter" role="img" aria-label="Provenance: ' + prov.verified + ' verified, ' +
    prov.unverified + ' unverified">' +
    (provTotal > 0
      ? (prov.verified > 0 ? '<span class="mod-seg mod-seg-verified" style="width:' + ((prov.verified / provTotal) * 100).toFixed(2) + '%"></span>' : "") +
        (prov.unverified > 0 ? '<span class="mod-seg mod-seg-unverified" style="width:' + ((prov.unverified / provTotal) * 100).toFixed(2) + '%"></span>' : "")
      : '<span class="mod-seg-empty"></span>') + "</div>";
  return '<div class="mod-risk-tiles">' + tiles + "</div>" + sevBar +
    '<div class="mod-risk-rows">' +
      '<div class="mod-risk-row"><span>Provenance</span><b>' + esc(String(prov.verified)) + " verified · " + esc(String(prov.unverified)) + " unverified</b></div>" +
      provBar +
      (extraRows || "") +
    "</div>";
}

function moduleDomainHeadHtml(check, dl, completeFlag, completeCls, state) {
  const first = Array.isArray(check.findings) && check.findings.length ? check.findings[0] : null;
  return '<div class="sec-domain-head">' +
    '<div class="mod-domain-intro"><div class="mod-kicker">' + esc(dl.label) + '</div>' +
    '<div class="sec-domain-sub">' + esc(check.title) + ' <span class="co-id">' + esc(check.id) + "</span></div></div>" +
    '<div class="co-badges">' + outcomeBadge(state) +
      '<span class="evidence-flag ' + completeCls + '">' + esc(completeFlag) + "</span>" +
      '<button type="button" class="obs-inspect mod-domain-inspect" data-ov-detail-check="' + esc(check.id) +
        '" data-ov-detail-code="' + esc(first && first.code ? first.code : "") +
        '" title="Inspect this domain in Diagnostics">Inspect</button>' +
    "</div>" +
  "</div>";
}

function moduleOutcomeBadges(check) {
  const outcome = check.outcome || {};
  const state = outcome.state || "UNKNOWN";
  const completeFlag = typeof outcome.evidenceComplete === "boolean"
    ? (outcome.evidenceComplete ? "Evidence complete" : "Evidence incomplete")
    : "Completeness unknown";
  return { state, completeFlag, completeCls: outcome.evidenceComplete === true ? "complete" : "incomplete" };
}

function securityCommandHtml(data, model) {
  const def = model.definition;
  const s = model.summary;
  const domainRows = model.checks.map((c) => {
    const dl = (MODULE_DOMAIN_LABELS.security && MODULE_DOMAIN_LABELS.security[c.id]) || { label: c.id, sub: c.title };
    const st = c.outcome && c.outcome.state ? c.outcome.state : "UNKNOWN";
    return '<div class="mod-domain-row"><span class="mod-domain-k">' + esc(dl.label) + '</span>' +
      '<span class="co-id">' + esc(c.id) + "</span>" + outcomeBadge(st) + "</div>";
  }).join("");
  const domains = model.checks.map((c) => {
    const dl = (MODULE_DOMAIN_LABELS.security && MODULE_DOMAIN_LABELS.security[c.id]) || { key: c.id, label: c.id, sub: c.title };
    const badges = moduleOutcomeBadges(c);
    return '<section class="sec-domain" data-domain="' + esc(dl.key) + '">' +
      moduleDomainHeadHtml(c, dl, badges.completeFlag, badges.completeCls, badges.state) +
      checkOutcomeCardHtml(c, { idPrefix: "mod-security", head: false }) +
    "</section>";
  }).join("");
  return '<div class="mod-studio sec-studio" data-module="security">' +
    '<div class="mod-hero-grid">' +
      '<div class="mod-hero-main">' + moduleSummaryHtml(model) + assessmentBannerHtml(data, { compact: true }) +
        '<div class="mod-domain-list mod-hero-strip"><span class="mod-risk-subh">Domains</span>' +
          '<div class="mod-domain-strip-list">' + domainRows + "</div></div>" +
      "</div>" +
      '<aside class="mod-risk-rail" aria-label="Security risk profile">' +
        '<section class="mod-risk-card">' +
          '<div class="mod-kicker">Risk profile</div>' +
          '<div class="mod-risk-title">Security exposure at a glance</div>' +
          moduleRiskMetricsHtml(model,
            '<div class="mod-risk-row"><span>Checks in scope</span><b>' + esc(String(s.totalChecks)) + "</b></div>") +
        "</section>" +
      "</aside>" +
    "</div>" +
    '<div class="mod-section-head"><div><div class="mod-kicker">Security domains</div><h3>Controls &amp; evidence</h3></div>' +
      '<span class="mod-section-sub">' + esc(String(model.checks.length)) + " domain" + (model.checks.length === 1 ? "" : "s") + " · " +
      esc(String(model.findings.length)) + " finding" + (model.findings.length === 1 ? "" : "s") + "</span></div>" +
    '<div class="module-checks sec-domains">' + domains + "</div>" +
    '<p class="module-note">' + esc(def.note) + "</p>" +
  "</div>";
}

function infrastructureStudioHtml(data, model) {
  const def = model.definition;
  const check = model.checks[0] || null;
  const state = check && check.outcome && check.outcome.state ? check.outcome.state : "UNKNOWN";
  const evidence = check && check.outcome
    ? (check.outcome.evidenceComplete === true ? "Evidence complete" : check.outcome.evidenceComplete === false ? "Evidence incomplete" : "Completeness unknown")
    : "No service check outcome";
  const listingLabel = model.findings.length
    ? model.findings.length + " failure finding" + (model.findings.length === 1 ? "" : "s")
    : "No failure findings reported";
  const explorer = model.checks.map((c) => {
    const dl = (MODULE_DOMAIN_LABELS.infrastructure && MODULE_DOMAIN_LABELS.infrastructure[c.id]) || { key: c.id, label: c.id, sub: c.title };
    const badges = moduleOutcomeBadges(c);
    return '<section class="infra-service-panel" data-domain="' + esc(dl.key) + '">' +
      moduleDomainHeadHtml(c, dl, badges.completeFlag, badges.completeCls, badges.state) +
      checkOutcomeCardHtml(c, { idPrefix: "mod-infrastructure", head: false }) +
    "</section>";
  }).join("");
  return '<div class="mod-studio infra-studio" data-module="infrastructure">' +
    '<div class="mod-hero-grid">' +
      '<div class="mod-hero-main">' + moduleSummaryHtml(model) + assessmentBannerHtml(data, { compact: true }) +
        '<div class="mod-domain-list mod-hero-strip"><span class="mod-risk-subh">Scope</span>' +
          '<div class="mod-domain-strip-list"><div class="mod-domain-row"><span class="mod-domain-k">' +
            esc(MODULE_DOMAIN_LABELS.infrastructure.services.label) + '</span><span class="co-id">services</span></div></div>' +
        "</div>" +
      "</div>" +
      '<aside class="mod-risk-rail" aria-label="Service scope">' +
        '<section class="mod-risk-card">' +
          '<div class="mod-kicker">Service intelligence</div>' +
          '<div class="mod-risk-title">' + esc(listingLabel) + "</div>" +
          moduleRiskMetricsHtml(model,
            '<div class="mod-risk-row"><span>Service check</span><b>' + outcomeBadge(state) + "</b></div>" +
            '<div class="mod-risk-row"><span>Evidence</span><b>' + esc(evidence) + "</b></div>") +
        "</section>" +
      "</aside>" +
    "</div>" +
    '<div class="mod-section-head"><div><div class="mod-kicker">Service explorer</div><h3>Failed services &amp; runtime evidence</h3></div>' +
      '<span class="mod-section-sub">' + esc(listingLabel) + " · " + esc(String(model.checks.length)) + " service check" + (model.checks.length === 1 ? "" : "s") + "</span></div>" +
    '<div class="module-checks infra-explorer">' + explorer + "</div>" +
    '<p class="module-note">' + esc(def.note) + "</p>" +
  "</div>";
}

function moduleViewHtml(moduleId, data) {
  const model = buildModuleModel(moduleId, data);
  if (!model) return "";
  if (moduleId === "security") return securityCommandHtml(data, model);
  if (moduleId === "infrastructure") return infrastructureStudioHtml(data, model);
  const def = model.definition;
  let html = assessmentBannerHtml(data);
  html += moduleSummaryHtml(model);
  html += '<div class="module-checks">';
  for (const check of model.checks) {
    html += checkOutcomeCardHtml(check, { idPrefix: "mod-" + moduleId });
  }
  html += "</div>";
  html += '<p class="module-note">' + esc(def.note) + "</p>";
  return html;
}

function renderModuleView(moduleId) {
  const def = MODULE_REGISTRY[moduleId];
  if (!def) return;
  const box = $("#" + moduleId + "view");
  if (!box) return;
  const data = (typeof lastReportData !== "undefined" && lastReportData) || {};
  box.innerHTML = typeof moduleWorkspaceHtml === "function"
    ? moduleWorkspaceHtml(moduleId, data)
    : moduleViewHtml(moduleId, data);
}

function renderModuleViews(data) {
  if (data) {
    for (const id of MODULE_VIEW_IDS) {
      const box = $("#" + id + "view");
      if (!box) continue;
      box.innerHTML = typeof moduleWorkspaceHtml === "function"
        ? moduleWorkspaceHtml(id, data)
        : moduleViewHtml(id, data);
    }
  }
}
