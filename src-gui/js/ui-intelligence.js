// SPDX-License-Identifier: GPL-3.0-or-later
/* === Finding intelligence ===
   Renders the additive, server-provided interpretation block on finding cards,
   detail panes and Diagnostics. All dynamic text is escaped; missing metadata
   renders nothing rather than inventing an explanation. */

function findingInterpretation(f) {
  const interp = f && f.interpretation;
  return interp && typeof interp === "object" && !Array.isArray(interp) ? interp : null;
}

function findingEvidenceStatus(f) {
  const interp = findingInterpretation(f);
  if (interp && typeof interp.evidenceStatus === "string") return interp.evidenceStatus;
  return findingProvenance(f);
}

function findingImpactHtml(f) {
  const interp = findingInterpretation(f);
  if (!interp || !interp.impact) return "";
  return '<div class="detail intel-impact"><b>Why it matters:</b> ' + esc(interp.impact) + "</div>";
}

function intelValidSeverity(severity) {
  return severity === "high" || severity === "medium" || severity === "info" ? severity : null;
}

function intelSeverityListHtml(severity) {
  const sev = intelValidSeverity(severity);
  return '<span class="intel-sev" data-severity="' + esc(sev || "unknown") + '">' +
    esc(sev ? (SEV_NAMES[sev] || sev) : "Severity unknown") + "</span>";
}

function findingRecommendationMetaHtml(f) {
  const interp = findingInterpretation(f);
  const rec = interp && interp.recommendation && typeof interp.recommendation === "object"
    && !Array.isArray(interp.recommendation) ? interp.recommendation : null;
  if (!rec) return "";
  const stateLabel = rec.stateChange === "read-only" ? "Read-only"
    : rec.stateChange === "changes-state" ? "Changes system state"
    : rec.stateChange === "none" ? "No action"
    : "Action effect unknown";
  const stateClass = rec.stateChange === "changes-state" ? " is-state"
    : rec.stateChange === "read-only" ? " is-readonly" : "";
  const privLabel = rec.privileges === "yes" ? "Elevated privileges required"
    : rec.privileges === "no" ? "No elevated privileges expected"
    : rec.privileges === "may-be-required" ? "Elevated privileges may be required"
    : rec.privileges === "not-applicable" ? "No privilege requirement"
    : "Privilege requirement unknown";
  const meta = [];
  if (interp.evidenceStatus) meta.push('<span class="intel-chip intel-status">' + esc(interp.evidenceStatus) + "</span>");
  if (rec.stateChange) meta.push('<span class="intel-chip' + stateClass + '">' + esc(stateLabel) + "</span>");
  if (rec.privileges) meta.push('<span class="intel-chip">' + esc(privLabel) + "</span>");
  if (rec.safeFixAvailable === true) meta.push('<span class="intel-chip">Built-in fix plan available</span>');
  const rows = [];
  if (rec.summary && rec.summary !== f.fix) rows.push("<div><b>Recommendation:</b> " + esc(rec.summary) + "</div>");
  if (rec.why) rows.push("<div><b>Why this step:</b> " + esc(rec.why) + "</div>");
  if (rec.investigate) rows.push("<div><b>Investigate:</b> " + esc(rec.investigate) + "</div>");
  if (rec.consequences) rows.push("<div><b>Consequences:</b> " + esc(rec.consequences) + "</div>");
  if (rec.verification) rows.push("<div><b>Verify:</b> " + esc(rec.verification) + "</div>");
  if (rec.priority) rows.push("<div><b>Ordering:</b> " + esc(rec.priority) + "</div>");
  return '<div class="intel-rec-meta">' + meta.join("") + "</div>" +
    (rows.length
      ? '<details class="intel-details"><summary>Why this step, action impact &amp; verification</summary>' +
        '<div class="intel-body">' + rows.join("") + "</div></details>"
      : "");
}

function findingInterpretationDetailsHtml(f) {
  const interp = findingInterpretation(f);
  if (!interp) return "";
  const rows = [];
  if (interp.expected) rows.push("<div><b>Expected state:</b> " + esc(interp.expected) + "</div>");
  if (interp.investigation) rows.push("<div><b>What to investigate:</b> " + esc(interp.investigation) + "</div>");
  if (interp.verification) rows.push("<div><b>Verification:</b> " + esc(interp.verification) + "</div>");
  if (Array.isArray(interp.limitations) && interp.limitations.length) {
    rows.push('<div><b>Known limitations:</b><ul class="intel-limits">' +
      interp.limitations.map((x) => "<li>" + esc(x) + "</li>").join("") + "</ul></div>");
  }
  if (!rows.length) return "";
  return '<details class="intel-details"><summary>Evidence status, expectations &amp; limitations</summary>' +
    '<div class="intel-body"><div><b>Evidence status:</b> ' + esc(interp.evidenceStatus || findingEvidenceStatus(f)) + "</div>" +
    rows.join("") + "</div></details>";
}

function findingRelatedCodes(f) {
  const codes = new Set();
  if (f && typeof f.code === "string") codes.add(f.code);
  if (f && Array.isArray(f.children)) {
    for (const c of f.children) if (c && typeof c.code === "string") codes.add(c.code);
  }
  return codes;
}

function findingRelatedSignalsHtml(f, data) {
  const codes = findingRelatedCodes(f);
  if (!codes.size) return "";
  const report = data || (typeof lastData !== "undefined" && lastData ? lastData : null)
    || (typeof lastReportData !== "undefined" && lastReportData ? lastReportData : null);
  const relations = report && Array.isArray(report.relationships) ? report.relationships : [];
  const matches = relations.filter((rel) => rel && Array.isArray(rel.members) &&
    rel.members.some((m) => m && codes.has(m.code)));
  if (!matches.length) return "";
  const groups = matches.map((rel) => {
    const members = (rel.members || []).map((m) => {
      const check = m.check || "";
      const code = m.code || "";
      const inspect = check || code
        ? '<button type="button" class="ov-link intel-member-inspect" data-ov-detail-check="' + esc(check) +
          '" data-ov-detail-code="' + esc(code) + '">Inspect</button>'
        : "";
      const ev = m.evidence
        ? '<details class="intel-member-ev"><summary>Evidence</summary><pre>' + esc(m.evidence) + "</pre></details>"
        : '<div class="intel-muted">No raw evidence supplied for this member.</div>';
      return '<li class="intel-member"><div class="intel-member-head">' +
        intelSeverityListHtml(m.severity) +
        '<span class="intel-member-title">' + esc(m.title || m.code || "Finding") + "</span>" +
        (m.code ? '<code class="intel-member-code">' + esc(m.code) + "</code>" : "") +
        (m.provenance ? '<span class="intel-member-prov">' + esc(m.provenance) + "</span>" : "") +
        (m.evidenceStatus && m.evidenceStatus !== m.provenance ? '<span class="intel-member-prov">' + esc(m.evidenceStatus) + "</span>" : "") +
        inspect + "</div>" + ev + "</li>";
    }).join("");
    return '<div class="intel-relation"><div class="intel-relation-head"><b>' + esc(rel.title || rel.id || "Related signals") +
      '</b><span class="intel-rel-kind">' + esc(rel.kind || "relationship") + "</span></div>" +
      '<div class="intel-relation-copy">' + esc(rel.summary || "") + "</div>" +
      '<div class="intel-relation-limit">' + esc(rel.limitation || "Related findings only; not a confirmed shared cause.") + "</div>" +
      '<ul class="intel-member-list">' + members + "</ul></div>";
  }).join("");
  return '<details class="intel-details intel-relations"><summary>Related diagnostic signals (' + matches.length + ')</summary>' +
    '<div class="intel-body">' + groups + "</div></details>";
}

function storyChildrenHtml(f) {
  if (!f || !Array.isArray(f.children) || f.children.length === 0) return "";
  const prefix = "stc-" + String(f.code || "story").replace(/[^a-zA-Z0-9_-]+/g, "-");
  const rows = f.children.map((child, i) => {
    const c = child && typeof child === "object" && !Array.isArray(child) ? child : {};
    const sev = intelValidSeverity(c.severity);
    const evidence = c.evidence ? evidenceDisclosureHtml(c, { idPrefix: prefix, index: i }) : "";
    const detail = c.detail ? '<div class="detail">' + esc(c.detail) + "</div>" : "";
    const low = c.confidence === "low"
      ? '<div class="intel-muted">Low confidence — may be a false positive</div>' : "";
    const inspect = c.check || c.code
      ? '<button type="button" class="ov-link intel-member-inspect" data-ov-detail-check="' + esc(c.check || "") +
        '" data-ov-detail-code="' + esc(c.code || "") + '">Inspect</button>'
      : "";
    const fix = c.fix
      ? '<div class="detail"><b>Suggested next step:</b> ' + cmdCode(c.fix) + "</div>"
        + findingRecommendationMetaHtml(c)
      : "";
    return '<details class="story-child"><summary>' +
      '<span class="sevicon" data-sev="' + esc(sev || "unknown") + '" aria-hidden="true">' + (sev ? (SEV_ICONS[sev] || "") : "") + "</span>" +
      "<h4>" + esc(c.title || c.code || "Finding") + "</h4>" +
      (c.code ? '<code class="intel-member-code">' + esc(c.code) + "</code>" : "") +
      provenanceBadge(c) +
      "</summary>" +
      '<div class="story-child-body">' + detail + low + evidence +
      fix +
      (findingInterpretation(c) ? findingImpactHtml(c) + findingInterpretationDetailsHtml(c) : "") +
      inspect +
      "</div></details>";
  }).join("");
  return '<details class="story-children"><summary>Original findings in this correlation (' + f.children.length + ")</summary>" +
    '<div class="story-child-list">' + rows + "</div></details>";
}
