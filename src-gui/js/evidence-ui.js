// SPDX-License-Identifier: GPL-3.0-or-later
/* === Evidence-aware UI primitives: outcomes, provenance, assessment, evidence ===
   Shared by Overview cards, module workspaces and the Checks matrix. Every
   interpolated value goes through esc(); nothing here invents evidence or
   treats missing metadata as verified/clean. */

const OUTCOME_STATE_META = {
  PASS: { label: "PASS", cls: "pass", desc: "Complete evidence checked; no findings reported." },
  FINDINGS: { label: "FINDINGS", cls: "findings", desc: "Complete evidence with findings." },
  PARTIAL: { label: "PARTIAL", cls: "partial", desc: "Evidence incomplete; findings are unverified." },
  UNAVAILABLE: { label: "UNAVAILABLE", cls: "unavailable", desc: "Required evidence is unavailable." },
  SKIPPED: { label: "SKIPPED", cls: "skipped", desc: "Check skipped by policy." },
  NOT_APPLICABLE: { label: "NOT APPLICABLE", cls: "not-applicable", desc: "Check does not apply to this system/profile." },
  UNKNOWN: { label: "UNKNOWN", cls: "unknown", desc: "Legacy/unavailable outcome; no completeness claim." },
  INVALID_RESULT: { label: "INVALID RESULT", cls: "invalid", desc: "Check returned an invalid result." },
  ERROR: { label: "ERROR", cls: "error", desc: "Check failed to run." },
  TIMEOUT: { label: "TIMEOUT", cls: "timeout", desc: "Check timed out." },
  ABORTED: { label: "ABORTED", cls: "aborted", desc: "Run aborted before completing this check." },
};

const OUTCOME_REASON_LABELS = {
  CHECK_THREW: "check failed to run",
  WORKER_FAILED: "check worker failed",
  CHECK_DEADLINE: "check hit its time limit",
  COMMAND_TIMEOUT: "command timed out",
  REQUIRED_SOURCE_TIMEOUT: "required data source timed out",
  MISSING_TOOL: "required tool is missing",
  PERMISSION_DENIED: "permission denied",
  SOURCE_UNREADABLE: "data source could not be read",
  PARTIAL_EVIDENCE: "only part of the evidence was available",
  INVALID_FINDING: "check returned a malformed result",
  INVALID_RETURN_TYPE: "check returned an invalid result",
  LEGACY_NO_COMPLETENESS_CLAIM: "older check format — completeness not reported",
  POLICY_SKIP: "skipped by policy",
  NOT_APPLICABLE_PROFILE: "does not apply to this device type",
  NOT_APPLICABLE_ATOMIC: "does not apply on immutable systems",
  RUN_ABORTED_BEFORE_START: "run aborted before start",
  RUN_ABORTED_MID_RUN: "run aborted mid-run",
  FATAL_OUTPUT: "fatal output",
  OUTCOME_NOT_IN_REPORT: "not included in this run",
  SKIPPED_ON_ATOMIC: "not applicable on immutable systems",
};

const SCORE_REASON_LABELS = {
  SUBSET_SCOPE: "Partial run — only selected checks ran",
  PARTIAL_EVIDENCE: "Some checks could not read all their evidence",
  CHECK_ERROR: "A check errored",
  CHECK_TIMEOUT: "A check timed out",
  CHECK_UNAVAILABLE: "A check's evidence was unavailable",
  INVALID_RESULT: "A check returned an invalid result",
  CHECK_SKIPPED: "A check was skipped",
  RUN_ABORTED_BEFORE_START: "Run aborted before start",
  RUN_ABORTED_MID_RUN: "Run aborted mid-run",
  LEGACY_UNKNOWN: "Some checks use an older format without completeness metadata",
  NO_APPLICABLE_CHECKS: "No applicable checks ran",
  NO_COMPLETED_EVIDENCE: "No check completed with complete evidence",
  NO_SCORING_EVIDENCE: "No scoring evidence was available",
};

const ASSESSMENT_COUNT_LABELS = [
  ["selected", "selected"],
  ["applicable", "applicable"],
  ["completed", "completed"],
  ["pass", "passed"],
  ["withFindings", "with findings"],
  ["partial", "partial"],
  ["unavailable", "unavailable"],
  ["skipped", "skipped"],
  ["unknown", "unknown"],
  ["invalidResult", "invalid"],
  ["error", "errors"],
  ["timeout", "timeouts"],
  ["notApplicable", "not applicable"],
  ["aborted", "aborted"],
];

function outcomeMeta(state) {
  return OUTCOME_STATE_META[state] || {
    label: String(state || "UNKNOWN").toUpperCase(),
    cls: "unknown",
    desc: "Outcome state is unavailable in this report.",
  };
}

function outcomeBadge(state) {
  const meta = outcomeMeta(state);
  return '<span class="outcome-badge ' + esc(meta.cls) + '" title="' + esc(meta.desc) + '">' + esc(meta.label) + "</span>";
}

function outcomeReasonLabel(code) {
  return OUTCOME_REASON_LABELS[code] || String(code || "reason unavailable");
}

function scoreReasonLabel(code) {
  return SCORE_REASON_LABELS[code] || String(code || "reason unavailable");
}

function reasonChip(code) {
  return '<span class="reason-chip" data-reason="' + esc(code) + '" title="' + esc(code) + '"><code>' +
    esc(code) + "</code> " + esc(outcomeReasonLabel(code)) + "</span>";
}

function scoreReasonChip(code) {
  return '<span class="reason-chip score-reason" data-reason="' + esc(code) + '" title="' + esc(code) + '"><code>' +
    esc(code) + "</code> " + esc(scoreReasonLabel(code)) + "</span>";
}

function outcomeReasonCodes(outcome) {
  return (outcome && Array.isArray(outcome.reasons) ? outcome.reasons : [])
    .map((r) => (typeof r === "string" ? r : r && r.code)).filter(Boolean);
}

/* A check outcome needs attention when evidence is incomplete, unavailable or
   failed. SKIPPED / NOT_APPLICABLE are deliberate decisions, not failures. */
function outcomeNeedsAttention(outcome) {
  if (!outcome) return true;
  const state = outcome.state;
  if (state === "PASS" || state === "FINDINGS") return outcome.evidenceComplete !== true;
  if (state === "SKIPPED" || state === "NOT_APPLICABLE") return false;
  return true;
}

function outcomeSummaryMeta(state) {
  const meta = outcomeMeta(state);
  return { state: state || "UNKNOWN", label: meta.label, cls: meta.cls, desc: meta.desc };
}

function findingProvenance(finding) {
  return finding && finding.provenance === "VERIFIED" ? "VERIFIED" : "UNVERIFIED";
}

function isVerifiedFinding(finding) {
  return findingProvenance(finding) === "VERIFIED";
}

function provenanceBadge(finding) {
  const verified = isVerifiedFinding(finding);
  const missing = !finding || (finding.provenance !== "VERIFIED" && finding.provenance !== "UNVERIFIED");
  const title = verified
    ? "Evidence verified by a complete audited check outcome"
    : missing
      ? "No explicit verification metadata (legacy finding) — treated as unverified"
      : "Evidence explicitly marked unverified";
  return '<span class="provenance-badge ' + (verified ? "verified" : "unverified") +
    '" title="' + esc(title) + '">' + (verified ? "VERIFIED" : "UNVERIFIED") + "</span>";
}

function checkOutcomeMap(data) {
  const map = new Map();
  for (const o of (data && Array.isArray(data.checkOutcomes) ? data.checkOutcomes : [])) {
    if (o && typeof o === "object" && typeof o.check === "string") map.set(o.check, o);
  }
  return map;
}

function outcomeReasonsHtml(outcome) {
  const reasons = outcome && Array.isArray(outcome.reasons) ? outcome.reasons : [];
  const codes = reasons.map((r) => (typeof r === "string" ? r : r && r.code)).filter(Boolean);
  if (!codes.length) return "";
  return '<div class="outcome-reasons">' + [...new Set(codes)].map(reasonChip).join("") + "</div>";
}

function assessmentCountsLine(counts) {
  if (!counts || typeof counts !== "object") return "";
  const bits = [];
  for (const [key, label] of ASSESSMENT_COUNT_LABELS) {
    if (Number.isFinite(counts[key])) bits.push('<span class="ab-count"><b>' + esc(String(counts[key])) + "</b> " + esc(label) + "</span>");
  }
  return '<span class="ab-counts-list">' + bits.join('<span class="ab-sep" aria-hidden="true"> · </span>') + "</span>";
}

function assessmentComplete(data) {
  return !!(data && data.assessment && typeof data.assessment === "object" && data.assessment.status === "COMPLETE");
}

function authoritativeScore(data) {
  if (!assessmentComplete(data)) return false;
  return data.scoreStatus === "AUTHORITATIVE" || (data.scoreStatus == null && typeof data.score === "number");
}

function assessmentBannerHtml(data, { hideComplete = false, compact = false } = {}) {
  const d = data || {};
  const assessment = d.assessment && typeof d.assessment === "object" ? d.assessment : null;
  const hasOutcomes = Array.isArray(d.checkOutcomes);
  const hasAny = !!assessment || !!d.scoreStatus || hasOutcomes;
  if (!hasAny) {
    return '<div class="assessment-banner unknown" role="status">' +
      '<div class="ab-title">Assessment status unavailable</div>' +
      '<div class="ab-detail">This payload carries no assessment or outcome completeness data; no clean or verified result is claimed.</div></div>';
  }
  const status = assessment && assessment.status ? String(assessment.status) : "UNKNOWN";
  const coverage = assessment && assessment.coverage ? String(assessment.coverage) : "UNKNOWN";
  const scopeKind = assessment && assessment.scopeKind ? String(assessment.scopeKind) : "UNKNOWN";
  const scoreStatus = String(d.scoreStatus || "UNAVAILABLE");
  const complete = status === "COMPLETE";
  const authoritative = scoreStatus === "AUTHORITATIVE";
  if (complete && authoritative) {
    if (hideComplete) return "";
    return '<div class="assessment-banner complete" role="status">' +
      '<div class="ab-title">Assessment ' + esc(status) + ' · ' + esc(scopeKind) + ' · score ' + esc(scoreStatus.toLowerCase()) + "</div>" +
      '<div class="ab-detail">Evidence completeness reported by the check outcomes; inspect individual check outcomes for scope and provenance.</div></div>';
  }
  const reasons = Array.isArray(d.scoreReasons) ? d.scoreReasons : [];
  const countsLine = assessmentCountsLine(assessment && assessment.counts);
  const detail = complete
    ? "Assessment is complete, but no authoritative score is available."
    : "Incomplete evidence is not a clean bill of health.";
  return '<div class="assessment-banner incomplete" role="status" data-assessment-status="' + esc(status.toLowerCase()) + '">' +
    '<div class="ab-title">Assessment ' + esc(status) + " · coverage " + esc(coverage.toLowerCase()) + " · score " + esc(scoreStatus.toLowerCase()) + "</div>" +
    (compact ? "" : '<div class="ab-detail">' + esc(detail) + "</div>") +
    (reasons.length
      ? '<div class="ab-reasons"><span class="ab-label">Score reasons</span>' + reasons.map((r) => scoreReasonChip(typeof r === "string" ? r : r && r.code)).join("") + "</div>"
      : '<div class="ab-reasons"><span class="ab-label">Score reasons</span><span class="ab-muted">none supplied</span></div>') +
    (compact ? "" : (countsLine
      ? '<div class="ab-counts"><span class="ab-label">Assessment counts</span>' + countsLine + "</div>"
      : '<div class="ab-counts"><span class="ab-label">Assessment counts</span><span class="ab-muted">not supplied</span></div>')) +
    "</div>";
}

let __evidenceSequence = 0;

function evidenceDisclosureHtml(finding, { idPrefix = "ev", index = null, dur = null, open = false } = {}) {
  if (!finding || !finding.evidence) return "";
  const raw = String(finding.evidence);
  const lines = raw.split("\n").length;
  __evidenceSequence += 1;
  const id = idPrefix + "-" + (index != null ? index : __evidenceSequence);
  const summary = "Evidence — how we detected it · " + lines + (lines === 1 ? " line" : " lines");
  return '<details class="ev"' + (open ? " open" : "") + "><summary>" + summary + "</summary>" +
    '<div class="evidence" id="' + esc(id) + '">' + esc(raw) + "</div>" +
    '<div class="ev-actions"><button class="ev-expand" data-ev="' + esc(id) + '" hidden>Show more</button>' +
    '<button class="ev-copy" data-evcopy="' + esc(id) + '">Copy evidence</button>' +
    (dur != null ? '<span class="durpill" style="margin-left:auto" title="Check time">' + esc(String(dur)) + "ms</span>" : "") +
    "</div></details>";
}

function remediationHtml(finding, { verified = null, ignore = false, report = false } = {}) {
  const f = finding || {};
  const v = verified !== null ? !!verified : isVerifiedFinding(f);
  const fix = f.fix ? String(f.fix) : null;
  const label = v ? "Recommended next step" : "Suggested next step — evidence unverified";
  let html = '<div class="fix ' + (v ? "verified" : "unverified") + '"><div class="fix-label">' + label + "</div>";
  if (fix) html += '<div class="fixtext">' + cmdCode(fix) + "</div>";
  else html += '<div class="fixtext fix-empty">No automated fix — review details above.</div>';
  if (fix) {
    // Primary emphasis is reserved for VERIFIED findings. Unverified/legacy
    // suggestions remain copyable but visually secondary and explicitly named.
    html += v
      ? '<button data-copy="' + esc(fix) + '">Copy fix</button>'
      : '<button class="copy-suggestion" data-copy="' + esc(fix) + '" title="Copy suggestion — evidence is unverified">Copy suggestion</button>';
  }
  if (ignore) html += '<button data-ignore="' + esc(f.title || "") + '" title="Hide this finding in future runs">Dismiss</button>';
  if (report) html += '<a class="reportbtn" href="' + esc(wrongUrl(f)) + '" target="_blank" rel="noopener">Report</a>';
  if (typeof findingRecommendationMetaHtml === "function") html += findingRecommendationMetaHtml(f);
  html += "</div>";
  return html;
}

function sortFindingsBySeverity(findings) {
  return [...(findings || [])].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
}

/* === Compact data instruments (real counts only) === */
function severityMeterHtml(findings, { label = "Severity mix" } = {}) {
  const list = Array.isArray(findings) ? findings.filter((f) => f && typeof f === "object") : [];
  const counts = { high: 0, medium: 0, info: 0 };
  for (const f of list) if (f.severity in counts) counts[f.severity] += 1;
  const total = counts.high + counts.medium + counts.info;
  const seg = (key, share) => share > 0
    ? '<span class="ui-meter-seg sevseg-' + key + '" style="width:' + ((share / total) * 100).toFixed(2) + '%"></span>'
    : "";
  const track = total > 0
    ? seg("high", counts.high) + seg("medium", counts.medium) + seg("info", counts.info)
    : '<span class="ui-meter-empty"></span>';
  return '<div class="ui-meter sev-meter" role="img" aria-label="' +
    esc(label) + ": " + counts.high + " high, " + counts.medium + " medium, " + counts.info + " info" + '">' +
    '<div class="ui-meter-track">' + track + "</div>" +
    '<div class="ui-meter-legend">' +
      '<span class="sevleg high"><b>' + counts.high + '</b> high</span>' +
      '<span class="sevleg medium"><b>' + counts.medium + '</b> medium</span>' +
      '<span class="sevleg info"><b>' + counts.info + '</b> info</span>' +
    "</div></div>";
}

function outcomeCoverageHtml(outcomes) {
  const list = Array.isArray(outcomes) ? outcomes.filter((o) => o && typeof o === "object") : [];
  const counts = { complete: 0, incomplete: 0, unknown: 0, skipped: 0 };
  for (const o of list) {
    const state = String(o.state || "UNKNOWN");
    if (state === "PASS" || state === "FINDINGS") {
      if (o.evidenceComplete === true) counts.complete += 1;
      else counts.incomplete += 1;
    } else if (state === "SKIPPED" || state === "NOT_APPLICABLE") counts.skipped += 1;
    else if (state === "UNKNOWN") counts.unknown += 1;
    else counts.incomplete += 1;
  }
  const total = list.length;
  const seg = (key) => counts[key] > 0
    ? '<span class="ui-meter-seg covseg-' + key + '" style="width:' + ((counts[key] / total) * 100).toFixed(2) + '%"></span>'
    : "";
  const track = total > 0
    ? seg("complete") + seg("incomplete") + seg("unknown") + seg("skipped")
    : '<span class="ui-meter-empty"></span>';
  return '<div class="ui-meter cov-meter" role="img" aria-label="' +
    esc("Evidence coverage: " + counts.complete + " complete, " + counts.incomplete + " incomplete, " +
      counts.unknown + " unknown, " + counts.skipped + " skipped/not applicable") + '">' +
    '<div class="ui-meter-track">' + track + "</div>" +
    '<div class="ui-meter-legend">' +
      '<span class="covleg complete"><b>' + counts.complete + "</b> complete</span>" +
      '<span class="covleg incomplete"><b>' + counts.incomplete + "</b> incomplete</span>" +
      '<span class="covleg unknown"><b>' + counts.unknown + "</b> unknown</span>" +
      '<span class="covleg skipped"><b>' + counts.skipped + "</b> skipped</span>" +
    "</div></div>";
}
