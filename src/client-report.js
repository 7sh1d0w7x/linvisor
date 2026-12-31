// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * `--client-report`: a self-contained, client-safe HTML audit deliverable.
 *
 * This is a pure presentation layer over the existing report payload (the
 * same model used by --json / --html / --md / the dashboard). It does not run
 * checks, recompute scores or invent evidence. Everything rendered here is
 * escaped; no raw report JSON is embedded in the HTML, and the payload first
 * passes through scrubReportForShare() plus client-only machine-id redaction.
 */
import { scrubReportForShare } from "./support.js";
import { countBySeverity } from "./severities.js";
import { fmtBytes } from "./utils.js";

const SEV_TEXT = { high: "High", medium: "Medium", info: "Informational" };
const SEV_RANK = new Map([["high", 0], ["medium", 1], ["info", 2]]);
const STATE_TEXT = {
  PASS: "Passed",
  FINDINGS: "Findings reported",
  PARTIAL: "Partial evidence",
  UNAVAILABLE: "Unavailable",
  ERROR: "Failed to run",
  TIMEOUT: "Timed out",
  INVALID_RESULT: "Invalid result",
  UNKNOWN: "Unknown",
  SKIPPED: "Skipped",
  NOT_APPLICABLE: "Not applicable",
  ABORTED: "Aborted",
};
const REASON_TEXT = {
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
};
const SCORE_REASON_TEXT = {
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
const COUNT_LABELS = [
  ["selected", "Selected"],
  ["applicable", "Applicable"],
  ["completed", "Completed"],
  ["pass", "Passed"],
  ["withFindings", "With findings"],
  ["partial", "Partial evidence"],
  ["unavailable", "Unavailable"],
  ["notApplicable", "Not applicable"],
  ["skipped", "Skipped"],
  ["error", "Errors"],
  ["timeout", "Timeouts"],
  ["invalidResult", "Invalid results"],
  ["unknown", "Unknown outcomes"],
  ["aborted", "Aborted"],
];

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function nonEmpty(value) {
  return typeof value === "string" && value.trim() !== "" ? value.trim() : null;
}

/** Client-only extra pass: 32-hex machine-id shaped values. */
function redactMachineIds(value) {
  if (typeof value === "string") return value.replace(/\b[0-9a-f]{32}\b/gi, "<machine-id-redacted>");
  if (Array.isArray(value)) return value.map(redactMachineIds);
  if (isObject(value)) {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = redactMachineIds(v);
    return out;
  }
  return value;
}

function formatUtc(iso) {
  const d = new Date(iso);
  if (!iso || Number.isNaN(d.getTime())) return { text: "Not reported", iso: null };
  const normalized = d.toISOString();
  return { text: normalized.replace("T", " ").slice(0, 16) + " UTC", iso: normalized };
}

function sevKey(f) {
  return f && typeof f.severity === "string" && SEV_TEXT[f.severity] ? f.severity : "unknown";
}

function sevLabel(f) {
  return SEV_TEXT[sevKey(f)] || "Unspecified";
}

function stateKey(o) {
  return String(o && o.state ? o.state : "UNKNOWN").toUpperCase();
}

function stateLabel(state) {
  return STATE_TEXT[state] || state || "Unknown";
}

function reasonCodes(o) {
  return (Array.isArray(o && o.reasons) ? o.reasons : [])
    .map((r) => typeof r === "string" ? r : (r && r.code))
    .filter((c) => typeof c === "string" && c !== "");
}

function reasonText(o) {
  const codes = reasonCodes(o);
  if (codes.length === 0) return "—";
  return codes.map((code) => {
    const label = REASON_TEXT[code];
    return label ? `${label} (${esc(code)})` : esc(code);
  }).join("; ");
}

function outcomeIsComplete(o) {
  const st = stateKey(o);
  if (st === "PASS" || st === "FINDINGS") return o.evidenceComplete === true;
  return false;
}

/** A PASS/FINDINGS envelope without verified completeness is not "Passed". */
function outcomeLabel(o) {
  const st = stateKey(o);
  if ((st === "PASS" || st === "FINDINGS") && o.evidenceComplete !== true) {
    return "Incomplete evidence";
  }
  return stateLabel(st);
}

function outcomeIsSkipped(o) {
  return stateKey(o) === "SKIPPED" || stateKey(o) === "NOT_APPLICABLE";
}

function outcomeNeedsAttention(o) {
  return !outcomeIsComplete(o) && !outcomeIsSkipped(o);
}

function scoreReasonLabels(reasons) {
  return (Array.isArray(reasons) ? reasons : []).filter(Boolean).map((r) => {
    const code = typeof r === "string" ? r : (r && r.code) || "";
    if (!code) return "";
    const label = SCORE_REASON_TEXT[code];
    return `<li>${label ? esc(label) + " " : ""}<code>${esc(code)}</code></li>`;
  }).join("");
}

function findingHtml(f) {
  const sev = sevKey(f);
  const code = nonEmpty(f.code);
  const check = nonEmpty(f.check);
  const provenance = f.provenance === "VERIFIED" ? "VERIFIED" : "UNVERIFIED";
  const bits = [];
  if (code) bits.push(`<code>${esc(code)}</code>`);
  if (check) bits.push(`check: <code>${esc(check)}</code>`);
  bits.push(`<span class="prov prov-${provenance.toLowerCase()}">${provenance}</span>`);
  const detail = nonEmpty(f.detail) ? `<p class="detail">${esc(f.detail)}</p>` : "";
  const low = f.confidence === "low"
    ? `<p class="low-confidence"><strong>Low confidence:</strong> this finding may be a false positive; verify before acting.</p>`
    : "";
  const evidence = nonEmpty(f.evidence)
    ? `<div class="evidence"><div class="label">Supporting technical evidence</div><pre>${esc(f.evidence)}</pre></div>`
    : `<p class="muted">No technical evidence text was attached to this finding.</p>`;
  const fix = nonEmpty(f.fix)
    ? `<p class="suggested"><strong>Suggested remediation (not applied):</strong> ${esc(f.fix)}</p>`
    : "";
  return `<article class="finding sev-${esc(sev)}" data-provenance="${provenance}">
  <header class="finding-head">
    <span class="sev sev-${esc(sev)}">${esc(sevLabel(f))}</span>
    <h3>${esc(f.title || f.code || "Finding")}</h3>
  </header>
  <p class="finding-meta">${bits.join(" · ")}</p>
  ${detail}
  ${low}
  ${evidence}
  ${fix}
</article>`;
}

function findingsSection(items, heading, note, emptyText) {
  const cards = items.map(findingHtml).join("\n");
  return `<section id="${heading.id}">
  <h2>${esc(heading.title)}</h2>
  ${note ? `<p class="section-note">${esc(note)}</p>` : ""}
  ${cards || `<p class="muted">${esc(emptyText)}</p>`}
</section>`;
}

function systemOverviewRows(system) {
  const rows = [];
  const add = (label, value) => {
    if (value === null || value === undefined || value === "") return;
    rows.push({ label, value });
  };
  add("Distribution", system.distro);
  add("Kernel", system.kernel);
  add("Architecture", system.arch);
  if (system.cores !== undefined && system.cores !== null && system.cores !== "") add("CPU cores", system.cores);
  add("CPU model", system.cpuModel);
  add("Memory", typeof system.memTotalBytes === "number" && Number.isFinite(system.memTotalBytes) ? fmtBytes(system.memTotalBytes) : null);
  add("Uptime", system.uptime);
  add("Device type", system.kind);
  add("Desktop / session", [nonEmpty(system.desktop), nonEmpty(system.sessionType)].filter(Boolean).join(" · "));
  add("Image-based", typeof system.imageBased === "boolean" ? (system.imageBased ? "Yes" : "No") : null);
  add("Immutable", typeof system.immutable === "boolean" ? (system.immutable ? "Yes" : "No") : null);
  add("Atomic variant", system.atomicVariant);
  add("Hostname", system.hostname || "<hostname-redacted>");
  return rows;
}

function systemOverviewHtml(system) {
  const rows = systemOverviewRows(system);
  if (rows.length === 0) return `<p class="muted">System overview data was not reported in this run.</p>`;
  return `<table class="kv"><tbody>${rows.map((r) =>
    `<tr><th scope="row">${esc(r.label)}</th><td>${esc(r.value)}</td></tr>`).join("")}</tbody></table>`;
}

function assessmentCountsHtml(counts) {
  if (!isObject(counts)) return "";
  const rows = COUNT_LABELS
    .filter(([k]) => Number.isFinite(counts[k]))
    .map(([k, label]) => `<tr><th scope="row">${esc(label)}</th><td>${esc(counts[k])}</td></tr>`);
  if (rows.length === 0) return "";
  return `<table class="kv kv-compact"><tbody>${rows.join("")}</tbody></table>`;
}

function outcomeRowsHtml(outcomes) {
  if (!outcomes.length) return "";
  return `<table class="grid"><thead><tr><th scope="col">Check</th><th scope="col">Outcome</th><th scope="col">Reason</th></tr></thead><tbody>${
    outcomes.map((o) => `<tr><td><code>${esc(o.check || "—")}</code></td><td>${esc(outcomeLabel(o))}</td><td>${reasonText(o)}</td></tr>`).join("")
  }</tbody></table>`;
}

/**
 * Render a standalone client audit report. Pure: no filesystem/network access.
 */
export function renderClientReport(payload, {
  client = null,
  engagement = null,
  notice = null,
  redaction = null,
  version = null,
  sample = false,
} = {}) {
  // Scrub operator-supplied metadata through the same boundary as the report
  // payload, so a pasted hostname/path/secret in a label cannot leak either.
  const source = isObject(payload) ? payload : {};
  const metaKey = "__linvisorClientReportMeta";
  const safe = scrubReportForShare({
    ...source,
    [metaKey]: { client: client ?? "", engagement: engagement ?? "", notice: notice ?? "" },
  }, { redaction });
  const data = redactMachineIds(safe);
  const safeMeta = isObject(data[metaKey]) ? data[metaKey] : {};
  delete data[metaKey];
  const system = isObject(data.system) ? data.system : {};
  const findings = (Array.isArray(data.findings) ? data.findings : []).filter(isObject);
  const ordered = findings
    .map((f, index) => ({ f, index }))
    .sort((a, b) => {
      const ra = SEV_RANK.has(sevKey(a.f)) ? SEV_RANK.get(sevKey(a.f)) : 3;
      const rb = SEV_RANK.has(sevKey(b.f)) ? SEV_RANK.get(sevKey(b.f)) : 3;
      return ra - rb || a.index - b.index;
    })
    .map((x) => x.f);
  const background = ordered.filter((f) => f.provenance !== "VERIFIED");
  const verified = ordered.filter((f) => f.provenance === "VERIFIED");
  const counts = countBySeverity(findings);
  const countFor = (s) => (counts.find((c) => c.severity === s) || { count: 0 }).count;
  const unknownSeverity = findings.length - countFor("high") - countFor("medium") - countFor("info");

  const assessment = isObject(data.assessment) ? data.assessment : {};
  let assessmentStatus = String(assessment.status || "UNKNOWN").toUpperCase();
  const scopeKind = String(assessment.scopeKind || "UNKNOWN").toUpperCase();
  let coverage = String(assessment.coverage || "UNKNOWN").toUpperCase();
  const assessmentCounts = isObject(assessment.counts) ? assessment.counts : {};
  const identity = isObject(data.identity) ? data.identity : {};
  const profile = nonEmpty(identity.profileId) || nonEmpty(system.kind) || "Not reported";
  const systemClass = nonEmpty(identity.systemClass) || "Not reported";
  const outcomes = (Array.isArray(data.checkOutcomes) ? data.checkOutcomes : []).filter(isObject);
  const incomplete = outcomes.filter(outcomeNeedsAttention);
  const skippedOutcomes = outcomes.filter(outcomeIsSkipped);
  // Fail closed if a payload claims COMPLETE/FULL while an outcome shows
  // incomplete, unavailable or failed evidence. Never upgrade the reverse:
  // the payload's assessment remains the source of truth otherwise.
  if (outcomes.some((o) => !outcomeIsComplete(o) && stateKey(o) !== "NOT_APPLICABLE")) {
    if (assessmentStatus === "COMPLETE") assessmentStatus = "INCOMPLETE";
    if (coverage === "FULL") coverage = "PARTIAL";
  }
  const checkErrors = (Array.isArray(data.checkErrors) ? data.checkErrors : []).filter(isObject);
  const skippedChecks = (Array.isArray(data.skippedChecks) ? data.skippedChecks : []).filter(isObject);
  const scoreStatus = String(data.scoreStatus || (typeof data.score === "number" ? "AUTHORITATIVE" : "UNAVAILABLE")).toUpperCase();
  const authoritative = scoreStatus === "AUTHORITATIVE"
    && typeof data.score === "number" && Number.isFinite(data.score)
    && assessmentStatus === "COMPLETE" && scopeKind === "FULL" && coverage === "FULL";
  const scoreText = authoritative
    ? `${data.score}/100`
    : (scoreStatus === "WITHHELD" || scoreStatus === "AUTHORITATIVE" ? "Withheld" : "Unavailable");
  const scoreReasons = Array.isArray(data.scoreReasons) ? data.scoreReasons : [];
  const auditDate = formatUtc(data.generatedAt);
  const selectedCount = Number.isFinite(assessmentCounts.selected)
    ? assessmentCounts.selected
    : (outcomes.length || (Number.isFinite(data.checksRun) ? data.checksRun : null));
  const scopeText = scopeKind === "FULL" ? "Full assessment"
    : scopeKind === "SUBSET" ? "Subset assessment"
      : "Scope not reported";
  const scopeLine = [
    scopeText,
    `profile: ${profile}`,
    `system class: ${systemClass}`,
    selectedCount !== null ? `${selectedCount} check${selectedCount === 1 ? "" : "s"} selected` : null,
  ].filter(Boolean).join(" · ");
  const scopeCheckIds = outcomes.map((o) => o.check).filter((id) => typeof id === "string" && id !== "");
  const clientLabel = nonEmpty(safeMeta.client) || "Not specified";
  const engagementLabel = nonEmpty(safeMeta.engagement) || "Not specified";
  const noticeText = nonEmpty(safeMeta.notice);
  const ignoredCount = Number.isFinite(data.ignoredCount) ? data.ignoredCount : 0;
  const versionText = nonEmpty(version) || nonEmpty(data.version) || "unknown";
  const hasFindings = findings.length > 0;
  const coverageSection = background.length ? 6 : 5;
  const nextActionsSection = background.length ? 7 : 6;
  const limitationsSection = background.length ? 8 : 7;

  const summaryBits = [];
  if (hasFindings) {
    const unknownBit = unknownSeverity > 0 ? `, ${unknownSeverity} unspecified severity` : "";
    summaryBits.push(`LinVisor reported <strong>${findings.length}</strong> finding${findings.length === 1 ? "" : "s"} in this run: <strong>${countFor("high")}</strong> high, <strong>${countFor("medium")}</strong> medium and <strong>${countFor("info")}</strong> informational${unknownBit}.`);
    summaryBits.push(`<strong>${verified.length}</strong> finding${verified.length === 1 ? " is" : "s are"} <strong>VERIFIED</strong> from complete evidence; <strong>${background.length}</strong> ${background.length === 1 ? "remains" : "remain"} <strong>UNVERIFIED</strong> and ${background.length === 1 ? "requires" : "require"} analyst validation.`);
  } else {
    summaryBits.push("LinVisor reported <strong>no findings</strong> for the selected checks in this run.");
    if (assessmentStatus !== "COMPLETE" || coverage !== "FULL") {
      summaryBits.push("The assessment is <strong>not complete</strong>, so this is not a clean verdict and must not be read as proof that the system is healthy or secure.");
    } else {
      summaryBits.push("This clean result is limited to the checks and evidence available in this run; it is not a guarantee that the system is free of issues.");
    }
  }
  if (assessmentStatus !== "COMPLETE" || scopeKind !== "FULL" || coverage !== "FULL") {
    summaryBits.push(`Assessment status: <strong>${esc(assessmentStatus)}</strong> · scope: <strong>${esc(scopeKind)}</strong> · coverage: <strong>${esc(coverage)}</strong> · health score <strong>${esc(scoreText)}</strong>.`);
  } else if (authoritative) {
    summaryBits.push(`LinVisor diagnostic health score: <strong>${esc(scoreText)}</strong> (a diagnostic score, not a security rating or guarantee).`);
  } else {
    summaryBits.push(`LinVisor diagnostic health score: <strong>${esc(scoreText)}</strong>; no authoritative score was issued.`);
  }
  if (incomplete.length > 0 || checkErrors.length > 0) {
    const attention = new Set([
      ...incomplete.map((o) => o.check).filter(Boolean),
      ...checkErrors.map((e) => e.check).filter(Boolean),
    ]);
    const attentionCount = attention.size || incomplete.length || checkErrors.length;
    summaryBits.push(`<strong>${attentionCount}</strong> check result${attentionCount === 1 ? " needs" : "s need"} attention for incomplete, unavailable or failed evidence; see Section ${coverageSection}.`);
  }

  const scoreReasonsHtml = scoreReasonLabels(scoreReasons);
  const countsTable = assessmentCountsHtml(assessmentCounts);
  const outcomeRows = outcomeRowsHtml(outcomes);
  const incompleteTable = outcomeRowsHtml(incomplete);
  const skippedTable = outcomeRowsHtml(skippedOutcomes);
  const checkErrorsHtml = checkErrors.length
    ? `<ul class="plain-list">${checkErrors.map((e) => `<li><code>${esc(e.check || "check")}</code> — ${esc(e.error || "failed to run")}${e.reasonCode ? ` <span class="muted">(${esc(e.reasonCode)})</span>` : ""}</li>`).join("")}</ul>`
    : "";
  const skippedNotes = skippedChecks.length
    ? `<ul class="plain-list">${skippedChecks.map((s) => `<li><code>${esc(s.id || "check")}</code>${s.title ? ` — ${esc(s.title)}` : ""}: ${esc(s.reason || "not applicable")}</li>`).join("")}</ul>`
    : "";

  const recommendations = ordered
    .filter((f) => nonEmpty(f.fix))
    .map((f, index) => {
      const prov = f.provenance === "VERIFIED" ? "VERIFIED" : "UNVERIFIED";
      return `<li class="recommendation-item">
  <div class="rec-head"><span class="priority">Priority ${index + 1}</span><span class="sev sev-${esc(sevKey(f))}">${esc(sevLabel(f))}</span><strong>${esc(f.title || f.code || "Finding")}</strong>${nonEmpty(f.code) ? ` <code>${esc(f.code)}</code>` : ""} <span class="prov prov-${prov.toLowerCase()}">${prov}</span></div>
  <p>${esc(f.fix)}</p>
  ${prov !== "VERIFIED" ? `<p class="warning">Source finding is UNVERIFIED — validate it before acting on this suggestion.</p>` : ""}
</li>`;
    }).join("");

  const nextActions = [];
  const firstRec = ordered.find((f) => nonEmpty(f.fix));
  if (firstRec) {
    nextActions.push(`Review the highest-priority recommendation above (${esc(firstRec.title || firstRec.code || "finding")}) and decide whether to carry it out. LinVisor has not applied or verified any remediation.`);
  }
  if (incomplete.length > 0 || checkErrors.length > 0) {
    nextActions.push(`Obtain the missing access, tools or evidence for the incomplete or failed checks listed in Section ${coverageSection}, then re-run the assessment so coverage can be completed.`);
  }
  if (background.length > 0) {
    nextActions.push(`Have an analyst validate the UNVERIFIED findings before relying on them or on their suggested remediation.`);
  }
  if (!hasFindings && incomplete.length === 0 && checkErrors.length === 0 && assessmentStatus === "COMPLETE" && coverage === "FULL") {
    nextActions.push("No corrective action is proposed by this report; re-run the audit after significant system changes.");
  } else {
    nextActions.push("Re-run LinVisor after any changes to verify the updated evidence; this report does not verify that remediation was applied.");
  }
  nextActions.push(`Review the limitations in Section ${limitationsSection} before distributing or acting on this report.`);

  const limitationItems = [
    "This is a read-only, point-in-time diagnostic report. LinVisor did not modify the system, apply remediation or verify that any recommendation was carried out.",
    "This report is not a penetration test, vulnerability assessment, compliance certification or guarantee that the system is secure. It reports only the checks and evidence available in this run.",
    `Evidence quality depends on installed tools, permissions, system interfaces and configured thresholds. Unavailable, incomplete and skipped checks are listed in Section ${coverageSection} and are not treated as passed.`,
    scopeKind === "SUBSET"
      ? "This was a SUBSET assessment: only the selected checks ran and the result must not be read as a full-system verdict."
      : `Scope: FULL assessment; all applicable selected checks are accounted for in Section ${coverageSection}.`,
    ignoredCount > 0
      ? `${ignoredCount} finding(s) were hidden by the configured ignore rules and are not included in this report.`
      : "No findings were hidden by ignore rules in this run.",
    data.historyDisabled === true
      ? "History tracking and change comparison were disabled for this run."
      : "Change comparison against previous runs is not part of this client report.",
    noticeText
      ? "This copy includes a notice label; verify it applies to the document before distribution."
      : null,
    "Privacy: this client copy redacts hostnames, account usernames, home-directory user segments, IP/MAC/UUID/serial identifiers, machine-ID-shaped values and recognized credentials/tokens. Redaction is pattern-based and cannot guarantee that every sensitive value has been removed; review the report before sharing.",
  ].filter(Boolean);

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="generator" content="LinVisor">
<title>${esc(`Linux System Audit Report — ${clientLabel} — ${engagementLabel}`)}</title>
<style>
:root { color-scheme: light; --ink:#17202a; --muted:#56657a; --line:#d7dee8; --soft:#f5f8fb; --accent:#1a4d7a; --high:#a32020; --med:#8a5a00; --ok:#1d6b45; --warn:#8a5a00; }
* { box-sizing: border-box; }
html { background:#eef2f6; }
body { margin:0; color:var(--ink); background:#eef2f6; font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Ubuntu,Cantarell,"Noto Sans",sans-serif; }
.report { max-width: 980px; margin: 28px auto; padding: 0 18px 36px; }
.cover, section { background:#fff; border:1px solid var(--line); border-radius:10px; padding:24px 28px; margin: 0 0 16px; }
.cover { border-top:5px solid var(--accent); }
.eyebrow { margin:0 0 6px; color:var(--accent); font-size:12px; font-weight:700; letter-spacing:.12em; text-transform:uppercase; }
h1 { margin:0 0 4px; font-size:28px; line-height:1.2; }
.subtitle { margin:0 0 18px; color:var(--muted); }
.notice { margin:0 0 16px; padding:10px 12px; border-left:4px solid var(--warn); background:#fff8e8; color:var(--med); font-weight:600; }
.meta { display:grid; grid-template-columns: repeat(2, minmax(0,1fr)); gap:10px 24px; margin:0; }
.meta div { min-width:0; }
.meta dt { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.08em; margin:0 0 2px; }
.meta dd { margin:0; font-weight:600; overflow-wrap:anywhere; }
h2 { margin:0 0 12px; font-size:19px; line-height:1.25; color:var(--accent); }
h3 { margin:0; font-size:15px; line-height:1.35; }
p { margin: 0 0 10px; }
.muted { color:var(--muted); }
.section-note { color:var(--muted); }
.grid, .kv { width:100%; border-collapse:collapse; margin: 8px 0 14px; }
.grid th, .grid td, .kv th, .kv td { border:1px solid var(--line); padding:7px 9px; text-align:left; vertical-align:top; overflow-wrap:anywhere; }
.grid th, .kv th { background:var(--soft); font-size:12px; color:var(--muted); font-weight:600; }
.kv th { width:34%; }
.kv-compact { max-width:520px; }
.finding { border:1px solid var(--line); border-left:4px solid var(--accent); border-radius:8px; padding:16px 18px; margin: 12px 0; break-inside: avoid; }
.finding.sev-high { border-left-color:var(--high); }
.finding.sev-medium { border-left-color:var(--med); }
.finding.sev-info { border-left-color:var(--accent); }
.finding-head { display:flex; gap:10px; align-items:flex-start; flex-wrap:wrap; margin-bottom:6px; }
.sev, .prov { display:inline-block; padding:2px 7px; border-radius:4px; font-size:11px; font-weight:700; letter-spacing:.03em; border:1px solid var(--line); white-space:nowrap; }
.sev-high { color:var(--high); background:#fff1f1; border-color:#efc4c4; }
.sev-medium { color:var(--med); background:#fff8e8; border-color:#ead8ae; }
.sev-info { color:var(--accent); background:#eef6fc; border-color:#c5d9ea; }
.sev-unknown { color:var(--muted); background:var(--soft); }
.prov-verified { color:var(--ok); background:#eefaf3; border-color:#bfe3cf; }
.prov-unverified { color:var(--warn); background:#fff8e8; border-color:#ead8ae; }
.finding-meta { margin:0 0 9px; color:var(--muted); font-size:12px; }
.detail { margin:0 0 9px; }
.low-confidence { margin:0 0 9px; padding:7px 9px; background:#fff8e8; border-left:3px solid var(--warn); color:var(--med); font-size:12px; }
.evidence { margin: 10px 0 9px; }
.evidence .label { color:var(--muted); font-size:11px; font-weight:700; letter-spacing:.07em; text-transform:uppercase; margin-bottom:4px; }
pre { margin:0; padding:10px 12px; background:#f2f5f8; border:1px solid var(--line); border-radius:6px; font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace; white-space:pre-wrap; overflow-wrap:anywhere; word-break:break-word; }
.suggested { margin:9px 0 0; padding:8px 10px; background:var(--soft); border-radius:6px; }
.recommendations { padding-left:20px; margin: 0 0 8px; }
.recommendation-item { margin: 0 0 14px; break-inside: avoid; }
.rec-head { display:flex; flex-wrap:wrap; gap:7px; align-items:baseline; margin-bottom:4px; }
.priority { color:var(--muted); font-size:11px; font-weight:700; text-transform:uppercase; letter-spacing:.06em; }
.warning { color:var(--warn); font-size:12px; margin:4px 0 0; }
.plain-list { margin:4px 0 12px; padding-left:20px; }
.plain-list li { margin-bottom:4px; overflow-wrap:anywhere; }
.next-actions { margin:0; padding-left:20px; }
.next-actions li { margin-bottom:7px; }
.limitations { margin:0; padding-left:20px; }
.limitations li { margin-bottom:7px; }
footer { color:var(--muted); font-size:11px; text-align:center; padding: 8px 0 0; }
code { font: 0.92em ui-monospace,SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace; background:#eef2f6; padding:1px 4px; border-radius:3px; overflow-wrap:anywhere; }
@media (max-width: 640px) { .meta { grid-template-columns:1fr; } .cover, section { padding:18px 16px; } }
@media print { html, body { background:#fff; } .report { max-width:none; margin:0; padding:0; } .cover, section { border:1px solid #bbb; box-shadow:none; } a { color:inherit; text-decoration:none; } }
</style>
</head>
<body>
<main class="report">
<header class="cover">
  <p class="eyebrow">Linux System Audit Report</p>
  <h1>${esc(sample ? "Sample Linux System Audit Report" : "Linux System Audit Report")}</h1>
  <p class="subtitle">Read-only diagnostic assessment prepared with LinVisor v${esc(versionText)}</p>
  ${noticeText ? `<p class="notice">${esc(noticeText)}</p>` : ""}
  <dl class="meta">
    <div><dt>Client</dt><dd>${esc(clientLabel)}</dd></div>
    <div><dt>Engagement</dt><dd>${esc(engagementLabel)}</dd></div>
    <div><dt>Audit date</dt><dd>${auditDate.iso ? `<time datetime="${esc(auditDate.iso)}">${esc(auditDate.text)}</time>` : esc(auditDate.text)}</dd></div>
    <div><dt>Audit scope</dt><dd>${esc(scopeLine)}</dd></div>
  </dl>
</header>

<section id="executive-summary">
  <h2>1. Executive summary</h2>
  ${summaryBits.map((bit) => `<p>${bit}</p>`).join("\n  ")}
</section>

<section id="system-overview">
  <h2>2. System overview</h2>
  ${systemOverviewHtml(system)}
</section>

${findingsSection(verified, { id: "verified-findings", title: "3. Verified findings" },
  "VERIFIED means the finding came from a complete, audited check outcome. It does not mean a remediation was applied.",
  "No VERIFIED findings were reported in this run.")}

${background.length ? findingsSection(background, { id: "unverified-findings", title: "4. Unverified findings" },
  "These findings are UNVERIFIED: the check evidence was incomplete, legacy or otherwise not audited as complete. Validate them before relying on them.",
  "No UNVERIFIED findings were reported in this run.") : ""}

<section id="recommendations">
  <h2>${coverageSection - 1}. Prioritized recommendations</h2>
  ${recommendations
    ? `<p class="section-note">Suggestions below are copied from the report's finding fields and ordered by finding severity. LinVisor is read-only: nothing here has been applied or verified by the audit.</p>
  <ol class="recommendations">${recommendations}</ol>`
    : `<p class="muted">No suggested remediation text was attached to the findings in this report.</p>`}
</section>

<section id="coverage">
  <h2>${coverageSection}. Coverage, incomplete and unavailable checks</h2>
  <p><strong>Assessment:</strong> ${esc(assessmentStatus)} · <strong>Scope:</strong> ${esc(scopeKind)} · <strong>Coverage:</strong> ${esc(coverage)} · <strong>Health score:</strong> ${esc(scoreText)}</p>
  ${scoreReasonsHtml ? `<p><strong>Score reasons:</strong></p><ul class="plain-list">${scoreReasonsHtml}</ul>` : ""}
  <p><strong>Scope:</strong> ${esc(scopeLine)}</p>
  ${scopeCheckIds.length ? `<details><summary>Selected checks (${scopeCheckIds.length})</summary><p>${scopeCheckIds.map((id) => `<code>${esc(id)}</code>`).join(" ")}</p></details>` : ""}
  ${countsTable ? `<h3>Assessment counts</h3>${countsTable}` : ""}
  ${outcomeRows ? `<h3>Check outcome distribution</h3>${outcomeRows}` : `<p class="muted">Per-check outcome metadata was not included in this report.</p>`}
  <h3>Incomplete, unavailable or failed checks</h3>
  ${incompleteTable || `<p class="muted">No incomplete, unavailable or failed check outcomes were reported.</p>`}
  ${checkErrorsHtml ? `<h3>Check errors</h3>${checkErrorsHtml}` : ""}
  <h3>Skipped or not-applicable checks</h3>
  ${skippedTable || (skippedNotes || `<p class="muted">No skipped or not-applicable checks were reported.</p>`)}
  ${skippedNotes && skippedTable ? `<p><strong>Skipped-check notes</strong></p>${skippedNotes}` : ""}
</section>

<section id="next-actions">
  <h2>${nextActionsSection}. Suggested next actions</h2>
  <ol class="next-actions">${nextActions.map((item) => `<li>${item}</li>`).join("")}</ol>
</section>

<section id="limitations">
  <h2>${limitationsSection}. Limitations and unavailable information</h2>
  <ul class="limitations">${limitationItems.map((item) => `<li>${esc(item)}</li>`).join("")}</ul>
</section>

<footer>Generated by LinVisor v${esc(versionText)} — read-only diagnostics for Linux. This document is a diagnostic report, not a security guarantee.</footer>
</main>
</body>
</html>
`;
  // Keep the artifact whitespace-clean even when optional sections are empty.
  return html.replace(/^[ \t]+$/gm, "");
}
