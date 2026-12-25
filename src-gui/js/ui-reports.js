// SPDX-License-Identifier: GPL-3.0-or-later
/* === Reports — Reporting Studio ===
   A dedicated preview/export surface over the current report already in
   memory and the existing export handlers. Raw and redacted exports are
   labelled explicitly; HTML is CLI-only and says so; no format claims
   capabilities the application does not have. */

const REPORTS_HTML_COMMAND = "linvisor --html linvisor-report.html";

function rpWhen(iso) {
  const raw = String(iso || "");
  if (!raw) return "Timestamp not reported";
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

function rpUpper(v, fallback) {
  return String(v == null || v === "" ? fallback : v).toUpperCase();
}

function reportsModel(data) {
  const d = data && typeof data === "object" ? data : {};
  const a = d.assessment && typeof d.assessment === "object" ? d.assessment : null;
  const findings = Array.isArray(d.findings) ? d.findings.filter((f) => f && typeof f === "object") : [];
  const counts = d.counts && typeof d.counts === "object" ? d.counts : null;
  const n = (v) => typeof v === "number" && Number.isFinite(v) ? v : null;
  const computed = { high: 0, medium: 0, info: 0 };
  for (const f of findings) if (f.severity in computed) computed[f.severity] += 1;
  const high = counts && typeof counts.high === "number" ? counts.high : computed.high;
  const medium = counts && typeof counts.medium === "number" ? counts.medium : computed.medium;
  const info = counts && typeof counts.info === "number" ? counts.info : computed.info;
  const scoreStatus = d.scoreStatus ? String(d.scoreStatus).toUpperCase()
    : (typeof d.score === "number" && Number.isFinite(d.score) ? "AUTHORITATIVE" : "UNAVAILABLE");
  const score = typeof d.score === "number" && Number.isFinite(d.score) ? d.score : null;
  const reasons = Array.isArray(d.scoreReasons) ? d.scoreReasons.filter(Boolean) : [];
  const verified = findings.filter((f) => f.provenance === "VERIFIED").length;
  const unverified = findings.length - verified;
  const evidenceCount = findings.filter((f) => typeof f.evidence === "string" && f.evidence.trim()).length;
  return {
    data: d,
    system: d.system && typeof d.system === "object" ? d.system : {},
    generatedAt: d.generatedAt || "",
    assessment: a ? {
      status: rpUpper(a.status, "UNKNOWN"),
      scopeKind: rpUpper(a.scopeKind, "UNKNOWN"),
      coverage: rpUpper(a.coverage, "UNKNOWN"),
      complete: String(a.status || "").toUpperCase() === "COMPLETE",
    } : { status: "UNKNOWN", scopeKind: "UNKNOWN", coverage: "UNKNOWN", complete: false, missing: true },
    scoreStatus,
    score,
    reasons,
    findings,
    high,
    medium,
    info,
    verified,
    unverified,
    evidenceCount,
    checksRun: n(d.checksRun),
    checksSkipped: n(d.checksSkipped),
  };
}

function reportsAssessmentBadges(m) {
  const a = m.assessment;
  const assessCls = a.missing ? "missing" : a.complete ? "complete" : "incomplete";
  const scoreText = m.score !== null
    ? m.score + "/100 · " + m.scoreStatus.replace(/_/g, " ").toLowerCase()
    : (m.scoreStatus === "WITHHELD" ? "Score withheld" : "Score unavailable");
  return '<span class="rp-pill rp-assess-' + assessCls + '">Assessment ' + esc(a.status) + "</span>" +
    '<span class="rp-pill">Scope ' + esc(a.scopeKind) + "</span>" +
    '<span class="rp-pill">Coverage ' + esc(a.coverage) + "</span>" +
    '<span class="rp-pill rp-score-' + (m.score !== null && m.scoreStatus === "AUTHORITATIVE" ? "ok" : "warn") + '">' +
      esc(scoreText) + "</span>";
}

function reportsScoreReasonsHtml(m) {
  if (!m.reasons.length) return "";
  const chips = m.reasons.map((r) => {
    const code = typeof r === "string" ? r : (r && r.code) || "";
    if (!code) return "";
    return typeof scoreReasonChip === "function" ? scoreReasonChip(code)
      : '<span class="reason-chip score-reason"><code>' + esc(code) + "</code></span>";
  }).join("");
  return chips ? '<div class="rp-reasons"><span class="rp-reasons-label">Score reasons</span>' + chips + "</div>" : "";
}

function reportsSystemLine(m) {
  const sys = m.system;
  const bits = [];
  if (sys.distro) bits.push(String(sys.distro));
  if (sys.kernel) bits.push("kernel " + sys.kernel);
  if (sys.arch) bits.push(String(sys.arch));
  if (sys.kind) bits.push(String(sys.kind));
  if (sys.cores != null && sys.cores !== "") bits.push(sys.cores + " core" + (String(sys.cores) === "1" ? "" : "s"));
  if (sys.uptime) bits.push("up " + sys.uptime);
  return bits.join(" \u00b7 ");
}

function reportsFindingRows(m) {
  if (!m.findings.length) {
    if (m.assessment.missing) return '<div class="rp-empty-note">No findings are attached, and assessment metadata is unavailable — completeness cannot be confirmed.</div>';
    if (!m.assessment.complete) return '<div class="rp-empty-note warn">No findings are listed, but the assessment is incomplete — this is not a clean result.</div>';
    return '<div class="rp-empty-note">No findings in this report.</div>';
  }
  const rank = { high: 0, medium: 1, info: 2 };
  const ordered = [...m.findings].sort((a, b) => (rank[a.severity] ?? 3) - (rank[b.severity] ?? 3));
  const shown = ordered.slice(0, 8);
  const more = ordered.length - shown.length;
  return '<ol class="rp-finding-list">' + shown.map((f, i) => {
    const sev = f.severity === "high" || f.severity === "medium" || f.severity === "info" ? f.severity : "info";
    const ev = f.evidence && typeof evidenceDisclosureHtml === "function"
      ? evidenceDisclosureHtml(f, { idPrefix: "rp-ev-" + i })
      : "";
    return '<li class="rp-finding rp-sev-' + sev + '" data-severity="' + sev + '">' +
      '<div class="rp-finding-head">' +
        '<span class="sevicon" aria-hidden="true">' + (SEV_ICONS[sev] || "") + "</span>" +
        '<span class="rp-sev-label">' + esc(SEV_NAMES[sev] || sev) + "</span>" +
        '<h4 class="rp-finding-title">' + esc(f.title || f.code || "Finding") + "</h4>" +
        provenanceBadge(f) +
        (f.code ? '<code class="rp-finding-code">' + esc(f.code) + "</code>" : "") +
      "</div>" +
      (f.detail ? '<p class="rp-finding-detail">' + esc(f.detail) + "</p>" : "") +
      ev +
    "</li>";
  }).join("") + "</ol>" +
    (more > 0 ? '<div class="rp-more-note">Showing ' + shown.length + " of " + ordered.length +
      " findings. Open Diagnostics for the full list and details.</div>" : "");
}

function reportsViewHtml(data) {
  if (!data || typeof data !== "object") {
    return '<section class="rp-empty"><div class="rp-kicker">Reporting Studio</div>' +
      '<h2 class="rp-empty-title">No report loaded yet</h2>' +
      '<p class="rp-empty-note">Run checks to build the current report preview and export options.</p></section>';
  }
  const m = reportsModel(data);
  const systemLine = reportsSystemLine(m);
  const checksLine = (m.checksRun !== null || m.checksSkipped !== null)
    ? (m.checksRun !== null ? m.checksRun + " check" + (m.checksRun === 1 ? "" : "s") + " ran" : "Checks run not reported") +
      (m.checksSkipped ? " \u00b7 " + m.checksSkipped + " skipped" : "")
    : "Checks run not reported";
  return '<div class="rp-studio">' +
    '<section class="rp-preview-card" aria-label="Current report preview">' +
      '<header class="rp-preview-head">' +
        '<div><div class="rp-kicker">Current report preview</div>' +
          '<h2 class="rp-preview-title">' + esc(m.system.hostname ? "Local report for " + m.system.hostname : "Local system report") + "</h2></div>" +
        '<div class="rp-preview-when"><time datetime="' + esc(m.generatedAt) + '">' + esc(rpWhen(m.generatedAt)) + "</time>" +
          '<span class="rp-local-note">Local, unredacted preview</span></div>' +
      "</header>" +
      (systemLine ? '<p class="rp-system-line">' + esc(systemLine) + "</p>" : "") +
      '<div class="rp-badges">' + reportsAssessmentBadges(m) + "</div>" +
      reportsScoreReasonsHtml(m) +
      '<div class="rp-metrics">' +
        '<div class="rp-metric"><span class="rp-metric-k">Findings</span><b class="rp-metric-v">' + m.findings.length + "</b>" +
          '<span class="rp-metric-sub">' + m.high + " high \u00b7 " + m.medium + " medium \u00b7 " + m.info + " info</span></div>" +
        '<div class="rp-metric"><span class="rp-metric-k">Provenance</span><b class="rp-metric-v">' + m.verified + " verified</b>" +
          '<span class="rp-metric-sub">' + m.unverified + " unverified</span></div>" +
        '<div class="rp-metric"><span class="rp-metric-k">Evidence</span><b class="rp-metric-v">' + m.evidenceCount + " with evidence</b>" +
          '<span class="rp-metric-sub">' + esc(checksLine) + "</span></div>" +
      "</div>" +
      '<div class="rp-section-head"><h3>Findings, evidence &amp; provenance</h3>' +
        '<button type="button" class="rp-linkbtn" data-goto-view="checks">Open Diagnostics</button></div>' +
      reportsFindingRows(m) +
      '<div class="rp-preview-foot">' +
        '<span>Provenance and evidence come from the report payload — VERIFIED and UNVERIFIED stay distinct.</span>' +
        '<button type="button" class="rp-linkbtn" data-goto-view="overview">Open full findings report</button>' +
      "</div>" +
    "</section>" +
    '<aside class="rp-export-panel" aria-label="Export options">' +
      '<header class="rp-export-head">' +
        '<div class="rp-kicker">Exports</div>' +
        '<h2 class="rp-export-title">Choose format and privacy boundary</h2>' +
      "</header>" +
      '<div class="rp-export-grid">' +
        '<article class="rp-export-card rp-redacted" data-export-format="markdown" data-export-privacy="redacted">' +
          '<div class="rp-export-card-head"><h3>Markdown</h3><span class="rp-tag rp-tag-redacted">REDACTED</span></div>' +
          '<p>Share-ready Markdown generated from the current report with the existing scrubber.</p>' +
          '<div class="rp-export-actions">' +
            '<button type="button" class="primary" data-report-action="copy-md">Copy Markdown</button>' +
            '<button type="button" class="toolbtn" data-report-action="save-md">Save .md file</button>' +
          "</div>" +
          '<p class="rp-export-note">Scrubs IP addresses, MAC/UUID/serial values, home and media paths, and common secret shapes. Pattern-based — review before sharing.</p>' +
        "</article>" +
        '<article class="rp-export-card rp-raw" data-export-format="json" data-export-privacy="raw">' +
          '<div class="rp-export-card-head"><h3>JSON</h3><span class="rp-tag rp-tag-raw">RAW</span></div>' +
          '<p>Versioned JSON envelope copied to the clipboard — the same shape as the report API.</p>' +
          '<div class="rp-export-actions">' +
            '<button type="button" class="toolbtn" data-report-action="copy-json">Copy raw JSON</button>' +
          "</div>" +
          '<p class="rp-export-note rp-note-raw"><b>Not redacted.</b> Includes hostname, IP addresses, paths, evidence and check details. Do not share without review.</p>' +
        "</article>" +
        '<article class="rp-export-card rp-raw" data-export-format="pdf" data-export-privacy="raw">' +
          '<div class="rp-export-card-head"><h3>PDF</h3><span class="rp-tag rp-tag-raw">RAW · PRINT</span></div>' +
          '<p>Opens the browser print dialog for the current report view; choose Save as PDF there.</p>' +
          '<div class="rp-export-actions">' +
            '<button type="button" class="toolbtn" data-report-action="print-pdf">Print / Save PDF</button>' +
          "</div>" +
          '<p class="rp-export-note rp-note-raw"><b>Not redacted.</b> Print output can include raw evidence. Use redacted Markdown or HTML when sharing.</p>' +
        "</article>" +
        '<article class="rp-export-card rp-redacted" data-export-format="html" data-export-privacy="redacted" data-export-support="cli">' +
          '<div class="rp-export-card-head"><h3>HTML</h3><span class="rp-tag rp-tag-redacted">REDACTED · CLI</span></div>' +
          '<p>Standalone scrubbed HTML report generated by the LinVisor CLI — <b>not generated in the browser</b>.</p>' +
          '<div class="rp-cmd"><code>' + esc(REPORTS_HTML_COMMAND) + '</code>' +
            '<button type="button" class="recipe-copy" data-report-action="copy-html-cmd">Copy</button></div>' +
          '<p class="rp-export-note">CLI-only export. Scrubs every payload field and replaces the hostname with <code>&lt;hostname-redacted&gt;</code>.</p>' +
        "</article>" +
      "</div>" +
      '<p class="rp-privacy-summary"><b>Privacy:</b> the preview in this workspace is the local report and is not redacted. REDACTED exports use the existing scrubbing rules; RAW exports are unredacted. No server-side redaction exists in the GUI.</p>' +
    "</aside>" +
  "</div>";
}

function reportsExportTarget(action) {
  switch (action) {
    case "copy-md": return "export";
    case "save-md": return "export-md-file";
    case "copy-json": return "copyjson";
    case "print-pdf": return "pdfbtn";
    default: return null;
  }
}

function renderReportsView() {
  const box = $("#reportsview");
  if (!box) return;
  box.innerHTML = reportsViewHtml(lastReportData || lastData);
}

let reportsBound = false;
function setupReportsView() {
  if (reportsBound) return;
  reportsBound = true;
  document.addEventListener("click", async (e) => {
    const btn = e.target && e.target.closest ? e.target.closest("[data-report-action]") : null;
    if (!btn) return;
    const action = btn.dataset.reportAction;
    if (action === "copy-html-cmd") {
      await copyText(REPORTS_HTML_COMMAND);
      showToast("\u2713 HTML CLI command copied");
      const old = btn.textContent;
      btn.textContent = "\u2713 Copied";
      setTimeout(() => { btn.textContent = old; }, 1200);
      return;
    }
    const targetId = reportsExportTarget(action);
    if (!targetId) return;
    const source = document.getElementById(targetId);
    if (source) source.click();
  });
}
