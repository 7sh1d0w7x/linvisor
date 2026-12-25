// SPDX-License-Identifier: GPL-3.0-or-later
/* === All-checks matrix ===
   A diagnostic tool earns trust by showing what it looked AT, not only
   what it found. This modal lists every registered check with its live
   outcome on this machine: findings (worst severity first), clean,
   not-applicable for this profile, atomic skips, or runtime errors.
   Rows with findings deep-link back to their cards in the report. */

/* Result states — a fixed vocabulary, not free prose. The three finding
   words are the ones the report and the severity legend already use, so a
   result column reads the same everywhere in the product. */
const MX_STATE = {
  high: "needs attention", medium: "warning", info: "observation",
  pass: "passed", findings: "findings", partial: "partial evidence",
  unavailable: "unavailable", unknown: "unknown outcome",
  invalid: "invalid result", timeout: "timed out", error: "failed to run",
  skipped: "skipped", na: "not applicable", aborted: "aborted",
};
const MX_CLS = {
  high: "high", medium: "medium", info: "info", pass: "ok",
  findings: "findings", partial: "partial", unavailable: "unavailable",
  unknown: "unknown", invalid: "err", timeout: "err", error: "err",
  skipped: "na", na: "na", aborted: "na",
};

/* Build the matrix from checkOutcomes when present; fall back to legacy
   findings/checkErrors only for old payloads, and never call an absent
   outcome "clean". Profile/atomic applicability is preserved explicitly. */
function checksMatrixBody(data, checks, opts) {
  const problemsOnly = !!(opts && opts.problemsOnly);
  const findingsByCheck = new Map();
  const addFinding = (checkId, f) => {
    if (!checkId) return;
    if (!findingsByCheck.has(checkId)) findingsByCheck.set(checkId, []);
    findingsByCheck.get(checkId).push(f);
  };
  for (const f of data.findings || []) {
    if (!f) continue;
    if (Array.isArray(f.children) && f.children.length > 0) {
      for (const child of f.children) addFinding(child && child.check, child);
      if (!f.children.some((child) => child && child.check === f.check)) addFinding(f.check, f);
    } else {
      addFinding(f.check, f);
    }
  }
  const errors = new Map((data.checkErrors || []).map((e) => [e.check, e.error]));
  const atomic = new Set((data.skippedChecks || []).map((s) => s.id));
  const outcomes = checkOutcomeMap(data);

  const SEV_RANK = { high: 0, medium: 1, info: 2 };
  const dot = (cls) => '<span class="sev-dot ' + cls + '"></span>';
  const reasonWhy = (outcome) => {
    const codes = (outcome && Array.isArray(outcome.reasons) ? outcome.reasons : [])
      .map((r) => (typeof r === "string" ? r : r && r.code)).filter(Boolean);
    return [...new Set(codes)].map((code) => outcomeReasonLabel(code)).join("; ");
  };
  const findingStatus = (fs, goto = true) => {
    fs.sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
    const sev = fs[0] && fs[0].severity && (fs[0].severity in MX_STATE) ? fs[0].severity : "info";
    return {
      rank: 1, key: sev, icon: dot(sev), label: MX_STATE[sev],
      why: fs.length > 1 ? fs.length + " findings" : "", goto, problem: true, hasFindings: true,
    };
  };
  function statusOf(c) {
    if (errors.has(c.id)) {
      return { rank: 0, key: "error", icon: dot("err"), label: MX_STATE.error, why: errors.get(c.id) || "failed to run", problem: true, summary: "error" };
    }
    const outcome = outcomes.get(c.id);
    const fs = findingsByCheck.get(c.id) || [];
    if (outcome) {
      const state = outcome.state;
      if (state === "PASS") {
        return { rank: 2, key: "pass", icon: dot("pass"), label: MX_STATE.pass, why: outcome.evidenceComplete === true ? "" : "completeness not confirmed", problem: outcome.evidenceComplete !== true, summary: "pass" };
      }
      if (state === "FINDINGS") {
        if (fs.length > 0) return { ...findingStatus(fs), summary: "findings" };
        return { rank: 1, key: "findings", icon: dot("info"), label: MX_STATE.findings, why: "outcome reports findings", problem: true, summary: "findings" };
      }
      if (state === "PARTIAL") {
        return { rank: 1, key: "partial", icon: dot("atomic"), label: MX_STATE.partial, why: reasonWhy(outcome), goto: fs.length > 0, problem: true, hasFindings: fs.length > 0, summary: "partial" };
      }
      if (state === "UNAVAILABLE") {
        return { rank: 1, key: "unavailable", icon: dot("err"), label: MX_STATE.unavailable, why: reasonWhy(outcome), goto: fs.length > 0, problem: true, hasFindings: fs.length > 0, summary: "unavailable" };
      }
      if (state === "INVALID_RESULT") {
        return { rank: 0, key: "invalid", icon: dot("err"), label: MX_STATE.invalid, why: reasonWhy(outcome), goto: fs.length > 0, problem: true, summary: "invalid" };
      }
      if (state === "ERROR") {
        return { rank: 0, key: "error", icon: dot("err"), label: MX_STATE.error, why: reasonWhy(outcome), goto: fs.length > 0, problem: true, summary: "error" };
      }
      if (state === "TIMEOUT") {
        return { rank: 0, key: "timeout", icon: dot("err"), label: MX_STATE.timeout, why: reasonWhy(outcome), problem: true, summary: "timeout" };
      }
      if (state === "ABORTED") {
        return { rank: 0, key: "aborted", icon: dot("err"), label: MX_STATE.aborted, why: reasonWhy(outcome), problem: true, summary: "aborted" };
      }
      if (state === "UNKNOWN") {
        return { rank: 1, key: "unknown", icon: dot("atomic"), label: MX_STATE.unknown, why: reasonWhy(outcome), goto: fs.length > 0, problem: true, hasFindings: fs.length > 0, summary: "unknown" };
      }
      if (state === "SKIPPED") {
        return { rank: 3, key: "skipped", icon: dot("atomic"), label: MX_STATE.skipped, why: reasonWhy(outcome), problem: false, summary: "skipped" };
      }
      if (state === "NOT_APPLICABLE") {
        let detail = reasonWhy(outcome);
        const applies = Array.isArray(c.appliesTo) ? c.appliesTo.join(", ") : "";
        if (applies && !/runs on/.test(detail)) detail += (detail ? " · " : "") + "runs on: " + applies;
        return { rank: 3, key: "na", icon: dot("na"), label: MX_STATE.na, why: detail, problem: false, summary: "na" };
      }
    }
    if (!c.appliesHere) {
      return { rank: 3, key: "na", icon: dot("na"), label: MX_STATE.na, why: "runs on: " + (c.appliesTo || []).join(", "), problem: false, summary: "na" };
    }
    if (c.skipOnAtomic || atomic.has(c.id)) {
      return { rank: 3, key: "skipped", icon: dot("atomic"), label: MX_STATE.skipped, why: c.atomicReason || "skipped on immutable/atomic systems", problem: false, summary: "skipped" };
    }
    if (fs.length > 0) return { ...findingStatus(fs), summary: "findings" };
    return { rank: 1, key: "unknown", icon: dot("atomic"), label: MX_STATE.unknown, why: "outcome unavailable in legacy payload", problem: true, summary: "unknown" };
  }

  const cats = new Map();
  for (const c of checks) {
    const cat = c.category || "other";
    if (!cats.has(cat)) cats.set(cat, []);
    cats.get(cat).push(c);
  }

  const all = new Map();
  const counts = { findings: 0, pass: 0, partial: 0, unavailable: 0, unknown: 0, invalid: 0, error: 0, timeout: 0, aborted: 0, skipped: 0, na: 0 };
  let problemCount = 0;
  for (const [cat, list] of cats) {
    const rows = list.map((c) => ({ c, s: statusOf(c) }))
      .sort((a, b) => a.s.rank - b.s.rank || a.c.id.localeCompare(b.c.id));
    for (const { s } of rows) {
      if (s.hasFindings) counts.findings++;
      if (s.problem) problemCount++;
      const key = s.summary || (s.key === "high" || s.key === "medium" || s.key === "info" ? "findings" : s.key);
      if (key !== "findings" && key in counts) counts[key]++;
    }
    all.set(cat, rows);
  }

  let body = "";
  for (const cat of CATEGORY_ORDER) {
    const rows = (all.get(cat) || []).filter((r) => !problemsOnly || r.s.problem);
    if (!rows.length) continue;
    body += '<div class="mx-cat">' + catIcon(cat, 12) + " " + esc(CATEGORY_LABELS[cat] || cat) +
      '<span class="mx-cat-n">' + rows.length + "</span></div>";
    for (const { c, s } of rows) {
      const gotoAttr = s.goto
        ? ' data-goto-code="' + esc(((findingsByCheck.get(c.id) || [])[0] || {}).code || "") + '" data-goto-check="' + esc(c.id) + '" tabindex="0" role="button" aria-label="Show ' + esc(c.id) + ' finding"'
        : "";
      const why = s.why ? '<span class="mx-why" title="' + esc(s.why) + '">' + esc(s.why) + "</span>" : "";
      const cls = MX_CLS[s.key] || "unknown";
      body += '<div class="mx-row' + (s.goto ? " link" : "") + '"' + gotoAttr + ">" +
        '<span class="mx-st" aria-hidden="true">' + s.icon + '</span>' +
        '<span class="mx-id">' + esc(c.id) + '</span>' +
        '<span class="mx-title">' + esc(c.title) + '</span>' +
        '<span class="mx-res ' + cls + '"><span class="mx-state ' + cls + '">' + esc(s.label) + "</span>" + why + "</span></div>";
    }
  }

  const total = checks.length;
  const summaryBits = [
    total + " registered",
    counts.findings + " with findings",
    counts.pass + " passed",
  ];
  if (counts.error) summaryBits.push(counts.error + " failed to run");
  if (counts.partial) summaryBits.push(counts.partial + " partial evidence");
  if (counts.unavailable) summaryBits.push(counts.unavailable + " unavailable");
  if (counts.unknown) summaryBits.push(counts.unknown + " unknown");
  if (counts.invalid) summaryBits.push(counts.invalid + " invalid result");
  if (counts.timeout) summaryBits.push(counts.timeout + " timed out");
  if (counts.aborted) summaryBits.push(counts.aborted + " aborted");
  if (counts.skipped) summaryBits.push(counts.skipped + " skipped");
  summaryBits.push(counts.na + " not applicable here");
  if (STATIC_DATA) summaryBits.push("static report: live check list unavailable");
  return { body, summary: summaryBits.join(" \u00b7 "), problems: problemCount, counts };
}

function checksMatrixHtml(data, checks, opts) {
  const m = checksMatrixBody(data, checks, opts);
  const head = opts && opts.head === false ? "" : '<div class="mx-head">All checks</div>';
  return head + '<div class="mx-sub">' + m.summary + "</div>" + m.body;
}

/* The persistent state the GUI can otherwise only set (Dismiss) lives here:
   the ignore list, with a remove for each entry and the config path. */
function ignoredSectionHtml(ig) {
  const rows = [];
  for (const p of ig.patterns || []) rows.push({ kind: "title", v: p });
  for (const c of ig.codes || []) rows.push({ kind: "code", v: c });
  const list = rows.length
    ? rows.map((r) =>
        '<div class="ig-row"><span class="ig-v">' + esc(r.v) + '</span>' +
        '<span class="ig-kind">' + (r.kind === "code" ? "code" : "title") + '</span>' +
        '<button class="ig-remove" data-ig-remove="' + esc(r.v) + '" data-ig-kind="' + r.kind + '">Remove</button></div>'
      ).join("")
    : '<div class="mx-sub">Nothing is ignored. Dismiss a finding to hide it here.</div>';
  return '<div class="mx-head" style="margin-top:20px">Ignored findings</div>' +
    '<div class="mx-sub">Dismissed findings and patterns, saved to <code>' + esc(ig.path || "~/.config/linvisor/config.json") + '</code></div>' + list;
}

async function openChecksMatrix() {
  openModal('<div class="mx-head">All checks</div><div class="mx-sub">Loading\u2026</div>', "All checks");
  const checks = STATIC_DATA ? [] : await fetchChecks();
  const ignore = await fetchIgnore();
  openModal(checksMatrixHtml(lastReportData || {}, checks) + ignoredSectionHtml(ignore), "All checks");
}

function gotoFinding(check, code) {
  closeModal();
  activeFilter = "all";
  document.querySelectorAll(".fpill").forEach((b) => b.classList.toggle("active", b.dataset.sev === "all"));
  syncGroupsOpen();
  applyFilters();
  const card = (code && document.querySelector('#report details[data-code="' + code.replace(/"/g, '\\"') + '"]'))
    || document.querySelector('#report details[data-check="' + check.replace(/"/g, '\\"') + '"]');
  if (card) {
    card.setAttribute("open", "");
    card.scrollIntoView({ behavior: scrollBehavior(), block: "start" });
    if (card.tabIndex >= 0) card.focus({ preventScroll: true });
    showToast("Showing " + check);
  }
}

function setupChecksMatrix() {
  $("#checksmatrixbtn")?.addEventListener("click", openChecksMatrix);
  // Deep-link rows: mouse and keyboard share one persistent handler.
  const body = $("#modal-body");
  if (!body) return;
  body.addEventListener("click", async (e) => {
    const rm = e.target.closest("[data-ig-remove]");
    if (rm && isModalOpen()) {
      rm.disabled = true;
      const payload = rm.dataset.igKind === "code"
        ? { code: rm.dataset.igRemove, remove: true }
        : { pattern: rm.dataset.igRemove, remove: true };
      const ok = await editIgnore(payload);
      showToast(ok ? "Removed from ignore list" : "Could not remove");
      if (ok) openChecksMatrix();
      return;
    }
    const row = e.target.closest("[data-goto-check]");
    if (!row || !isModalOpen()) return;
    gotoFinding(row.dataset.gotoCheck, row.dataset.gotoCode);
  });
  body.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const row = e.target.closest("[data-goto-check]");
    if (!row || !isModalOpen()) return;
    e.preventDefault();
    gotoFinding(row.dataset.gotoCheck, row.dataset.gotoCode);
  });
}

/* Checks view: the same matrix, inline and framed as its own view. The
   inventory needs to be scannable (a real column rule), countable (a count
   per category), and quietable (a filter that drops everything clean).
   Cached so the filter repaints without another fetch. */
let lastChecks = null;
let checksProblemsOnly = false;

function paintChecksView() {
  const box = $("#checksview");
  if (!box) return;
  const data = lastReportData || {};
  const checks = lastChecks || [];
  const m = checksMatrixBody(data, checks, { problemsOnly: checksProblemsOnly });
  const empty = checksProblemsOnly && m.problems === 0
    ? '<div class="mx-none">No findings or incomplete diagnostics need attention.</div>'
    : "";
  box.innerHTML =
    '<div class="mx-tools">' +
      '<div class="mx-sub">All checks \u00b7 ' + m.summary + "</div>" +
      '<button class="fpill mx-filter' + (checksProblemsOnly ? " active" : "") + '" id="mx-problems" type="button" aria-pressed="' + (checksProblemsOnly ? "true" : "false") + '">Problems only <span class="mx-fcount">' + m.problems + "</span></button>" +
    "</div>" +
    '<div class="mx-cols" aria-hidden="true"><span>Check</span><span>Result</span></div>' +
    empty +
    '<div class="mx-list">' + m.body + "</div>";
}

async function renderChecksView() {
  const box = $("#checksview");
  if (!box) return;
  const checks = STATIC_DATA ? [] : await fetchChecks();
  lastChecks = checks;
  paintChecksView();
}

function setupChecksView() {
  // Deep-link rows inside the Checks view: same goto as the modal, but the
  // finding lives in Overview, so switch views first. Bound once.
  const cv = $("#view-checks");
  if (cv && !cv.dataset.bound) {
    cv.dataset.bound = "1";
    cv.addEventListener("click", (e) => {
      if (e.target.closest("#mx-problems")) {
        checksProblemsOnly = !checksProblemsOnly;
        paintChecksView();
        return;
      }
      const row = e.target.closest("[data-goto-check]");
      if (!row) return;
      switchView("overview");
      gotoFinding(row.dataset.gotoCheck, row.dataset.gotoCode);
    });
    cv.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const row = e.target.closest("[data-goto-check]");
      if (!row) return;
      e.preventDefault();
      switchView("overview");
      gotoFinding(row.dataset.gotoCheck, row.dataset.gotoCode);
    });
  }
}
