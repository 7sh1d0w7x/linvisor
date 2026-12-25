// SPDX-License-Identifier: GPL-3.0-or-later
/* === Sections: next step, fixed, diff, skipped, check errors === */
function firstSentence(text) {
  return String(text || "").split(/(?<=\.)\s/)[0].trim();
}

function securityPostureModel(data) {
  const findings = securityPostureFindings((data && data.findings) || []);
  const outcomeMap = checkOutcomeMap(data || {});
  const present = SECURITY_POSTURE_CHECKS.filter((id) => outcomeMap.has(id));
  const checks = present.map((id) => ({ id, outcome: outcomeMap.get(id) }));
  const counts = { high: 0, medium: 0, info: 0 };
  for (const f of findings) if (f && f.severity in counts) counts[f.severity] += 1;
  const firewallUnknown = findings.some((f) => f && f.code === "security/firewall-unknown");
  const incomplete = checks.filter((c) => c.outcome && (
    MODULE_INCOMPLETE_STATES.has(c.outcome.state) ||
    ((c.outcome.state === "PASS" || c.outcome.state === "FINDINGS") && c.outcome.evidenceComplete !== true)
  ));
  const skipped = checks.filter((c) => c.outcome && (c.outcome.state === "SKIPPED" || c.outcome.state === "NOT_APPLICABLE"));
  const completeChecks = checks.filter((c) => c.outcome && (c.outcome.state === "PASS" || c.outcome.state === "FINDINGS") && c.outcome.evidenceComplete === true);
  const missingOutcomes = findings.some((f) => f && !outcomeMap.has(f.check));
  const complete = checks.length > 0 && completeChecks.length === checks.length;
  const hasAttention = counts.high > 0 || counts.medium > 0;
  const hasIncomplete = firewallUnknown || incomplete.length > 0 || missingOutcomes || skipped.length > 0 || !complete;
  return { findings, counts, checks, present, incomplete, skipped, firewallUnknown, missingOutcomes, complete, hasAttention, hasIncomplete };
}

function renderSecurityPosture(data) {
  const el = $("#security-posture");
  if (!el) return;
  const model = securityPostureModel(data || {});
  // Never infer a clean posture from a missing/empty findings list. Only
  // hide when the payload contains no security checks and no security findings.
  if (model.present.length === 0 && model.findings.length === 0) {
    el.hidden = true;
    el.innerHTML = "";
    syncNotices();
    return;
  }
  const { counts } = model;
  const high = counts.high > 0;
  const warning = counts.medium > 0 || model.firewallUnknown || model.hasIncomplete;
  el.hidden = false;
  el.className = "security-posture" + (high ? " high" : warning ? " warn" : "");
  let text;
  if (high || counts.medium > 0) {
    const sev = high ? counts.high + " high" : counts.medium + " warning" + (counts.medium > 1 ? "s" : "");
    const infoBit = counts.info ? " · " + counts.info + " info" : "";
    const incompleteBit = model.hasIncomplete && !model.complete ? " · evidence incomplete/unavailable" : "";
    text = "<b>Security posture</b> · " + esc(sev + infoBit + incompleteBit + " — SSH, firewall, login & boot");
  } else if (model.firewallUnknown) {
    text = "<b>Security posture</b> · firewall status could not be determined — review outcomes";
  } else if (model.incomplete.length > 0 || model.missingOutcomes) {
    text = "<b>Security posture</b> · evidence incomplete or unavailable — review outcomes";
  } else if (model.skipped.length > 0 || !model.complete) {
    text = "<b>Security posture</b> · some checks were skipped or not applied — review outcomes";
  } else if (model.findings.length > 0) {
    text = "<b>Security posture</b> · complete evidence · " + model.findings.length +
      " informational observation" + (model.findings.length === 1 ? "" : "s") + " — no high/medium findings";
  } else {
    text = "<b>Security posture</b> · checks passed with complete evidence";
  }
  const action = high || warning ? "Review security" : "View security";
  el.innerHTML =
    '<div class="sp-icon" aria-hidden="true">' + catIcon("security", high ? 18 : 16) + "</div>" +
    '<span class="sp-text">' + text + "</span>" +
    '<button data-spjump>' + action + "</button>";
  syncNotices();
  el.querySelector("[data-spjump]")?.addEventListener("click", () => {
    switchView("security");
  }, { once: true });
}

function renderAssessmentBanner(data) {
  const el = $("#assessment-banner");
  if (!el) return;
  const html = assessmentBannerHtml(data, { hideComplete: true });
  el.innerHTML = html;
  el.hidden = !html;
}

function renderNextStep(data) {
  const el = $("#nexthep");
  if (!el) return;
  const order = { high: 0, medium: 1, info: 2 };
  const pick = data.nextAction
    || [...(data.findings || [])].sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9)).find((f) => f.fix);
  if (!pick || !pick.fix) { el.hidden = true; syncNoticeGrid(); return; }

  const full = (data.findings || []).find((f) => (pick.check ? f.check === pick.check : true) && f.code === pick.code) || null;
  const target = full || pick;
  const verified = isVerifiedFinding(target);
  const detail = target.detail || pick.detail || "";
  const whyText = String(detail).split(/(?<=\.)\s/).slice(1).join(" ").trim();
  const evidence = target.evidence || "";
  const code = pick.code || target.code || "";
  const sev = pick.severity || target.severity || "medium";
  const sevLabel = sev === "high" ? "High priority" : sev === "medium" ? "Recommended" : "Informational";

  el.hidden = false;
  el.innerHTML =
    '<div class="nh-header"><span class="nh-icon">START HERE</span><span class="nh-kicker">Most urgent · ' + esc(sevLabel) +
    " · " + (verified ? "VERIFIED" : "UNVERIFIED") + '</span><span style="margin-left:auto;font-family:var(--mono);font-size:10px;color:var(--muted2)">' + esc(code) + "</span></div>" +
    '<div class="nh-body">' +
      '<div class="nh-title">' + esc(target.title || pick.title) + " " + provenanceBadge(target) + "</div>" +
      (code ? '<div style="font-family:var(--mono);font-size:11px;color:var(--muted2);margin-top:4px">' + esc(code) + "</div>" : "") +
      '<div class="nh-section"><div class="nh-section-label">What happened</div><div class="nh-hint">' + esc(detail || "An issue was detected that needs attention.") + "</div></div>" +
      (evidence ? '<div class="nh-section"><div class="nh-section-label">Evidence</div><div style="font-family:var(--mono);font-size:11px;background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:8px 10px;overflow:auto;max-height:120px;white-space:pre-wrap;color:var(--muted)">' + esc(String(evidence).split("\n").slice(0, 5).join("\n")) + "</div></div>" : "") +
      (whyText ? '<div class="nh-section"><div class="nh-section-label">More context</div><div class="nh-hint">' + esc(whyText) + "</div></div>" : "") +
      '<div class="nh-section"><div class="nh-section-label">' + (verified ? "Recommended next step" : "Suggested next step — evidence unverified") + '</div><div class="nh-hint">' + cmdCode(firstSentence(target.fix || pick.fix).slice(0, 160)) + "</div></div>" +
      '<div class="nh-actions">' +
        (code ? '<button data-nhjump="' + esc(code) + '" style="background:var(--green);border-color:var(--green);color:var(--on-ok)">Inspect details</button>' : "") +
        (verified
          ? '<button data-nhcopy="' + esc(target.fix || pick.fix) + '" style="background:var(--green);border-color:var(--green);color:var(--on-ok)">Copy fix</button>'
          : '<button class="nh-copy-unverified" data-nhcopy="' + esc(target.fix || pick.fix) + '" style="background:var(--card);border:1px solid var(--border);color:var(--muted)">Copy suggestion</button>') +
      "</div>" +
    "</div>";
  syncNoticeGrid();
}

function renderCheckErrors(data) {
  const el = $("#checkerrors");
  if (!el) return;
  const errors = data.checkErrors || [];
  el.hidden = !errors.length;
  if (!errors.length) return;
  $("#checkerrors-count").textContent = errors.length;
  $("#checkerrors-body").innerHTML = errors.map((e) =>
    '<details class="card medium"><summary><span class="badge medium">failed</span>' +
    '<h3>' + esc(e.check) + '</h3><span class="chev">▸</span></summary>' +
    '<div class="card-body"><div class="detail">' + esc(e.error || "unknown error") + '</div></div></details>'
  ).join("");
}

function renderFixed(data) {
  const el = $("#fixed");
  const fixed = (data.diffSinceLast && data.diffSinceLast.fixed) || [];
  el.hidden = !fixed.length;
  if (!fixed.length) return;
  $("#fixed-count").textContent = fixed.length;
  $("#fixed-body").innerHTML = fixed.map((f) =>
    '<details class="card ' + (f.severity || "") + '"><summary><span class="badge fixedbadge">fixed</span>' +
    '<h3>' + esc(f.title) + '</h3>' +
    (f.code ? '<span class="checkid">' + esc(f.code) + "</span>" : "") +
    '<span class="chev">▸</span></summary>' +
    '<div class="card-body"><div class="detail">This no longer shows up in the report.</div></div></details>'
  ).join("");
}

function renderDiff(data) {
  const el = $("#diff");
  if (!el) return;
  const added = (data.diffSinceLast && data.diffSinceLast.added) || [];
  const fixed = (data.diffSinceLast && data.diffSinceLast.fixed) || [];
  const total = added.length + fixed.length;
  el.hidden = total === 0;
  if (!total) return;
  $("#diff-count").textContent = total + " (" + added.length + " new · " + fixed.length + " fixed)";
  const row = (f, cls, badge) => '<details class="card ' + (f.severity || "") + '"><summary><span class="badge ' + cls + '">' + badge + '</span>' +
    '<h3>' + esc(f.title) + '</h3>' + (f.code ? '<span class="checkid">' + esc(f.code) + '</span>' : "") + '<span class="chev">▸</span></summary>' +
    '<div class="card-body"><div class="detail">' + esc(f.detail || (cls === "high" ? "New since last run" : "Fixed since last run")) + '</div></div></details>';
  let html = "";
  if (added.length) html += '<div style="grid-column:1/-1; font-size:11px; font-weight:600; letter-spacing:.06em; text-transform:uppercase; color:var(--red); margin-bottom:4px;">● New (' + added.length + ')</div>' + added.map(f => row(f, f.severity || "high", "NEW")).join("");
  if (fixed.length) html += '<div style="grid-column:1/-1; font-size:11px; font-weight:600; letter-spacing:.06em; text-transform:uppercase; color:var(--green); margin: 10px 0 4px;">● Fixed (' + fixed.length + ')</div>' + fixed.map(f => row(f, f.severity || "info", "FIXED")).join("");
  $("#diff-body").innerHTML = html;
}

async function renderSkipped() {
  const box = $("#skipped");
  const byId = new Map();
  // Profile-based skips need the live check list; atomic skips travel in the
  // report payload itself, so a static --html export can still show them
  // (it used to drop the whole section).
  if (!STATIC_DATA) {
    const checks = await fetchChecks();
    for (const c of checks.filter((c) => !c.appliesHere)) {
      byId.set(c.id, { id: c.id, title: c.title, reason: "Only runs on: " + c.appliesTo.join(", ") + "." });
    }
  }
  const atomic = (typeof lastReportData !== "undefined" && lastReportData && lastReportData.skippedChecks) || [];
  for (const s of atomic) {
    if (!byId.has(s.id)) byId.set(s.id, { id: s.id, title: s.title, reason: s.reason || "Not applicable on this immutable/atomic system." });
  }
  const skipped = [...byId.values()];
  box.hidden = !skipped.length;
  if (!skipped.length) return;
  $("#skipped-count").textContent = skipped.length;
  $("#skipped-body").innerHTML = skipped.map((c) =>
    '<details class="card info"><summary><span class="badge info">skipped</span>' +
    '<h3>' + esc(c.title) + '</h3><span class="checkid">' + esc(c.id) + '</span>' +
    '<span class="chev">▸</span></summary>' +
    '<div class="card-body"><div class="detail">' + esc(c.reason) + '</div></div></details>'
  ).join("");
}
