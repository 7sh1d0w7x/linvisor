// SPDX-License-Identifier: GPL-3.0-or-later
/* === First-run welcome guide ===
   Community desktop onboarding: Welcome -> Your System -> Privacy &
   Permissions -> First Assessment -> Results.

   The guide is local only. Completion/progress is remembered in a versioned
   localStorage record; corrupt or missing state fails safely back to the
   beginning. The diagnostic engine is only invoked when the user explicitly
   asks for the first assessment — never during the intro. Results reuse the
   existing assessment semantics and never show a withheld score as valid. */

const ONBOARDING_STORAGE_KEY = "linuxDoctor.onboarding";
const ONBOARDING_SCHEMA_VERSION = 1;
const ONBOARDING_SCREENS = ["welcome", "system", "privacy", "assessment", "results"];
const ONBOARDING_MAX_PERSISTED_STEP = 3;

const ONBOARDING_STEP_META = [
  { id: "welcome", kicker: "Welcome", title: "Welcome to LinVisor" },
  { id: "system", kicker: "Your System", title: "Your System" },
  { id: "privacy", kicker: "Privacy & Permissions", title: "Privacy & Permissions" },
  { id: "assessment", kicker: "First Assessment", title: "First Assessment" },
  { id: "results", kicker: "Results", title: "Results" },
];

let onboardingBound = false;
let onboardingDeferredDashboard = false;
let onboardingRunSeq = 0;
const onboardingRuntime = {
  open: false,
  mode: "first-run",
  screen: 0,
  report: null,
  error: null,
  running: false,
  opener: null,
};

/* ---------- persistent state (schema v1) ---------- */

function onboardingFreshRecord() {
  return { version: ONBOARDING_SCHEMA_VERSION, completed: false, skipped: false, step: 0 };
}

function onboardingNormalizeRecord(raw) {
  let value = raw;
  if (typeof raw === "string") {
    try { value = JSON.parse(raw); } catch { return onboardingFreshRecord(); }
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return onboardingFreshRecord();
  if (value.version !== ONBOARDING_SCHEMA_VERSION) return onboardingFreshRecord();
  if (typeof value.completed !== "boolean" || typeof value.skipped !== "boolean") return onboardingFreshRecord();
  if (!Number.isInteger(value.step) || value.step < 0 || value.step > ONBOARDING_SCREENS.length - 1) {
    return onboardingFreshRecord();
  }
  if (value.completed) {
    return {
      version: ONBOARDING_SCHEMA_VERSION,
      completed: true,
      skipped: value.skipped,
      step: ONBOARDING_SCREENS.length - 1,
    };
  }
  if (value.skipped) return onboardingFreshRecord();
  if (value.step > ONBOARDING_MAX_PERSISTED_STEP) return onboardingFreshRecord();
  return {
    version: ONBOARDING_SCHEMA_VERSION,
    completed: false,
    skipped: false,
    step: value.step,
  };
}

function onboardingParseState(raw) {
  return onboardingNormalizeRecord(raw);
}

function onboardingReadRecord() {
  try {
    const raw = localStorage.getItem(ONBOARDING_STORAGE_KEY);
    if (raw == null) return onboardingFreshRecord();
    return onboardingNormalizeRecord(raw);
  } catch {
    return onboardingFreshRecord();
  }
}

function onboardingWriteRecord(record) {
  const normalized = onboardingNormalizeRecord(record);
  try {
    localStorage.setItem(ONBOARDING_STORAGE_KEY, JSON.stringify({
      version: ONBOARDING_SCHEMA_VERSION,
      completed: normalized.completed,
      skipped: normalized.skipped,
      step: normalized.step,
      updatedAt: new Date().toISOString(),
    }));
    return true;
  } catch {
    return false;
  }
}

function onboardingSaveProgress() {
  if (onboardingRuntime.mode !== "first-run") return false;
  return onboardingWriteRecord({
    version: ONBOARDING_SCHEMA_VERSION,
    completed: false,
    skipped: false,
    step: Math.min(onboardingRuntime.screen, ONBOARDING_MAX_PERSISTED_STEP),
  });
}

function onboardingShouldAutoOpen() {
  if (typeof STATIC_DATA !== "undefined" && STATIC_DATA) return false;
  if (typeof isDesktop !== "function" || !isDesktop()) return false;
  return !onboardingReadRecord().completed;
}

function onboardingMaybeAutoOpen() {
  if (!onboardingShouldAutoOpen()) return false;
  const record = onboardingReadRecord();
  onboardingDeferredDashboard = true;
  openOnboarding({ review: false, step: record.step });
  return true;
}

/* ---------- source data builders (pure, escaped) ---------- */

function onboardingText(value) {
  const s = value == null ? "" : String(value).trim();
  return s || "Not reported";
}

function onboardingMemoryText(bytes) {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) return "";
  return (bytes / 1024 ** 3).toFixed(1) + " GB";
}

function onboardingSystemType(sys) {
  if (!sys || typeof sys !== "object") return "Not reported";
  if (sys.atomicVariant) return "immutable (" + String(sys.atomicVariant) + ")";
  if (sys.imageBased === true || sys.immutable === true) return "immutable";
  if (sys.atomic && typeof sys.atomic === "object") {
    if (sys.atomic.variant) return "immutable (" + String(sys.atomic.variant) + ")";
    if (sys.atomic.immutable === true) return "immutable";
    if (sys.atomic.immutable === false) return "classic";
  }
  if (sys.imageBased === false || sys.immutable === false) return "classic";
  return "Not reported";
}

function onboardingSystemModel(data) {
  const sys = data && typeof data === "object" && data.system && typeof data.system === "object"
    ? data.system : null;
  if (!sys) return { available: false, rows: [] };
  const osRelease = sys.osRelease && typeof sys.osRelease === "object" ? sys.osRelease : {};
  const osName = sys.distro || [osRelease.NAME, osRelease.VERSION_ID].filter(Boolean).join(" ");
  const hw = [];
  if (sys.cpuModel) hw.push(String(sys.cpuModel));
  if (sys.cores != null && sys.cores !== "" && sys.cores !== "unknown") hw.push(String(sys.cores) + " cores");
  const mem = onboardingMemoryText(sys.memTotalBytes);
  if (mem) hw.push(mem);
  const session = [sys.desktop, sys.sessionType].filter(Boolean).join(" \u00b7 ");
  const rows = [
    ["Operating system", onboardingText(osName)],
    ["Kernel", onboardingText(sys.kernel)],
    ["Architecture", onboardingText(sys.arch)],
    ["Hostname", onboardingText(sys.hostname)],
    ["Hardware", hw.length ? hw.join(" \u00b7 ") : "Not reported"],
    ["Session", session || "Not reported"],
    ["System type", onboardingSystemType(sys)],
  ];
  return { available: true, rows };
}

function onboardingSystemSectionHtml(data, hadReport) {
  const model = onboardingSystemModel(data);
  const hasReport = hadReport !== undefined ? !!hadReport : !!data;
  if (!model.available) {
    if (hasReport) {
      return '<div class="ob-state" data-system-state="unavailable">' +
        '<b>System details were not reported.</b>' +
        '<p>The latest report did not include system metadata. LinVisor leaves those fields empty instead of guessing.</p>' +
        '</div>';
    }
    return '<div class="ob-state" data-system-state="not-read">' +
      '<b>System details are not read yet.</b>' +
      '<p>LinVisor waits until you press <b>Run First Assessment</b> before reading your distribution, kernel, hardware and session. Nothing is guessed during this intro.</p>' +
      '</div>' +
      '<ul class="ob-list ob-read-list">' +
        '<li>Operating system and version</li>' +
        '<li>Kernel and architecture</li>' +
        '<li>Processor, cores and memory</li>' +
        '<li>Desktop session and system type</li>' +
      '</ul>';
  }
  const missing = model.rows.filter(([, value]) => value === "Not reported").length;
  const facts = model.rows.map(([label, value]) =>
    '<div class="ob-fact"><span class="ob-fact-k">' + esc(label) + '</span>' +
    '<span class="ob-fact-v' + (value === "Not reported" ? " is-missing" : "") + '">' + esc(value) + "</span></div>"
  ).join("");
  return '<div class="ob-facts" aria-label="System facts">' + facts + "</div>" +
    (missing
      ? '<p class="ob-note">' + esc(String(missing)) + " field" + (missing === 1 ? " was" : "s were") +
        " not reported by the system. Nothing was filled in or guessed.</p>"
      : '<p class="ob-note">Facts come from the report payload on this device.</p>');
}

function onboardingResultModel(data, error) {
  const bundle = data && typeof data === "object" ? data : null;
  if (error != null && error !== "") {
    return {
      kind: "error",
      title: "Could not complete the first assessment",
      error: String(error && error.message ? error.message : error),
      score: null,
      scoreStatus: "UNAVAILABLE",
      findings: [],
      counts: { high: 0, medium: 0, info: 0 },
      reasons: [],
      outcomeAttention: 0,
    };
  }
  if (!bundle) {
    return {
      kind: "unavailable",
      title: "No assessment result yet",
      score: null,
      scoreStatus: "UNAVAILABLE",
      findings: [],
      counts: { high: 0, medium: 0, info: 0 },
      reasons: [],
      outcomeAttention: 0,
    };
  }
  const findings = Array.isArray(bundle.findings)
    ? bundle.findings.filter((f) => f && typeof f === "object") : [];
  const counts = { high: 0, medium: 0, info: 0 };
  for (const f of findings) {
    if (f.severity === "high" || f.severity === "medium" || f.severity === "info") counts[f.severity] += 1;
  }
  const assessment = bundle.assessment && typeof bundle.assessment === "object" ? bundle.assessment : null;
  const status = assessment && assessment.status ? String(assessment.status).toUpperCase() : "UNKNOWN";
  const coverage = assessment && assessment.coverage ? String(assessment.coverage).toUpperCase() : "UNKNOWN";
  const complete = typeof assessmentComplete === "function"
    ? assessmentComplete(bundle)
    : !!(assessment && assessment.status === "COMPLETE");
  const numericScore = typeof bundle.score === "number" && Number.isFinite(bundle.score) ? bundle.score : null;
  const scoreAuthoritative = typeof authoritativeScore === "function"
    ? authoritativeScore(bundle)
    : complete && (bundle.scoreStatus === "AUTHORITATIVE" || (bundle.scoreStatus == null && numericScore !== null));
  const outcomeAttention = Array.isArray(bundle.checkOutcomes)
    ? bundle.checkOutcomes.filter((o) => {
      if (!o || typeof o !== "object") return true;
      if (typeof outcomeNeedsAttention === "function") return outcomeNeedsAttention(o);
      if (o.state === "PASS" || o.state === "FINDINGS") return o.evidenceComplete !== true;
      return o.state !== "SKIPPED" && o.state !== "NOT_APPLICABLE";
    }).length
    : 0;
  const reasons = (Array.isArray(bundle.scoreReasons) ? bundle.scoreReasons : [])
    .map((r) => (typeof r === "string" ? r : r && r.code))
    .filter(Boolean);
  const authoritative = complete && scoreAuthoritative && numericScore !== null && outcomeAttention === 0;
  const scoreStatus = bundle.scoreStatus
    ? String(bundle.scoreStatus).toUpperCase()
    : (authoritative ? "AUTHORITATIVE" : (numericScore !== null ? "UNVERIFIED" : "UNAVAILABLE"));
  let kind = "complete";
  if (!authoritative) kind = complete ? "withheld" : "incomplete";
  let title;
  if (kind === "incomplete") title = "Assessment incomplete";
  else if (kind === "withheld") title = "Assessment finished, score withheld";
  else if (counts.high > 0) title = "Assessment complete \u2014 needs attention";
  else if (counts.medium > 0) title = "Assessment complete \u2014 issues need review";
  else if (counts.info > 0) title = "Assessment complete \u2014 informational notes only";
  else title = "Assessment complete \u2014 no problems found";
  return {
    kind,
    title,
    error: null,
    status,
    coverage,
    scoreStatus,
    score: authoritative ? numericScore : null,
    withheldScore: !authoritative,
    hasNumericScore: numericScore !== null,
    findings,
    counts,
    reasons,
    outcomeAttention,
    checksRun: Number.isFinite(bundle.checksRun) ? bundle.checksRun : null,
    checksSkipped: Number.isFinite(bundle.checksSkipped) ? bundle.checksSkipped : null,
    assessmentCounts: assessment && assessment.counts && typeof assessment.counts === "object" ? assessment.counts : null,
    generatedAt: bundle.generatedAt ? String(bundle.generatedAt) : "",
  };
}

function onboardingCountsHtml(counts) {
  if (!counts || typeof counts !== "object") return "";
  const rows = [
    ["selected", "selected"], ["applicable", "applicable"], ["completed", "completed"],
    ["pass", "passed"], ["withFindings", "with findings"], ["partial", "partial"],
    ["unavailable", "unavailable"], ["skipped", "skipped"], ["unknown", "unknown"],
    ["invalidResult", "invalid"], ["error", "errors"], ["timeout", "timeouts"],
    ["notApplicable", "not applicable"], ["aborted", "aborted"],
  ];
  const bits = [];
  for (const [key, label] of rows) {
    if (Number.isFinite(counts[key])) bits.push("<b>" + esc(String(counts[key])) + "</b> " + esc(label));
  }
  if (!bits.length) return "";
  return '<div class="ob-counts" aria-label="Assessment counts">' + bits.join('<span aria-hidden="true"> \u00b7 </span>') + "</div>";
}

function onboardingReasonsHtml(reasons) {
  const list = Array.isArray(reasons) ? reasons.filter(Boolean) : [];
  if (!list.length) return "";
  return '<div class="ob-reasons"><span class="ob-label">Score reasons</span>' +
    list.map((code) => {
      const label = typeof scoreReasonLabel === "function" ? scoreReasonLabel(code) : String(code);
      return '<span class="ob-reason"><code>' + esc(code) + "</code> " + esc(label) + "</span>";
    }).join("") + "</div>";
}

function onboardingFindingListHtml(model) {
  const findings = Array.isArray(model.findings) ? model.findings : [];
  if (!findings.length) {
    if (model.kind === "complete") {
      return '<div class="ob-note">No findings were reported by this complete assessment.</div>';
    }
    if (model.kind === "incomplete" || model.kind === "withheld") {
      return '<div class="ob-note">No findings are listed, but the evidence is incomplete or not authoritative \u2014 this is not a clean result.</div>';
    }
    return "";
  }
  const ordered = findings.slice().sort((a, b) => {
    const rank = { high: 0, medium: 1, info: 2 };
    return (rank[a.severity] ?? 3) - (rank[b.severity] ?? 3);
  });
  const limit = 3;
  const rows = ordered.slice(0, limit).map((f) => {
    const sev = f.severity === "high" || f.severity === "medium" || f.severity === "info" ? f.severity : "info";
    const label = sev === "high" ? "High" : sev === "medium" ? "Medium" : "Info";
    return '<li class="ob-finding" data-severity="' + esc(sev) + '">' +
      '<span class="ob-sev ob-sev-' + esc(sev) + '">' + esc(label) + "</span>" +
      '<span class="ob-finding-title">' + esc(f.title || f.code || "Finding") + "</span>" +
      (f.code ? '<code class="ob-finding-code">' + esc(f.code) + "</code>" : "") +
      "</li>";
  }).join("");
  const remaining = findings.length - limit;
  return '<div class="ob-findings-wrap"><div class="ob-label">Findings' +
    (model.kind === "incomplete" || model.kind === "withheld" ? " (evidence not complete)" : "") + "</div>" +
    '<ul class="ob-findings">' + rows + "</ul>" +
    (remaining > 0 ? '<p class="ob-note">' + esc(String(remaining)) + " more finding" + (remaining === 1 ? "" : "s") + " in the dashboard.</p>" : "") +
    "</div>";
}

function onboardingResultHtml(data, error, options = {}) {
  const model = onboardingResultModel(data, error);
  const mode = options.mode === "review" ? "review" : "first-run";
  if (model.kind === "error") {
    return '<h2 id="ob-title" class="ob-title">' + esc(model.title) + "</h2>" +
      '<div class="ob-state is-error" role="alert" data-result-kind="error">' +
        "<b>The first assessment did not finish.</b>" +
        "<p>" + esc(model.error || "The local service did not return a report.") + "</p>" +
        "<p>No score or findings were invented. Check that the local LinVisor service is running, then try again.</p>" +
      "</div>" +
      '<div class="ob-actions">' +
        '<button type="button" class="primary ob-btn" data-onboarding-action="run-assessment">Try again</button>' +
        '<button type="button" class="toolbtn ob-btn" data-onboarding-action="back">Back</button>' +
      "</div>";
  }
  if (model.kind === "unavailable") {
    return '<h2 id="ob-title" class="ob-title">' + esc(model.title) + "</h2>" +
      '<p class="ob-lead">Run the first assessment to get a result from the diagnostic engine. Nothing is simulated or pre-filled.</p>' +
      '<div class="ob-actions">' +
        '<button type="button" class="primary ob-btn" data-onboarding-action="run-assessment">Run First Assessment</button>' +
        '<button type="button" class="toolbtn ob-btn" data-onboarding-action="back">Back</button>' +
      "</div>";
  }
  const authoritative = model.kind === "complete" && model.score !== null;
  const scoreBlock = authoritative
    ? '<div class="ob-score" aria-label="Health score ' + esc(String(model.score)) + ' of 100">' +
        '<span class="ob-score-num">' + esc(String(model.score)) + '</span><span class="ob-score-out">/100</span>' +
        '<span class="ob-score-k">Health score</span></div>'
    : '<div class="ob-score is-withheld" aria-label="Health score withheld" data-score-withheld="true">' +
        '<span class="ob-withheld">' + esc(model.scoreStatus || "WITHHELD") + '</span>' +
        '<span class="ob-score-k">Score withheld</span></div>';
  const summary = model.kind === "incomplete"
    ? "The health score is withheld because the evidence is incomplete. Incomplete evidence is not a clean result."
    : model.kind === "withheld"
      ? "The assessment finished, but the result is not authoritative" +
        (model.outcomeAttention > 0 ? " and some check outcomes are incomplete or unavailable" : "") +
        ". The score is withheld instead of shown as valid."
      : model.counts.high > 0
        ? model.counts.high + " high-priority issue" + (model.counts.high === 1 ? "" : "s") +
          " and " + model.counts.medium + " warning" + (model.counts.medium === 1 ? "" : "s") + " found."
        : model.counts.medium > 0
          ? model.counts.medium + " warning" + (model.counts.medium === 1 ? "" : "s") + " found, with no high-priority issues."
          : model.counts.info > 0
            ? model.counts.info + " informational note" + (model.counts.info === 1 ? "" : "s") + " only."
            : "All reported checks completed with complete evidence.";
  const findingsHtml = onboardingFindingListHtml(model);
  const countsHtml = onboardingCountsHtml(model.assessmentCounts);
  const reasonsHtml = onboardingReasonsHtml(model.reasons);
  const metaBits = [];
  if (model.status) metaBits.push("Assessment: " + model.status);
  if (model.coverage) metaBits.push("Coverage: " + model.coverage);
  if (model.checksRun != null) metaBits.push(model.checksRun + " check" + (model.checksRun === 1 ? "" : "s") + (model.checksSkipped ? " \u00b7 " + model.checksSkipped + " skipped" : ""));
  if (model.outcomeAttention > 0) metaBits.push(model.outcomeAttention + " check outcome" + (model.outcomeAttention === 1 ? "" : "s") + " incomplete or unavailable");
  const primaryLabel = mode === "review" ? "Close guide" : "Open dashboard";
  const secondaryView = model.findings.length ? "checks" : "overview";
  return '<h2 id="ob-title" class="ob-title">' + esc(model.title) + "</h2>" +
    '<div class="ob-result" data-result-kind="' + esc(model.kind) + '">' +
      '<div class="ob-result-hero">' + scoreBlock +
        '<div class="ob-result-copy">' +
          '<p class="ob-lead">' + esc(summary) + "</p>" +
          '<div class="ob-meta">' + esc(metaBits.join(" \u00b7 ")) + "</div>" +
        "</div>" +
      "</div>" +
      countsHtml + reasonsHtml + findingsHtml +
    "</div>" +
    '<div class="ob-actions">' +
      (model.findings.length
        ? '<button type="button" class="primary ob-btn" data-onboarding-action="finish" data-open-view="checks">Review findings</button>' +
          '<button type="button" class="toolbtn ob-btn" data-onboarding-action="finish"' +
            (mode === "review" ? "" : ' data-open-view="overview"') + ">" + esc(primaryLabel) + "</button>"
        : '<button type="button" class="primary ob-btn" data-onboarding-action="finish"' +
            (mode === "review" ? "" : ' data-open-view="overview"') + ">" + esc(primaryLabel) + "</button>") +
      '<button type="button" class="toolbtn ob-btn" data-onboarding-action="back">Back</button>' +
    "</div>";
}

/* ---------- screen renderers ---------- */

function onboardingProgressHtml(screen) {
  const index = Math.max(0, Math.min(ONBOARDING_SCREENS.length - 1, Number.isInteger(screen) ? screen : 0));
  const dots = ONBOARDING_SCREENS.map((id, i) =>
    '<li class="ob-dot' + (i === index ? " is-current" : i < index ? " is-done" : "") + '"></li>'
  ).join("");
  return '<div class="ob-progress">' +
    '<span class="ob-step-label">Step ' + (index + 1) + " of " + ONBOARDING_SCREENS.length + " \u00b7 " + esc(ONBOARDING_STEP_META[index].kicker) + "</span>" +
    '<ol class="ob-dots" aria-hidden="true">' + dots + "</ol>" +
  "</div>";
}

function onboardingWelcomeHtml() {
  return '<h2 id="ob-title" class="ob-title">Welcome to LinVisor</h2>' +
    '<p class="ob-lead">LinVisor reads facts from this machine, runs read-only diagnostic checks, and explains what needs attention \u2014 without changing anything.</p>' +
    '<ul class="ob-list">' +
      "<li><b>Your system:</b> see what LinVisor reads before any checks run.</li>" +
      "<li><b>Privacy &amp; permissions:</b> know what stays local and how missing access is handled.</li>" +
      "<li><b>First assessment:</b> run the existing diagnostic engine once, then read the real result.</li>" +
    "</ul>" +
    '<div class="ob-actions">' +
      '<button type="button" class="primary ob-btn" data-onboarding-action="next">Get started</button>' +
      '<button type="button" class="toolbtn ob-btn" data-onboarding-action="skip">Skip for now</button>' +
    "</div>";
}

function onboardingSystemHtml(data, hadReport) {
  return '<h2 id="ob-title" class="ob-title">Your System</h2>' +
    '<p class="ob-lead">' + (hadReport
      ? "These facts come from the latest report on this device. Missing fields stay empty instead of being guessed."
      : "LinVisor will read your system facts when you run the first assessment. This intro does not probe anything or fill in missing details.") +
    "</p>" +
    onboardingSystemSectionHtml(data, hadReport) +
    '<div class="ob-actions">' +
      '<button type="button" class="toolbtn ob-btn" data-onboarding-action="back">Back</button>' +
      '<button type="button" class="primary ob-btn" data-onboarding-action="next">Continue</button>' +
    "</div>";
}

function onboardingPrivacyHtml() {
  return '<h2 id="ob-title" class="ob-title">Privacy &amp; Permissions</h2>' +
    '<p class="ob-lead">LinVisor is local-first: no account, no telemetry, no analytics, and no background reporting.</p>' +
    '<div class="ob-cards">' +
      '<section class="ob-card-mini"><h3>Stays on this device</h3><p>Preferences and report history are stored locally. The welcome guide only remembers its own progress in this browser profile.</p></section>' +
      '<section class="ob-card-mini"><h3>Read-only by design</h3><p>LinVisor reads facts and runs checks. It never changes settings, installs packages, or performs fixes automatically.</p></section>' +
      '<section class="ob-card-mini"><h3>Permissions stay optional</h3><p>Some checks need tools or permissions your user may not have. Missing evidence is shown as unavailable or incomplete \u2014 never as a pass.</p></section>' +
    "</div>" +
    '<p class="ob-note">This guide never asks for an administrator password or privileged access. You can reopen it later from Help (?) or Settings.</p>' +
    '<div class="ob-actions">' +
      '<button type="button" class="toolbtn ob-btn" data-onboarding-action="back">Back</button>' +
      '<button type="button" class="primary ob-btn" data-onboarding-action="next">Continue</button>' +
    "</div>";
}

function onboardingAssessmentHtml(state) {
  if (state.running) {
    return '<h2 id="ob-title" class="ob-title">Running First Assessment</h2>' +
      '<div class="ob-running" role="status" aria-live="polite">' +
        '<span class="ob-spinner" aria-hidden="true"></span>' +
        "<div><b>Running First Assessment\u2026</b>" +
        "<p>Reading system facts and running the existing diagnostic checks. This can take a few seconds; the time varies by machine.</p></div>" +
      "</div>" +
      '<p class="ob-note">There is no reliable progress percentage, so LinVisor does not invent a progress bar. The result appears when the engine finishes.</p>' +
      '<div class="ob-actions">' +
        '<button type="button" class="toolbtn ob-btn" disabled>Back</button>' +
        '<button type="button" class="primary ob-btn" disabled>Running\u2026</button>' +
      "</div>";
  }
  if (typeof STATIC_DATA !== "undefined" && STATIC_DATA) {
    return '<h2 id="ob-title" class="ob-title">First Assessment</h2>' +
      '<div class="ob-state" data-assessment-state="static"><b>First assessment needs the live LinVisor service.</b>' +
      "<p>This static report can be read, but running checks requires the desktop app or live dashboard.</p></div>" +
      '<div class="ob-actions">' +
        '<button type="button" class="toolbtn ob-btn" data-onboarding-action="back">Back</button>' +
      "</div>";
  }
  return '<h2 id="ob-title" class="ob-title">First Assessment</h2>' +
    '<p class="ob-lead">Run the existing diagnostic engine once to read your system and produce an honest report. It is read-only and never modifies the machine.</p>' +
    '<ul class="ob-list">' +
      "<li>Uses the same checks and assessment rules as the rest of LinVisor.</li>" +
      "<li>May take a few seconds depending on the system and available tools.</li>" +
      "<li>Unavailable checks stay visibly unavailable or incomplete \u2014 nothing is marked as passed without evidence.</li>" +
    "</ul>" +
    '<div class="ob-actions">' +
      '<button type="button" class="toolbtn ob-btn" data-onboarding-action="back">Back</button>' +
      '<button type="button" class="primary ob-btn" data-onboarding-action="run-assessment">Run First Assessment</button>' +
    "</div>" +
    '<p class="ob-note">No simulated progress bar. The real result is shown as soon as the engine finishes.</p>';
}

function onboardingScreenBodyHtml(state) {
  const screen = Math.max(0, Math.min(ONBOARDING_SCREENS.length - 1, Number.isInteger(state.screen) ? state.screen : 0));
  if (screen === 0) return onboardingWelcomeHtml();
  if (screen === 1) return onboardingSystemHtml(state.report, !!state.report);
  if (screen === 2) return onboardingPrivacyHtml();
  if (screen === 3) return onboardingAssessmentHtml(state);
  return onboardingResultHtml(state.report, state.error, { mode: state.mode });
}

function onboardingDialogHtml(state = onboardingRuntime) {
  const screen = Math.max(0, Math.min(ONBOARDING_SCREENS.length - 1, Number.isInteger(state.screen) ? state.screen : 0));
  const mode = state.mode === "review" ? "review" : "first-run";
  const closeLabel = mode === "review" ? "Close" : "Skip";
  const closeAria = mode === "review" ? "Close welcome guide" : "Skip welcome guide";
  return '<div class="ob-top">' +
    '<div class="ob-top-main">' +
      '<div class="ob-kicker">Welcome guide' + (mode === "review" ? " \u00b7 Replay" : "") + "</div>" +
      onboardingProgressHtml(screen) +
    "</div>" +
    '<button type="button" class="toolbtn ob-skip" data-onboarding-action="skip" aria-label="' + esc(closeAria) + '"' +
      (state.running ? " disabled" : "") + ">" + esc(closeLabel) + "</button>" +
  "</div>" +
  '<div class="ob-body">' + onboardingScreenBodyHtml({ ...state, screen }) + "</div>";
}

/* ---------- render / focus / lifecycle ---------- */

function isOnboardingOpen() {
  return !!onboardingRuntime.open;
}

function onboardingFocusCard() {
  const card = $("#onboarding-card");
  if (!card || typeof card.focus !== "function") return;
  try { card.focus({ preventScroll: true }); } catch {
    try { card.focus(); } catch {}
  }
}

function onboardingFocusable() {
  const host = $("#onboarding");
  if (!host || typeof host.querySelectorAll !== "function") return [];
  let nodes = [];
  try {
    nodes = [...host.querySelectorAll('button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])')];
  } catch { return []; }
  return nodes.filter((el) => {
    if (!el || el.hidden || el.disabled) return false;
    if (typeof el.getAttribute === "function") {
      if (el.getAttribute("aria-hidden") === "true") return false;
      if (el.getAttribute("disabled") !== null) return false;
    }
    return true;
  });
}

function setOnboardingBackgroundHidden(hidden) {
  if (typeof document === "undefined") return;
  const wrap = typeof document.querySelector === "function" ? document.querySelector(".wrap") : null;
  if (wrap) {
    if (hidden) {
      try { wrap.setAttribute("aria-hidden", "true"); } catch {}
      try { wrap.inert = true; } catch {}
    } else {
      try { wrap.removeAttribute("aria-hidden"); } catch {}
      try { wrap.inert = false; } catch {}
    }
  }
  try {
    if (document.body && document.body.classList) {
      if (hidden) document.body.classList.add("onboarding-open");
      else document.body.classList.remove("onboarding-open");
    }
  } catch {}
}

function onboardingRender() {
  const host = $("#onboarding");
  const card = $("#onboarding-card");
  if (!host || !card) return;
  card.innerHTML = onboardingDialogHtml(onboardingRuntime);
  host.hidden = !onboardingRuntime.open;
  if (!onboardingRuntime.open) return;
  try {
    host.setAttribute("role", "dialog");
    host.setAttribute("aria-modal", "true");
    host.setAttribute("aria-labelledby", "ob-title");
    host.setAttribute("aria-busy", onboardingRuntime.running ? "true" : "false");
  } catch {}
  if (card.getAttribute && card.getAttribute("tabindex") !== "-1") {
    try { card.setAttribute("tabindex", "-1"); } catch {}
  }
  onboardingFocusCard();
}

function openOnboarding({ review = false, step = null } = {}) {
  const host = $("#onboarding");
  const card = $("#onboarding-card");
  if (!host || !card) return false;
  if (onboardingRuntime.open) return true;
  if (typeof isModalOpen === "function" && isModalOpen() && typeof closeModal === "function") closeModal();
  if (typeof isPaletteOpen === "function" && isPaletteOpen() && typeof closePalette === "function") closePalette();
  const rawOpener = typeof document !== "undefined" ? document.activeElement : null;
  const opener = rawOpener && rawOpener !== document.body && rawOpener !== document.documentElement ? rawOpener : null;
  const record = onboardingReadRecord();
  let startStep = 0;
  if (!review) {
    const wanted = Number.isInteger(step) ? step : record.step;
    startStep = Math.max(0, Math.min(ONBOARDING_MAX_PERSISTED_STEP, Number.isInteger(wanted) ? wanted : 0));
  }
  onboardingRuntime.open = true;
  onboardingRuntime.mode = review ? "review" : "first-run";
  onboardingRuntime.screen = review ? 0 : startStep;
  onboardingRuntime.report = review && typeof lastData !== "undefined" && lastData ? lastData : null;
  onboardingRuntime.error = null;
  onboardingRuntime.running = false;
  onboardingRuntime.opener = opener && typeof opener === "object" ? opener : null;
  setOnboardingBackgroundHidden(true);
  onboardingRender();
  return true;
}

function hideOnboardingHost() {
  const host = $("#onboarding");
  if (host) host.hidden = true;
  setOnboardingBackgroundHidden(false);
  const opener = onboardingRuntime.opener;
  const wasOpen = onboardingRuntime.open;
  onboardingRuntime.open = false;
  onboardingRuntime.running = false;
  onboardingRuntime.opener = null;
  if (wasOpen && opener && typeof opener.focus === "function") {
    try { opener.focus(); } catch {}
  } else if (wasOpen) {
    const brand = $("#brand");
    if (brand && typeof brand.focus === "function") {
      try { brand.focus(); } catch {}
    }
  }
}

function onboardingStartDashboard(openView) {
  if (typeof openView === "string" && openView && typeof switchView === "function") switchView(openView);
  const hasReport = typeof lastData !== "undefined" && !!lastData;
  if (hasReport) {
    if (typeof startPolling === "function") startPolling();
    return;
  }
  if (typeof load === "function") load();
  if (typeof startPolling === "function") startPolling();
}

function onboardingNext() {
  if (!onboardingRuntime.open || onboardingRuntime.running) return false;
  if (onboardingRuntime.screen >= ONBOARDING_MAX_PERSISTED_STEP) return false;
  onboardingRuntime.screen += 1;
  onboardingSaveProgress();
  onboardingRender();
  return true;
}

function onboardingBack() {
  if (!onboardingRuntime.open || onboardingRuntime.running) return false;
  if (onboardingRuntime.screen <= 0) return false;
  onboardingRuntime.screen -= 1;
  if (onboardingRuntime.screen <= ONBOARDING_MAX_PERSISTED_STEP) onboardingSaveProgress();
  onboardingRender();
  return true;
}

function onboardingSkip() {
  if (!onboardingRuntime.open || onboardingRuntime.running) return false;
  const wasFirstRun = onboardingRuntime.mode === "first-run";
  if (wasFirstRun) {
    onboardingWriteRecord({
      version: ONBOARDING_SCHEMA_VERSION,
      completed: true,
      skipped: true,
      step: ONBOARDING_SCREENS.length - 1,
    });
  }
  hideOnboardingHost();
  if (wasFirstRun && onboardingDeferredDashboard) {
    onboardingDeferredDashboard = false;
    onboardingStartDashboard();
  }
  return true;
}

function onboardingFinish({ openView = "" } = {}) {
  if (!onboardingRuntime.open || onboardingRuntime.running) return false;
  const wasFirstRun = onboardingRuntime.mode === "first-run";
  if (wasFirstRun) {
    onboardingWriteRecord({
      version: ONBOARDING_SCHEMA_VERSION,
      completed: true,
      skipped: false,
      step: ONBOARDING_SCREENS.length - 1,
    });
  }
  hideOnboardingHost();
  if (wasFirstRun && onboardingDeferredDashboard) {
    onboardingDeferredDashboard = false;
    onboardingStartDashboard(openView);
  } else if (openView && typeof switchView === "function") {
    switchView(openView);
  }
  return true;
}

async function onboardingRunAssessment() {
  if (!onboardingRuntime.open || onboardingRuntime.running) return;
  if (typeof STATIC_DATA !== "undefined" && STATIC_DATA) return;
  const seq = ++onboardingRunSeq;
  onboardingRuntime.running = true;
  onboardingRuntime.error = null;
  onboardingRuntime.report = null;
  onboardingRuntime.screen = 3;
  onboardingRender();
  let failure = null;
  let report = null;
  try {
    if (typeof loadCategoryMap === "function") await loadCategoryMap();
    report = await fetchReport();
    if (!report || typeof report !== "object") throw new Error("The local LinVisor service returned no report data.");
    if (seq !== onboardingRunSeq) return;
    if (typeof render === "function") render(report);
    try {
      if (typeof maybeAutoCheck === "function") {
        const pending = maybeAutoCheck(report.version || "");
        if (pending && typeof pending.catch === "function") pending.catch(() => {});
      }
    } catch {}
  } catch (err) {
    failure = err && err.message ? String(err.message) : String(err || "Unknown error");
  }
  if (seq !== onboardingRunSeq) return;
  onboardingRuntime.running = false;
  if (failure) {
    onboardingRuntime.report = null;
    onboardingRuntime.error = failure;
  } else {
    onboardingRuntime.report = report;
    onboardingRuntime.error = null;
  }
  onboardingRuntime.screen = 4;
  if (onboardingRuntime.open) onboardingRender();
}

function onboardingHandleAction(action, source) {
  if (onboardingRuntime.running) return;
  if (action === "next") onboardingNext();
  else if (action === "back") onboardingBack();
  else if (action === "skip") onboardingSkip();
  else if (action === "run-assessment") onboardingRunAssessment();
  else if (action === "finish") {
    const view = source && source.dataset ? source.dataset.openView : "";
    onboardingFinish({ openView: view || "" });
  }
}

function onboardingHandleKeydown(e) {
  if (!onboardingRuntime.open || !e) return;
  if (e.key === "Escape") {
    e.preventDefault();
    e.stopPropagation();
    if (!onboardingRuntime.running) onboardingSkip();
    return;
  }
  if (e.key !== "Tab") return;
  const items = onboardingFocusable();
  if (!items.length) {
    e.preventDefault();
    return;
  }
  const active = typeof document !== "undefined" ? document.activeElement : null;
  const first = items[0];
  const last = items[items.length - 1];
  const inside = items.indexOf(active);
  if (e.shiftKey && (inside <= 0)) {
    e.preventDefault();
    last.focus();
  } else if (!e.shiftKey && (inside === -1 || inside === items.length - 1)) {
    e.preventDefault();
    first.focus();
  }
  e.stopPropagation();
}

function setupOnboarding() {
  if (onboardingBound || typeof document === "undefined") return;
  onboardingBound = true;
  const host = $("#onboarding");
  if (host) {
    host.addEventListener("click", (e) => {
      const btn = e.target && typeof e.target.closest === "function"
        ? e.target.closest("[data-onboarding-action]") : null;
      if (!btn) return;
      e.preventDefault();
      e.stopPropagation();
      onboardingHandleAction(btn.dataset ? btn.dataset.onboardingAction : "", btn);
    });
    host.addEventListener("keydown", onboardingHandleKeydown);
  }
  document.addEventListener("click", (e) => {
    const opener = e.target && typeof e.target.closest === "function"
      ? e.target.closest("[data-open-onboarding]") : null;
    if (!opener) return;
    e.preventDefault();
    openOnboarding({ review: true });
  });
}
