// SPDX-License-Identifier: GPL-3.0-or-later
/* === History studio: assessment timeline, comparability and historical findings ===
   Extends the existing History trend/ledger. Raw stored runs are classified
   without inventing methodology versions: the server's comparableRuns list is
   the sole source for the plotted score series. Incomplete, withheld and
   incompatible runs stay visible but never feed trends, deltas, or new/resolved
   claims. Pure builders so tests can pin every truth rule without a backend. */

function hsRunTime(iso) {
  const raw = String(iso || "");
  const d = new Date(raw);
  if (!raw) return "Time not recorded";
  if (Number.isNaN(d.getTime())) return raw;
  return d.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

function hsShortHash(v) {
  const s = String(v || "");
  if (!s) return "";
  return s.length > 14 ? s.slice(0, 12) + "\u2026" : s;
}

function hsList(v) {
  return Array.isArray(v) ? v.filter((x) => x && typeof x === "object") : [];
}

function hsRunKey(run) {
  const r = run && typeof run === "object" ? run : {};
  const id = r.identity && typeof r.identity === "object" ? r.identity : {};
  return [
    String(r.at || ""),
    typeof r.score === "number" ? String(r.score) : "",
    String(id.scoreIdentity || ""),
    String(id.evidenceIdentity || ""),
  ].join("|");
}

function hsComparableKeys(comparableRuns) {
  const set = new Set();
  for (const r of hsList(comparableRuns)) set.add(hsRunKey(r));
  return set;
}

function hsNormalizeAssessment(run) {
  const a = run && run.assessment && typeof run.assessment === "object" ? run.assessment : null;
  if (!a) return null;
  return {
    status: String(a.status || "UNKNOWN").toUpperCase(),
    scopeKind: String(a.scopeKind || "UNKNOWN").toUpperCase(),
    coverage: String(a.coverage || "UNKNOWN").toUpperCase(),
  };
}

/* Classify one stored run. `comparableKeys` must come from the server's
   comparableRuns array; null/undefined means comparability is unknown, so no
   run is promoted to Comparable from local guesswork. */
function historyRunClass(run, comparableKeys) {
  const r = run && typeof run === "object" ? run : {};
  const a = hsNormalizeAssessment(r);
  const id = r.identity && typeof r.identity === "object" ? r.identity : null;
  const scoreStatus = r.scoreStatus ? String(r.scoreStatus).toUpperCase()
    : (typeof r.score === "number" && Number.isFinite(r.score) ? "AUTHORITATIVE" : "UNAVAILABLE");
  const comparable = !!(comparableKeys && comparableKeys.has(hsRunKey(r)));
  if (comparable) {
    return {
      kind: "comparable",
      label: "Comparable",
      sub: "",
      explanation: "Authoritative COMPLETE FULL run in the current comparable score series.",
      scoreTone: "good",
    };
  }
  if (!a) {
    return {
      kind: "incompatible",
      label: "Incompatible",
      sub: "Legacy format",
      explanation: "Stored without assessment metadata (older format) — preserved for the record, never compared or plotted.",
      scoreTone: "muted",
    };
  }
  if (a.status !== "COMPLETE") {
    return {
      kind: "incomplete",
      label: "Incomplete",
      sub: scoreStatus !== "AUTHORITATIVE" ? "Score " + scoreStatus.toLowerCase() : "Assessment " + a.status.toLowerCase(),
      explanation: "Assessment incomplete — the health score and new/resolved changes are not inferred from this run, and it is not plotted as progress.",
      scoreTone: "warn",
    };
  }
  if (scoreStatus !== "AUTHORITATIVE" || typeof r.score !== "number" || !Number.isFinite(r.score)) {
    return {
      kind: "withheld",
      label: "Withheld",
      sub: scoreStatus !== "AUTHORITATIVE" ? "Score " + scoreStatus.toLowerCase() : "No numeric score",
      explanation: "Assessment complete, but the health score is withheld or unavailable — it is not compared or plotted as progress.",
      scoreTone: "warn",
    };
  }
  if (a.scopeKind !== "FULL") {
    return {
      kind: "incompatible",
      label: "Incompatible",
      sub: "Subset scope",
      explanation: "SUBSET run — only selected checks ran; it is not a full health measurement and is excluded from the comparable trend.",
      scoreTone: "muted",
    };
  }
  if (!id || id.available !== true) {
    return {
      kind: "incompatible",
      label: "Incompatible",
      sub: "Identity unavailable",
      explanation: "Evidence identity is unavailable, so this run cannot be matched to another check set or score series.",
      scoreTone: "muted",
    };
  }
  return {
    kind: "incompatible",
    label: "Incompatible",
    sub: "Different series",
    explanation: "Outside the current comparable score series (different scoring methodology or check set) — preserved but not plotted.",
    scoreTone: "muted",
  };
}

function hsScoreText(run, cls) {
  if (cls.kind === "comparable" || (run && typeof run.score === "number" && run.scoreStatus === "AUTHORITATIVE")) {
    if (typeof run.score === "number" && Number.isFinite(run.score)) return run.score + "/100";
  }
  if (typeof run?.score === "number" && Number.isFinite(run.score)) return run.score + "/100";
  const ss = run && run.scoreStatus ? String(run.scoreStatus).toUpperCase() : "";
  if (ss === "WITHHELD") return "Score withheld";
  if (ss === "UNAVAILABLE") return "Score unavailable";
  return cls.kind === "incompatible" ? "Not scored" : "No score";
}

/* Finding identity follows the backend history contract: code when present,
   title only for legacy codeless entries. */
function hsMatchSets(findings) {
  const codes = new Set();
  const titles = new Set();
  for (const f of hsList(findings)) {
    if (typeof f.code === "string" && f.code) codes.add(f.code);
    else if (typeof f.title === "string" && f.title) titles.add(f.title);
  }
  return { codes, titles };
}

function hsHadFinding(f, sets) {
  if (!f || typeof f !== "object") return false;
  if (typeof f.code === "string" && f.code && sets.codes.has(f.code)) return true;
  return sets.titles.has(f.title);
}

function hsCompareFindings(currentFindings, prevFindings) {
  const current = hsList(currentFindings);
  const prev = hsList(prevFindings);
  const prevSets = hsMatchSets(prev);
  const curSets = hsMatchSets(current);
  const added = current.filter((f) => !hsHadFinding(f, prevSets));
  const resolved = prev.filter((p) => {
    if (typeof p.code === "string" && p.code) return !curSets.codes.has(p.code);
    return !curSets.titles.has(p.title);
  });
  const persistent = current.filter((f) => hsHadFinding(f, prevSets));
  return { added, resolved, persistent };
}

/* A run may support finding-to-finding comparison only when it is a full,
   authoritative, complete assessment with complete evidence coverage and a
   usable evidence identity. Withheld, incomplete, subset and partial-evidence
   runs never establish a baseline or imply resolved/new findings. */
function hsRunComparableEvidence(run) {
  const a = hsNormalizeAssessment(run);
  if (!a) return { ok: false, reason: "Changes not inferred — assessment metadata is unavailable." };
  if (a.status !== "COMPLETE") return { ok: false, reason: "Changes not inferred from an incomplete assessment." };
  if (a.scopeKind !== "FULL") return { ok: false, reason: "Changes not inferred — a subset run is not a full health assessment." };
  if (a.coverage !== "FULL") return { ok: false, reason: "Changes not inferred — evidence coverage is not full." };
  const scoreStatus = run.scoreStatus ? String(run.scoreStatus).toUpperCase()
    : (typeof run.score === "number" && Number.isFinite(run.score) ? "AUTHORITATIVE" : "UNAVAILABLE");
  if (scoreStatus !== "AUTHORITATIVE" || typeof run.score !== "number" || !Number.isFinite(run.score)) {
    return { ok: false, reason: "Changes not inferred — the health score is withheld or unavailable." };
  }
  const id = run.identity && typeof run.identity === "object" ? run.identity : null;
  if (!id || id.available !== true || !id.evidenceIdentity) {
    return { ok: false, reason: "Changes not inferred — evidence identity is unavailable." };
  }
  return { ok: true, evidenceIdentity: id.evidenceIdentity };
}

/* Compare a run's findings to an earlier comparable run with the same evidence
   identity. Never infers new/resolved/persistent from an incomplete assessment
   or an unavailable identity. */
function historyRunDiff(run, prev) {
  const eligibility = hsRunComparableEvidence(run);
  if (!eligibility.ok) return { supported: false, reason: eligibility.reason };
  if (!prev) {
    return { supported: false, baseline: true, reason: "Baseline — no earlier complete run shares this evidence identity." };
  }
  if (!Array.isArray(run.findings) || !Array.isArray(prev.findings)) {
    return { supported: false, reason: "Changes not inferred — findings were not stored for comparison." };
  }
  const diff = hsCompareFindings(run.findings, prev.findings);
  return {
    supported: true,
    added: diff.added,
    resolved: diff.resolved,
    persistent: diff.persistent,
    prevAt: prev.at || "",
    evidenceIdentity: eligibility.evidenceIdentity,
  };
}

function hsBriefFinding(f) {
  const sev = f && (f.severity === "high" || f.severity === "medium" || f.severity === "info") ? f.severity : "info";
  return '<li class="hs-brief hs-sev-' + sev + '">' +
    '<span class="hs-brief-sev">' + esc(SEV_NAMES[sev] || sev) + "</span>" +
    '<span class="hs-brief-title">' + esc(f?.title || f?.code || "Finding") + "</span>" +
    (f?.code ? '<code class="hs-brief-code">' + esc(f.code) + "</code>" : "") +
    "</li>";
}

function hsFindingsHtml(findings, open) {
  const list = hsList(findings);
  if (!list.length) return '<div class="hs-no-findings">No findings recorded in this stored run.</div>';
  const ordered = [...list].sort((a, b) => {
    const rank = { high: 0, medium: 1, info: 2 };
    return (rank[a.severity] ?? 3) - (rank[b.severity] ?? 3);
  });
  return '<details class="hs-findings"' + (open ? " open" : "") + ">" +
    "<summary>Findings in this run (" + ordered.length + ")</summary>" +
    '<ul class="hs-finding-list">' + ordered.map((f) => {
      const sev = f.severity === "high" || f.severity === "medium" || f.severity === "info" ? f.severity : "info";
      return '<li class="hs-finding hs-sev-' + sev + '" data-severity="' + sev + '">' +
        '<span class="sevicon" aria-hidden="true">' + (SEV_ICONS[sev] || "") + "</span>" +
        '<span class="hs-finding-main">' +
          '<span class="hs-finding-title">' + esc(f.title || f.code || "Finding") + "</span>" +
          (f.code ? '<code class="hs-finding-code">' + esc(f.code) + "</code>" : "") +
        "</span>" +
        provenanceBadge(f) +
      "</li>";
    }).join("") + "</ul></details>";
}

function hsAssessmentTags(run) {
  const a = hsNormalizeAssessment(run);
  if (!a) return '<span class="hs-tag hs-tag-warn">Assessment metadata missing</span>';
  return '<span class="hs-tag">Assessment <b>' + esc(a.status) + "</b></span>" +
    '<span class="hs-tag">Scope <b>' + esc(a.scopeKind) + "</b></span>" +
    '<span class="hs-tag">Coverage <b>' + esc(a.coverage) + "</b></span>";
}

function hsIdentityHtml(run) {
  const id = run && run.identity && typeof run.identity === "object" ? run.identity : null;
  if (!id) return '<span class="hs-tag hs-tag-muted">Identity not recorded</span>';
  if (id.available !== true) {
    return '<span class="hs-tag hs-tag-muted" title="' + esc(id.reason || "") + '">Evidence identity <b>unavailable</b></span>';
  }
  const profile = id.profileId ? esc(String(id.profileId)) : "profile ?";
  const sysClass = id.systemClass ? " · " + esc(String(id.systemClass)) : "";
  return '<span class="hs-tag">' + profile + sysClass + "</span>" +
    '<span class="hs-tag hs-hash" title="' + esc(id.evidenceIdentity || "") + '">evidence <code>' + esc(hsShortHash(id.evidenceIdentity)) + "</code></span>" +
    '<span class="hs-tag hs-hash" title="' + esc(id.scoreIdentity || "") + '">score set <code>' + esc(hsShortHash(id.scoreIdentity)) + "</code></span>";
}

function hsRunCounts(run) {
  const c = run && run.counts && typeof run.counts === "object" ? run.counts : null;
  if (!c) return '<span class="hs-meta-muted">Severity counts not stored</span>';
  const num = (v) => typeof v === "number" && Number.isFinite(v) ? v : 0;
  return "<span><b>" + num(c.high) + "</b> high</span><span><b>" + num(c.medium) + "</b> medium</span><span><b>" + num(c.info) + "</b> info</span>";
}

function hsChangeHtml(diff, prevAt) {
  if (diff.supported) {
    const total = diff.added.length + diff.resolved.length + diff.persistent.length;
    const line = '<div class="hs-change-line">' +
      '<span class="hs-change-pill hs-change-new"><b>' + diff.added.length + "</b> new</span>" +
      '<span class="hs-change-pill hs-change-resolved"><b>' + diff.resolved.length + "</b> resolved</span>" +
      '<span class="hs-change-pill hs-change-persistent"><b>' + diff.persistent.length + "</b> persistent</span>" +
      '<span class="hs-change-vs">vs ' + esc(hsRunTime(diff.prevAt || prevAt)) + "</span>" +
      "</div>";
    if (total === 0) return '<div class="hs-change">' + line + "</div>";
    const group = (label, rows) => rows.length
      ? '<div class="hs-change-group"><div class="hs-change-label">' + label + "</div><ul>" + rows.map(hsBriefFinding).join("") + "</ul></div>"
      : "";
    return '<div class="hs-change">' + line +
      '<details class="hs-change-details"><summary>Show new, resolved and persistent findings</summary>' +
      group("New in this run", diff.added) +
      group("Resolved since the comparison run", diff.resolved) +
      group("Persistent from the comparison run", diff.persistent) +
      "</details></div>";
  }
  return '<div class="hs-change hs-change-muted">' +
    '<span class="hs-change-none">' + (diff.baseline ? "" : "") + esc(diff.reason || "Changes not inferred.") + "</span>" +
  "</div>";
}

/* Build chronological comparisons using the latest earlier COMPLETE run with
   the same evidence identity. Returns a map keyed by run index in the input. */
function hsComputeDiffs(rawRuns) {
  const runs = hsList(rawRuns);
  const out = new Map();
  const baselines = new Map();
  for (let i = 0; i < runs.length; i += 1) {
    const run = runs[i];
    let finalDiff = historyRunDiff(run, null);
    const eligible = hsRunComparableEvidence(run);
    if (eligible.ok) {
      const prev = baselines.get(eligible.evidenceIdentity) || null;
      if (prev) finalDiff = historyRunDiff(run, prev);
      baselines.set(eligible.evidenceIdentity, run);
    }
    out.set(i, finalDiff);
  }
  return out;
}

const HS_HISTORY_PAGE_SIZE = 10;
const HS_HISTORY_KINDS = ["all", "comparable", "incomplete", "withheld", "incompatible"];
let hsHistoryFilter = "all";
let hsHistoryVisible = HS_HISTORY_PAGE_SIZE;
let hsHistoryRunCount = -1;
let hsLastRawRuns = [];
let hsLastComparableRuns = [];
let hsLastHistoryMeta = null;

function historyTimelineHtml(rawRuns, comparableRuns, meta, opts = {}) {
  const runs = hsList(rawRuns);
  if (!runs.length) return "";
  const filter = HS_HISTORY_KINDS.includes(opts.filter) ? opts.filter : "all";
  const pageSize = Number.isInteger(opts.pageSize) && opts.pageSize > 0 ? opts.pageSize : HS_HISTORY_PAGE_SIZE;
  const visible = Number.isInteger(opts.visible) && opts.visible > 0 ? opts.visible : pageSize;
  const comparableKeys = hsComparableKeys(comparableRuns);
  const classes = runs.map((r) => historyRunClass(r, comparableKeys));
  const counts = { comparable: 0, incomplete: 0, withheld: 0, incompatible: 0 };
  for (const c of classes) counts[c.kind] = (counts[c.kind] || 0) + 1;
  const diffs = hsComputeDiffs(runs);
  let latestFindingIdx = -1;
  for (let i = runs.length - 1; i >= 0; i -= 1) {
    if (hsList(runs[i].findings).length > 0) { latestFindingIdx = i; break; }
  }
  const filterLabel = { all: "All", comparable: "Comparable", incomplete: "Incomplete", withheld: "Withheld", incompatible: "Incompatible" };
  const summaryChips = [
    ['<button type="button" class="hs-chip hs-chip-all' + (filter === "all" ? " active" : "") + '" data-history-filter="all" aria-pressed="' + (filter === "all" ? "true" : "false") + '">All <b>' + runs.length + "</b></button>", "all", "All", runs.length],
    ...["comparable", "incomplete", "withheld", "incompatible"].map((kind) => [
      '<button type="button" class="hs-chip hs-chip-' + kind + (filter === kind ? " active" : "") + '" data-history-kind="' + kind +
        '" data-history-filter="' + kind + '" aria-pressed="' + (filter === kind ? "true" : "false") + '">' +
        '<span class="hs-chip-dot" aria-hidden="true"></span>' + esc(filterLabel[kind]) + ' <b>' + counts[kind] + "</b></button>",
      kind, filterLabel[kind], counts[kind],
    ]),
  ].map(([html]) => html).join("");
  const filteredIndices = [];
  for (let i = runs.length - 1; i >= 0; i -= 1) {
    if (filter === "all" || classes[i].kind === filter) filteredIndices.push(i);
  }
  const shownIndices = filteredIndices.slice(0, visible);
  const cards = [];
  for (const i of shownIndices) {
    const run = runs[i];
    const cls = classes[i];
    const diff = diffs.get(i);
    const scoreText = hsScoreText(run, cls);
    const whenRaw = String(run.at || "");
    const whenLabel = hsRunTime(whenRaw);
    const findings = hsList(run.findings);
    const scoreTone = cls.scoreTone === "good" ? "is-good" : cls.scoreTone === "warn" ? "is-warn" : "is-muted";
    cards.push(
      '<li class="hs-item hs-kind-' + cls.kind + '" data-history-run="' + esc(whenRaw) + '" data-history-kind="' + cls.kind + '">' +
        '<article class="hs-card">' +
          '<header class="hs-card-head">' +
            '<div class="hs-when"><time datetime="' + esc(whenRaw) + '">' + esc(whenLabel) + "</time></div>" +
            '<span class="hs-badge hs-badge-' + cls.kind + '">' + esc(cls.label) + "</span>" +
            (cls.sub ? '<span class="hs-sub">' + esc(cls.sub) + "</span>" : "") +
            '<span class="hs-score ' + scoreTone + '">' + esc(scoreText) + "</span>" +
          "</header>" +
          '<div class="hs-tags">' + hsAssessmentTags(run) + hsIdentityHtml(run) + "</div>" +
          '<p class="hs-explain">' + esc(cls.explanation) + "</p>" +
          '<div class="hs-meta">' + hsRunCounts(run) +
            (typeof run.score === "number" && Number.isFinite(run.score) ? "<span>Stored score <b>" + esc(String(run.score)) + "</b></span>" : "") +
          "</div>" +
          hsChangeHtml(diff, diff.prevAt) +
          hsFindingsHtml(findings, i === latestFindingIdx) +
        "</article>" +
      "</li>"
    );
  }
  const compSeg = (kind, n) => n > 0
    ? '<span class="hs-compseg hs-compseg-' + kind + '" style="width:' + ((n / runs.length) * 100).toFixed(2) + '%"></span>'
    : "";
  const compBar = '<div class="hs-compbar" role="img" aria-label="Comparability: ' +
    counts.comparable + ' comparable, ' + counts.incomplete + ' incomplete, ' + counts.withheld + ' withheld, ' +
    counts.incompatible + ' incompatible">' +
    compSeg("comparable", counts.comparable) + compSeg("incomplete", counts.incomplete) +
    compSeg("withheld", counts.withheld) + compSeg("incompatible", counts.incompatible) + "</div>";
  const rangeText = filteredIndices.length
    ? " Showing <b>" + shownIndices.length + "</b> of <b>" + filteredIndices.length + "</b>" +
      (filter === "all" ? " stored run" + (filteredIndices.length === 1 ? "" : "s") : " " + esc(filterLabel[filter]).toLowerCase() + " run" + (filteredIndices.length === 1 ? "" : "s")) + "."
    : "";
  let timelineBody;
  if (cards.length) {
    timelineBody = '<ol class="hs-timeline" aria-label="Assessment timeline">' + cards.join("") + "</ol>";
  } else {
    timelineBody = '<div class="hist-empty hist-state is-incompatible"><div class="hist-state-kicker">No runs match this filter</div>' +
      "No stored runs are classified as <b>" + esc(filterLabel[filter]) + "</b>. Choose another filter or All to see the stored timeline.</div>";
  }
  let pager = "";
  if (filteredIndices.length > pageSize) {
    const remaining = filteredIndices.length - shownIndices.length;
    if (remaining > 0) {
      const step = Math.min(pageSize, remaining);
      pager = '<button type="button" class="toolbtn hs-pager-btn" data-history-more="' + step + '">Show ' + step + ' more <span class="hs-pager-count">(' + remaining + " hidden)</span></button>";
    } else {
      pager = '<button type="button" class="toolbtn hs-pager-btn" data-history-collapse="1">Collapse to ' + pageSize + " runs</button>";
    }
  }
  return '<section class="hs-overview" aria-label="Assessment timeline summary">' +
      '<div class="hs-overview-head">' +
        '<div><div class="hs-kicker">Assessment timeline</div><h2 class="hs-title">Stored runs and comparability</h2></div>' +
        '<div class="hs-chips" role="group" aria-label="Filter stored runs by comparability">' + summaryChips + "</div>" +
      "</div>" + compBar +
      '<p class="hs-note">Only comparable runs feed the score trend and deltas. Incomplete, withheld and incompatible runs stay in the record below; improvement, score deltas and new/resolved findings are never inferred from an incomplete assessment. ' +
      "<b>" + runs.length + "</b> stored run" + (runs.length === 1 ? "" : "s") + " · newest first." + rangeText + "</p>" +
    "</section>" +
    timelineBody +
    (pager ? '<div class="hs-pager" aria-label="Timeline pagination">' + pager + "</div>" : "");
}

function bindHistoryTimeline(box) {
  if (!box || box.__hsTimelineBound) return;
  box.__hsTimelineBound = true;
  if (typeof box.addEventListener !== "function") return;
  box.addEventListener("click", (e) => {
    const target = e.target && e.target.closest ? e.target.closest("[data-history-filter],[data-history-more],[data-history-collapse]") : null;
    if (!target) return;
    if (target.hasAttribute("data-history-filter")) {
      const next = target.getAttribute("data-history-filter") || "all";
      hsHistoryFilter = HS_HISTORY_KINDS.includes(next) ? next : "all";
      hsHistoryVisible = HS_HISTORY_PAGE_SIZE;
      renderHistoryTimeline(hsLastRawRuns, hsLastComparableRuns, hsLastHistoryMeta);
      return;
    }
    if (target.hasAttribute("data-history-more")) {
      const n = Number(target.getAttribute("data-history-more"));
      hsHistoryVisible += Number.isFinite(n) && n > 0 ? n : HS_HISTORY_PAGE_SIZE;
      renderHistoryTimeline(hsLastRawRuns, hsLastComparableRuns, hsLastHistoryMeta);
      return;
    }
    if (target.hasAttribute("data-history-collapse")) {
      hsHistoryVisible = HS_HISTORY_PAGE_SIZE;
      renderHistoryTimeline(hsLastRawRuns, hsLastComparableRuns, hsLastHistoryMeta);
    }
  });
}

function renderHistoryTimeline(rawRuns, comparableRuns, meta) {
  const box = $("#history-timeline");
  if (!box) return;
  const count = hsList(rawRuns).length;
  if (count !== hsHistoryRunCount) {
    hsHistoryRunCount = count;
    hsHistoryVisible = HS_HISTORY_PAGE_SIZE;
  }
  hsLastRawRuns = rawRuns;
  hsLastComparableRuns = comparableRuns;
  hsLastHistoryMeta = meta;
  bindHistoryTimeline(box);
  const html = historyTimelineHtml(rawRuns, comparableRuns, meta, { filter: hsHistoryFilter, visible: hsHistoryVisible });
  box.innerHTML = html;
  box.hidden = !html;
}
