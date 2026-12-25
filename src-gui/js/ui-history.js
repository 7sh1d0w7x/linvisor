// SPDX-License-Identifier: GPL-3.0-or-later
/* === History section + chart interaction === */
let statusTimer = null;

function setStatus(generatedAt) {
  const txt = $("#statuspill-txt");
  const dot = $("#statusdot");
  if (!txt || !dot) return;
  const ms = Date.now() - new Date(generatedAt).getTime();
  const secs = Math.max(0, Math.round(ms / 1000));
  let label;
  if (secs < 5) label = "checked just now";
  else if (secs < 60) label = "checked " + secs + "s ago";
  else if (secs < 3600) label = "checked " + Math.floor(secs / 60) + "m ago";
  else if (secs < 86400) label = "checked " + Math.floor(secs / 3600) + "h ago";
  else label = "checked " + Math.floor(secs / 86400) + "d ago";
  txt.textContent = label;
  dot.className = "dot" + (secs >= 3600 ? " stale" : "");
  // Status bar (wide desktop chrome) mirrors the hero's freshness line.
  const sbar = document.getElementById("sbar-check");
  if (sbar) {
    sbar.textContent = label;
    sbar.hidden = false;
    sbar.classList.toggle("stale", secs >= 3600);
  }
}

function bindHistoryEmptyActions() {
  const clearBtn = $("#histclear-empty");
  if (clearBtn) clearBtn.addEventListener("click", async () => {
    if (!window.confirm("Delete all stored runs? This cannot be undone.")) return;
    const ok = await clearHistoryApi();
    showToast(ok ? "History cleared" : "Could not clear history");
    if (ok) renderTrend(lastReportData ? lastReportData.score : undefined);
  });
  const runBtn = $("#hist-empty-run");
  if (runBtn) runBtn.addEventListener("click", () => { $("#rerun")?.click(); });
  const retryBtn = $("#histretry");
  if (retryBtn) retryBtn.addEventListener("click", () => renderTrend(lastReportData ? lastReportData.score : undefined));
}

async function renderTrend() {
  const trend = $("#trend");
  const emptyEl = $("#history-empty");
  const histEl = $("#history");
  const ledger = $("#runledger");
  const timelineEl = $("#history-timeline");
  const clearTimeline = () => {
    if (!timelineEl) return;
    timelineEl.innerHTML = "";
    timelineEl.hidden = true;
  };
  if (emptyEl) { emptyEl.hidden = true; emptyEl.innerHTML = ""; }
  if (STATIC_DATA) {
    clearTimeline();
    if (emptyEl) {
      emptyEl.hidden = false;
      emptyEl.innerHTML = '<div class="hist-empty hist-state is-unavailable"><div class="hist-state-kicker">Unavailable in static export</div>Static reports do not include stored run history. Open the live dashboard to see the assessment timeline, trend and run ledger.</div>';
    }
    return;
  }
  const runs = await fetchHistory();
  const comparableRuns = runs;
  const rawRuns = (typeof lastHistoryRaw !== "undefined" && Array.isArray(lastHistoryRaw) && lastHistoryRaw.length)
    ? lastHistoryRaw
    : runs;
  const drawTimeline = () => {
    if (typeof renderHistoryTimeline === "function") renderHistoryTimeline(rawRuns, comparableRuns, lastHistoryMeta);
  };
  const data = runs.filter((r) => typeof r.score === "number").slice(-12);
  if (ledger) ledger.innerHTML = "";
  if (data.length < 2) {
    /* First recorded run: a bare hidden section reads as "broken". Explain
       what will grow here instead, using the score we already have. */
    if (data.length === 1 && !STATIC_DATA) {
      histEl.hidden = false;
      const rawNote = lastHistoryMeta && lastHistoryMeta.rawRuns > 1
        ? " Only one comparable run found among " + lastHistoryMeta.rawRuns + " stored runs."
        : "";
      trend.innerHTML =
        '<div class="hist-empty hist-state is-baseline"><div class="hist-state-kicker">Comparable baseline</div>Only one run on record so far \u2014 it scored <b>' + data[0].score + "/100</b>." +
        rawNote + " Run another check and your health-score trend appears here (comparable COMPLETE FULL runs only).</div>";
      drawTimeline();
    } else {
      histEl.hidden = true;
      if (trend) trend.innerHTML = "";
      if (emptyEl) {
        emptyEl.hidden = false;
        let body;
        let stateClass = "is-empty";
        let action = '<button class="toolbtn" id="hist-empty-run" type="button">Run checks</button>';
        if (lastHistoryMeta && lastHistoryMeta.error) {
          stateClass = "is-unavailable";
          body = "History is unavailable right now \u2014 the stored run history could not be loaded. The report itself is unaffected.";
          action = '<button class="toolbtn" id="histretry" type="button">Retry history</button>';
        } else if ((lastHistoryMeta && lastHistoryMeta.rawRuns > 0) || rawRuns.length > 0) {
          stateClass = "is-incompatible";
          const rawCount = Math.max(rawRuns.length, (lastHistoryMeta && lastHistoryMeta.rawRuns) || 0);
          body = "No comparable runs yet \u2014 <b>" + rawCount + "</b> stored run" +
            (rawCount === 1 ? "" : "s") +
            " were recorded with an older scoring methodology, a subset scope, missing identity or an incomplete assessment. " +
            "Complete a full authoritative run to start a comparable trend; the stored runs remain visible in the timeline below.";
          action = '<button class="toolbtn" id="histclear-empty" type="button">Clear history</button>';
        } else {
          body = "No run history yet. History is recorded when checks run through the CLI or after pressing Re-run checks.";
        }
        const kicker = stateClass === "is-unavailable" ? "History unavailable"
          : stateClass === "is-incompatible" ? "Incompatible / incomplete history"
          : "No stored runs";
        emptyEl.innerHTML = '<div class="hist-empty hist-state ' + stateClass + '"><div class="hist-state-kicker">' +
          kicker + "</div>" + body +
          '<div class="hist-empty-actions">' + action + "</div></div>";
        bindHistoryEmptyActions();
        drawTimeline();
      }
    }
    return;
  }
  histEl.hidden = false;
  renderHistoryLedger(data);
  updateHistoryBadge(data.length);

  // Hero mini-sparkline: the score's recent direction, visible at a glance.
  const spark = $("#hero-spark");
  if (spark) {
    spark.innerHTML = miniSpark(data);
    spark.hidden = false;
  }

  trend.innerHTML = '<div class="trend-wrap">' + scoreChart(data) + severityChart(data) + '</div>';
  drawTimeline();

  setTimeout(() => {
    const histData = data;
    const showRun = (idx) => {
      const r = histData[idx];
      if (!r) return;
      const prev = idx > 0 ? histData[idx - 1] : null;
      let msg = "Run " + (idx + 1) + "/" + histData.length + " \u00b7 " + fmtWhen(r.at) + " \u00b7 score " + r.score + "/100";
      if (prev) msg += " (prev " + prev.score + ")";
      showToast(msg + " \u2014 opening Changes");
      const diffEl = $("#diff");
      if (diffEl) { diffEl.hidden = false; diffEl.open = true; diffEl.scrollIntoView({ behavior: scrollBehavior(), block: "start" }); }
    };
    // Keyboard parity: the chart marks are role="button", so Enter and Space
    // must do what the click does — the finding cards behave the same way.
    const activate = (el) => {
      const idx = Number(el.dataset.idx || el.closest("[data-idx]")?.dataset.idx);
      if (Number.isFinite(idx)) showRun(idx);
    };
    trend.querySelectorAll(".hist-dot, .hist-bar").forEach(el => {
      el.addEventListener("click", () => activate(el));
      el.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " " || e.key === "Spacebar") {
          e.preventDefault();
          activate(el);
        }
      });
    });
  }, 80);
}

/* Run ledger: every recorded run as a row — date, score, delta vs the
   previous run, severity counts. Newest first. Pure-ish (string building
   only) so dashboard-state.test.js can pin the vocabulary. */
function historyLedgerHtml(runs) {
  const rows = (runs || []).filter((r) => typeof r.score === "number").slice(-12);
  if (rows.length < 2) return "";
  let html = '<div class="ledger-head">Past runs <span class="ledger-sub">newest first</span>' +
    '<button class="ledger-clear" id="histclear" title="Delete all stored runs">Clear history</button></div>' +
    '<div class="ledger">' +
    '<div class="ledger-cols" aria-hidden="true"><span>When</span><span>Score</span><span>\u0394</span><span>Findings</span></div>';
  for (let i = rows.length - 1; i >= 0; i -= 1) {
    const r = rows[i];
    const prev = i > 0 ? rows[i - 1] : null;
    const d = prev ? r.score - prev.score : null;
    const dCls = d === null ? "" : d > 0 ? "up" : d < 0 ? "down" : "flat";
    const dTxt = d === null ? "—" : (d > 0 ? "+" + d : String(d));
    const c = r.counts || {};
    html += '<div class="ledger-row"><span class="ledger-when">' + esc(fmtWhen(r.at) || "—") + "</span>" +
      '<span class="ledger-score">' + r.score + "/100</span>" +
      '<span class="ledger-delta ' + dCls + '">' + dTxt + "</span>" +
      '<span class="ledger-counts">' + (c.high || 0) + " high · " + (c.medium || 0) + " med · " + (c.info || 0) + " info</span></div>";
  }
  return html + "</div>";
}

function renderHistoryLedger(runs) {
  const box = $("#runledger");
  if (!box) return;
  box.innerHTML = historyLedgerHtml(runs);
  $("#histclear")?.addEventListener("click", async () => {
    if (!window.confirm("Delete all stored runs? This cannot be undone.")) return;
    const ok = await clearHistoryApi();
    showToast(ok ? "History cleared" : "Could not clear history");
    if (ok) renderTrend(lastReportData ? lastReportData.score : undefined);
  });
}

function setTabBadge(id, text) {
  const b = document.getElementById(id);
  if (!b) return;
  if (text) { b.textContent = text; b.hidden = false; }
  else { b.textContent = ""; b.hidden = true; }
}

function updateHistoryBadge(n) {
  setTabBadge("tabbadge-history", n >= 2 ? String(n) : "");
}

/* Checks-tab badge: findings with a problem (high/medium) on this report. */
function updateChecksBadge(data) {
  const n = (data.findings || []).filter((f) => f.severity === "high" || f.severity === "medium").length;
  setTabBadge("tabbadge-checks", n > 0 ? String(n) : "");
}
