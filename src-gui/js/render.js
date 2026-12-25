// SPDX-License-Identifier: GPL-3.0-or-later
/* === Main render orchestrator === */

function render(data) {
  lastReportData = data;
  lastData = data;
  const { findings = [] } = data;
  const authoritative = authoritativeScore(data);
  const assessmentLabel = String(data.assessment && data.assessment.status ? data.assessment.status : "unavailable").toLowerCase();

  const counts = renderStatus(data);
  renderFilters(counts);
  renderSidebar(data, counts);
  renderAssessmentBanner(data);
  renderOverviewDashboard(data);

  // "35 checks · 2 skipped" chip — same vocabulary as the CLI's Checks line.
  const chip = $("#checkschip");
  if (chip) {
    if (data.checksRun != null) {
      chip.textContent = data.checksRun + " checks" + (data.checksSkipped ? " \u00b7 " + data.checksSkipped + " skipped" : "");
      chip.hidden = false;
      chip.title = "Open the all-checks matrix";
    } else {
      chip.hidden = true;
    }
  }

  if (data.generatedAt) {
    setStatus(data.generatedAt);
    clearInterval(statusTimer);
    statusTimer = setInterval(() => setStatus(data.generatedAt), 30000);
  }

  const reportHtml = renderReport(findings);
  if (reportHtml) {
    $("#report").innerHTML = reportHtml;
  } else if (authoritative && counts.high + counts.medium === 0) {
    // Celebratory all-clean state — earned, so show it properly.
    $("#report").innerHTML =
      '<div class="cleanhero"><div class="ch-icon" aria-hidden="true">\u2713</div><div>' +
      '<div class="ch-title">Everything is clean</div>' +
      '<div class="ch-sub">' + (data.cleanStreak >= 2
        ? esc(String(data.cleanStreak)) + " clean runs in a row. Keep it up."
        : "No issues found on this machine.") + "</div></div></div>";
  } else if (!authoritative) {
    $("#report").innerHTML =
      '<div class="empty">Assessment ' + esc(assessmentLabel) +
      " \u2014 score " + esc(String(data.scoreStatus || "unavailable").toLowerCase()) + ".</div>";
  } else {
    $("#report").innerHTML = '<div class="empty">Nothing to show.</div>';
  }

  document.querySelectorAll(".evidence").forEach(ev => {
    const btn = ev.parentElement.querySelector(".ev-expand");
    if (!btn) return;
    if (ev.textContent.length > 500 || ev.scrollHeight > 228) btn.hidden = false;
  });

  $("#report").removeAttribute("aria-busy");
  applyFilters();
  refreshSchedule();
  renderSystemView(data);
  updateChecksBadge(data);
  renderReportsView();
  renderSecurityPosture(data);
  renderNextStep(data);
  renderCheckErrors(data);
  renderFixed(data);
  renderDiff(data);
  renderModuleViews(data);
  renderDiagnosticsData(data);
  maybeNotify(data);
  renderTrend();
  renderSkipped();
  applyWideGroups();
  syncDetailPane();
}
