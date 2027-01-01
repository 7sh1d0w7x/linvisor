// SPDX-License-Identifier: GPL-3.0-or-later
/* === Settings — Configuration Center ===
   Organizes the controls that already exist. Local preferences keep their
   existing localStorage keys (ld-theme, ld-density, ld-groupby,
   linuxDoctor.autoUpdateCheck); thresholds and ignore patterns keep their
   existing backend endpoints; unsupported desktop/static states say so
   instead of rendering decorative controls. */

let settingsBound = false;
let settingsScheduleReloading = false;

/* ---------- local preference helpers (existing keys preserved) ---------- */

function settingsCurrentTheme() {
  return typeof currentTheme === "function" ? currentTheme() : "auto";
}

function settingsEffectiveTheme() {
  try { return document.documentElement.getAttribute("data-theme") || "light"; }
  catch { return "light"; }
}

function densityIsCompact() {
  try { return document.body.classList.contains("compact"); }
  catch { return false; }
}

function syncDensityButton() {
  const btn = $("#densitybtn");
  if (!btn) return;
  const compact = densityIsCompact();
  btn.setAttribute("aria-pressed", String(compact));
  btn.title = compact ? "Density: compact \u2014 click for comfortable" : "Density: comfortable \u2014 click for compact";
}

function setDensityPreference(pref, { persist = true, toast = false } = {}) {
  if (pref !== "compact" && pref !== "comfortable") return false;
  const compact = pref === "compact";
  try { document.body.classList.toggle("compact", compact); } catch {}
  if (persist) { try { localStorage.setItem("ld-density", compact ? "compact" : "comfortable"); } catch {} }
  syncDensityButton();
  if (typeof syncUrlState === "function") syncUrlState();
  if (toast) showToast(compact ? "Compact density" : "Comfortable density");
  if (typeof settingsSyncFromShell === "function") settingsSyncFromShell();
  return true;
}

function initDensityPreference() {
  try {
    const pref = localStorage.getItem("ld-density");
    if (pref === "compact" || pref === null) document.body.classList.add("compact");
  } catch { document.body.classList.add("compact"); }
  syncDensityButton();
  const btn = $("#densitybtn");
  if (btn) btn.addEventListener("click", () => {
    setDensityPreference(densityIsCompact() ? "comfortable" : "compact", { toast: true });
  });
}

/* ---------- pure section builders ---------- */

function stToneClass(tone) {
  return tone === "ok" ? "is-ok" : tone === "warn" ? "is-warn" : tone === "unavailable" ? "is-unavailable" : "is-muted";
}

function settingsAppearanceHtml(pref, effective) {
  const choices = [
    ["auto", "Auto", "Follows the system light/dark preference"],
    ["light", "Light", "Refined neutral surfaces"],
    ["dark", "Dark", "Layered navy surfaces"],
    ["terminal", "Terminal", "Monospace, flat, technical"],
  ];
  return '<section class="st-card" data-settings-section="appearance" aria-labelledby="st-appearance-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Appearance</div><h2 id="st-appearance-h">Theme</h2></div>' +
      '<span class="st-current">Effective: <b>' + esc(effective) + "</b></span></div>" +
    '<p class="st-note">Uses the validated BRAND-001 logo-derived palette. The theme is remembered in <code>ld-theme</code>.</p>' +
    '<div class="st-choice-grid" role="group" aria-label="Theme preference">' +
      choices.map(([id, label, sub]) =>
        '<button type="button" class="st-choice" data-settings-theme="' + id + '" aria-pressed="' + (pref === id ? "true" : "false") + '">' +
          '<span class="st-choice-title">' + esc(label) + "</span>" +
          '<span class="st-choice-sub">' + esc(sub) + "</span>" +
        "</button>"
      ).join("") +
    "</div>" +
    '<p class="st-hint">Preference: <b>' + esc(pref) + "</b> \u00b7 stored as <code>ld-theme</code> (auto, light, dark or terminal).</p>" +
  "</section>";
}

function settingsLayoutHtml(compact, groupBy) {
  return '<section class="st-card" data-settings-section="layout" aria-labelledby="st-layout-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Density &amp; layout</div><h2 id="st-layout-h">Reading rhythm</h2></div>' +
      '<span class="st-current">Density: <b>' + (compact ? "compact" : "comfortable") + "</b></span></div>" +
    '<p class="st-note">Compact fits more findings per viewport; comfortable adds breathing room. Stored in <code>ld-density</code>.</p>' +
    '<div class="st-choice-row" role="group" aria-label="Density">' +
      '<button type="button" class="st-choice st-choice-compact" data-settings-density="compact" aria-pressed="' + (compact ? "true" : "false") + '">' +
        '<span class="st-choice-title">Compact</span><span class="st-choice-sub">Dense rows</span></button>' +
      '<button type="button" class="st-choice st-choice-compact" data-settings-density="comfortable" aria-pressed="' + (!compact ? "true" : "false") + '">' +
        '<span class="st-choice-title">Comfortable</span><span class="st-choice-sub">More space</span></button>' +
    "</div>" +
    '<div class="st-divider"></div>' +
    '<div class="st-subhead">Finding grouping in the full report</div>' +
    '<div class="st-choice-row" role="group" aria-label="Finding grouping">' +
      '<button type="button" class="st-choice st-choice-compact" data-settings-groupby="severity" aria-pressed="' + (groupBy === "severity" ? "true" : "false") + '">' +
        '<span class="st-choice-title">By severity</span><span class="st-choice-sub">High \u2192 medium \u2192 info</span></button>' +
      '<button type="button" class="st-choice st-choice-compact" data-settings-groupby="category" aria-pressed="' + (groupBy === "category" ? "true" : "false") + '">' +
        '<span class="st-choice-title">By category</span><span class="st-choice-sub">System, security, network\u2026</span></button>' +
    "</div>" +
    '<p class="st-hint">Grouping stored in <code>ld-groupby</code>. Wide master-detail layout automatically enables at 1200px \u2014 it is not a stored preference.</p>' +
  "</section>";
}

function settingsNotifyHtml(state) {
  const map = {
    on: { tone: "ok", label: "Enabled", text: "Browser notifications are allowed. LinVisor alerts only when health degrades or new findings appear." },
    off: { tone: "muted", label: "Not enabled", text: "The browser will ask for permission. Alerts fire only on degradation; nothing is sent anywhere." },
    denied: { tone: "unavailable", label: "Blocked", text: "Notifications are blocked in your browser settings. Allow notifications for this site in your browser to enable them." },
    unavailable: { tone: "unavailable", label: "Unsupported", text: "This browser or context does not support desktop notifications." },
  };
  const info = map[state] || map.unavailable;
  return '<section class="st-card" data-settings-section="notifications" aria-labelledby="st-notify-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Notifications</div><h2 id="st-notify-h">Desktop alerts</h2></div>' +
      '<span class="st-state-pill ' + stToneClass(info.tone) + '">' + esc(info.label) + "</span></div>" +
    '<p class="st-note">' + esc(info.text) + "</p>" +
    (state === "off"
      ? '<div class="st-actions"><button type="button" class="primary" data-settings-action="notify-enable">Enable desktop notifications</button></div>'
      : "") +
    '<p class="st-hint">Permission is managed by the browser (no LinVisor preference key is stored). The header bell performs the same request.</p>' +
  "</section>";
}

function settingsRefreshHtml(on) {
  return '<section class="st-card" data-settings-section="refresh" aria-labelledby="st-refresh-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Auto-refresh</div><h2 id="st-refresh-h">Background polling</h2></div>' +
      '<span class="st-state-pill ' + (on ? "is-ok" : "is-muted") + '">' + (on ? "On" : "Off") + "</span></div>" +
    '<p class="st-note">Polls the current report every 5 seconds. Pauses while filtering, searching, reading an open finding, or while a re-run is in progress.</p>' +
    '<div class="st-actions"><button type="button" class="st-toggle" data-settings-action="auto-refresh-toggle" aria-pressed="' + (on ? "true" : "false") + '">' +
      (on ? "Turn auto-refresh off" : "Turn auto-refresh on") + "</button></div>" +
    '<p class="st-hint">Session preference \u2014 the existing toolbar <b>Auto</b> control changes the same state; it is not persisted to localStorage.</p>' +
  "</section>";
}

function settingsUpdatesHtml(auto, version) {
  const cur = version ? "v" + String(version).replace(/^v/, "") : "version not reported";
  return '<section class="st-card" data-settings-section="updates" aria-labelledby="st-updates-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Updates</div><h2 id="st-updates-h">Version check</h2></div>' +
      '<span class="st-current">Current: <b>' + esc(cur) + "</b></span></div>" +
    '<p class="st-note">Manual check makes one request to the GitHub releases API. Automatic checking is off by default and only runs after opting in.</p>' +
    '<div class="st-row"><div class="st-row-main"><div class="st-row-k">Automatic update check</div>' +
      '<div class="st-row-sub">One request per load when enabled. No findings, hostname or identifiers are sent.</div></div>' +
      '<button type="button" class="st-toggle" data-settings-action="update-auto-toggle" aria-pressed="' + (auto ? "true" : "false") + '">' +
        (auto ? "On" : "Off") + "</button></div>" +
    '<div class="st-actions"><button type="button" class="toolbtn" data-settings-action="update-check-now">Check now</button></div>' +
    '<p class="st-hint">Stored as <code>linuxDoctor.autoUpdateCheck</code> (<code>1</code> or <code>0</code>). Static exports never trigger automatic requests.</p>' +
  "</section>";
}

function settingsThresholdsLoadingHtml() {
  return '<section class="st-card" data-settings-section="thresholds" aria-labelledby="st-thresholds-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Diagnostic thresholds</div><h2 id="st-thresholds-h">Threshold editor</h2></div></div>' +
    '<div class="st-loading" role="status">Loading thresholds\u2026</div></section>';
}

function settingsThresholdsUnavailableHtml(message) {
  return '<section class="st-card" data-settings-section="thresholds" data-state="unavailable" aria-labelledby="st-thresholds-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Diagnostic thresholds</div><h2 id="st-thresholds-h">Threshold editor</h2></div>' +
      '<span class="st-state-pill is-unavailable">Unavailable</span></div>' +
    '<div class="st-state is-unavailable"><b>Threshold editing is unavailable here.</b> ' + esc(message) + "</div></section>";
}

function settingsThresholdsCardHtml(data, defaults) {
  return '<section class="st-card" id="st-thresholds" data-settings-section="thresholds" aria-labelledby="st-thresholds-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Diagnostic thresholds</div><h2 id="st-thresholds-h">Threshold editor</h2></div>' +
      '<span class="st-current">' + THRESHOLD_FIELDS.length + " tunable values</span></div>" +
    '<p class="st-note">These are the same thresholds edited from the Overview toolbar panel, saved through the existing backend endpoint and config file.</p>' +
    '<div class="st-threshold-grid">' + thresholdFieldsHtml(data, defaults, "st") + "</div>" +
    '<div class="st-actions">' +
      '<button type="button" class="primary" data-settings-action="thresholds-save">Save thresholds</button>' +
      '<button type="button" class="toolbtn" data-settings-action="thresholds-copy">Copy JSON</button>' +
      '<span class="st-msg" id="st-thresholds-msg" role="status"></span>' +
    "</div>" +
    '<p class="st-hint">Saved to the existing config thresholds; re-run checks to apply. Copy JSON prints the same payload for <code>~/.config/linvisor/config.json</code>.</p>' +
  "</section>";
}

function settingsIgnoreCardHtml(ig) {
  const patterns = Array.isArray(ig?.patterns) ? ig.patterns : [];
  const codes = Array.isArray(ig?.codes) ? ig.codes : [];
  const rows = [];
  for (const p of patterns) rows.push({ kind: "pattern", label: "title", v: p });
  for (const c of codes) rows.push({ kind: "code", label: "code", v: c });
  const body = rows.length
    ? rows.map((r) =>
      '<div class="st-ignore-row"><span class="st-ignore-v">' + esc(r.v) + '</span><span class="st-ignore-kind">' + r.label + "</span>" +
      '<button type="button" class="st-remove" data-settings-action="ignore-remove" data-ignore-kind="' + r.kind + '" data-ignore-value="' + esc(r.v) + '">Remove</button></div>'
    ).join("")
    : '<div class="st-state is-muted">No ignored findings. Dismiss a finding from Diagnostics or Overview to hide it in future runs.</div>';
  return '<section class="st-card" data-settings-section="ignored" aria-labelledby="st-ignore-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Ignored findings</div><h2 id="st-ignore-h">Dismissed patterns</h2></div>' +
      '<span class="st-current">' + rows.length + " entr" + (rows.length === 1 ? "y" : "ies") + "</span></div>" +
    '<p class="st-note">The ignore list lives in the existing config file: <code>' + esc(ig?.path || "~/.config/linvisor/config.json") + "</code>.</p>" +
    '<div class="st-ignore-list">' + body + "</div>" +
  "</section>";
}

function settingsIgnoreUnavailableHtml(message, staticMode) {
  return '<section class="st-card" data-settings-section="ignored" data-state="unavailable" aria-labelledby="st-ignore-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Ignored findings</div><h2 id="st-ignore-h">Dismissed patterns</h2></div>' +
      '<span class="st-state-pill is-unavailable">' + (staticMode ? "Static export" : "Unavailable") + "</span></div>" +
    '<div class="st-state is-unavailable"><b>Ignored findings are unavailable here.</b> ' + esc(message) + "</div></section>";
}

function settingsScheduleHtml(result, { desktop = false, staticMode = false } = {}) {
  const head = '<div class="st-card-head"><div><div class="st-kicker">Schedule &amp; automation</div><h2 id="st-sched-h">Scheduled checks</h2></div>';
  if (desktop) {
    return '<section class="st-card" data-settings-section="schedule" data-schedule-state="unavailable" data-schedule-reason="desktop" aria-labelledby="st-sched-h">' +
      head + '<span class="st-state-pill is-unavailable">Unavailable on desktop</span></div>' +
      '<div class="st-state is-unavailable"><b>Unsupported in the desktop app.</b> The desktop shell does not expose schedule state or timer controls, so no controls are shown. Manage the user systemd timer from the LinVisor CLI with <code>linvisor --install-timer</code> / <code>linvisor --uninstall-timer</code>.</div>' +
      '<p class="st-hint">No desktop schedule toggle is simulated or stored by the dashboard.</p></section>';
  }
  if (staticMode) {
    return '<section class="st-card" data-settings-section="schedule" data-schedule-state="unavailable" data-schedule-reason="static" aria-labelledby="st-sched-h">' +
      head + '<span class="st-state-pill is-unavailable">Static export</span></div>' +
      '<div class="st-state is-unavailable"><b>Schedule state is unavailable in static exports.</b> Open the live dashboard or use the CLI (<code>linvisor --install-timer</code>) to manage the timer.</div></section>';
  }
  if (!result || !result.ok || !result.schedule) {
    return '<section class="st-card" data-settings-section="schedule" data-schedule-state="unavailable" aria-labelledby="st-sched-h">' +
      head + '<span class="st-state-pill is-unavailable">Unavailable</span></div>' +
      '<div class="st-state is-unavailable"><b>Schedule state is unavailable right now.</b> The schedule endpoint did not respond, so no timer controls are shown.</div>' +
      '<div class="st-actions"><button type="button" class="toolbtn" data-settings-action="schedule-reload">Retry schedule state</button></div></section>';
  }
  const s = result.schedule;
  const active = !!s.active;
  const installed = !!s.installed;
  const enabled = !!s.enabled;
  const stateLabel = active ? "Active" : installed ? "Needs attention" : "Off";
  const tone = active ? "ok" : installed ? "warn" : "muted";
  const summary = active
    ? "The user timer is active: runs after boot, then daily, and notifies only on new findings."
    : installed
      ? "Timer units exist but the timer is not active. Use the CLI command in the Schedule workspace to reinstall it."
      : "Daily checks are not scheduled. Install the user timer from the Schedule workspace with the CLI command.";
  return '<section class="st-card" data-settings-section="schedule" data-schedule-state="' + (active ? "active" : installed ? "attention" : "off") + '" aria-labelledby="st-sched-h">' +
    head + '<span class="st-state-pill ' + stToneClass(tone) + '">' + esc(stateLabel) + "</span></div>" +
    '<p class="st-note">' + esc(summary) + "</p>" +
    '<div class="st-kv-grid">' +
      '<div class="st-kv"><span>Installed</span><b>' + (installed ? "yes" : "no") + "</b></div>" +
      '<div class="st-kv"><span>Enabled</span><b>' + (enabled ? "yes" : "no") + "</b></div>" +
      '<div class="st-kv"><span>Active</span><b>' + (active ? "yes" : "no") + "</b></div>" +
      '<div class="st-kv"><span>Systemd</span><b>' + (s.systemd ? "available" : "unavailable") + "</b></div>" +
    "</div>" +
    '<div class="st-actions"><button type="button" class="toolbtn" data-goto-view="schedule">Open Schedule &amp; automation</button>' +
      '<button type="button" class="toolbtn" data-settings-action="schedule-reload">Refresh</button></div>' +
    '<p class="st-hint">Read-only state. Installing or removing the timer stays an explicit CLI action in the Schedule workspace.</p></section>';
}

function settingsScheduleLoadingHtml() {
  return '<section class="st-card" data-settings-section="schedule" aria-labelledby="st-sched-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Schedule &amp; automation</div><h2 id="st-sched-h">Scheduled checks</h2></div></div>' +
    '<div class="st-loading" role="status">Reading schedule state\u2026</div></section>';
}

function settingsDesktopHtml(desktop, staticMode) {
  return '<section class="st-card st-card-compact" data-settings-section="desktop" aria-labelledby="st-desktop-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Desktop integration</div><h2 id="st-desktop-h">Application environment</h2></div>' +
      '<span class="st-state-pill ' + (desktop ? "is-ok" : "is-muted") + '">' + (desktop ? "Desktop app" : "Web dashboard") + "</span></div>" +
    '<p class="st-note">' + (desktop
      ? "Running inside the LinVisor desktop shell. Reports and settings are served from its loopback service (127.0.0.1:17321); F11 toggles fullscreen and tray actions live in the desktop shell."
      : "Running in the browser dashboard. Desktop-only features (F11 fullscreen shortcut and system tray actions) are not active here.") +
    " This build stores no desktop-only persistent preferences; unsupported desktop schedule controls are reported as unavailable above when applicable.</p>" +
    (staticMode ? '<p class="st-hint">Static HTML export: local preferences and copy/print actions work; server-backed thresholds, ignore editing and schedule state are unavailable.</p>' : "") +
  "</section>";
}

function settingsGuideHtml() {
  return '<section class="st-card st-card-compact" data-settings-section="welcome-guide" aria-labelledby="st-guide-h">' +
    '<div class="st-card-head"><div><div class="st-kicker">Welcome guide</div><h2 id="st-guide-h">Onboarding &amp; intro</h2></div>' +
      '<span class="st-state-pill">Reopen anytime</span></div>' +
    '<p class="st-note">Review what LinVisor reads, how privacy and permissions work, and the first-assessment flow. Reopening the guide does not clear your data or history.</p>' +
    '<div class="st-actions"><button type="button" class="toolbtn" data-settings-action="open-onboarding">Open welcome guide</button></div>' +
    '<p class="st-hint">First-run progress is remembered locally as <code>linuxDoctor.onboarding</code> (schema v1); no network request is made by the guide.</p>' +
  "</section>";
}

function settingsShellHtml(staticMode) {
  return '<div class="st-shell">' +
    '<section class="st-intro" aria-label="Configuration Center">' +
      '<div class="st-kicker">Configuration Center</div>' +
      '<p class="st-note">Appearance, reading rhythm, alerts, thresholds, ignore rules, updates and automation in one place. Existing preference keys and backend endpoints are preserved; unavailable states say why.</p>' +
      (staticMode ? '<div class="st-state is-unavailable"><b>Static report.</b> Server-backed settings (thresholds, ignored findings, schedule) cannot be read or changed from a static HTML export.</div>' : "") +
    "</section>" +
    '<div class="st-group-label">Appearance &amp; workspace</div>' +
    '<div class="st-grid st-grid-top">' +
      '<div id="st-appearance-slot"></div><div id="st-layout-slot"></div>' +
    "</div>" +
    '<div class="st-group-label">Runtime &amp; updates</div>' +
    '<div class="st-grid st-grid-mid">' +
      '<div id="st-notify-slot"></div><div id="st-refresh-slot"></div><div id="st-updates-slot"></div>' +
    "</div>" +
    '<div class="st-group-label">Diagnostics &amp; data</div>' +
    '<div id="st-thresholds-slot"></div>' +
    '<div class="st-grid st-grid-bottom">' +
      '<div id="st-ignore-slot"></div><div id="st-schedule-slot"></div>' +
    "</div>" +
    '<div class="st-group-label">Environment</div>' +
    '<div id="st-desktop-slot"></div>' +
    settingsGuideHtml() +
  "</div>";
}

/* ---------- sync painting / async loaders ---------- */

function syncSettingsSyncSlots() {
  const set = (sel, html) => { const el = $(sel); if (el) el.innerHTML = html; };
  if (!$("#settingsview .st-shell") && !$("#st-appearance-slot")) return;
  const groupVal = typeof groupBy !== "undefined" ? groupBy : "severity";
  set("#st-appearance-slot", settingsAppearanceHtml(settingsCurrentTheme(), settingsEffectiveTheme()));
  set("#st-layout-slot", settingsLayoutHtml(densityIsCompact(), groupVal));
  set("#st-notify-slot", settingsNotifyHtml(typeof notificationSettingsState === "function" ? notificationSettingsState() : "unavailable"));
  set("#st-refresh-slot", settingsRefreshHtml(typeof autoRefresh !== "undefined" ? !!autoRefresh : true));
  set("#st-updates-slot", settingsUpdatesHtml(
    typeof autoUpdateEnabled === "function" ? autoUpdateEnabled() : false,
    typeof currentVersion !== "undefined" ? currentVersion : ((lastReportData && lastReportData.version) || ""),
  ));
  set("#st-desktop-slot", settingsDesktopHtml(typeof isDesktop === "function" ? isDesktop() : false, typeof STATIC_DATA !== "undefined" && !!STATIC_DATA));
}

function settingsSyncFromShell() {
  try {
    if (typeof activeView === "undefined" || activeView !== "settings") return;
    if (typeof document === "undefined" || !document.querySelector("#st-appearance-slot")) return;
    syncSettingsSyncSlots();
  } catch {}
}

async function loadSettingsThresholds() {
  const slot = $("#st-thresholds-slot");
  if (!slot) return;
  if (typeof STATIC_DATA !== "undefined" && STATIC_DATA) {
    slot.innerHTML = settingsThresholdsUnavailableHtml("Static reports do not include a writable threshold endpoint. Open the live dashboard or edit ~/.config/linvisor/config.json.");
    return;
  }
  slot.innerHTML = settingsThresholdsLoadingHtml();
  const j = await fetchThresholdsJson();
  const live = $("#st-thresholds-slot");
  if (!live) return;
  if (!j || (!j.thresholds && !j.defaults)) {
    live.innerHTML = settingsThresholdsUnavailableHtml("The local threshold service did not respond. No defaults were invented or saved.");
    return;
  }
  live.innerHTML = settingsThresholdsCardHtml(j.thresholds || j.defaults || {}, j.defaults || {});
}

async function loadSettingsIgnore() {
  const slot = $("#st-ignore-slot");
  if (!slot) return;
  if (typeof STATIC_DATA !== "undefined" && STATIC_DATA) {
    slot.innerHTML = settingsIgnoreUnavailableHtml("Ignore patterns are stored in the backend config file and cannot be read or removed from a static export.", true);
    return;
  }
  slot.innerHTML = '<section class="st-card" data-settings-section="ignored"><div class="st-loading" role="status">Loading ignored findings\u2026</div></section>';
  const ig = await fetchIgnore();
  const live = $("#st-ignore-slot");
  if (!live) return;
  if (!ig || (!ig.path && !(ig.patterns || []).length && !(ig.codes || []).length)) {
    live.innerHTML = settingsIgnoreUnavailableHtml("The ignore endpoint did not respond, so the list cannot be shown or edited safely.");
    return;
  }
  live.innerHTML = settingsIgnoreCardHtml(ig);
}

async function fetchSettingsSchedule() {
  try {
    const res = await apiFetch("/api/schedule");
    if (!res.ok) return { ok: false, error: "HTTP " + res.status };
    const j = await res.json();
    if (!j || !j.schedule) return { ok: false };
    return { ok: true, schedule: j.schedule };
  } catch {
    return { ok: false };
  }
}

async function loadSettingsSchedule() {
  const slot = $("#st-schedule-slot");
  if (!slot) return;
  const desktop = typeof isDesktop === "function" && isDesktop();
  const staticMode = typeof STATIC_DATA !== "undefined" && !!STATIC_DATA;
  if (desktop) {
    slot.innerHTML = settingsScheduleHtml(null, { desktop: true });
    return;
  }
  if (staticMode) {
    slot.innerHTML = settingsScheduleHtml(null, { desktop: false, staticMode: true });
    return;
  }
  if (settingsScheduleReloading) return;
  settingsScheduleReloading = true;
  slot.innerHTML = settingsScheduleLoadingHtml();
  const result = await fetchSettingsSchedule();
  settingsScheduleReloading = false;
  const live = $("#st-schedule-slot");
  if (live) live.innerHTML = settingsScheduleHtml(result, { desktop: false });
}

function renderSettingsView({ reload = true } = {}) {
  const box = $("#settingsview");
  if (!box) return;
  const staticMode = typeof STATIC_DATA !== "undefined" && !!STATIC_DATA;
  if (reload || !box.querySelector(".st-shell")) {
    box.innerHTML = settingsShellHtml(staticMode);
    syncSettingsSyncSlots();
    loadSettingsThresholds();
    loadSettingsIgnore();
    loadSettingsSchedule();
  } else {
    syncSettingsSyncSlots();
  }
}

/* ---------- actions ---------- */

async function settingsSaveThresholds(btn) {
  const root = $("#st-thresholds");
  if (!root) return;
  const data = readThresholdInputs(root);
  const msg = $("#st-thresholds-msg");
  if (btn) btn.disabled = true;
  if (msg) msg.textContent = "Saving\u2026";
  const ok = await postThresholdsJson(data);
  if (btn) btn.disabled = false;
  if (msg) msg.textContent = ok ? "\u2713 Saved \u2014 re-run checks to apply" : "\u2717 Save failed";
  showToast(ok ? "\u2713 Thresholds saved" : "\u2717 Could not save thresholds");
}

async function settingsCopyThresholds() {
  const root = $("#st-thresholds");
  if (!root) return;
  const data = readThresholdInputs(root);
  await copyText(JSON.stringify({ thresholds: data }, null, 2));
  const msg = $("#st-thresholds-msg");
  if (msg) msg.textContent = "\u2713 Copied JSON";
  showToast("\u2713 Thresholds JSON copied \u2014 paste into ~/.config/linvisor/config.json");
}

function setupSettingsView() {
  if (settingsBound) return;
  settingsBound = true;
  document.addEventListener("click", async (e) => {
    const t = e.target;
    if (!t || !t.closest) return;
    const themeBtn = t.closest("[data-settings-theme]");
    if (themeBtn) {
      setThemePreference(themeBtn.dataset.settingsTheme);
      return;
    }
    const densityBtn = t.closest("[data-settings-density]");
    if (densityBtn) {
      setDensityPreference(densityBtn.dataset.settingsDensity, { toast: true });
      return;
    }
    const groupBtn = t.closest("[data-settings-groupby]");
    if (groupBtn) {
      if (typeof setGroupBy === "function") setGroupBy(groupBtn.dataset.settingsGroupby);
      settingsSyncFromShell();
      return;
    }
    const actionBtn = t.closest("[data-settings-action]");
    if (!actionBtn) return;
    const action = actionBtn.dataset.settingsAction;
    if (action === "notify-enable") {
      await requestNotifications();
      settingsSyncFromShell();
      return;
    }
    if (action === "auto-refresh-toggle") {
      setAutoRefreshPreference(!(typeof autoRefresh !== "undefined" && autoRefresh));
      return;
    }
    if (action === "update-auto-toggle") {
      const next = !autoUpdateEnabled();
      setAutoUpdate(next);
      showToast(next ? "\u2713 Automatic update check on (one GitHub request per load)" : "Automatic update check off");
      settingsSyncFromShell();
      return;
    }
    if (action === "update-check-now") {
      actionBtn.disabled = true;
      await manualUpdateCheck();
      actionBtn.disabled = false;
      return;
    }
    if (action === "thresholds-save") { await settingsSaveThresholds(actionBtn); return; }
    if (action === "thresholds-copy") { await settingsCopyThresholds(); return; }
    if (action === "thresholds-reload") { loadSettingsThresholds(); return; }
    if (action === "ignore-remove") {
      const kind = actionBtn.dataset.ignoreKind;
      const value = actionBtn.dataset.ignoreValue;
      const payload = kind === "code" ? { code: value, remove: true } : { pattern: value, remove: true };
      actionBtn.disabled = true;
      const ok = await editIgnore(payload);
      showToast(ok ? "Removed from ignore list" : "Could not remove ignored finding");
      if (ok) loadSettingsIgnore(); else actionBtn.disabled = false;
      return;
    }
    if (action === "schedule-reload") { loadSettingsSchedule(); return; }
    if (action === "open-onboarding") {
      if (typeof openOnboarding === "function") openOnboarding({ review: true });
      return;
    }
  });
}
