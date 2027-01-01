#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Build script for the LinVisor dashboard.
 *
 * Concatenates src-gui/css/*.css and src-gui/js/*.js into a single
 * index.html. The output is what web.js, Tauri, and --html all consume.
 *
 * ORDER MATTERS: the JS files share one <script> scope. Function
 * declarations are hoisted across the whole script, but top-level
 * let/const are not — so every module that declares load-time state
 * must come before init.js (the entry point), and dom.js (shared
 * helpers + report state) must come first.
 *
 * Usage:  npm run build:gui
 */
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const SRC = join(import.meta.dirname, "..", "src-gui");
const OUT = join(SRC, "index.html");

const CSS_ORDER = [
  "tokens.css",      // logo-derived brand palette + semantic theme tokens (all themes)
  "base.css",        // reset, typography, accessibility
  "layout.css",      // header, status hero, toolbar, groups, footer
  "cards.css",       // finding cards, evidence, fix
  "components.css",  // toast, thresholds, history, charts, start-here
  "responsive.css",  // mobile breakpoints
  "wide.css",        // ≥1200px: fluid desktop shell (uncapped, dense hero)
  "modules.css",     // Security/Infrastructure workspaces + evidence UI
  "workspaces.css",  // Overview dashboard + Diagnostics explorer
  "observability.css", // Performance resource observatory + Network observatory
  "studio.css",      // History timeline, Reports studio, Settings Configuration Center
  "modern.css",      // contemporary skin layer (surfaces, controls, elevation)
  "redesign.css",    // VISUAL-001 premium workspace compositions (loaded after skin)
  "onboarding.css",  // first-run welcome guide overlay (theme tokens only)
  "intelligence.css", // finding interpretation & relationship disclosures
  "print.css",       // print styles
];

const JS_ORDER = [
  "dom.js",            // $, esc + shared report state — MUST be first
  "state.js",          // shared constants (SEV, POLL_MS, …)
  "api.js",            // fetchReport/History/Checks, STATIC_DATA flag
  "evidence-ui.js",    // outcomes/provenance/assessment/evidence/remediation helpers
  "ui-intelligence.js", // finding interpretation + relationship disclosures
  "clipboard.js",      // copyText
  "ui-toast.js",
  "ui-modal.js",       // shared modal shell (checks matrix, help)
  "ui-theme.js",
  "ui-keyboard.js",
  "ui-palette.js",    // Ctrl/Cmd+K command palette
  "ui-filters.js",     // activeFilter state + filter/search logic
  "ui-polling.js",     // pollTimer, autoRefresh state
  "ui-notify.js",
  "ui-schedule.js",    // daily-check strip (read-only schedule state)
  "ui-thresholds.js",
  "ui-history.js",     // statusTimer + trend rendering
  "ui-history-studio.js", // History assessment timeline + comparability (pure builders)
  "ui-sidebar.js",     // overview sidebar: breakdown bars + nav counts
  "ui-modules.js",     // declarative Security / Infrastructure workspaces
  "ui-views.js",       // Overview / History / Checks app views
  "ui-wide.js",        // wide-desktop mode (>=1200px): html.wide + open groups
  "ui-detailpane.js",  // wide master-detail: findings list + pinned detail pane
  "ui-checks.js",      // all-checks matrix modal + jump-to-finding
  "ui-diagnostics.js", // Diagnostics workspace: explorer + detail pane
  "ui-observability.js", // Performance resource observatory + Network observatory
  "ui-overview.js",    // Overview operational dashboard
  "export.js",
  "render-charts.js",
  "render-findings.js",
  "render-sections.js",
  "render-status.js",
  "ui-system.js",      // System view (machine facts from the payload)
  "render.js",         // render orchestrator
  "update-check.js",   // version indicator (one API call per load)
  "ui-reports.js",     // Reports — Reporting Studio over existing export mechanisms
  "ui-settings.js",    // Settings — Configuration Center over existing preferences/APIs
  "ui-onboarding.js",  // first-run welcome guide, persistent state + assessment handoff
  "init.js",           // entry point (runs at load) — MUST be last
];

function readOrdered(dir, order, ext) {
  const onDisk = readdirSync(dir).filter((f) => f.endsWith(ext));
  const unknown = onDisk.filter((f) => !order.includes(f));
  if (unknown.length) {
    throw new Error(`Unlisted ${ext} file(s) in ${dir}: ${unknown.join(", ")}\nAdd them to the order array in scripts/build-gui.mjs.`);
  }
  const missing = order.filter((f) => !onDisk.includes(f));
  if (missing.length) {
    throw new Error(`Listed ${ext} file(s) missing from ${dir}: ${missing.join(", ")}`);
  }
  return order.map((f) => `/* ── ${f} ── */\n` + readFileSync(join(dir, f), "utf8")).join("\n\n");
}

// ── Self-hosted type (SIGNATURE-003) ─────────────────────────────────────
// The dashboard ships as ONE self-contained file; bundling subsetted Inter and
// JetBrains Mono keeps type identical in browsers, --html exports and Tauri
// instead of falling back to whatever the host has installed. Licences:
// src-gui/fonts/OFL-Inter.txt and src-gui/fonts/OFL-JetBrainsMono.txt.
const interWoff = readFileSync(join(SRC, "fonts", "inter-latin.woff")).toString("base64");
const monoWoff = readFileSync(join(SRC, "fonts", "jetbrains-mono-latin.woff")).toString("base64");
// OFL 1.1 requires the licence notice to travel with bundled font software.
// The single-file dashboard can be copied or exported on its own, so keep the
// full texts inert inside the document (and in docs/licensing.md).
const escLicense = (s) => s.trim().replace(/[ \t]+$/gm, "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const fontLicensesHtml = `<template id="third-party-font-licenses" hidden>
${escLicense(readFileSync(join(SRC, "fonts", "OFL-Inter.txt"), "utf8"))}

${escLicense(readFileSync(join(SRC, "fonts", "OFL-JetBrainsMono.txt"), "utf8"))}
</template>`;
const fontCss = `@font-face {
  font-family: "Inter";
  src: url(data:font/woff;base64,${interWoff}) format("woff");
  font-weight: 100 900;
  font-style: normal;
  font-display: swap;
}
@font-face {
  font-family: "JetBrains Mono";
  src: url(data:font/woff;base64,${monoWoff}) format("woff");
  font-weight: 100 800;
  font-style: normal;
  font-display: swap;
}`;

// ── LinVisor custom icon set (SIGNATURE-003) ──────────────────────────────
// One geometric 24px grid, 1.8 stroke, round caps/joins. Distinctive product
// marks (reticle, layered stack, pulse monitor, schedule calendar…) instead
// of a generic line-icon kit. Every icon uses currentColor so themes own ink.
const viSvg = (body, size = 15, sw = 1.8) =>
  `<svg viewBox="0 0 24 24" width="${size}" height="${size}" fill="none" stroke="currentColor" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${body}</svg>`;
const ICONS = {
  overview: viSvg('<circle cx="12" cy="12" r="7.2"/><path d="M12 2.9v2.6M12 18.5v2.6M2.9 12h2.6M18.5 12h2.6"/><circle cx="12" cy="12" r="2.5" fill="currentColor" stroke="none"/>'),
  security: viSvg('<path d="M12 3.2 19 6v5.1c0 4.3-2.8 7.9-7 9.7-4.2-1.8-7-5.4-7-9.7V6l7-2.8Z"/><circle cx="12" cy="10.7" r="1.6" fill="currentColor" stroke="none"/><path d="M12 12.1v2.7"/>'),
  infrastructure: viSvg('<path d="M12 3.3 20 7.4 12 11.5 4 7.4 12 3.3Z"/><path d="M4 12.1l8 4.1 8-4.1M4 16.7l8 4.1 8-4.1"/>'),
  performance: viSvg('<rect x="3.2" y="4.2" width="17.6" height="15.6" rx="3" opacity=".45"/><path d="M6.4 12h2.9l1.7-4.1 3 8.2 1.7-4.1h1.9"/>'),
  network: viSvg('<circle cx="12" cy="5.2" r="2.2"/><circle cx="5.2" cy="18.2" r="2.2"/><circle cx="18.8" cy="18.2" r="2.2"/><path d="M10.6 7.2 6.4 15.8M13.4 7.2l4.2 8.6M7.4 18.2h9.2"/>'),
  history: viSvg('<path d="M5.2 4v16M5.2 7.5h4.2M9.4 12h8.6M5.2 16.5h5.8"/><circle cx="5.2" cy="7.5" r="1.7" fill="currentColor" stroke="none"/><circle cx="5.2" cy="16.5" r="1.7" fill="currentColor" stroke="none"/>'),
  reports: viSvg('<path d="M6.2 3.2h7.7l4 4v13.6H6.2z"/><path d="M13.9 3.2v4h4M9 12h6M9 15.5h4"/>'),
  checks: viSvg('<rect x="3.2" y="4.2" width="17.6" height="15.6" rx="3"/><path d="m7 9 2.8 3L7 15M12.4 15h4.6"/>'),
  system: viSvg('<rect x="6.4" y="6.4" width="11.2" height="11.2" rx="2.2"/><path d="M9.4 2.8v3.6M14.6 2.8v3.6M9.4 17.6v3.6M14.6 17.6v3.6M2.8 9.4h3.6M2.8 14.6h3.6M17.6 9.4h3.6M17.6 14.6h3.6"/><rect x="10.6" y="10.6" width="2.8" height="2.8" rx=".7" fill="currentColor" stroke="none"/>'),
  schedule: viSvg('<rect x="3.2" y="5" width="17.6" height="15.8" rx="3"/><path d="M3.2 9.8h17.6M8 3.2v3.6M16 3.2v3.6"/><circle cx="12" cy="14.8" r="2.5"/><path d="M12 13.6v1.4l1 .8"/>'),
  settings: viSvg('<path d="M4 7h7M15 7h5M4 12h2.5M10.5 12h9.5M4 17h9M17 17h3"/><circle cx="13" cy="7" r="2"/><circle cx="8.5" cy="12" r="2"/><circle cx="15" cy="17" r="2"/>'),
  bell: viSvg('<path d="M18 9.6a6 6 0 0 0-12 0c0 4.7-1.9 5.8-1.9 5.8h15.8S18 14.3 18 9.6Z"/><path d="M10.2 18.8a2 2 0 0 0 3.6 0"/>', 15),
  moon: viSvg('<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z"/>', 15),
  download: viSvg('<path d="M12 3.2v11.2m0 0 3.8-3.8M12 14.4l-3.8-3.8M4.2 16.8v2.7a1.5 1.5 0 0 0 1.5 1.5h12.6a1.5 1.5 0 0 0 1.5-1.5v-2.7"/>', 14),
  help: viSvg('<circle cx="12" cy="12" r="9"/><path d="M9.4 9.1a2.7 2.7 0 1 1 4.3 2.2c-.8.6-1.7 1-1.7 2.1"/><circle cx="12" cy="17" r="1" fill="currentColor" stroke="none"/>', 15),
  refresh: viSvg('<path d="M20 11.2a8.2 8.2 0 0 0-14.5-4.4L4 8.4M4 3.8v4.6h4.6M4 12.8a8.2 8.2 0 0 0 14.5 4.4L20 15.6M20 20.2v-4.6h-4.6"/>', 15),
  menuMd: viSvg('<path d="M6 3.5h8l4 4v13H6z"/><path d="M14 3.5v4h4M9 12h6M9 15.5h4"/>', 14, 1.7),
  menuSave: viSvg('<path d="M5 4h11l3 3v13H5z"/><path d="M8.5 4v5h7V4M8.5 20v-6h7v6"/>', 14, 1.7),
  menuJson: viSvg('<path d="M9.2 4.2c-2 0-2.4 1.4-2.4 3.2 0 1.6-.4 2.6-2 2.6v4c1.6 0 2 1 2 2.6 0 1.8.4 3.2 2.4 3.2M14.8 4.2c2 0 2.4 1.4 2.4 3.2 0 1.6.4 2.6 2 2.6v4c-1.6 0-2 1-2 2.6 0 1.8-.4 3.2-2.4 3.2"/>', 14, 1.7),
  menuPrint: viSvg('<path d="M7 8V4h10v4M7 16H4.5V9.2h15V16H17"/><rect x="7" y="13.5" width="10" height="6.5" rx="1"/>', 14, 1.7),
};

const viewTabHtml = (id, label, active = false, badge = false) =>
  `<button class="viewtab${active ? " active" : ""}" role="tab" aria-selected="${active}" data-view="${id}"${active ? "" : ' tabindex="-1"'}>${ICONS[id]}${label}${badge ? ` <span class="tabbadge" id="tabbadge-${id}" hidden></span>` : ""}</button>`;

// The author's mark, inlined so the dashboard stays one self-contained file.
const brandMark = readFileSync(join(SRC, "brand", "monogram.png")).toString("base64");
const inlineBrand = (svg) => svg
  .replace(/<title[^>]*>[\s\S]*?<\/title>/g, "")
  .replace(/\saria-labelledby="title"/g, "");
const brandIconLight = inlineBrand(readFileSync(join(SRC, "brand", "linvisor-micro-light.svg"), "utf8"));
const brandIconDark = inlineBrand(readFileSync(join(SRC, "brand", "linvisor-micro-dark.svg"), "utf8"));
const favicon = `data:image/svg+xml,${encodeURIComponent(brandIconDark)}`;

const css = readOrdered(join(SRC, "css"), CSS_ORDER, ".css");
const js = readOrdered(join(SRC, "js"), JS_ORDER, ".js");

const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#080F1C">
<title>LinVisor</title>
<link rel="icon" href="${favicon}">
<style>
${fontCss}
${css}
</style>
</head>
<body>
<a class="skip-link" href="#report">Skip to findings</a>
<div class="wrap">
  <header class="app-header">
    <div class="hdr-id">
      <a id="brand" class="brand" href="#overview">
        <span class="logo brand-logo brand-logo-light" aria-hidden="true">${brandIconLight}</span>
        <span class="logo brand-logo brand-logo-dark" aria-hidden="true">${brandIconDark}</span>
        <h1><span class="brand-word">LinVisor</span><span class="brand-sub">System health, explained</span></h1>
      </a>
      <div class="sysinfo" id="sysinfo" role="status">Loading…</div>
    </div>
    <div class="actions">
      <button id="notifybtn" class="icon-action" title="Enable desktop notifications when health degrades" aria-label="Enable desktop notifications when health degrades"><span class="ico" aria-hidden="true">${ICONS.bell}<span class="fb">🔔</span></span></button>
      <button id="theme" class="icon-action" title="Toggle theme" aria-label="Toggle theme"><span class="ico" aria-hidden="true">${ICONS.moon}<span class="fb">🌓</span></span></button>
      <div class="dropdown" id="export-dropdown">
        <button id="export-trigger" class="toolbtn export-btn" aria-haspopup="true" aria-expanded="false" aria-controls="export-menu" title="Export report"><span class="ico" aria-hidden="true">${ICONS.download}</span><span class="btn-label">Export</span><span class="caret" aria-hidden="true"></span></button>
        <div class="dropdown-menu" id="export-menu" role="menu">
          <button class="dropdown-item" id="export" role="menuitem" title="Copy the report as Markdown (scrubbed)"><span class="menu-ico" aria-hidden="true">${ICONS.menuMd}</span>Copy as Markdown</button>
          <button class="dropdown-item" id="export-md-file" role="menuitem" title="Save scrubbed Markdown to file"><span class="menu-ico" aria-hidden="true">${ICONS.menuSave}</span>Save as Markdown file</button>
          <button class="dropdown-item" id="copyjson" role="menuitem" title="Copy the raw, unredacted JSON report"><span class="menu-ico" aria-hidden="true">${ICONS.menuJson}</span>Copy raw JSON</button>
          <button class="dropdown-item" id="pdfbtn" role="menuitem" title="Export as PDF (print)"><span class="menu-ico" aria-hidden="true">${ICONS.menuPrint}</span>Save as PDF</button>
        </div>
      </div>
      <button id="helpbtn" class="icon-action" title="Keyboard shortcuts (press ?)" aria-label="Keyboard shortcuts"><span class="ico" aria-hidden="true">${ICONS.help}<span class="fb">❓</span></span></button>
      <button id="rerun" class="primary rerun-btn"><span class="ico" aria-hidden="true">${ICONS.refresh}</span><span class="btn-label">Re-run checks</span></button>
    </div>
  </header>
  <div class="layout">
    <aside id="sidebar" class="sidebar" hidden aria-label="Report overview">
      <section class="sb-block sb-health">
        <div id="status" class="status running" aria-live="polite" role="status">
          <div class="skel skel-k"></div>
          <div class="skel skel-v"></div>
          <div class="skel skel-b"></div>
        </div>
      </section>
      <section class="sb-block sb-views">
        <h2>Views</h2>
        <nav id="viewtabs" class="viewtabs" role="tablist" aria-label="Views">
          ${viewTabHtml("overview", "Overview", true)}
          ${viewTabHtml("security", "Security", false, true)}
          ${viewTabHtml("infrastructure", "Infrastructure", false, true)}
          ${viewTabHtml("performance", "Performance")}
          ${viewTabHtml("network", "Network")}
          ${viewTabHtml("history", "History", false, true)}
          ${viewTabHtml("reports", "Reports")}
          ${viewTabHtml("checks", "Diagnostics", false, true)}
          ${viewTabHtml("system", "System")}
          ${viewTabHtml("schedule", "Schedule")}
          ${viewTabHtml("settings", "Settings")}
        </nav>
      </section>
    </aside>
    <main class="maincol">
    <div id="view-overview" class="view" role="tabpanel" aria-label="Overview">
      <section id="overviewdash" class="ovdash" aria-label="Overview dashboard">
        <div id="ov-verdict"></div>
        <div id="ov-priority"></div>
        <div class="ov-top">
          <div id="ov-system" class="ov-panel"></div>
          <div id="ov-assessment" class="ov-panel">
            <div id="assessment-banner" class="assessment-banner-slot" hidden></div>
            <div id="ov-assessment-body"></div>
          </div>
        </div>
        <div id="ov-modules"></div>
        <div id="ov-activity"></div>
      </section>
      <details id="overview-full-report" class="ov-full-report">
        <summary><span class="ov-full-report-title">Full findings report</span><span id="ov-full-count" class="ov-sec-sub"></span></summary>
        <div class="ov-findings-head"><h2>Findings</h2><span class="ov-sec-sub">Filter, group and inspect every finding from this run</span></div>
        <div class="toolbar" role="toolbar" aria-label="Report controls">
          <div class="seg" role="group" aria-label="Group findings by">
            <button class="segbtn active" data-groupby="severity">Severity</button>
            <button class="segbtn" data-groupby="category">Category</button>
          </div>
          <div class="filters" id="filters" role="group" aria-label="Severity filter"></div>
          <input id="search" type="search" placeholder="Filter findings…  (code:disk/full)" autocomplete="off" spellcheck="false" aria-label="Filter findings — prefix with code: to filter by stable code">
      <button id="autorefresh" class="toolbtn on" title="Auto-refresh every 5s">Auto</button>
      <button id="expandall" class="toolbtn">Expand all</button>
      <button id="densitybtn" class="toolbtn" title="Toggle compact density" aria-pressed="false">Density</button>
      <button id="checksmatrixbtn" class="toolbtn" title="See every check and its result">Checks</button>
          <button id="clearbtn" class="toolbtn" type="button" disabled>Clear</button>
          <button id="threshbtn" class="toolbtn" title="Edit thresholds" aria-label="Edit thresholds"><svg viewBox="0 0 24 24" width="14" height="14" style="vertical-align:-2px" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/><circle cx="15" cy="6" r="2.6" fill="currentColor"/><circle cx="8" cy="12" r="2.6" fill="currentColor"/><circle cx="17" cy="18" r="2.6" fill="currentColor"/></svg></button>
        </div>
        <div id="threshpanel" class="thresh-panel" hidden>
          <div class="thresh-head">Thresholds <span class="thresh-sub">— tune when to flag</span> <button id="threshclose" class="toolbtn" style="margin-left:auto; padding:2px 8px;" aria-label="Close">×</button></div>
          <div id="threshbody" class="thresh-body"></div>
          <div class="thresh-actions">
            <button id="threshsave" class="primary" style="padding:6px 12px; font-size:12px;">Save</button>
            <button id="threshcopy" class="toolbtn">Copy JSON</button>
            <span id="threshmsg" style="font-size:11px; color:var(--muted); margin-left:8px;"></span>
          </div>
        </div>
        <div class="content">
          <div id="nexthep" hidden></div>
          <div id="notices" hidden>
            <div id="schedstrip" class="sched" hidden></div>
            <div id="security-posture" hidden></div>
          </div>
          <div class="reportgrid">
            <div id="drillhint" class="empty" hidden></div>
            <div id="report" aria-busy="true"><div class="skel skel-row"></div><div class="skel skel-row"></div><div class="skel skel-row"></div><div class="skel skel-row"></div></div>
            <div id="nomatch" class="empty" hidden></div>
            <aside id="detailpane" class="detailpane" hidden aria-live="polite" aria-label="Finding detail"></aside>
          </div>
          <details id="fixed" class="group" hidden>
            <summary>Fixed since last check · <b id="fixed-count"></b><span class="chev">▸</span></summary>
            <div class="group-body" id="fixed-body"></div>
          </details>
          <details id="skipped" class="group" hidden>
            <summary>Skipped checks <b id="skipped-count"></b><span class="chev">▸</span></summary>
            <div class="group-body" id="skipped-body"></div>
          </details>
          <details id="checkerrors" class="group" hidden>
            <summary>Failed checks · <b id="checkerrors-count"></b><span class="chev">▸</span></summary>
            <div class="group-body" id="checkerrors-body"></div>
          </details>
          <details id="diff" class="group" hidden>
            <summary>Changes since last run · <b id="diff-count"></b> <span class="diff-sub">new vs fixed</span><span class="chev">▸</span></summary>
            <div class="group-body" id="diff-body"></div>
          </details>
        </div>
      </details>
    </div>
  <div id="view-security" class="view" role="tabpanel" aria-label="Security" hidden>
  <div class="view-head">
    <div class="vh-kicker">Security command center</div>
    <h2 class="vh-title">Security</h2>
    <div class="vh-sub">SSH, firewall and security posture from observed checks</div>
  </div>
    <div id="securityview"></div>
  </div>
  <div id="view-infrastructure" class="view" role="tabpanel" aria-label="Infrastructure" hidden>
  <div class="view-head">
    <div class="vh-kicker">Service intelligence</div>
    <h2 class="vh-title">Infrastructure</h2>
    <div class="vh-sub">Services and infrastructure diagnostics from observed checks</div>
  </div>
    <div id="infrastructureview"></div>
  </div>
  <div id="view-performance" class="view obs-view" role="tabpanel" aria-label="Performance" hidden>
  <div class="view-head">
    <div class="vh-kicker">Resource observatory</div>
    <h2 class="vh-title">Performance</h2>
    <div class="vh-sub">Snapshot metrics and diagnostic evidence from observed checks</div>
  </div>
    <div id="performanceview"></div>
  </div>
  <div id="view-network" class="view obs-view" role="tabpanel" aria-label="Network" hidden>
  <div class="view-head">
    <div class="vh-kicker">Connectivity intelligence</div>
    <h2 class="vh-title">Network</h2>
    <div class="vh-sub">Interfaces, connections, DNS, routing and listening services from observed checks</div>
  </div>
    <div id="networkview"></div>
  </div>
  <div id="view-history" class="view" role="tabpanel" aria-label="History" hidden>
  <div class="view-head">
    <div class="vh-kicker">System timeline</div>
    <h2 class="vh-title">History</h2>
    <div class="vh-sub">Chronological assessments, comparable trends and changes</div>
  </div>
  <div id="history-empty" class="history-empty" hidden></div>
  <section id="history" class="history" hidden>
    <div id="trend"></div>
    <div id="runledger"></div>
  </section>
  <div id="history-timeline" class="history-timeline" hidden></div>
  </div>
  <div id="view-reports" class="view studio-view" role="tabpanel" aria-label="Reports" hidden>
  <div class="view-head">
    <div class="vh-kicker">Reporting studio</div>
    <h2 class="vh-title">Reports</h2>
    <div class="vh-sub">Preview the current report and export it with clear privacy boundaries</div>
  </div>
  <div id="reportsview"></div>
  </div>
  <div id="view-checks" class="view diagview" role="tabpanel" aria-label="Diagnostics" hidden>
  <div class="view-head">
    <div class="vh-kicker">Investigation console</div>
    <h2 class="vh-title">Diagnostics</h2>
    <div class="vh-sub">Every registered check, its outcome, and the evidence behind it</div>
  </div>
    <div class="diag-controls" role="search" aria-label="Diagnostic explorer controls">
      <input id="diag-search" type="search" placeholder="Search checks, IDs and finding text…" autocomplete="off" spellcheck="false" aria-label="Search diagnostic checks and findings">
      <select id="diag-severity" aria-label="Filter by severity">
        <option value="all">All severities</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="info">Info</option>
      </select>
      <select id="diag-outcome" aria-label="Filter by outcome">
        <option value="all">All outcomes</option>
        <option value="PASS">PASS</option>
        <option value="FINDINGS">FINDINGS</option>
        <option value="PARTIAL">PARTIAL</option>
        <option value="UNAVAILABLE">UNAVAILABLE</option>
        <option value="SKIPPED">SKIPPED</option>
        <option value="NOT_APPLICABLE">NOT APPLICABLE</option>
        <option value="UNKNOWN">UNKNOWN</option>
        <option value="INVALID_RESULT">INVALID RESULT</option>
        <option value="ERROR">ERROR</option>
        <option value="TIMEOUT">TIMEOUT</option>
        <option value="ABORTED">ABORTED</option>
      </select>
      <select id="diag-sort" aria-label="Sort diagnostics">
        <option value="severity">Sort: severity</option>
        <option value="status">Sort: status</option>
        <option value="category">Sort: category</option>
      </select>
      <button id="diag-clear" class="toolbtn" type="button">Clear filters</button>
      <div class="diag-links" role="group" aria-label="Related workspaces">
        <button type="button" class="toolbtn" data-goto-view="overview">Overview</button>
        <button type="button" class="toolbtn" data-goto-view="security">Security</button>
        <button type="button" class="toolbtn" data-goto-view="infrastructure">Infrastructure</button>
        <button type="button" class="toolbtn" data-goto-view="history">History</button>
        <button type="button" class="toolbtn" data-goto-view="system">System</button>
        <button type="button" class="toolbtn" data-open-export>Export report</button>
      </div>
    </div>
    <div class="diag-layout">
      <div id="checksview" class="diag-main"></div>
      <aside id="diagdetail" class="diag-detail" hidden aria-live="polite" aria-label="Diagnostic detail" tabindex="-1"></aside>
    </div>
  </div>
  <div id="view-system" class="view" role="tabpanel" aria-label="System" hidden>
  <div class="view-head">
    <div class="vh-kicker">Machine identity</div>
    <h2 class="vh-title">System</h2>
    <div class="vh-sub">Hardware, operating system, kernel and session facts from the report</div>
  </div>
    <div id="systemview"></div>
  </div>
  <div id="view-schedule" class="view" role="tabpanel" aria-label="Schedule" hidden>
  <div class="view-head">
    <div class="vh-kicker">Automation</div>
    <h2 class="vh-title">Schedule</h2>
    <div class="vh-sub">Will this machine check itself — and when</div>
  </div>
    <div id="schedview"></div>
  </div>
  <div id="view-settings" class="view studio-view" role="tabpanel" aria-label="Settings" hidden>
  <div class="view-head">
    <div class="vh-kicker">Configuration center</div>
    <h2 class="vh-title">Settings</h2>
    <div class="vh-sub">Categorized preferences, functional controls and clear descriptions</div>
  </div>
  <div id="settingsview"></div>
  </div>
    </main>
  </div>
  <footer>
    <span id="sbar-view" class="sbar-view">Overview</span>
    <span id="sbar-check" class="sbar-check" hidden></span>
    <span class="sbar-note">LinVisor only reads system information — it never modifies anything.</span>
    <span class="sbar-hints"><kbd>↑</kbd> <kbd>↓</kbd> navigate · <kbd>Enter</kbd> open/close · <kbd>/</kbd> search · <kbd>Ctrl</kbd> <kbd>K</kbd> palette · <kbd>1</kbd>–<kbd>9</kbd> views · <kbd>Esc</kbd> clear</span>
    <span class="sbar-brand" title="Built by 7sh1d0w7x"><img class="sbar-mark" src="data:image/png;base64,${brandMark}" alt="" width="29" height="18">7sh1d0w7x</span>
  </footer>
</div>
<div id="toast-wrap" aria-live="polite" aria-atomic="true"></div>
<div id="palette" class="palette" hidden role="dialog" aria-modal="true" aria-label="Command palette">
  <div class="palette-card">
    <input id="palette-input" type="text" placeholder="Search findings, views and actions…" autocomplete="off" spellcheck="false" aria-label="Command palette search" role="combobox" aria-expanded="true" aria-controls="palette-list">
    <div id="palette-list" class="palette-list" role="listbox" aria-label="Results"></div>
    <div class="palette-foot"><span><kbd>\u2191</kbd> <kbd>\u2193</kbd> move</span><span><kbd>\u21b5</kbd> run</span><span><kbd>esc</kbd> close</span></div>
  </div>
</div>
<div id="modal" class="modal" hidden role="dialog" aria-modal="true" aria-label="Details">
  <div class="modal-card">
    <button id="modal-x" class="modal-x" title="Close (Esc)" aria-label="Close">×</button>
    <div id="modal-body"></div>
  </div>
</div>
<div id="onboarding" class="onboarding" hidden role="dialog" aria-modal="true" aria-labelledby="ob-title">
  <div id="onboarding-card" class="ob-card" tabindex="-1"></div>
</div>
${fontLicensesHtml}
<script>
${js}
</script>
</body>
</html>
`;

writeFileSync(OUT, html);
console.log(`✓ Built src-gui/index.html (${html.length} bytes, ${html.split("\n").length} lines)`);
