// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * LD-UI-002-VISUAL-001 — Premium workspace redesign gates.
 * Isolated VM checks against the built GUI plus token/CSS/composition checks.
 * No backend, network, sudo or host probes.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const HTML = readFileSync(join(ROOT, "src-gui", "index.html"), "utf8");
const SCRIPT = (HTML.match(/<script>([\s\S]*?)<\/script>/) || [])[1];
const REDESIGN = readFileSync(join(ROOT, "src-gui", "css", "redesign.css"), "utf8");
const BUILD = readFileSync(join(ROOT, "scripts", "build-gui.mjs"), "utf8");
assert.ok(SCRIPT && SCRIPT.length > 10000, "built dashboard script must exist");

function makeEl() {
  return {
    hidden: false, disabled: false, value: "", textContent: "", innerHTML: "", open: false,
    className: "", dataset: {}, style: {}, attrs: {},
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    addEventListener() {}, removeEventListener() {},
    setAttribute(k, v) { this.attrs[k] = String(v); }, removeAttribute(k) { delete this.attrs[k]; },
    getAttribute(k) { return this.attrs[k] ?? null; }, focus() {}, scrollIntoView() {},
    querySelector() { return null; }, querySelectorAll() { return []; }, children: [],
    appendChild() {}, remove() {}, closest() { return null; }, matches() { return false; },
  };
}
function makeSandbox() {
  const els = new Map();
  const el = (sel) => { if (!els.has(sel)) els.set(sel, makeEl()); return els.get(sel); };
  const store = new Map();
  const document = {
    hidden: false, querySelector: (sel) => el(sel), querySelectorAll: () => [],
    getElementById: (id) => el("#" + id), addEventListener: () => {}, createElement: () => makeEl(),
    createTextNode: (t) => ({ textContent: t }), createDocumentFragment: () => makeEl(),
    createTreeWalker: () => ({ nextNode: () => false }), documentElement: makeEl(), body: makeEl(), activeElement: null,
  };
  const sandbox = {
    document,
    window: { matchMedia: () => ({ matches: false, addEventListener: () => {} }), addEventListener: () => {} },
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    localStorage: { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
    navigator: {}, performance: { now: () => Date.now() }, requestAnimationFrame: () => 0,
    setInterval: () => 0, clearInterval: () => {}, setTimeout: () => 0, clearTimeout: () => {},
    console, fetch: () => Promise.resolve({ ok: false }), location: { search: "", pathname: "/" }, URLSearchParams,
  };
  sandbox.window.location = sandbox.location;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(SCRIPT, ctx, { filename: "gui-bundle.js" });
  return { ctx, el, store };
}
const call = (s, code) => vm.runInContext(code, s.ctx);

test("redesign CSS: loaded after the skin, token-only, responsive, motion-safe", () => {
  const order = BUILD.slice(BUILD.indexOf("const CSS_ORDER"), BUILD.indexOf("const JS_ORDER"));
  assert.ok(order.indexOf('"redesign.css"') > order.indexOf('"modern.css"'), "redesign loads after modern skin");
  assert.ok(order.indexOf('"redesign.css"') < order.indexOf('"print.css"'), "print styles stay last");
  assert.ok(HTML.includes("VISUAL-001 — Premium workspace composition layer"));
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(REDESIGN), "redesign.css must not hardcode hex colours");
  assert.ok(!/\brgba?\(/.test(REDESIGN), "redesign.css must not hardcode rgb/rgb colours");
  assert.match(REDESIGN, /@media \(max-width: 1100px\)/);
  assert.match(REDESIGN, /@media \(max-width: 900px\)/);
  assert.match(REDESIGN, /@media \(max-width: 700px\)/);
  assert.match(REDESIGN, /@media \(prefers-reduced-motion: reduce\)/);
  assert.ok(!/min-width:\s*1200px/.test(REDESIGN), "do not add a second 1200px gate");
  // SIGNATURE-002: Light theme must hide the dark mark after the higher-
  // specificity header .logo display rule, and real data instruments exist.
  assert.match(REDESIGN, /:root\[data-theme="light"\] \.app-header \.logo\.brand-logo-dark \{ display: none; \}/);
  assert.match(REDESIGN, /\.ui-meter-track \{/);
  assert.match(REDESIGN, /\.hs-compbar \{/);
  assert.match(REDESIGN, /\.st-choice\[data-settings-theme\]::before \{/);
});

test("shared shell: larger brand mark, compact navigation and workspace header hierarchy", () => {
  assert.match(REDESIGN, /\.app-header \.logo \{ width: 38px; height: 38px;/);
  assert.match(REDESIGN, /\.app-header \.logo svg \{ width: 30px; height: 30px; \}/);
  assert.match(REDESIGN, /\.layout \{ grid-template-columns: 218px minmax\(0, 1fr\); \}/);
  assert.match(REDESIGN, /#sidebar \.viewtab\.active[\s\S]*?inset 2px 0 0 var\(--brand-primary\)/);
  assert.match(REDESIGN, /\.vh-kicker \{/);
  assert.match(REDESIGN, /\.view-head::before \{/);
  for (const kicker of ["Mission Control", "Security command center", "Service intelligence", "Investigation console", "Resource observatory", "Connectivity intelligence", "Machine identity", "System timeline", "Reporting studio", "Configuration center"]) {
    if (kicker === "Mission Control") continue; // Overview has no view-head; its verdict is the hero
    assert.ok(HTML.toLowerCase().includes(kicker.toLowerCase()), `built dashboard has kicker: ${kicker}`);
  }
});

test("overview: Mission Control bento order, hero verdict score and truthful withheld state", () => {
  assert.ok(HTML.indexOf('<div id="ov-verdict"></div>') < HTML.indexOf('<div id="ov-priority"></div>'), "priority promoted next to verdict");
  assert.ok(HTML.indexOf('<div id="ov-priority"></div>') < HTML.indexOf('<div class="ov-top">'), "system/assessment follow action rail in DOM");
  assert.match(REDESIGN, /#overviewdash \{[\s\S]*?grid-template-columns: minmax\(0, 1\.58fr\) minmax\(310px, 1fr\)/);
  assert.match(REDESIGN, /#overviewdash \.ov-top \{ display: contents; \}/);
  assert.match(REDESIGN, /#ov-verdict \{ grid-column: 1; grid-row: 1;/);
  assert.match(REDESIGN, /#ov-priority \{ grid-column: 1; grid-row: 2;/);
  assert.match(REDESIGN, /#ov-modules \{ grid-column: 1 \/ -1; grid-row: 3; \}/);
  assert.match(REDESIGN, /\.ov-verdict-score-num \{/);
  const s = makeSandbox();
  const withheld = call(s, "overviewVerdictHtml({ assessment:{status:'INCOMPLETE',scopeKind:'FULL',coverage:'PARTIAL'}, score:null, scoreStatus:'WITHHELD', findings:[], checkOutcomes:[] })");
  assert.match(withheld, /ov-verdict-score is-withheld/);
  assert.match(withheld, /ov-withheld">WITHHELD/);
  assert.doesNotMatch(withheld, /\d+\/100/);
  assert.match(withheld, /class="ui-meter sev-meter"/, "severity instrument is rendered from real counts");
  assert.match(withheld, /class="ui-meter cov-meter"/, "evidence coverage instrument is rendered from outcomes");
  const auth = call(s, "overviewVerdictHtml({ assessment:{status:'COMPLETE',scopeKind:'FULL',coverage:'FULL'}, score:82, scoreStatus:'AUTHORITATIVE', findings:[], checkOutcomes:[] })");
  assert.match(auth, /ov-verdict-score-num">82</);
  assert.match(auth, /\/100/);
});

test("security and infrastructure: distinct command-center compositions preserve evidence semantics", () => {
  const s = makeSandbox();
  const security = {
    generatedAt: "2026-12-17T10:00:00Z",
    system: { kind: "desktop" },
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 2, completed: 2, withFindings: 2 } },
    score: 93, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: [
      { check: "ssh", state: "FINDINGS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 1 },
      { check: "security", state: "FINDINGS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 1 },
    ],
    findings: [
      { id: 1, check: "ssh", code: "ssh/root", severity: "medium", title: "SSH allows root login", detail: "Root login permitted.", evidence: "PermitRootLogin yes", provenance: "VERIFIED" },
      { id: 2, check: "security", code: "security/firewall", severity: "info", title: "Firewall is active", detail: "nftables active.", evidence: "nft list ruleset", provenance: "UNVERIFIED" },
    ],
  };
  const sec = call(s, `moduleViewHtml("security", ${JSON.stringify(security)})`);
  assert.match(sec, /mod-studio sec-studio/);
  assert.match(sec, /mod-risk-card/);
  assert.match(sec, /Security exposure at a glance/);
  assert.match(sec, /sec-domain/);
  assert.match(sec, /Remote access/);
  assert.match(sec, /Host hardening/);
  assert.match(sec, /Basic security posture/);
  assert.match(sec, /outcome-badge findings/);
  assert.match(sec, /provenance-badge verified/);

  const infra = {
    generatedAt: "2026-12-17T10:00:00Z",
    system: { kind: "desktop" },
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 1, completed: 1, withFindings: 1 } },
    score: 85, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: [{ check: "services", state: "FINDINGS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 1 }],
    findings: [{ id: 1, check: "services", code: "services/failed", severity: "high", title: "1 service failed", detail: "myapp.service failed (system).", evidence: "myapp.service failed", fix: "systemctl --user restart myapp.service", provenance: "VERIFIED" }],
  };
  const inf = call(s, `moduleViewHtml("infrastructure", ${JSON.stringify(infra)})`);
  assert.match(inf, /mod-studio infra-studio/);
  assert.match(inf, /Service intelligence/);
  assert.match(inf, /Service explorer/);
  assert.match(inf, /infra-service-panel/);
  assert.match(inf, /Failed services/);
  assert.match(inf, /Copy fix/);
  assert.match(inf, /provenance-badge verified/);
  assert.match(REDESIGN, /\.mod-hero-grid \{ display: grid; grid-template-columns: minmax\(0, 1\.55fr\) minmax\(280px, \.85fr\)/);
  assert.match(REDESIGN, /\.mod-risk-tile\.tone-high \{ border-left-color: var\(--red\); \}/);
});

test("diagnostics: Investigation Console toolbar and contextual two-column explorer", () => {
  assert.match(REDESIGN, /#view-checks \.diag-controls \{[\s\S]*?grid-template-columns: minmax\(200px, 1fr\) repeat\(3, auto\) auto/);
  assert.match(REDESIGN, /#view-checks \.diag-links \{[\s\S]*?border-top: 1px solid var\(--border\)/);
  assert.match(REDESIGN, /html\.wide #view-checks \.diag-layout:not\(\.has-detail\) \.diag-columns \{[\s\S]*?grid-template-columns: minmax\(0, 1\.1fr\) minmax\(350px, \.9fr\)/);
  const s = makeSandbox();
  const html = call(s, "diagnosticsHtml({ findings: [], checkOutcomes: [], assessment: { status: 'COMPLETE', scopeKind: 'FULL', coverage: 'FULL', counts: {} } }, [], {})");
  assert.ok(html.indexOf('aria-label="Findings"') < html.indexOf('aria-label="Check outcomes"'), "findings still precede outcomes in DOM");
});

test("system, performance, network: Machine Identity hero and observatory composition", () => {
  const s = makeSandbox();
  const sysHtml = call(s, `systemFactsHtml({ system: { hostname: "lab", distro: "Bazzite 44", kernel: "6.1", arch: "x86_64", cpuModel: "AMD Ryzen 7", cores: 16, memTotalBytes: 17179869184, kind: "desktop", desktop: "KDE", sessionType: "wayland", osRelease: { VERSION_ID: "44" } }, score: 72, findings: [], checksRun: 41, generatedAt: "2026-09-03T10:00:00Z" })`);
  assert.match(sysHtml, /sys-identity/);
  assert.match(sysHtml, /sys-id-host">lab</);
  assert.match(sysHtml, /sys-id-metric/);
  assert.match(sysHtml, /sys-groups/);
  assert.match(sysHtml, /Operating system/);
  assert.match(sysHtml, /Read when something's wrong/);
  assert.match(sysHtml, /Bazzite 44(?! 44)/); // no duplicated version when distro already carries it
  assert.match(REDESIGN, /\.sys-identity \{[\s\S]*?grid-template-columns: minmax\(0, 1\.18fr\) minmax\(0, 1fr\)/);
  assert.match(REDESIGN, /#systemview \.sys-groups \.vsec \{/);
  const perf = call(s, `performanceWorkspaceHtml(${JSON.stringify({ generatedAt: "2026-12-17T10:00:00Z", system: { cores: 8, memTotalBytes: 17179869184, kind: "desktop" }, assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: {} }, score: 90, scoreStatus: "AUTHORITATIVE", checkOutcomes: [], findings: [] })})`);
  assert.match(perf, /perf-lower-grid/);
  assert.match(REDESIGN, /#performanceview \.perf-metrics \{ grid-template-columns: minmax\(190px, 1\.24fr\)/);
  assert.match(REDESIGN, /\.perf-lower-grid \{ display: grid; grid-template-columns: minmax\(0, \.96fr\) minmax\(0, 1\.04fr\)/);
  assert.match(REDESIGN, /#networkview \.net-summary \{ grid-template-columns: minmax\(180px, 1\.32fr\)/);
});

test("diagnostics and security density: compact coverage, collapsed informational findings and merged domain headers", () => {
  const s = makeSandbox();
  const data = {
    assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "PARTIAL", counts: { selected: 2, applicable: 2, completed: 1, withFindings: 1 } },
    score: null, scoreStatus: "WITHHELD", scoreReasons: ["PARTIAL_EVIDENCE"],
    checkOutcomes: [
      { check: "disk", state: "FINDINGS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 1 },
      { check: "cache", state: "FINDINGS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 1 },
    ],
    findings: [
      { id: 1, check: "disk", code: "disk/full", severity: "medium", title: "Disk nearly full", detail: "Root is 92% full.", provenance: "VERIFIED" },
      { id: 2, check: "cache", code: "cache/large", severity: "info", title: "Cache is large", detail: "Cache is 14 GB.", provenance: "UNVERIFIED" },
    ],
  };
  const catalog = [
    { id: "disk", title: "Disk space", category: "system", appliesHere: true },
    { id: "cache", title: "Cache and trash", category: "system", appliesHere: true },
  ];
  const html = call(s, `diagnosticsHtml(${JSON.stringify(data)}, ${JSON.stringify(catalog)}, {})`);
  // Compact coverage: metadata/counts live in a collapsed disclosure, compact banner omits duplicate counts.
  assert.match(html, /<details class="diag-coverage-more"><summary>Coverage, scope &amp; assessment metadata<\/summary>/);
  assert.match(html, /class="ab-reasons"/);
  assert.doesNotMatch(html, /class="ab-counts"/, "compact diagnostic banner drops the duplicate counts line");
  // Actionable findings stay visible; informational findings are collapsed behind a disclosure.
  assert.match(html, /<div class="diag-finding-list"><article class="diag-finding-row" data-severity="medium">/);
  assert.match(html, /<details class="diag-info-group"><summary><span class="diag-info-title">Informational findings<\/span><span class="diag-info-count">1<\/span>/);
  assert.match(html, /diag-finding-list-info/);
  // Selecting an informational finding opens its group; filtering by severity shows a flat result list.
  const open = call(s, `diagnosticsHtml(${JSON.stringify(data)}, ${JSON.stringify(catalog)}, { selected: { check: "cache", code: "cache/large" } })`);
  assert.match(open, /<details class="diag-info-group" open>/);
  const filtered = call(s, `diagnosticsHtml(${JSON.stringify(data)}, ${JSON.stringify(catalog)}, { severity: "info" })`);
  assert.doesNotMatch(filtered, /diag-info-group/);
  assert.match(filtered, /Cache is large/);
  // Legacy UNKNOWN outcomes no longer repeat the completeness message as both a badge and a reason chip.
  const legacy = {
    findings: [],
    checkOutcomes: [{ check: "legacy", state: "UNKNOWN", reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }], evidenceComplete: null, findings: [], findingsCount: 0 }],
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 1, applicable: 1, completed: 1 } },
    score: 90, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
  };
  const legacyHtml = call(s, `diagnosticsHtml(${JSON.stringify(legacy)}, ${JSON.stringify([{ id: "legacy", title: "Legacy check", category: "system", appliesHere: true }])}, {})`);
  assert.match(legacyHtml, /Completeness not reported/);
  assert.doesNotMatch(legacyHtml, /older check format — completeness not reported/);

  // Security/infrastructure domain cards merge the domain title and outcomes into one header (no duplicate co-head).
  const security = {
    generatedAt: "2026-12-17T10:00:00Z",
    assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "PARTIAL", counts: { selected: 2, completed: 1, partial: 1, unavailable: 1 } },
    score: null, scoreStatus: "WITHHELD", scoreReasons: ["PARTIAL_EVIDENCE"],
    checkOutcomes: [
      { check: "ssh", state: "UNAVAILABLE", reasons: [{ code: "PERMISSION_DENIED" }], evidenceComplete: false, findings: [], findingsCount: 0 },
      { check: "security", state: "PARTIAL", reasons: [{ code: "PARTIAL_EVIDENCE" }], evidenceComplete: false, findings: [], findingsCount: 0 },
    ],
    findings: [],
  };
  const sec = call(s, `moduleViewHtml("security", ${JSON.stringify(security)})`);
  assert.match(sec, /class="sec-domain-head"/);
  assert.match(sec, /sec-domain-sub">SSH server configuration/);
  assert.match(sec, /sec-domain-sub">Basic security posture/);
  assert.doesNotMatch(sec, /class="co-head"/, "domain header replaces duplicate check-outcome header");
  assert.doesNotMatch(sec, /class="ab-counts"/, "compact module assessment drops global counts from Security hero");
  assert.match(sec, /outcome-badge unavailable/);
  assert.match(sec, /outcome-badge partial/);
  assert.match(sec, /Evidence incomplete/);
  // Mobile outcome status wrappers must not stay capped at 46% width.
  assert.match(REDESIGN, /@media \(max-width: 700px\)[\s\S]*?#view-checks \.diag-row-status \{ max-width: none; justify-content: flex-start; \}/);
});

test("history, reports, settings: redesign composition uses shared bento/studio pieces", () => {
  assert.match(REDESIGN, /#view-history #trend \.trend-wrap \{ display: grid; grid-template-columns: minmax\(0, 1\.32fr\) minmax\(0, \.88fr\)/);
  assert.match(REDESIGN, /#runledger \{ max-width: 1280px;[\s\S]*?background: var\(--panel-bg\)/);
  assert.match(REDESIGN, /\.rp-studio \{ grid-template-columns: minmax\(0, 1\.32fr\) minmax\(330px, \.68fr\)/);
  assert.match(REDESIGN, /\.rp-preview-card \{[\s\S]*?border-top: 2px solid/);
  assert.match(REDESIGN, /\.st-intro \{[\s\S]*?border-left: 3px solid var\(--brand-primary\)/);
  assert.match(REDESIGN, /\.st-group-label \{/);
  const s = makeSandbox();
  const shell = call(s, "settingsShellHtml(false)");
  for (const label of ["Appearance &amp; workspace", "Runtime &amp; updates", "Diagnostics &amp; data", "Environment"]) {
    assert.ok(shell.includes(label), `settings shell has category: ${label}`);
  }
  // Reduced-motion guard for the only new hover transform.
  assert.match(REDESIGN, /@media \(prefers-reduced-motion: reduce\) \{[\s\S]*?#ov-modules \.ov-module:hover \{ transform: none; \}/);
});
