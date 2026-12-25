// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * SIGNATURE-003 — 9/10 polish pass gates.
 * Bundled fonts, bespoke icons + brand lockup, header control affordances,
 * schedule timeline, module scope strips and motion/reduced-motion guards.
 * No backend/network/sudo.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, statSync } from "node:fs";
import vm from "node:vm";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(ROOT, rel), "utf8");
const HTML = read("src-gui/index.html");
const SCRIPT = (HTML.match(/<script>([\s\S]*?)<\/script>/) || [])[1];
const REDESIGN = read("src-gui/css/redesign.css");
const MODERN = read("src-gui/css/modern.css");
const TOKENS = read("src-gui/css/tokens.css");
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
  return { ctx };
}
const call = (s, code) => vm.runInContext(code, s.ctx);

test("polish: fonts are self-hosted and bundled with their licences", () => {
  for (const f of ["src-gui/fonts/inter-latin.woff", "src-gui/fonts/jetbrains-mono-latin.woff"]) {
    assert.ok(existsSync(join(ROOT, f)), `${f} exists`);
    assert.ok(statSync(join(ROOT, f)).size > 20000, `${f} carries a real Latin subset`);
  }
  for (const lic of ["src-gui/fonts/OFL-Inter.txt", "src-gui/fonts/OFL-JetBrainsMono.txt"]) {
    assert.match(read(lic), /SIL Open Font License, Version 1\.1/, `${lic} is the OFL text`);
  }
  assert.match(HTML, /@font-face\s*\{\s*font-family:\s*"Inter";[\s\S]*?src:\s*url\(data:font\/woff;base64,[A-Za-z0-9+/=]{1000,}\)/);
  assert.match(HTML, /@font-face\s*\{\s*font-family:\s*"JetBrains Mono";[\s\S]*?src:\s*url\(data:font\/woff;base64,[A-Za-z0-9+/=]{1000,}\)/);
  assert.match(HTML, /<template id="third-party-font-licenses" hidden>[\s\S]*SIL OPEN FONT LICENSE Version 1\.1[\s\S]*<\/template>/, "OFL texts travel with the single-file dashboard");
  assert.match(read("docs/licensing.md"), /Bundled third-party fonts[\s\S]*SIL Open Font License/);
  assert.match(TOKENS, /--mono:\s*"JetBrains Mono",\s*ui-monospace/);
  assert.match(TOKENS, /--sans:\s*"JetBrains Mono",\s*ui-monospace/);
});

test("polish: bespoke icon set, brand lockup and header controls are compiled", () => {
  assert.match(HTML, /<h1><span class="brand-word">LinVisor<\/span><span class="brand-sub">System health, explained<\/span><\/h1>/);
  assert.match(HTML, /id="export-trigger" class="toolbtn export-btn"[\s\S]*?<span class="ico"[^>]*><svg[\s\S]*?<\/svg><\/span><span class="btn-label">Export<\/span><span class="caret"/);
  assert.match(HTML, /id="rerun" class="primary rerun-btn"><span class="ico"[^>]*><svg[\s\S]*?<\/svg><\/span><span class="btn-label">Re-run checks<\/span>/);
  assert.match(HTML, /class="menu-ico"[\s\S]*?Copy as Markdown/);
  assert.match(HTML, /class="menu-ico"[\s\S]*?Copy raw JSON/);
  for (const view of ["overview", "security", "infrastructure", "performance", "network", "history", "reports", "checks", "system", "schedule", "settings"]) {
    assert.match(HTML, new RegExp(`data-view="${view}"[^>]*><svg[^>]*stroke-width="1\\.8"`), `${view} has the 1.8-stroke custom icon`);
  }
  assert.match(REDESIGN, /\.brand-sub \{/);
  assert.match(REDESIGN, /\.export-btn \.caret \{/);
  assert.match(REDESIGN, /#rerun\.rerun-btn\.is-running \.ico svg \{ animation: spin/);
});

test("polish: schedule timeline is built from real schedule state, never a made-up progress bar", () => {
  const s = makeSandbox();
  const on = call(s, `scheduleViewHtml({ installed: true, enabled: true, active: true, systemd: true }, "off", "2026-12-17T10:00:00Z")`);
  assert.match(on, /class="sched-timeline" data-state="on"/);
  assert.match(on, /class="sched-tl-node"/);
  assert.match(on, /class="sched-tl-node is-next"/);
  assert.match(on, /every 24h/);
  assert.match(on, /Last run/);
  assert.match(on, /Next run/);
  assert.match(on, /sched-tl-label is-next/);
  assert.doesNotMatch(on, /\d+%/, "timeline never fabricates an elapsed percentage");
  const off = call(s, `scheduleViewHtml({ installed: false, enabled: false, active: false, systemd: false }, "off", "2026-12-17T10:00:00Z")`);
  assert.match(off, /class="sched-timeline" data-state="off"/);
  assert.match(off, /not scheduled/);
  assert.match(REDESIGN, /\.sched-tl-track::before \{/);
  assert.match(REDESIGN, /\.sched-timeline\[data-state="off"\] \.sched-tl-node \{/);
  const desktop = call(s, `scheduleViewHtml(null, "off", "", { desktop: true })`);
  assert.match(desktop, /data-schedule-reason="desktop"/);
  assert.match(desktop, /unavailable in the desktop app/i);
  assert.match(desktop, /linvisor --install-timer/);
  assert.doesNotMatch(desktop, /static export or unreachable API/);
  const generic = call(s, `scheduleViewHtml(null, "off")`);
  assert.match(generic, /static export or unreachable API/);
});

test("a11y: one main landmark, h2 view titles, and label-consistent interactive controls", () => {
  assert.equal((HTML.match(/<main\b/g) || []).length, 1, "exactly one main landmark");
  assert.match(HTML, /<main class="maincol">/);
  assert.doesNotMatch(HTML, /<main class="content">/, "content column is not a nested main landmark");
  for (const title of ["Security", "Infrastructure", "Performance", "Network", "History", "Reports", "Diagnostics", "System", "Schedule", "Settings"]) {
    assert.match(HTML, new RegExp(`<h2 class="vh-title">${title}</h2>`), `${title} view has an h2 title`);
  }
  assert.doesNotMatch(HTML, /<div class="vh-title">|aria-label="LinVisor — go to Overview"/);

  const s = makeSandbox();
  const card = call(s, `renderCard(${JSON.stringify({
    check: "disk", code: "disk/full", severity: "high", title: "Disk full",
    detail: "Disk is full.", evidence: "x", fix: null, provenance: "VERIFIED",
  })}, "high")`);
  const summary = (card.match(/<summary>[\s\S]*?<\/summary>/) || [""])[0];
  assert.ok(summary, "finding summary rendered");
  assert.doesNotMatch(summary, /<button\b/, "summary must not contain focusable button descendants");
  assert.match(summary, /<span class="codepill"/, "code pill remains visible/copyable without nesting a button");

  const sys = call(s, `systemFactsHtml(${JSON.stringify({
    system: { osRelease: { VERSION_ID: "45" }, kernel: "6.1", hostname: "lab", kind: "desktop", desktop: "KDE" },
    findings: [], generatedAt: "2026-12-17T10:00:00Z",
  })})`);
  assert.match(sys, /aria-label="Copy Kernel: 6.1"/, "copy control name includes its visible value");
  assert.match(sys, /aria-label="Copy Hostname: lab"/);

  assert.doesNotMatch(read("src-gui/js/ui-diagnostics.js"), /aria-label="Inspect /, "outcome rows derive their name from visible content");
});

test("polish: global shell header styling is scoped to .app-header and cannot leak into card headers", () => {
  assert.match(HTML, /<body>[\s\S]*<header class="app-header">/, "shell header carries the scoping class");
  const cssFiles = ["layout.css", "modern.css", "redesign.css", "responsive.css", "wide.css", "print.css"];
  const bareHeader = /(?<![-\w.#])header(?![\w-])/;
  for (const f of cssFiles) {
    const css = read(`src-gui/css/${f}`).replace(/\/\*[\s\S]*?\*\//g, "");
    assert.doesNotMatch(css, bareHeader, `${f}: bare header selector would style card <header> elements`);
    assert.match(css, /\.app-header/, `${f}: shell header selectors must use .app-header`);
  }
  assert.match(read("src-gui/js/ui-reports.js"), /<header class="rp-preview-head">/);
  assert.match(read("src-gui/js/ui-history-studio.js"), /<header class="hs-card-head">/);
});

test("polish: module scope strips balance the command-centre hero and keep evidence text", () => {
  const s = makeSandbox();
  const data = {
    generatedAt: "2026-12-17T10:00:00Z",
    assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "PARTIAL", counts: { selected: 2, completed: 0, partial: 1, unavailable: 1 } },
    score: null, scoreStatus: "WITHHELD", scoreReasons: ["PARTIAL_EVIDENCE"],
    checkOutcomes: [
      { check: "ssh", state: "UNAVAILABLE", reasons: [{ code: "PERMISSION_DENIED" }], evidenceComplete: false, findings: [], findingsCount: 0 },
      { check: "security", state: "PARTIAL", reasons: [{ code: "PARTIAL_EVIDENCE" }], evidenceComplete: false, findings: [], findingsCount: 0 },
    ],
    findings: [],
  };
  const sec = call(s, `moduleViewHtml("security", ${JSON.stringify(data)})`);
  assert.match(sec, /class="mod-domain-list mod-hero-strip"/);
  assert.match(sec, /Remote access/);
  assert.match(sec, /Host hardening/);
  assert.match(sec, /mod-risk-card/);
  assert.match(sec, /module-note/);
  const infraData = { ...data, checkOutcomes: [{ check: "services", state: "FINDINGS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 1 }] };
  const inf = call(s, `moduleViewHtml("infrastructure", ${JSON.stringify(infraData)})`);
  assert.match(inf, /class="mod-domain-list mod-hero-strip"/);
  assert.match(inf, /Service runtime/);
  assert.match(inf, /Scope &amp; limits|Scope & limits|module-note/);
  assert.match(REDESIGN, /\.mod-domain-list\.mod-hero-strip \{/);
  assert.match(REDESIGN, /\.mod-studio \.mod-hero-grid \{ align-items: stretch; \}/);
  assert.match(REDESIGN, /\.mod-studio \.module-note::before \{/);
});

test("polish: view motion and instrument reveal stay scoped and reduced-motion safe", () => {
  const s = makeSandbox();
  assert.doesNotThrow(() => call(s, "switchView('history')"));
  assert.match(REDESIGN, /\.view \{ animation: lv-view-in \.26s var\(--ease\); \}/);
  assert.match(REDESIGN, /\.view\.is-entering \.ui-meter-seg/);
  assert.match(REDESIGN, /@keyframes lv-bar-reveal/);
  assert.match(REDESIGN, /@media \(prefers-reduced-motion: reduce\) \{[\s\S]*?\.view \{ animation: none; \}[\s\S]*?\.view\.is-entering \.ui-meter-seg[\s\S]*?animation: none; transform: none;/);
  assert.match(REDESIGN, /\.brand:hover \.logo \{/);
  assert.match(REDESIGN, /@media \(max-width: 700px\) \{[\s\S]*?\.brand-sub \{ display: none; \}/);
});

test("polish: component CSS carries no hidden raw colours and mobile controls keep 36px targets", () => {
  assert.doesNotMatch(MODERN, /%23[0-9a-fA-F]{3,6}/, "modern.css data URIs cannot embed raw colours");
  assert.match(MODERN, /\.diag-controls select \{[\s\S]*?var\(--muted2\)[\s\S]*?background-repeat: no-repeat;/);
  assert.match(REDESIGN, /@media \(max-width: 700px\) \{[\s\S]*?\.actions button\.icon-action \{ width: 36px; height: 36px; min-height: 36px; \}/);
});
