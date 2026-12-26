// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * LD-UI-002-DE — History, Reports & Settings studio regressions.
 * Isolated VM tests against the built src-gui/index.html + static contract
 * checks. No network, host probes, sudo or backend changes.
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
const STUDIO_CSS = readFileSync(join(ROOT, "src-gui", "css", "studio.css"), "utf8");
assert.ok(SCRIPT && SCRIPT.length > 10000, "built dashboard script must exist");

function makeEl() {
  const classes = new Set();
  const attrs = {};
  return {
    hidden: false, disabled: false, value: "", textContent: "", innerHTML: "", open: false,
    className: "", dataset: {}, style: {}, attrs,
    classList: {
      add(c) { classes.add(c); }, remove(c) { classes.delete(c); },
      toggle(c, f) { const on = f === undefined ? !classes.has(c) : !!f; if (on) classes.add(c); else classes.delete(c); return on; },
      contains(c) { return classes.has(c); },
    },
    addEventListener() {}, removeEventListener() {},
    setAttribute(k, v) { attrs[k] = String(v); }, removeAttribute(k) { delete attrs[k]; },
    getAttribute(k) { return attrs[k] ?? null; },
    focus() {}, scrollIntoView() {}, querySelector() { return null; }, querySelectorAll() { return []; },
    children: [], appendChild() {}, remove() {}, closest() { return null; }, matches() { return false; },
  };
}

function makeSandbox({ storage, staticData, search = "", desktop = false, historyCapture, prompt = null, fetchImpl = null, locationOrigin = null } = {}) {
  const els = new Map();
  const lists = new Map();
  const store = storage || new Map();
  const el = (sel) => { if (!els.has(sel)) els.set(sel, makeEl()); return els.get(sel); };
  const document = {
    hidden: false,
    querySelector: (sel) => el(sel),
    querySelectorAll: (sel) => lists.get(sel) || [],
    getElementById: (id) => el("#" + id),
    addEventListener: () => {},
    createElement: () => makeEl(),
    createTextNode: (t) => ({ textContent: t }),
    createDocumentFragment: () => makeEl(),
    createTreeWalker: () => ({ nextNode: () => false }),
    documentElement: makeEl(),
    body: makeEl(),
    activeElement: null,
  };
  const sandbox = {
    document,
    window: {
      matchMedia: () => ({ matches: false, addEventListener: () => {} }),
      addEventListener: () => {},
      location: null,
      ...(prompt ? { prompt } : {}),
    },
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
    navigator: {}, performance: { now: () => Date.now() }, requestAnimationFrame: () => 0,
    setInterval: () => 0, clearInterval: () => {}, setTimeout: () => 0, clearTimeout: () => {},
    console, fetch: fetchImpl || (() => Promise.resolve({ ok: false })),
    location: {
      search,
      pathname: "/",
      protocol: desktop ? "tauri:" : "http:",
      hostname: desktop ? "tauri.localhost" : "127.0.0.1",
      origin: locationOrigin ?? (desktop ? "tauri://localhost" : "http://127.0.0.1:43901"),
    },
    URL,
    URLSearchParams,
  };
  sandbox.window.location = sandbox.location;
  if (historyCapture) sandbox.history = { replaceState: (_a, _b, url) => { historyCapture.url = url; } };
  if (staticData) sandbox.window.__DATA__ = staticData;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(SCRIPT, ctx, { filename: "gui-bundle.js" });
  return { ctx, el, lists, store, sandbox };
}
const call = (s, code) => vm.runInContext(code, s.ctx);
const flush = async (n = 4) => { for (let i = 0; i < n; i += 1) await new Promise((r) => setImmediate(r)); };

/* ---------------- History fixtures ---------------- */
const identity = (ev, sc) => ({
  available: true, profileId: "desktop", systemClass: "mutable",
  evidenceIdentity: ev || "ev-identity-alpha-1234567890",
  scoreIdentity: sc || "score-identity-alpha-1234567890",
});
const completeRun = (at, score, extra = {}) => ({
  at, score, scoreStatus: "AUTHORITATIVE",
  assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 3, completed: 3 } },
  identity: identity(),
  counts: { high: 1, medium: 1, info: 1 },
  findings: [],
  methodology: 3,
  ...extra,
});

const RUN_A = completeRun("2026-12-10T10:00:00Z", 70, {
  findings: [
    { code: "disk/full", severity: "high", title: "Disk nearly full", provenance: "VERIFIED" },
    { code: "old/gone", severity: "medium", title: "Old resolved issue", provenance: "UNVERIFIED" },
  ],
});
const RUN_B = completeRun("2026-12-12T10:00:00Z", 80, {
  counts: { high: 1, medium: 0, info: 1 },
  findings: [
    { code: "disk/full", severity: "high", title: "Disk nearly full", provenance: "VERIFIED" },
    { code: "new/found", severity: "info", title: "Brand new observation", provenance: "UNVERIFIED" },
  ],
});
const INCOMPLETE = {
  at: "2026-12-13T10:00:00Z", score: null, scoreStatus: "WITHHELD", scoreReasons: ["PARTIAL_EVIDENCE"],
  assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "PARTIAL", counts: { selected: 49, completed: 1 } },
  identity: { available: false, reason: "MISSING_CHECK_METADATA" },
  counts: { high: 0, medium: 0, info: 0 }, findings: [], methodology: 3,
};
const WITHHELD = {
  at: "2026-12-14T10:00:00Z", score: null, scoreStatus: "WITHHELD", scoreReasons: ["CHECK_UNAVAILABLE"],
  assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "PARTIAL", counts: { selected: 4, completed: 4 } },
  identity: identity(), counts: { high: 0, medium: 0, info: 0 }, findings: [], methodology: 3,
};
const SUBSET = {
  at: "2026-12-15T10:00:00Z", score: 64, scoreStatus: "AUTHORITATIVE",
  assessment: { status: "COMPLETE", scopeKind: "SUBSET", coverage: "FULL", counts: { selected: 2, completed: 2 } },
  identity: identity("ev-subset", "score-subset"), counts: { high: 1, medium: 0, info: 0 },
  findings: [{ code: "disk/full", severity: "high", title: "Disk nearly full", provenance: "VERIFIED" }], methodology: 3,
};
const LEGACY = {
  at: "2026-12-09T10:00:00Z", score: 55, findings: [{ title: "Legacy finding" }],
};

/* ---------------- Reports fixtures ---------------- */
const REPORT = {
  schemaVersion: 2, tool: "linvisor", version: "0.9.2",
  generatedAt: "2026-12-17T10:00:00.000Z",
  system: { hostname: "bazzite", distro: "Bazzite 45", kernel: "7.3.6", arch: "x86_64", cores: 16, kind: "desktop", uptime: "0h 23m" },
  assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 2, completed: 2 } },
  score: 82, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
  checksRun: 2, checksSkipped: 0,
  counts: { high: 1, medium: 1, info: 0 },
  findings: [
    {
      id: 1, check: "disk", code: "disk/full", severity: "high", title: "Disk nearly full",
      detail: "Root is 96% full on 192.168.1.5 at /home/alice/data.",
      evidence: "sda2 96% used at 192.168.1.5 /home/alice",
      provenance: "VERIFIED",
    },
    {
      id: 2, check: "ssh", code: "ssh/root-login", severity: "medium", title: "SSH allows root login",
      detail: "PermitRootLogin yes", evidence: "PermitRootLogin yes", provenance: "UNVERIFIED",
    },
  ],
};
const WITHHELD_REPORT = {
  generatedAt: "2026-12-17T10:00:00.000Z",
  system: { distro: "Bazzite 45", kernel: "7.3.6" },
  assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "PARTIAL", counts: { selected: 4, completed: 1 } },
  score: null, scoreStatus: "WITHHELD", scoreReasons: ["PARTIAL_EVIDENCE"],
  findings: [],
};

/* ================= History ================= */

test("history: timeline classifies comparable, incomplete, withheld and incompatible runs", () => {
  const s = makeSandbox();
  const comparable = [RUN_A, RUN_B, LEGACY, WITHHELD, SUBSET]; // deliberately includes non-comparable entries to prove keys matter
  const strictlyComparable = [RUN_A, RUN_B];
  const html = call(s, `historyTimelineHtml(${JSON.stringify([LEGACY, RUN_A, RUN_B, INCOMPLETE, WITHHELD, SUBSET])}, ${JSON.stringify(strictlyComparable)})`);
  assert.match(html, /Assessment timeline/);
  assert.match(html, /Stored runs and comparability/);
  assert.match(html, /Only comparable runs feed the score trend and deltas/);
  assert.match(html, /never inferred from an incomplete assessment/);
  assert.match(html, /<b>6<\/b> stored runs/);
  // Summary chips: 2 comparable (A, B), 1 incomplete, 1 withheld, 2 incompatible (LEGACY, SUBSET)
  const chip = (kind) => (html.match(new RegExp(`data-history-kind="${kind}"[^>]*>.*?<b>(\\d+)</b>`)) || [])[1];
  assert.equal(chip("comparable"), "2");
  assert.equal(chip("incomplete"), "1");
  assert.equal(chip("withheld"), "1");
  assert.equal(chip("incompatible"), "2");
  // Per-run cards carry distinct labels and explanations.
  const card = (at) => {
    const marker = `data-history-run="${at}"`;
    const i = html.indexOf(marker);
    assert.ok(i >= 0, `card exists for ${at}`);
    const start = html.lastIndexOf("<li class=\"hs-item", i);
    const end = html.indexOf("</article></li>", i);
    return html.slice(start, end);
  };
  const a = card(RUN_A.at);
  assert.match(a, /hs-badge-comparable/);
  assert.match(a, /Comparable/);
  assert.match(a, /Authoritative COMPLETE FULL run/);
  assert.match(a, /70\/100/);
  const b = card(RUN_B.at);
  assert.match(b, /80\/100/);
  assert.match(b, /<b>1<\/b> new/);
  assert.match(b, /<b>1<\/b> resolved/);
  assert.match(b, /<b>1<\/b> persistent/);
  assert.match(b, /Brand new observation/);
  assert.match(b, /Old resolved issue/);
  assert.match(b, /evidence <code>ev-identity-/);
  const inc = card(INCOMPLETE.at);
  assert.match(inc, /hs-badge-incomplete/);
  assert.match(inc, /Incomplete/);
  assert.match(inc, /Score withheld/);
  assert.match(inc, /Changes not inferred from an incomplete assessment/);
  assert.doesNotMatch(inc, /<b>\d+<\/b> new/);
  const wh = card(WITHHELD.at);
  assert.match(wh, /hs-badge-withheld/);
  assert.match(wh, /Withheld/);
  assert.match(wh, /health score is withheld or unavailable/);
  const sub = card(SUBSET.at);
  assert.match(sub, /Incompatible/);
  assert.match(sub, /Subset scope/);
  assert.match(sub, /SUBSET run/);
  const leg = card(LEGACY.at);
  assert.match(leg, /Legacy format/);
  assert.match(leg, /Stored without assessment metadata/);
  assert.match(leg, /55\/100/);
  // Historical findings with provenance and evidence counts.
  assert.match(html, /Findings in this run/);
  assert.match(html, /provenance-badge verified/);
  assert.match(html, /provenance-badge unverified/);
  assert.ok(!html.includes('data-history-kind="comparable" data-history-run'), "comparable chip is summary only");
});

test("history: timeline paginates long histories and filters by comparability", () => {
  const s = makeSandbox();
  const many = Array.from({ length: 25 }, (_, i) => ({
    ...INCOMPLETE,
    at: new Date(Date.UTC(2026, 11, 1 + i, 10, 0, 0)).toISOString(),
  }));
  const html = call(s, `historyTimelineHtml(${JSON.stringify(many)}, [], null, { pageSize: 10 })`);
  assert.equal((html.match(/<li class="hs-item/g) || []).length, 10, "default view is capped to one page");
  assert.match(html, /Showing <b>10<\/b> of <b>25<\/b>/);
  assert.match(html, /data-history-more="10"/);
  assert.match(html, /15 hidden/);
  assert.match(html, /data-history-filter="all" aria-pressed="true"/);
  assert.equal((html.match(/data-history-filter="incomplete"/g) || []).length, 1, "summary filter chip appears once");
  assert.equal((html.match(/<li class="hs-item hs-kind-incomplete"/g) || []).length, 10, "visible cards are one page");

  const expanded = call(s, `historyTimelineHtml(${JSON.stringify(many)}, [], null, { pageSize: 10, visible: 25 })`);
  assert.equal((expanded.match(/<li class="hs-item/g) || []).length, 25);
  assert.match(expanded, /data-history-collapse="1"/);
  assert.doesNotMatch(expanded, /data-history-more/);

  const filtered = call(s, `historyTimelineHtml(${JSON.stringify(many)}, [], null, { filter: "incomplete" })`);
  assert.match(filtered, /data-history-filter="incomplete" aria-pressed="true"/);
  assert.match(filtered, /Showing <b>10<\/b> of <b>25<\/b> incomplete runs/);
  assert.equal((filtered.match(/<li class="hs-item/g) || []).length, 10);

  const empty = call(s, `historyTimelineHtml(${JSON.stringify(many)}, [], null, { filter: "withheld" })`);
  assert.equal((empty.match(/<li class="hs-item/g) || []).length, 0);
  assert.match(empty, /No runs match this filter/);
  assert.match(empty, /data-history-filter="withheld" aria-pressed="true"/);
});

test("history comparability: findings diff is never inferred from incomplete assessments or missing identity", () => {
  const s = makeSandbox();
  const diff = (run, prev) => JSON.parse(call(s, `JSON.stringify(historyRunDiff(${JSON.stringify(run)}, ${JSON.stringify(prev)}))`));
  const base = diff(RUN_B, RUN_A);
  assert.equal(base.supported, true);
  assert.deepEqual(base.added.map((f) => f.code), ["new/found"]);
  assert.deepEqual(base.resolved.map((f) => f.code), ["old/gone"]);
  assert.deepEqual(base.persistent.map((f) => f.code), ["disk/full"]);
  const incompleteDiff = diff(INCOMPLETE, RUN_A);
  assert.equal(incompleteDiff.supported, false);
  assert.match(incompleteDiff.reason, /incomplete assessment/);
  const noBaseline = diff(RUN_B, null);
  assert.equal(noBaseline.supported, false);
  assert.equal(noBaseline.baseline, true);
  assert.match(noBaseline.reason, /Baseline/);
  const noIdentity = { ...RUN_B, identity: { ...RUN_B.identity, available: false } };
  const niDiff = diff(noIdentity, RUN_A);
  assert.equal(niDiff.supported, false);
  assert.match(niDiff.reason, /identity is unavailable/);
  // Different evidence identity is not an evidence baseline: timeline should not compare it.
  const otherIdentity = { ...RUN_B, identity: identity("ev-other", "score-alpha") };
  const html = call(s, `historyTimelineHtml(${JSON.stringify([RUN_A, otherIdentity])}, ${JSON.stringify([RUN_A, otherIdentity])})`);
  assert.match(html, /Baseline \u2014 no earlier complete run shares this evidence identity/);
});

test("history renderTrend: comparable-only trend, distinct empty/unavailable/incompatible states", async () => {
  const s = makeSandbox();
  // empty state
  call(s, 'lastHistoryMeta = { rawRuns: 0, comparableRuns: 0, error: false }; lastHistoryRaw = []; fetchHistory = async () => [];');
  await call(s, "renderTrend()");
  assert.equal(s.el("#history").hidden, true);
  assert.equal(s.el("#history-timeline").hidden, true);
  assert.match(s.el("#history-empty").innerHTML, /is-empty/);
  assert.match(s.el("#history-empty").innerHTML, /No run history yet/);
  assert.match(s.el("#history-empty").innerHTML, /Run checks/);

  // unavailable state (fetch failed) is distinct and offers retry
  call(s, 'lastHistoryMeta = { rawRuns: 0, comparableRuns: null, error: true }; lastHistoryRaw = []; fetchHistory = async () => [];');
  await call(s, "renderTrend()");
  assert.match(s.el("#history-empty").innerHTML, /is-unavailable/);
  assert.match(s.el("#history-empty").innerHTML, /History is unavailable right now/);
  assert.match(s.el("#history-empty").innerHTML, /Retry history/);
  assert.equal(s.el("#history-timeline").hidden, true);

  // incompatible state: raw runs exist, none comparable -> empty explanation + timeline of runs
  call(s, `lastHistoryMeta = { rawRuns: 2, comparableRuns: 0, error: false }; lastHistoryRaw = ${JSON.stringify([INCOMPLETE, INCOMPLETE])}; fetchHistory = async () => [];`);
  await call(s, "renderTrend()");
  assert.equal(s.el("#history").hidden, true);
  assert.equal(s.el("#trend").innerHTML, "");
  assert.match(s.el("#history-empty").innerHTML, /is-incompatible/);
  assert.match(s.el("#history-empty").innerHTML, /No comparable runs yet/);
  assert.match(s.el("#history-empty").innerHTML, /<b>2<\/b> stored runs/);
  assert.match(s.el("#history-empty").innerHTML, /Clear history/);
  assert.equal(s.el("#history-timeline").hidden, false);
  assert.match(s.el("#history-timeline").innerHTML, /Assessment timeline/);
  assert.match(s.el("#history-timeline").innerHTML, /Incomplete/);

  // comparable trend uses ONLY the comparable series; a legacy numeric outlier is never plotted
  const outlier = { at: "2026-12-11T10:00:00Z", score: 99, findings: [] };
  call(s, `lastHistoryMeta = { rawRuns: 3, comparableRuns: 2, error: false }; lastHistoryRaw = ${JSON.stringify([RUN_A, outlier, RUN_B])}; fetchHistory = async () => ${JSON.stringify([RUN_A, RUN_B])};`);
  await call(s, "renderTrend()");
  assert.equal(s.el("#history").hidden, false);
  const trend = s.el("#trend").innerHTML;
  assert.match(trend, /Health score trend/);
  assert.ok(!/99/.test(trend), "incompatible numeric run is not plotted in comparable trend");
  assert.match(s.el("#history-timeline").innerHTML, /Incompatible/);
  assert.match(s.el("#history-timeline").innerHTML, /Legacy format/);
  assert.match(s.el("#runledger").innerHTML, /80\/100/);
});

test("history renderTrend: static export has a distinct unavailable state", async () => {
  const s = makeSandbox({ staticData: { schemaVersion: 2, version: "0.9.2", findings: [], system: {} } });
  await call(s, "renderTrend()");
  assert.equal(s.el("#history-empty").hidden, false);
  assert.match(s.el("#history-empty").innerHTML, /is-unavailable/);
  assert.match(s.el("#history-empty").innerHTML, /Static reports do not include stored run history/);
  assert.equal(s.el("#history-timeline").hidden, true);
});

test("history escaping: timeline escapes run fields, findings and identity", () => {
  const s = makeSandbox();
  const nasty = '<img src=x onerror=alert(1)>';
  const run = completeRun("2026-12-12T10:00:00Z", 80, {
    identity: { available: true, profileId: nasty, evidenceIdentity: nasty, scoreIdentity: nasty },
    findings: [{ code: nasty, severity: "high", title: nasty, provenance: nasty }],
  });
  const html = call(s, `historyTimelineHtml(${JSON.stringify([run])}, ${JSON.stringify([run])})`);
  assert.ok(!html.includes("<img src=x"));
  assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
});

/* ================= Reports ================= */

test("reports studio: preview carries assessment, findings, evidence and provenance", () => {
  const s = makeSandbox();
  const html = call(s, `reportsViewHtml(${JSON.stringify(REPORT)})`);
  assert.match(html, /Current report preview/);
  assert.match(html, /Assessment COMPLETE/);
  assert.match(html, /Scope FULL/);
  assert.match(html, /Coverage FULL/);
  assert.match(html, /82\/100/);
  assert.match(html, /authoritative/);
  assert.match(html, /Findings, evidence &amp; provenance/);
  assert.match(html, /Disk nearly full/);
  assert.match(html, /SSH allows root login/);
  assert.match(html, /provenance-badge verified/);
  assert.match(html, /provenance-badge unverified/);
  assert.match(html, /Evidence \u2014 how we detected it/);
  assert.match(html, /1 verified/);
  assert.match(html, /1 unverified/);
  assert.match(html, /2 with evidence/);
  assert.match(html, /Local, unredacted preview/);
});

test("reports studio: raw and redacted exports are labelled truthfully", () => {
  const s = makeSandbox();
  const html = call(s, `reportsViewHtml(${JSON.stringify(REPORT)})`);
  // Format cards and privacy tags.
  assert.match(html, /data-export-format="markdown" data-export-privacy="redacted"/);
  assert.match(html, /data-export-format="json" data-export-privacy="raw"/);
  assert.match(html, /data-export-format="pdf" data-export-privacy="raw"/);
  assert.match(html, /data-export-format="html" data-export-privacy="redacted" data-export-support="cli"/);
  assert.match(html, /REDACTED<\/span>/);
  assert.match(html, /RAW<\/span>/);
  assert.match(html, /REDACTED \u00b7 CLI/);
  // Markdown / HTML are redacted; JSON / PDF are raw and warn explicitly.
  assert.match(html, /Copy Markdown/);
  assert.match(html, /Save \.md file/);
  assert.match(html, /Copy raw JSON/);
  assert.match(html, /Print \/ Save PDF/);
  assert.match(html, /Not redacted\.<\/b> Includes hostname, IP addresses, paths, evidence/);
  assert.match(html, /Not redacted\.<\/b> Print output can include raw evidence/);
  assert.match(html, /Scrubs IP addresses, MAC\/UUID\/serial values, home and media paths, and common secret shapes/);
  // HTML is CLI-only and does not claim an in-browser download.
  assert.match(html, /not generated in the browser/);
  assert.match(html, /linvisor --html linvisor-report\.html/);
  assert.match(html, /CLI-only export/);
  assert.match(html, /&lt;hostname-redacted&gt;/);
  // Existing export mechanisms are reused by the studio buttons.
  assert.equal(call(s, 'reportsExportTarget("copy-md")'), "export");
  assert.equal(call(s, 'reportsExportTarget("save-md")'), "export-md-file");
  assert.equal(call(s, 'reportsExportTarget("copy-json")'), "copyjson");
  assert.equal(call(s, 'reportsExportTarget("print-pdf")'), "pdfbtn");
  assert.equal(call(s, "reportsExportTarget('copy-html-cmd')"), null);
  assert.equal(call(s, "REPORTS_HTML_COMMAND"), "linvisor --html linvisor-report.html");
});

test("reports privacy labels match actual export behavior", () => {
  const s = makeSandbox();
  const md = call(s, `reportMarkdown(${JSON.stringify(REPORT)})`);
  assert.match(md, /<ip-redacted>/);
  assert.match(md, /<user-redacted>/);
  assert.ok(!md.includes("192.168.1.5"), "Markdown scrubber removes raw IP");
  assert.ok(!md.includes("/home/alice"), "Markdown scrubber removes raw home path");
  assert.match(md, /IPs and home paths are redacted/);
  const raw = call(s, `JSON.stringify(${JSON.stringify(REPORT)})`);
  assert.ok(raw.includes("192.168.1.5"), "raw JSON is unredacted (labelled RAW)");
  assert.ok(raw.includes("/home/alice"), "raw JSON keeps paths (labelled RAW)");
});

test("reports studio: incomplete and empty states are honest; legacy/missing assessment never reads complete", () => {
  const s = makeSandbox();
  const incomplete = call(s, `reportsViewHtml(${JSON.stringify(WITHHELD_REPORT)})`);
  assert.match(incomplete, /Assessment INCOMPLETE/);
  assert.match(incomplete, /rp-assess-incomplete/);
  assert.match(incomplete, /Score withheld/);
  assert.match(incomplete, /withheld/);
  assert.doesNotMatch(incomplete, /Score withheld · withheld/);
  assert.match(incomplete, /PARTIAL_EVIDENCE/);
  assert.match(incomplete, /not a clean result/);
  assert.ok(!/\b0\/100\b/.test(incomplete), "withheld score is never shown as 0/100");
  const legacy = call(s, "reportsViewHtml({ generatedAt: '2026-12-17T10:00:00Z', system: {}, findings: [] })");
  assert.match(legacy, /Assessment UNKNOWN/);
  assert.match(legacy, /completeness cannot be confirmed/);
  assert.doesNotMatch(legacy, /Assessment COMPLETE/);
  const empty = call(s, "reportsViewHtml(null)");
  assert.match(empty, /No report loaded yet/);
  assert.doesNotMatch(empty, /data-report-action/);
});

test("reports studio: escapes interpolated report fields", () => {
  const s = makeSandbox();
  const nasty = '<img src=x onerror=alert(1)>';
  const data = {
    ...REPORT,
    system: { ...REPORT.system, hostname: nasty, distro: "<script>x</script>" },
    findings: [{ ...REPORT.findings[0], title: nasty, detail: "detail <script>bad</script>", evidence: "ev <b>raw</b>", code: nasty }],
  };
  const html = call(s, `reportsViewHtml(${JSON.stringify(data)})`);
  assert.ok(!html.includes("<img src=x"));
  assert.ok(!html.includes("<script>x"));
  assert.ok(!html.includes("<script>bad"));
  assert.ok(html.includes("&lt;img src=x onerror=alert(1)&gt;"));
  assert.match(html, /ev &lt;b&gt;raw&lt;\/b&gt;/);
});

test("reports navigation: default dropdown labels distinguish raw JSON and existing controls remain", () => {
  assert.match(HTML, /id="view-reports"/);
  assert.match(HTML, /id="reportsview"/);
  assert.match(HTML, /data-view="reports"/);
  assert.match(HTML, /id="export"/);
  assert.match(HTML, /id="export-md-file"/);
  assert.match(HTML, /id="copyjson"/);
  assert.match(HTML, /id="pdfbtn"/);
  assert.match(HTML, /Copy raw JSON/);
  assert.match(HTML, /data-report-action="copy-html-cmd"/);
});

/* ================= Settings ================= */

test("settings builders: appearance, density/layout, notifications, refresh and updates", () => {
  const s = makeSandbox();
  const appearance = call(s, 'settingsAppearanceHtml("dark", "dark")');
  for (const label of ["Auto", "Light", "Dark", "Terminal"]) assert.match(appearance, new RegExp(label));
  assert.match(appearance, /data-settings-theme="dark" aria-pressed="true"/);
  assert.match(appearance, /data-settings-theme="light" aria-pressed="false"/);
  assert.match(appearance, /ld-theme/);
  const layout = call(s, 'settingsLayoutHtml(true, "category")');
  assert.match(layout, /data-settings-density="compact" aria-pressed="true"/);
  assert.match(layout, /data-settings-density="comfortable" aria-pressed="false"/);
  assert.match(layout, /data-settings-groupby="category" aria-pressed="true"/);
  assert.match(layout, /ld-density/);
  assert.match(layout, /ld-groupby/);
  assert.match(layout, /1200px/);
  const notify = (state) => call(s, `settingsNotifyHtml(${JSON.stringify(state)})`);
  assert.match(notify("on"), /Enabled/);
  assert.match(notify("off"), /data-settings-action="notify-enable"/);
  assert.doesNotMatch(notify("on"), /notify-enable/);
  assert.match(notify("denied"), /Blocked/);
  assert.match(notify("denied"), /browser settings/);
  assert.doesNotMatch(notify("denied"), /notify-enable/);
  assert.match(notify("unavailable"), /Unsupported/);
  const refreshOn = call(s, "settingsRefreshHtml(true)");
  const refreshOff = call(s, "settingsRefreshHtml(false)");
  assert.match(refreshOn, /aria-pressed="true"/);
  assert.match(refreshOn, /Turn auto-refresh off/);
  assert.match(refreshOff, /aria-pressed="false"/);
  assert.match(refreshOff, /Turn auto-refresh on/);
  assert.match(refreshOn, /not persisted to localStorage/);
  const updates = call(s, 'settingsUpdatesHtml(true, "0.9.2")');
  assert.match(updates, /Current: <b>v0\.9\.2<\/b>/);
  assert.match(updates, /data-settings-action="update-auto-toggle" aria-pressed="true"/);
  assert.match(updates, /data-settings-action="update-check-now"/);
  assert.match(updates, /linuxDoctor\.autoUpdateCheck/);
});

test("settings builders: thresholds, ignored findings, schedule and desktop truthfulness", () => {
  const s = makeSandbox();
  assert.equal(call(s, "THRESHOLD_FIELDS.length"), 18);
  const fields = call(s, 'thresholdFieldsHtml({ diskFullPct: 88 }, { diskFullPct: 90 }, "st")');
  assert.match(fields, /id="st-diskFullPct"/);
  assert.match(fields, /data-k="diskFullPct"/);
  assert.match(fields, /value="88"/);
  assert.match(fields, /id="st-memLowRatio"/);
  const card = call(s, 'settingsThresholdsCardHtml({ diskFullPct: 88 }, { diskFullPct: 90 })');
  assert.match(card, /id="st-thresholds"/);
  assert.match(card, /data-settings-action="thresholds-save"/);
  assert.match(card, /data-settings-action="thresholds-copy"/);
  assert.match(card, /id="st-thresholds-msg"/);
  assert.match(card, /existing backend endpoint/);
  const unavailable = call(s, 'settingsThresholdsUnavailableHtml("Static export")');
  assert.match(unavailable, /data-state="unavailable"/);
  assert.match(unavailable, /Threshold editing is unavailable/);
  assert.doesNotMatch(unavailable, /data-settings-action="thresholds-save"/);

  const ig = call(s, 'settingsIgnoreCardHtml({ patterns: ["Disk noisy"], codes: ["ssh/root-login"], path: "/home/u/.config/linvisor/config.json" })');
  assert.match(ig, /Disk noisy/);
  assert.match(ig, /ssh\/root-login/);
  assert.match(ig, /data-settings-action="ignore-remove" data-ignore-kind="pattern" data-ignore-value="Disk noisy"/);
  assert.match(ig, /data-ignore-kind="code" data-ignore-value="ssh\/root-login"/);
  assert.match(ig, /\/home\/u\/\.config\/linvisor\/config\.json/);
  const igEmpty = call(s, "settingsIgnoreCardHtml({ patterns: [], codes: [], path: '/home/u/.config/linvisor/config.json' })");
  assert.match(igEmpty, /No ignored findings/);
  const igUnavailable = call(s, 'settingsIgnoreUnavailableHtml("no endpoint", true)');
  assert.match(igUnavailable, /data-state="unavailable"/);
  assert.match(igUnavailable, /Static export/);
  assert.doesNotMatch(igUnavailable, /ignore-remove/);

  // Desktop schedule: truthful unavailable, no fake controls or storage.
  const desktop = call(s, 'settingsScheduleHtml(null, { desktop: true })');
  assert.match(desktop, /data-schedule-state="unavailable"/);
  assert.match(desktop, /data-schedule-reason="desktop"/);
  assert.match(desktop, /Unavailable on desktop/);
  assert.match(desktop, /Unsupported in the desktop app/);
  assert.match(desktop, /linvisor --install-timer/);
  assert.doesNotMatch(desktop, /<input|<button/);
  assert.doesNotMatch(desktop, /data-goto-view="schedule"/);
  const staticSched = call(s, 'settingsScheduleHtml(null, { desktop: false, staticMode: true })');
  assert.match(staticSched, /Static export/);
  assert.match(staticSched, /unavailable in static exports/);
  const webSched = call(s, 'settingsScheduleHtml({ ok: true, schedule: { installed: true, enabled: true, active: true, systemd: true } }, { desktop: false })');
  assert.match(webSched, /data-schedule-state="active"/);
  assert.match(webSched, /Active/);
  assert.match(webSched, /data-goto-view="schedule"/);
  const downSched = call(s, 'settingsScheduleHtml({ ok: false }, { desktop: false })');
  assert.match(downSched, /data-schedule-state="unavailable"/);
  assert.match(downSched, /Retry schedule state/);
  const noSched = call(s, 'settingsScheduleHtml({ ok: true, schedule: { installed: false, enabled: false, active: false, systemd: true } }, { desktop: false })');
  assert.match(noSched, /data-schedule-state="off"/);
  assert.match(noSched, /Daily checks are not scheduled/);

  const desk = call(s, "settingsDesktopHtml(true, false)");
  assert.match(desk, /Desktop app/);
  assert.match(desk, /127\.0\.0\.1:17321/);
  assert.match(desk, /F11/);
  assert.match(desk, /no desktop-only persistent preferences/);
  const web = call(s, "settingsDesktopHtml(false, false)");
  assert.match(web, /Web dashboard/);
  assert.match(web, /not active here/);
  const shell = call(s, "settingsShellHtml(false)");
  for (const slot of ["st-appearance-slot", "st-layout-slot", "st-notify-slot", "st-refresh-slot", "st-updates-slot", "st-thresholds-slot", "st-ignore-slot", "st-schedule-slot", "st-desktop-slot"]) {
    assert.ok(shell.includes(`id="${slot}"`), `shell has ${slot}`);
  }
  assert.match(call(s, "settingsShellHtml(true)"), /Static report/);
});

test("settings persistence: existing localStorage keys and session controls are preserved", async () => {
  const store = new Map();
  const s = makeSandbox({ storage: store });
  // Density defaults compact when key is absent, and does not write a preference until changed.
  assert.equal(call(s, "densityIsCompact()"), true);
  assert.equal(store.has("ld-density"), false);
  call(s, 'setDensityPreference("comfortable", { persist: true })');
  assert.equal(store.get("ld-density"), "comfortable");
  assert.equal(call(s, "densityIsCompact()"), false);
  assert.equal(s.el("#densitybtn").getAttribute("aria-pressed"), "false");
  call(s, 'setDensityPreference("compact", { persist: true })');
  assert.equal(store.get("ld-density"), "compact");
  assert.equal(call(s, "densityIsCompact()"), true);

  // Theme explicit preference + validation; existing ld-theme key and markup update.
  assert.equal(call(s, 'setThemePreference("dark")'), true);
  assert.equal(store.get("ld-theme"), "dark");
  assert.equal(s.sandbox.document.documentElement.getAttribute("data-theme"), "dark");
  assert.equal(call(s, 'setThemePreference("bogus")'), false);
  assert.equal(store.get("ld-theme"), "dark");
  call(s, 'setThemePreference("terminal")');
  assert.equal(s.sandbox.document.documentElement.getAttribute("data-theme"), "terminal");
  call(s, "cycleTheme()");
  assert.equal(store.get("ld-theme"), "auto");

  // Grouping uses the existing ui-sidebar function/key.
  call(s, 'setGroupBy("category")');
  assert.equal(store.get("ld-groupby"), "category");
  assert.equal(call(s, "groupBy"), "category");

  // Auto-refresh is a session toggle (no localStorage key invented).
  call(s, "setAutoRefreshPreference(false)");
  assert.equal(call(s, "autoRefresh"), false);
  assert.equal(s.el("#autorefresh").getAttribute("aria-pressed"), "false");
  assert.equal(store.has("ld-autorefresh"), false);
  call(s, "setAutoRefreshPreference(true)");
  assert.equal(call(s, "autoRefresh"), true);

  // Updates keep the existing linuxDoctor.autoUpdateCheck key.
  assert.equal(call(s, "autoUpdateEnabled()"), false);
  call(s, "setAutoUpdate(true)");
  assert.equal(store.get("linuxDoctor.autoUpdateCheck"), "1");
  const updates = call(s, 'settingsUpdatesHtml(autoUpdateEnabled(), "0.9.2")');
  assert.match(updates, /data-settings-action="update-auto-toggle" aria-pressed="true"/);
  call(s, "setAutoUpdate(false)");
  assert.equal(store.get("linuxDoctor.autoUpdateCheck"), "0");
});

test("settings loaders: live API fills thresholds, ignore list and schedule slots", async () => {
  const s = makeSandbox();
  s.sandbox.window.__LINVISOR_API_CAPABILITY__ = "ab".repeat(32);
  s.sandbox.fetch = async (url) => {
    if (String(url).includes("thresholds")) return { ok: true, json: async () => ({ thresholds: { diskFullPct: 87 }, defaults: { diskFullPct: 90, memLowRatio: 0.15 } }) };
    if (String(url).includes("ignore")) return { ok: true, json: async () => ({ patterns: ["Disk noisy"], codes: [], path: "/home/u/.config/linvisor/config.json" }) };
    if (String(url).includes("schedule")) return { ok: true, json: async () => ({ schedule: { installed: true, enabled: true, active: true, systemd: true } }) };
    return { ok: false, json: async () => ({}) };
  };
  call(s, "renderSettingsView({ reload: true })");
  await flush(6);
  assert.match(s.el("#st-appearance-slot").innerHTML, /data-settings-theme="auto"/);
  assert.match(s.el("#st-layout-slot").innerHTML, /data-settings-density="compact"/);
  assert.match(s.el("#st-thresholds-slot").innerHTML, /id="st-diskFullPct"/);
  assert.match(s.el("#st-thresholds-slot").innerHTML, /data-settings-action="thresholds-save"/);
  assert.match(s.el("#st-ignore-slot").innerHTML, /Disk noisy/);
  assert.match(s.el("#st-ignore-slot").innerHTML, /ignore-remove/);
  assert.match(s.el("#st-schedule-slot").innerHTML, /Open Schedule &amp; automation/);
  assert.equal(s.el("#settingsview .st-shell").hidden, false);
});

test("settings static and desktop: server-backed settings report unavailable states, not fake controls", async () => {
  const staticReport = { schemaVersion: 2, version: "0.9.2", generatedAt: "2026-12-17T10:00:00Z", system: {}, findings: [] };
  const staticSandbox = makeSandbox({ staticData: staticReport });
  call(staticSandbox, "renderSettingsView({ reload: true })");
  await flush(4);
  assert.match(staticSandbox.el("#settingsview").innerHTML, /Static report/);
  assert.match(staticSandbox.el("#st-thresholds-slot").innerHTML, /Threshold editing is unavailable/);
  assert.doesNotMatch(staticSandbox.el("#st-thresholds-slot").innerHTML, /data-settings-action="thresholds-save"/);
  assert.match(staticSandbox.el("#st-ignore-slot").innerHTML, /cannot be read or removed from a static export/);
  assert.match(staticSandbox.el("#st-schedule-slot").innerHTML, /data-schedule-reason="static"/);

  const desktop = makeSandbox({ desktop: true });
  call(desktop, "renderSettingsView({ reload: true })");
  await flush(4);
  assert.match(desktop.el("#st-schedule-slot").innerHTML, /data-schedule-reason="desktop"/);
  assert.match(desktop.el("#st-schedule-slot").innerHTML, /Unavailable on desktop/);
  assert.doesNotMatch(desktop.el("#st-schedule-slot").innerHTML, /<button/);
  assert.match(desktop.el("#st-desktop-slot").innerHTML, /Desktop app/);
});

/* ================= Local API session capability ================= */

test("api session: missing or failed capability rejects before fetch (browser and desktop)", async () => {
  const browser = makeSandbox();
  const browserCalls = [];
  browser.sandbox.fetch = async (...args) => { browserCalls.push(args); return { ok: true, json: async () => ({ findings: [] }) }; };
  await flush(4);
  browserCalls.length = 0;
  await assert.rejects(() => call(browser, "fetchReport()"), /session|capability|reload/i);
  assert.equal(browserCalls.length, 0, "browser must not fetch without a capability");

  browser.sandbox.window.__LINVISOR_API_CAPABILITY__ = "cd".repeat(32);
  browser.sandbox.URL = URL;
  await assert.rejects(
    () => call(browser, 'apiFetch("https://api.github.com/repos/x/y")'),
    /authorized backend origin/i,
  );
  assert.equal(browserCalls.length, 0, "capability must never be sent to external URLs");

  const desktop = makeSandbox({ desktop: true });
  desktop.sandbox.window.__LINVISOR_API_ERROR__ = "port 17321 already in use";
  const desktopCalls = [];
  desktop.sandbox.fetch = async (...args) => { desktopCalls.push(args); return { ok: true, json: async () => ({ findings: [] }) }; };
  await assert.rejects(() => call(desktop, "fetchReport()"), /port 17321 already in use/);
  assert.equal(desktopCalls.length, 0, "desktop must not contact an unverified backend");
});

test("api session: capability goes in the header, not URLs or localStorage; re-runs use POST", async () => {
  const cap = "cd".repeat(32);
  const browser = makeSandbox();
  browser.sandbox.window.__LINVISOR_API_CAPABILITY__ = cap;
  const calls = [];
  browser.sandbox.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    return { ok: true, json: async () => ({ generatedAt: "t", system: {}, findings: [] }) };
  };
  await flush(4);
  calls.length = 0;

  await call(browser, "fetchReport()");
  await call(browser, "fetchReport({ save: true })");
  await call(browser, "fetchReport({ refresh: true })");
  assert.equal(calls.length, 3);
  assert.equal(calls[0].url, "/api/report");
  assert.equal(calls[0].init.headers["X-LinVisor-Capability"], cap);
  assert.notEqual(calls[0].init.method, "POST");
  assert.equal(calls[1].url, "/api/report");
  assert.equal(calls[1].init.method, "POST");
  assert.equal(calls[1].init.headers["X-LinVisor-Capability"], cap);
  assert.equal(calls[1].init.body, JSON.stringify({ save: true }));
  assert.equal(calls[2].init.method, "POST");
  assert.equal(calls[2].init.body, JSON.stringify({ save: false }));
  for (const c of calls) {
    assert.ok(!c.url.includes(cap), "capability must never appear in a URL");
    assert.ok(!JSON.stringify(c.init.body || "").includes(cap), "capability must never be in a request body");
  }
  for (const value of browser.store.values()) {
    assert.ok(!String(value).includes(cap), "capability must never be persisted to localStorage");
  }

  const desktop = makeSandbox({ desktop: true });
  desktop.sandbox.window.__LINVISOR_API_CAPABILITY__ = cap;
  const desktopCalls = [];
  desktop.sandbox.fetch = async (url, init) => {
    desktopCalls.push({ url: String(url), init });
    return { ok: true, json: async () => ({ generatedAt: "t", system: {}, findings: [] }) };
  };
  await call(desktop, "fetchReport()");
  await call(desktop, "fetchReport({ save: true })");
  assert.equal(desktopCalls[0].url, "http://127.0.0.1:17321/report");
  assert.equal(desktopCalls[0].init.headers["X-LinVisor-Capability"], cap);
  assert.equal(desktopCalls[1].url, "http://127.0.0.1:17321/report");
  assert.equal(desktopCalls[1].init.method, "POST");
  assert.equal(desktopCalls[1].init.headers["X-LinVisor-Capability"], cap);
});

test("api session: browser pairing prompts once, uses POST body, and initializes the dashboard", async () => {
  const cap = "ef".repeat(32);
  const calls = [];
  let prompts = 0;
  const s = makeSandbox({
    prompt: () => {
      prompts += 1;
      return "abcd-efgh-jkmn-pqrs";
    },
    fetchImpl: async (url, init) => {
      calls.push({ url: String(url), init });
      if (String(url) === "/api/pair") {
        return { ok: true, json: async () => ({ ok: true, capability: cap }) };
      }
      if (String(url) === "/api/checks") return { ok: true, json: async () => ({ checks: [] }) };
      if (String(url) === "/api/report") {
        return { ok: true, json: async () => ({ generatedAt: "t", system: {}, findings: [] }) };
      }
      return { ok: false, status: 404, text: async () => "" };
    },
  });
  await flush(8);
  assert.equal(prompts, 1, "concurrent initial dashboard requests prompt once");
  const pairCall = calls.find((c) => c.url === "/api/pair");
  assert.ok(pairCall, "pairing request sent");
  assert.equal(pairCall.init.method, "POST");
  assert.equal(pairCall.init.redirect, "error");
  assert.equal(pairCall.init.credentials, "omit");
  assert.equal(pairCall.init.referrerPolicy, "no-referrer");
  assert.equal(pairCall.init.headers["Content-Type"], "application/json");
  assert.deepEqual(JSON.parse(pairCall.init.body), { code: "abcd-efgh-jkmn-pqrs" });
  assert.ok(!Object.keys(pairCall.init.headers).some((k) => /capability/i.test(k)), "pairing request carries no capability header");
  const reportCall = calls.find((c) => c.url === "/api/report");
  assert.ok(reportCall, "dashboard loads the report after pairing");
  assert.equal(reportCall.init.headers["X-LinVisor-Capability"], cap);
  assert.equal(reportCall.init.redirect, "error");
  assert.equal(reportCall.init.credentials, "omit");
  for (const c of calls) {
    assert.ok(!c.url.includes(cap), "capability never in a URL");
    assert.ok(!c.url.includes("abcd-efgh"), "pairing code never in a URL");
    assert.ok(!String(c.init.body || "").includes(cap), "capability never in a request body");
  }
  for (const value of s.store.values()) assert.ok(!String(value).includes(cap), "capability never in localStorage");
  assert.equal(s.sandbox.window.__LINVISOR_API_CAPABILITY__, cap);
});

test("api session: pairing failures and redirected responses do not issue credentials", async () => {
  const cap = "ef".repeat(32);
  const s = makeSandbox();
  await flush(4);
  const calls = [];
  s.sandbox.window.prompt = () => "abcd-efgh-jkmn-pqrs";
  s.sandbox.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    if (String(url) === "/api/pair") {
      return { ok: false, status: 401, text: async () => JSON.stringify({ ok: false, error: "Invalid pairing code." }) };
    }
    return { ok: true, json: async () => ({ findings: [] }) };
  };
  await assert.rejects(() => call(s, "fetchReport()"), /Invalid pairing code/);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "/api/pair");
  assert.equal(s.sandbox.window.__LINVISOR_API_CAPABILITY__, undefined);
  for (const value of s.store.values()) assert.ok(!String(value).includes(cap));

  const redirectS = makeSandbox();
  await flush(4);
  redirectS.sandbox.window.prompt = () => "abcd-efgh-jkmn-pqrs";
  const redirectCalls = [];
  redirectS.sandbox.fetch = async (url, init) => {
    redirectCalls.push({ url: String(url), init });
    if (String(url) === "/api/pair") {
      return {
        ok: true,
        redirected: true,
        url: "http://127.0.0.1:43901/api/pair",
        json: async () => ({ ok: true, capability: cap }),
      };
    }
    return { ok: true, json: async () => ({ findings: [] }) };
  };
  await assert.rejects(() => call(redirectS, "fetchReport()"), /redirected/i);
  assert.equal(redirectCalls.length, 1);
  assert.equal(redirectCalls[0].url, "/api/pair");
  assert.equal(redirectS.sandbox.window.__LINVISOR_API_CAPABILITY__, undefined);
  assert.ok(!redirectCalls.some((c) => c.url === "/api/report"));

  const apiRedirect = makeSandbox();
  await flush(4);
  apiRedirect.sandbox.window.__LINVISOR_API_CAPABILITY__ = cap;
  const apiCalls = [];
  apiRedirect.sandbox.fetch = async (url, init) => {
    apiCalls.push({ url: String(url), init });
    return { ok: true, redirected: true, url: "http://127.0.0.1:43901/api/report", json: async () => ({ findings: [] }) };
  };
  await assert.rejects(() => call(apiRedirect, "fetchReport()"), /redirected/i);
  assert.equal(apiCalls.length, 1);
  assert.equal(apiCalls[0].init.redirect, "error");
  assert.equal(apiCalls[0].init.credentials, "omit");
});

test("api session: capability is restricted to the exact authorized backend origin and port", async () => {
  const cap = "ef".repeat(32);
  const browser = makeSandbox();
  await flush(4);
  browser.sandbox.window.__LINVISOR_API_CAPABILITY__ = cap;
  const browserCalls = [];
  browser.sandbox.fetch = async (url, init) => {
    browserCalls.push({ url: String(url), init });
    return { ok: true, json: async () => ({ findings: [] }) };
  };
  for (const url of [
    "http://127.0.0.1:43902/api/report",
    "http://localhost:43901/api/report",
    "http://127.0.0.1:17321/report",
    "https://127.0.0.1:43901/api/report",
    "//127.0.0.1:43901/api/report",
    "https://evil.example/api/report",
  ]) {
    await assert.rejects(() => call(browser, `apiFetch(${JSON.stringify(url)})`), /authorized backend origin/i);
  }
  assert.equal(browserCalls.length, 0, "wrong origins/ports must never receive fetch");
  await call(browser, 'apiFetch("http://127.0.0.1:43901/api/report")');
  assert.equal(browserCalls.length, 1);
  assert.equal(browserCalls[0].init.headers["X-LinVisor-Capability"], cap);
  assert.equal(browserCalls[0].init.redirect, "error");
  assert.equal(browserCalls[0].init.credentials, "omit");

  const desktop = makeSandbox({ desktop: true });
  desktop.sandbox.window.__LINVISOR_API_CAPABILITY__ = cap;
  const desktopCalls = [];
  desktop.sandbox.fetch = async (url, init) => {
    desktopCalls.push({ url: String(url), init });
    return { ok: true, json: async () => ({ findings: [] }) };
  };
  for (const url of [
    "http://127.0.0.1:17322/report",
    "http://localhost:17321/report",
    "https://127.0.0.1:17321/report",
    "http://127.0.0.1:17321.evil.example/report",
    "/report",
  ]) {
    await assert.rejects(() => call(desktop, `apiFetch(${JSON.stringify(url)})`), /authorized backend origin/i);
  }
  assert.equal(desktopCalls.length, 0, "desktop must only send to 127.0.0.1:17321");
  await call(desktop, 'apiFetch("http://127.0.0.1:17321/report")');
  assert.equal(desktopCalls.length, 1);
  assert.equal(desktopCalls[0].init.headers["X-LinVisor-Capability"], cap);
  assert.equal(desktopCalls[0].init.redirect, "error");
  assert.equal(desktopCalls[0].init.credentials, "omit");

  const offLoopback = makeSandbox();
  await flush(4);
  offLoopback.sandbox.window.__LINVISOR_API_CAPABILITY__ = cap;
  const evilLocation = {
    ...offLoopback.sandbox.location,
    protocol: "https:",
    hostname: "evil.example",
    origin: "https://evil.example",
  };
  offLoopback.sandbox.location = evilLocation;
  offLoopback.sandbox.window.location = evilLocation;
  const offCalls = [];
  offLoopback.sandbox.fetch = async (...args) => { offCalls.push(args); return { ok: true, json: async () => ({}) }; };
  await assert.rejects(() => call(offLoopback, 'apiFetch("/api/report")'), /authorized backend origin/i);
  assert.equal(offCalls.length, 0);
});

test("api session: 401 clears the in-memory capability so the next action re-pairs", async () => {
  const s = makeSandbox();
  await flush(4);
  const oldCap = "ef".repeat(32);
  s.sandbox.window.__LINVISOR_API_CAPABILITY__ = oldCap;
  let calls = 0;
  s.sandbox.fetch = async () => {
    calls += 1;
    return { ok: false, status: 401, text: async () => JSON.stringify({ error: "Unauthorized — missing or invalid session capability" }) };
  };
  await assert.rejects(() => call(s, "fetchReport()"), /Unauthorized/);
  assert.equal(calls, 1);
  assert.equal(s.sandbox.window.__LINVISOR_API_CAPABILITY__, undefined);
  assert.equal(s.store.size, 0, "no credential persisted");
});

/* ================= Navigation / shared ================= */

test("navigation: Reports and Settings join VIEWS, URL state, palette and existing views", () => {
  const capture = {};
  const s = makeSandbox({ search: "?view=reports", historyCapture: capture });
  assert.equal(call(s, "activeView"), "reports");
  assert.equal(s.el("#view-reports").hidden, false);
  assert.equal(s.el("#view-overview").hidden, true);
  const views = call(s, "VIEWS.join(',')");
  for (const v of ["overview", "security", "infrastructure", "performance", "network", "history", "reports", "checks", "system", "schedule", "settings"]) {
    assert.ok(views.includes(v), `view ${v} present`);
  }
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Reports')"));
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Settings')"));
  assert.equal(call(s, "VIEW_LABELS.reports"), "Reports");
  assert.equal(call(s, "VIEW_LABELS.settings"), "Settings");
  assert.match(HTML, /id="view-settings"/);
  assert.match(HTML, /id="settingsview"/);
  assert.match(HTML, /data-view="settings"/);
  assert.match(HTML, /id="history-timeline"/);
  // Existing compatibility routes remain.
  for (const old of ["overview", "history", "checks", "system", "schedule", "security", "infrastructure", "performance", "network"]) {
    assert.ok(views.includes(old), `preserved view ${old}`);
  }
  call(s, 'switchView("settings")');
  assert.equal(s.el("#view-settings").hidden, false);
  assert.equal(s.el("#view-reports").hidden, true);
  call(s, 'switchView("reports")');
  assert.equal(s.el("#view-reports").hidden, false);
  assert.equal(s.el("#view-settings").hidden, true);
  assert.ok(s.store.get("ld-view") === "reports");
});

test("studio CSS: token-only, responsive and brand-consistent", () => {
  for (const sel of [".hs-overview", ".hs-timeline", ".rp-studio", ".rp-export-card", ".st-shell", ".st-threshold-grid"]) {
    assert.ok(STUDIO_CSS.includes(sel), `studio.css contains ${sel}`);
  }
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(STUDIO_CSS), "studio.css must not hardcode hex colours");
  assert.ok(!/\brgba?\(/.test(STUDIO_CSS), "studio.css must not hardcode rgb/rgb colours");
  assert.match(STUDIO_CSS, /var\(--brand-primary\)/);
  assert.match(STUDIO_CSS, /var\(--panel-bg\)/);
  assert.match(STUDIO_CSS, /@media \(max-width: 1100px\)/);
  assert.match(STUDIO_CSS, /@media \(max-width: 900px\)/);
  assert.match(STUDIO_CSS, /@media \(max-width: 700px\)/);
  assert.match(HTML, /studio\.css|History, Reports & Settings studio styles/);
});
