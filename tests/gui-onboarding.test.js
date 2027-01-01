// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * First-run onboarding regressions (Community desktop guide).
 *
 * Exercises the built single-file src-gui/index.html in a stubbed browser VM:
 * first launch, persistence/subsequent launch, skip/reopen, interrupted and
 * corrupt state, success/incomplete/failure results, missing metadata,
 * keyboard/focus handling and dashboard handoff. Fixtures are synthetic.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (rel) => readFileSync(join(ROOT, rel), "utf8");
const HTML = read("src-gui/index.html");
const SCRIPT = (HTML.match(/<script>([\s\S]*?)<\/script>/) || [])[1];
const ONBOARDING_JS = read("src-gui/js/ui-onboarding.js");
const ONBOARDING_CSS = read("src-gui/css/onboarding.css");
const BUILD = read("scripts/build-gui.mjs");
assert.ok(SCRIPT && SCRIPT.length > 10000, "built dashboard script must exist");

const CAPABILITY = "ab".repeat(32);

function jsonResponse(url, body) {
  return {
    ok: true,
    status: 200,
    url: String(url),
    redirected: false,
    type: "basic",
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

function errorResponse(url, status, message) {
  return {
    ok: false,
    status,
    url: String(url),
    redirected: false,
    type: "basic",
    json: async () => ({ error: message }),
    text: async () => JSON.stringify({ error: message }),
  };
}

function makeElement(tagName, documentRef) {
  const classes = new Set();
  const attrs = {};
  const listeners = new Map();
  const el = {
    tagName: String(tagName || "div").toUpperCase(),
    hidden: false,
    disabled: false,
    value: "",
    textContent: "",
    innerHTML: "",
    open: false,
    className: "",
    dataset: {},
    style: {},
    attrs,
    children: [],
    focusCalls: 0,
    classList: {
      add(c) { classes.add(c); },
      remove(c) { classes.delete(c); },
      toggle(c, force) {
        const on = force === undefined ? !classes.has(c) : !!force;
        if (on) classes.add(c); else classes.delete(c);
        return on;
      },
      contains(c) { return classes.has(c); },
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = listeners.get(type) || [];
      const i = list.indexOf(fn);
      if (i >= 0) list.splice(i, 1);
    },
    dispatch(type, event) {
      for (const fn of [...(listeners.get(type) || [])]) fn(event);
    },
    listenerCount(type) { return (listeners.get(type) || []).length; },
    setAttribute(k, v) { attrs[k] = String(v); },
    removeAttribute(k) { delete attrs[k]; },
    getAttribute(k) { return Object.prototype.hasOwnProperty.call(attrs, k) ? attrs[k] : null; },
    focus() {
      el.focusCalls += 1;
      if (documentRef) documentRef.activeElement = el;
    },
    blur() {},
    scrollIntoView() {},
    querySelector() { return null; },
    querySelectorAll() { return []; },
    closest() { return null; },
    matches() { return false; },
    appendChild() {},
    remove() {},
    contains() { return false; },
    getClientRects() { return [{ width: 1, height: 1 }]; },
  };
  return el;
}

function makeSandbox({
  desktop = true,
  staticData = null,
  storage = null,
  throwRead = false,
  throwWrite = false,
  capability = CAPABILITY,
  fetchResponder = null,
} = {}) {
  const els = new Map();
  const documentListeners = new Map();
  const store = storage || new Map();
  const documentRef = {
    hidden: false,
    activeElement: null,
    listeners: documentListeners,
    addEventListener(type, fn) {
      if (!documentListeners.has(type)) documentListeners.set(type, []);
      documentListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = documentListeners.get(type) || [];
      const i = list.indexOf(fn);
      if (i >= 0) list.splice(i, 1);
    },
    dispatch(type, event) {
      for (const fn of [...(documentListeners.get(type) || [])]) fn(event);
    },
    getElementById(id) { return el("#" + id); },
    querySelector(sel) { return el(sel); },
    querySelectorAll() { return []; },
    createElement(tag) { return makeElement(tag, documentRef); },
    createTextNode(t) { return { textContent: String(t) }; },
    createDocumentFragment() { return makeElement("#fragment", documentRef); },
    createTreeWalker() { return { nextNode: () => false }; },
    contains() { return true; },
    documentElement: makeElement("html", null),
    body: makeElement("body", null),
  };
  const el = (sel) => {
    if (!els.has(sel)) els.set(sel, makeElement("div", documentRef));
    return els.get(sel);
  };
  el("#modal").hidden = true;
  el("#palette").hidden = true;
  el("#onboarding").hidden = true;
  documentRef.activeElement = documentRef.body;
  const fetchCalls = [];
  const location = {
    search: "",
    pathname: "/",
    protocol: desktop ? "tauri:" : "http:",
    hostname: desktop ? "tauri.localhost" : "127.0.0.1",
    origin: desktop ? "tauri://localhost" : "http://127.0.0.1:43901",
  };
  const windowObj = {
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    addEventListener: () => {},
    location,
    ...(capability ? { __LINVISOR_API_CAPABILITY__: capability } : {}),
    ...(staticData ? { __DATA__: staticData } : {}),
  };
  const localStorage = {
    getItem(k) {
      if (throwRead) throw new Error("storage read blocked");
      return store.has(k) ? store.get(k) : null;
    },
    setItem(k, v) {
      if (throwWrite) throw new Error("storage write blocked");
      store.set(k, String(v));
    },
    removeItem(k) { store.delete(k); },
  };
  const setIntervalCalls = [];
  const sandbox = {
    document: documentRef,
    window: windowObj,
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    localStorage,
    navigator: {},
    performance: { now: () => Date.now() },
    requestAnimationFrame: () => 0,
    setInterval: (...args) => { setIntervalCalls.push(args); return setIntervalCalls.length; },
    clearInterval: () => {},
    setTimeout: () => 0,
    clearTimeout: () => {},
    console,
    URL,
    URLSearchParams,
    HTMLElement: function HTMLElement() {},
    location,
    fetch: async (url, init) => {
      const call = { url: String(url), init: init || {} };
      fetchCalls.push(call);
      if (fetchResponder) return fetchResponder(call.url, call.init, fetchCalls);
      const u = call.url;
      if (u.endsWith("/checks")) return jsonResponse(u, { checks: [] });
      if (u.endsWith("/history")) return jsonResponse(u, { runs: [], comparableRuns: [] });
      if (u.includes("/api/schedule")) return jsonResponse(u, { schedule: null });
      if (u.endsWith("/report")) return jsonResponse(u, cleanCompleteReport());
      return errorResponse(u, 404, "not found");
    },
  };
  const ctx = vm.createContext(sandbox);
  vm.runInContext(SCRIPT, ctx, { filename: "gui-bundle.js" });
  return {
    ctx, sandbox, document: documentRef, el, store, fetchCalls, setIntervalCalls,
    call: (code) => vm.runInContext(code, ctx),
  };
}

const flush = async (n = 6) => {
  for (let i = 0; i < n; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

function cleanCompleteReport(overrides = {}) {
  return {
    schemaVersion: 2,
    tool: "linvisor",
    version: "0.9.2",
    generatedAt: "2026-12-17T10:00:00.000Z",
    system: {
      hostname: "lab-desktop",
      distro: "Test Linux 45",
      kernel: "6.12.0-test",
      arch: "x86_64",
      cpuModel: "Test CPU",
      cores: 8,
      memTotalBytes: 17179869184,
      desktop: "KDE",
      sessionType: "wayland",
      immutable: false,
      imageBased: false,
    },
    assessment: {
      status: "COMPLETE",
      scopeKind: "FULL",
      coverage: "FULL",
      counts: { selected: 2, applicable: 2, completed: 2, pass: 2, withFindings: 0 },
    },
    score: 100,
    scoreStatus: "AUTHORITATIVE",
    scoreReasons: [],
    checkOutcomes: [
      { check: "disk", state: "PASS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 0 },
      { check: "memory", state: "PASS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 0 },
    ],
    findings: [],
    checksRun: 2,
    checksSkipped: 0,
    ...overrides,
  };
}

function completeWithFindingsReport() {
  return cleanCompleteReport({
    score: 82,
    assessment: {
      status: "COMPLETE",
      scopeKind: "FULL",
      coverage: "FULL",
      counts: { selected: 2, applicable: 2, completed: 2, withFindings: 1, pass: 1 },
    },
    checkOutcomes: [
      { check: "disk", state: "FINDINGS", reasons: [], evidenceComplete: true, findingsCount: 1 },
      { check: "memory", state: "PASS", reasons: [], evidenceComplete: true, findingsCount: 0 },
    ],
    findings: [
      {
        id: 1, check: "disk", code: "disk/full", severity: "high",
        title: "Root filesystem is nearly full", detail: "Root is 95% full.",
        evidence: "95% /", provenance: "VERIFIED",
      },
    ],
    counts: { high: 1, medium: 0, info: 0 },
  });
}

function incompleteReport(overrides = {}) {
  return {
    schemaVersion: 2,
    tool: "linvisor",
    version: "0.9.2",
    generatedAt: "2026-12-17T10:00:00.000Z",
    system: {
      distro: "Bazzite 45",
      kernel: "7.3.5-test",
      arch: "x86_64",
      immutable: true,
      imageBased: true,
      atomicVariant: "bazzite",
      hostname: "bazzite-laptop",
      cores: 16,
    },
    assessment: {
      status: "INCOMPLETE",
      scopeKind: "FULL",
      coverage: "PARTIAL",
      counts: { selected: 4, applicable: 4, completed: 1, partial: 1, unavailable: 2, skipped: 1 },
    },
    score: null,
    scoreStatus: "WITHHELD",
    scoreReasons: ["PARTIAL_EVIDENCE", "CHECK_UNAVAILABLE"],
    checkOutcomes: [
      { check: "ssh", state: "UNAVAILABLE", reasons: [{ code: "PERMISSION_DENIED" }], evidenceComplete: false, findingsCount: 0 },
      { check: "security", state: "PARTIAL", reasons: [{ code: "PARTIAL_EVIDENCE" }], evidenceComplete: false, findingsCount: 0 },
      { check: "disk", state: "PASS", reasons: [], evidenceComplete: true, findingsCount: 0 },
      { check: "reboot", state: "NOT_APPLICABLE", reasons: [{ code: "NOT_APPLICABLE_ATOMIC" }], evidenceComplete: null, findingsCount: 0 },
    ],
    findings: [],
    checksRun: 4,
    checksSkipped: 1,
    ...overrides,
  };
}

function clickAction(s, action, extraDataset = {}) {
  const btn = {
    dataset: { onboardingAction: action, ...extraDataset },
    closest(sel) { return sel === "[data-onboarding-action]" ? btn : null; },
  };
  s.el("#onboarding").dispatch("click", {
    target: btn,
    preventDefault() {},
    stopPropagation() {},
  });
}

/* ================= static/build/distribution contract ================= */

test("onboarding build: bundle order, accessible host and theme-safe CSS", () => {
  const cssOrder = BUILD.slice(BUILD.indexOf("const CSS_ORDER"), BUILD.indexOf("const JS_ORDER"));
  const jsOrder = BUILD.slice(BUILD.indexOf("const JS_ORDER"), BUILD.indexOf("function readOrdered"));
  assert.ok(cssOrder.includes('"onboarding.css"'));
  assert.ok(cssOrder.indexOf('"redesign.css"') < cssOrder.indexOf('"onboarding.css"'));
  assert.ok(cssOrder.indexOf('"onboarding.css"') < cssOrder.indexOf('"print.css"'));
  assert.ok(jsOrder.includes('"ui-onboarding.js"'));
  assert.ok(jsOrder.indexOf('"ui-onboarding.js"') < jsOrder.indexOf('"init.js"'));
  assert.match(HTML, /<div id="onboarding" class="onboarding" hidden role="dialog" aria-modal="true" aria-labelledby="ob-title">/);
  assert.match(HTML, /<div id="onboarding-card" class="ob-card" tabindex="-1"><\/div>/);
  assert.match(HTML, /First-run welcome guide/);
  assert.match(HTML, /data-open-onboarding="welcome">Open welcome guide/);
  assert.match(HTML, /data-settings-action="open-onboarding">Open welcome guide/);
  assert.match(HTML, /id="onboarding-card"/);
  assert.doesNotMatch(ONBOARDING_CSS, /#[0-9a-fA-F]{3,8}\b/, "onboarding.css must use theme tokens, not hex colours");
  assert.doesNotMatch(ONBOARDING_CSS, /\brgba?\(/, "onboarding.css must not hardcode rgb colours");
  assert.match(ONBOARDING_CSS, /@media \(max-width: 700px\)/);
  assert.match(ONBOARDING_CSS, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(ONBOARDING_CSS, /@media print \{/);
  assert.match(ONBOARDING_CSS, /:focus-visible|ob-card:focus/);
  // No direct network/progress fabrication primitives in the guide module.
  assert.doesNotMatch(ONBOARDING_JS, /\bfetch\s*\(/, "assessment must go through fetchReport(), not raw fetch");
  assert.doesNotMatch(ONBOARDING_JS, /XMLHttpRequest|sendBeacon|WebSocket|EventSource/);
  assert.doesNotMatch(ONBOARDING_JS, /<progress|progressbar|setInterval\(/);
  assert.doesNotMatch(ONBOARDING_JS, /https?:\/\//);
});

test("onboarding package coverage: DEB/RPM/AppImage and Tauri ship the built single-file GUI", () => {
  const tauri = JSON.parse(read("src-tauri/tauri.conf.json"));
  assert.equal(tauri.build.frontendDist, "../src-gui");
  assert.equal(tauri.bundle.resources["../src-gui/index.html"], "src-gui/index.html");
  for (const manifest of [
    "packaging/linvisor.spec",
    "packaging/obs/linvisor.spec",
    "packaging/alpine/APKBUILD",
    "packaging/aur/PKGBUILD",
  ]) {
    assert.match(read(manifest), /src-gui\/index\.html/, `${manifest} must install the built dashboard`);
  }
  const release = read(".github/workflows/release.yml");
  assert.match(release, /npx tauri build -v --bundles appimage/, "AppImage bundles use the Tauri build");
  assert.match(release, /npx tauri build --bundles deb,rpm/, "DEB/RPM bundles use the Tauri build");
  assert.match(release, /check-distribution-artifacts\.mjs deb/);
  assert.match(release, /check-distribution-artifacts\.mjs rpm/);
  assert.match(release, /check-distribution-artifacts\.mjs appimage/);
  assert.match(HTML, /ONBOARDING_STORAGE_KEY = "linuxDoctor\.onboarding"/);
  assert.doesNotMatch(HTML, /<link[^>]+stylesheet/, "single-file bundle must not gain external stylesheet dependencies");
});

/* ================= first launch / lifecycle ================= */

test("first launch: welcome opens on desktop without running the diagnostic engine", () => {
  const s = makeSandbox({ desktop: true });
  assert.equal(s.call("isOnboardingOpen()"), true);
  assert.equal(s.el("#onboarding").hidden, false);
  assert.equal(s.sandbox.document.body.classList.contains("onboarding-open"), true);
  assert.equal(s.el(".wrap").getAttribute("aria-hidden"), "true");
  const card = s.el("#onboarding-card").innerHTML;
  assert.match(card, /Welcome to LinVisor/);
  assert.match(card, /Step 1 of 5/);
  assert.match(card, /Get started/);
  assert.match(card, /Skip for now/);
  assert.match(card, /role="dialog"|id="ob-title"/);
  assert.match(s.el("#onboarding").getAttribute("role") || "dialog", /dialog/);
  assert.equal(s.fetchCalls.length, 0, "no /report or /checks request before the first-assessment button");
});

test("first launch: welcome -> Your System -> Privacy & Permissions -> First Assessment -> Results", async () => {
  const s = makeSandbox({ desktop: true, fetchResponder: (url) => {
    if (url.endsWith("/checks")) return jsonResponse(url, { checks: [] });
    if (url.endsWith("/report")) return jsonResponse(url, completeWithFindingsReport());
    return errorResponse(url, 404, "not found");
  } });
  assert.equal(s.call("isOnboardingOpen()"), true);
  clickAction(s, "next");
  let card = s.el("#onboarding-card").innerHTML;
  assert.match(card, /Your System/);
  assert.match(card, /Step 2 of 5/);
  assert.match(card, /not read yet/i);
  assert.doesNotMatch(card, /lab-desktop/, "system facts are not fabricated before the assessment");
  clickAction(s, "next");
  card = s.el("#onboarding-card").innerHTML;
  assert.match(card, /Privacy &amp; Permissions/);
  assert.match(card, /Step 3 of 5/);
  assert.match(card, /Stays on this device/);
  assert.match(card, /Read-only by design/);
  assert.match(card, /Permissions stay optional/);
  assert.match(card, /no telemetry/i);
  clickAction(s, "next");
  card = s.el("#onboarding-card").innerHTML;
  assert.match(card, /Step 4 of 5/);
  assert.match(card, /Run First Assessment/);
  assert.equal(s.fetchCalls.length, 0, "navigation alone still does not scan");
  assert.match(s.store.get("linuxDoctor.onboarding"), /"step":3/);
  await s.call("onboardingRunAssessment()");
  await flush(6);
  assert.equal(s.fetchCalls.filter((c) => c.url.endsWith("/report")).length, 1);
  card = s.el("#onboarding-card").innerHTML;
  assert.match(card, /data-result-kind="complete"/);
  assert.match(card, /Assessment complete/);
  assert.match(card, /82/);
  assert.match(card, /Root filesystem is nearly full/);
  assert.match(card, /Review findings/);
  assert.match(card, /Open dashboard/);
  assert.equal(s.call("lastData.score"), 82, "dashboard report state is populated from the real result");
  assert.match(s.el("#report").innerHTML, /Root filesystem is nearly full/);
});

test("subsequent launch: completion persists and the dashboard loads normally", async () => {
  const store = new Map();
  const first = makeSandbox({ desktop: true, storage: store, fetchResponder: (url) => {
    if (url.endsWith("/checks")) return jsonResponse(url, { checks: [] });
    if (url.endsWith("/report")) return jsonResponse(url, cleanCompleteReport());
    return errorResponse(url, 404, "not found");
  } });
  first.call("onboardingSkip()");
  await flush(6);
  assert.equal(first.call("isOnboardingOpen()"), false);
  assert.equal(first.el("#onboarding").hidden, true);
  const saved = JSON.parse(store.get("linuxDoctor.onboarding"));
  assert.equal(saved.version, 1);
  assert.equal(saved.completed, true);
  assert.equal(saved.skipped, true);
  assert.equal(saved.step, 4);
  assert.equal(store.size, 1, "existing user preferences/history keys are not touched");

  const second = makeSandbox({ desktop: true, storage: store });
  assert.equal(second.call("isOnboardingOpen()"), false);
  assert.equal(second.el("#onboarding").hidden, true);
  await flush(8);
  assert.ok(second.fetchCalls.some((c) => c.url.endsWith("/report")), "normal dashboard load starts on subsequent launch");
  assert.equal(second.sandbox.document.body.classList.contains("onboarding-open"), false);
});

test("skip and reopen: review mode starts at Welcome, closes without clearing state, and preserves other preferences", async () => {
  const store = new Map([
    ["ld-theme", "dark"],
    ["ld-density", "comfortable"],
    ["linuxDoctor.autoUpdateCheck", "0"],
  ]);
  const s = makeSandbox({ desktop: true, storage: store });
  assert.equal(s.call("isOnboardingOpen()"), true);
  s.call("onboardingSkip()");
  await flush(4);
  const afterSkip = store.get("linuxDoctor.onboarding");
  assert.match(afterSkip, /"skipped":true/);
  assert.equal(store.get("ld-theme"), "dark");
  assert.equal(store.get("ld-density"), "comfortable");
  assert.equal(store.get("linuxDoctor.autoUpdateCheck"), "0");

  // Help modal exposes the reopen entry.
  s.call("openHelp()");
  assert.match(s.el("#modal-body").innerHTML, /data-open-onboarding="welcome"/);
  assert.match(s.el("#modal-body").innerHTML, /Open welcome guide/);
  // Settings shell also exposes it.
  assert.match(s.call("settingsShellHtml(false)"), /data-settings-action="open-onboarding"/);
  assert.match(s.call("settingsShellHtml(false)"), /Welcome guide/);

  s.call("openOnboarding({ review: true })");
  assert.equal(s.call("isOnboardingOpen()"), true);
  let card = s.el("#onboarding-card").innerHTML;
  assert.match(card, /Step 1 of 5/);
  assert.match(card, /Close welcome guide/);
  assert.match(card, /Welcome guide \u00b7 Replay/);
  s.call("onboardingSkip()");
  assert.equal(s.call("isOnboardingOpen()"), false);
  assert.equal(store.get("linuxDoctor.onboarding"), afterSkip, "closing a review leaves stored completion unchanged");
});

test("interrupted progress resumes, and corrupt/missing/future state fails safely back to Welcome", async () => {
  const resumeStore = new Map([
    ["linuxDoctor.onboarding", JSON.stringify({ version: 1, completed: false, skipped: false, step: 2 })],
  ]);
  const resumed = makeSandbox({ desktop: true, storage: resumeStore });
  assert.equal(resumed.call("isOnboardingOpen()"), true);
  assert.match(resumed.el("#onboarding-card").innerHTML, /Step 3 of 5/);
  assert.match(resumed.el("#onboarding-card").innerHTML, /Privacy &amp; Permissions/);
  resumed.call("onboardingNext()");
  assert.match(resumeStore.get("linuxDoctor.onboarding"), /"step":3/);
  const resumedAgain = makeSandbox({ desktop: true, storage: resumeStore });
  assert.match(resumedAgain.el("#onboarding-card").innerHTML, /Step 4 of 5/);
  assert.equal(resumedAgain.call("isOnboardingOpen()"), true);

  const corruptValues = [
    "{not json",
    "null",
    "[]",
    JSON.stringify({ version: 2, completed: true, skipped: false, step: 4 }),
    JSON.stringify({ version: 1, completed: "yes", skipped: false, step: 4 }),
    JSON.stringify({ version: 1, completed: false, skipped: true, step: 4 }),
    JSON.stringify({ version: 1, completed: false, skipped: false, step: 99 }),
    JSON.stringify({ version: 1, completed: false, skipped: false, step: 4 }),
  ];
  for (const raw of corruptValues) {
    const store = new Map([["linuxDoctor.onboarding", raw]]);
    const s = makeSandbox({ desktop: true, storage: store });
    assert.equal(s.call("isOnboardingOpen()"), true, `corrupt state still shows onboarding: ${raw}`);
    assert.match(s.el("#onboarding-card").innerHTML, /Step 1 of 5/);
    s.call("onboardingSkip()");
    const repaired = JSON.parse(store.get("linuxDoctor.onboarding"));
    assert.equal(repaired.version, 1);
    assert.equal(repaired.completed, true);
  }
  const normalizer = makeSandbox({ desktop: true });
  assert.equal(normalizer.call('onboardingNormalizeRecord("garbage").completed'), false);
  assert.equal(normalizer.call('onboardingNormalizeRecord({version:1,completed:true,skipped:false,step:4}).completed'), true);
});

test("storage failures fail safely: read/write exceptions show the guide and never crash", async () => {
  const s = makeSandbox({ desktop: true, throwRead: true, throwWrite: true });
  assert.equal(s.call("isOnboardingOpen()"), true);
  assert.match(s.el("#onboarding-card").innerHTML, /Welcome to LinVisor/);
  assert.doesNotThrow(() => s.call("onboardingSkip()"));
  assert.equal(s.call("isOnboardingOpen()"), false);
  await flush(4);
});

test("browser --web and static exports do not auto-open the desktop onboarding", async () => {
  const web = makeSandbox({ desktop: false });
  assert.equal(web.call("isOnboardingOpen()"), false);
  assert.equal(web.el("#onboarding").hidden, true);
  await flush(6);
  assert.ok(web.fetchCalls.some((c) => c.url.endsWith("/report")), "browser dashboard keeps its existing load path");

  const staticReport = cleanCompleteReport();
  const stat = makeSandbox({ desktop: true, staticData: staticReport });
  assert.equal(stat.call("isOnboardingOpen()"), false);
  assert.equal(stat.call("lastData.score"), 100);
});

/* ================= results semantics / failure ================= */

test("result model: complete, incomplete, withheld and contradictory outcomes fail closed", () => {
  const s = makeSandbox({ desktop: true });
  const complete = s.call(`onboardingResultModel(${JSON.stringify(completeWithFindingsReport())}, null)`);
  assert.equal(complete.kind, "complete");
  assert.equal(complete.score, 82);
  const completeHtml = s.call(`onboardingResultHtml(${JSON.stringify(completeWithFindingsReport())}, null, {})`);
  assert.match(completeHtml, /82/);
  assert.match(completeHtml, /\/100/);
  assert.match(completeHtml, /Root filesystem is nearly full/);
  assert.doesNotMatch(completeHtml, /withheld/i);

  const incomplete = s.call(`onboardingResultModel(${JSON.stringify(incompleteReport())}, null)`);
  assert.equal(incomplete.kind, "incomplete");
  assert.equal(incomplete.score, null);
  assert.equal(incomplete.withheldScore, true);
  const incompleteHtml = s.call(`onboardingResultHtml(${JSON.stringify(incompleteReport())}, null, {})`);
  assert.match(incompleteHtml, /data-result-kind="incomplete"/);
  assert.match(incompleteHtml, /Assessment incomplete/);
  assert.match(incompleteHtml, /Score withheld/);
  assert.match(incompleteHtml, /PARTIAL_EVIDENCE/);
  assert.match(incompleteHtml, /PERMISSION_DENIED|CHECK_UNAVAILABLE/);
  assert.match(incompleteHtml, /not a clean result/i);
  assert.doesNotMatch(incompleteHtml, /ob-score-num|All checks passed|System is healthy/i);

  const contradictory = incompleteReport({
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 2, completed: 2 } },
    score: 95,
    scoreStatus: "WITHHELD",
    scoreReasons: ["CHECK_UNAVAILABLE"],
    checkOutcomes: [{ check: "security", state: "UNAVAILABLE", reasons: [{ code: "PERMISSION_DENIED" }], evidenceComplete: false }],
    findings: [],
  });
  const withheld = s.call(`onboardingResultModel(${JSON.stringify(contradictory)}, null)`);
  assert.equal(withheld.kind, "withheld");
  assert.equal(withheld.score, null);
  const withheldHtml = s.call(`onboardingResultHtml(${JSON.stringify(contradictory)}, null, {})`);
  assert.match(withheldHtml, /data-result-kind="withheld"/);
  assert.match(withheldHtml, /Score withheld/);
  assert.match(withheldHtml, /WITHHELD/);
  assert.doesNotMatch(withheldHtml, /95\s*\/\s*100|ob-score-num/i, "withheld numeric score is never rendered");

  // Complete status + authoritative score + one incomplete outcome still fails closed.
  const mixedOutcomes = cleanCompleteReport({
    score: 99,
    checkOutcomes: [
      { check: "disk", state: "PASS", reasons: [], evidenceComplete: true },
      { check: "security", state: "UNAVAILABLE", reasons: [{ code: "PERMISSION_DENIED" }], evidenceComplete: false },
    ],
  });
  const mixed = s.call(`onboardingResultModel(${JSON.stringify(mixedOutcomes)}, null)`);
  assert.equal(mixed.kind, "withheld");
  assert.equal(mixed.score, null);
  const mixedHtml = s.call(`onboardingResultHtml(${JSON.stringify(mixedOutcomes)}, null, {})`);
  assert.match(mixedHtml, /check outcome.*incomplete or unavailable/i);
  assert.doesNotMatch(mixedHtml, /99\s*\/\s*100/);
});

test("first assessment failure: error state shows the real reason, no invented result, and retry works", async () => {
  let mode = "fail";
  const s = makeSandbox({ desktop: true, fetchResponder: (url) => {
    if (url.endsWith("/checks")) return jsonResponse(url, { checks: [] });
    if (url.endsWith("/report")) {
      if (mode === "fail") return errorResponse(url, 500, "engine <offline>");
      return jsonResponse(url, completeWithFindingsReport());
    }
    return errorResponse(url, 404, "not found");
  } });
  s.call("onboardingNext()");
  s.call("onboardingNext()");
  s.call("onboardingNext()");
  await s.call("onboardingRunAssessment()");
  await flush(4);
  let card = s.el("#onboarding-card").innerHTML;
  assert.match(card, /data-result-kind="error"/);
  assert.match(card, /Could not complete the first assessment/);
  assert.match(card, /engine &lt;offline&gt;/, "error text is escaped");
  assert.doesNotMatch(card, /<offline>/);
  assert.match(card, /No score or findings were invented/);
  assert.match(card, /Try again/);
  assert.match(s.store.get("linuxDoctor.onboarding"), /"step":3/);
  assert.equal(s.call("lastData"), null);

  mode = "ok";
  await s.call("onboardingRunAssessment()");
  await flush(4);
  card = s.el("#onboarding-card").innerHTML;
  assert.match(card, /data-result-kind="complete"/);
  assert.match(card, /82/);
  assert.match(card, /Open dashboard/);
});

test("system metadata: Bazzite facts, missing fields, unavailable metadata and escaping", () => {
  const s = makeSandbox({ desktop: true });
  const bazzite = s.call(`onboardingSystemModel(${JSON.stringify(incompleteReport())})`);
  assert.equal(bazzite.available, true);
  const rows = Object.fromEntries(bazzite.rows.map(([k, v]) => [k, v]));
  assert.equal(rows["Operating system"], "Bazzite 45");
  assert.equal(rows["Kernel"], "7.3.5-test");
  assert.equal(rows["System type"], "immutable (bazzite)");
  assert.equal(rows["Hardware"], "16 cores");
  assert.equal(rows["Session"], "Not reported");
  assert.equal(rows["Hostname"], "bazzite-laptop");
  assert.doesNotMatch(JSON.stringify(bazzite), /undefined|null/);

  const missing = s.call("onboardingSystemModel({ system: {} })");
  assert.equal(missing.available, true);
  assert.ok(missing.rows.every(([, v]) => v === "Not reported"));
  const missingHtml = s.call("onboardingSystemHtml({ system: {} }, true)");
  assert.match(missingHtml, /1 field|7 fields/);
  assert.match(missingHtml, /Nothing was filled in or guessed/);
  assert.doesNotMatch(missingHtml, /undefined|null/);

  const notRead = s.call("onboardingSystemHtml(null, false)");
  assert.match(notRead, /not read yet/i);
  assert.match(notRead, /Run First Assessment/);
  assert.doesNotMatch(notRead, /lab-desktop|Bazzite/);

  const unreported = s.call("onboardingSystemHtml({ findings: [] }, true)");
  assert.match(unreported, /System details were not reported/);
  assert.match(unreported, /did not include system metadata/);
  assert.doesNotMatch(unreported, /not read yet|waits until/i);
  assert.doesNotMatch(unreported, /undefined|null/);

  const hostile = s.call(`onboardingSystemHtml({
    system: { distro: "<img src=x onerror=alert(1)>", kernel: "6.1", hostname: "<script>bad()</script>", cores: 4 }
  }, true)`);
  assert.doesNotMatch(hostile, /<img src=x|<script>bad/);
  assert.match(hostile, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(hostile, /&lt;script&gt;bad\(\)&lt;\/script&gt;/);
});

test("dashboard integration: finishing opens the chosen view and polling starts without re-running the scan", async () => {
  const s = makeSandbox({ desktop: true, fetchResponder: (url) => {
    if (url.endsWith("/checks")) return jsonResponse(url, { checks: [] });
    if (url.endsWith("/report")) return jsonResponse(url, completeWithFindingsReport());
    return errorResponse(url, 404, "not found");
  } });
  s.call("onboardingNext()");
  s.call("onboardingNext()");
  s.call("onboardingNext()");
  await s.call("onboardingRunAssessment()");
  await flush(4);
  const reportCountBefore = s.fetchCalls.filter((c) => c.url.endsWith("/report")).length;
  clickAction(s, "finish", { openView: "checks" });
  await flush(4);
  assert.equal(s.call("isOnboardingOpen()"), false);
  assert.equal(s.fetchCalls.filter((c) => c.url.endsWith("/report")).length, reportCountBefore, "finish reuses the fetched report");
  assert.equal(s.call("activeView"), "checks");
  assert.equal(s.el("#onboarding").hidden, true);
  assert.equal(s.sandbox.document.body.classList.contains("onboarding-open"), false);
  assert.equal(s.el(".wrap").getAttribute("aria-hidden"), null);
  const saved = JSON.parse(s.store.get("linuxDoctor.onboarding"));
  assert.equal(saved.completed, true);
  assert.equal(saved.skipped, false);
});

/* ================= accessibility / keyboard ================= */

test("accessibility: dialog semantics, focus trap, Escape, and global shortcuts paused while open", () => {
  const s = makeSandbox({ desktop: true });
  const host = s.el("#onboarding");
  const card = s.el("#onboarding-card");
  assert.equal(card.getAttribute("tabindex"), "-1");
  assert.equal(host.getAttribute("aria-modal"), "true");
  assert.equal(host.getAttribute("aria-labelledby"), "ob-title");
  assert.match(host.getAttribute("aria-busy") || "", /false/);

  const first = makeElement("button", s.document);
  const last = makeElement("button", s.document);
  host.querySelectorAll = () => [first, last];
  s.document.activeElement = first;
  let prevented = false;
  host.dispatch("keydown", { key: "Tab", shiftKey: true, preventDefault() { prevented = true; }, stopPropagation() {} });
  assert.equal(prevented, true);
  assert.equal(s.document.activeElement, last, "Shift+Tab from first wraps to last");
  s.document.activeElement = last;
  prevented = false;
  host.dispatch("keydown", { key: "Tab", shiftKey: false, preventDefault() { prevented = true; }, stopPropagation() {} });
  assert.equal(prevented, true);
  assert.equal(s.document.activeElement, first, "Tab from last wraps to first");

  // Global '?' shortcut is suppressed while the guide is open.
  s.document.dispatch("keydown", {
    key: "?", preventDefault() {}, stopPropagation() {},
  });
  assert.equal(s.el("#modal").hidden, true, "keyboard help cannot open behind onboarding");

  // Escape closes/skips and persists completion.
  host.dispatch("keydown", { key: "Escape", preventDefault() {}, stopPropagation() {} });
  assert.equal(s.call("isOnboardingOpen()"), false);
  assert.equal(JSON.parse(s.store.get("linuxDoctor.onboarding")).skipped, true);
});

test("reopen from Help/Settings returns to Welcome and Escape closes without changing the saved record", async () => {
  const store = new Map([
    ["linuxDoctor.onboarding", JSON.stringify({ version: 1, completed: true, skipped: false, step: 4 })],
  ]);
  const s = makeSandbox({ desktop: true, storage: store });
  await flush(4);
  const before = store.get("linuxDoctor.onboarding");
  s.call("openHelp()");
  const helpHtml = s.el("#modal-body").innerHTML;
  assert.match(helpHtml, /data-open-onboarding="welcome">Open welcome guide/);
  // Click the Help reopen control through the delegated document listener.
  const opener = {
    dataset: {},
    classList: { contains() { return false; }, add() {}, remove() {}, toggle() {} },
    matches() { return false; },
    closest(sel) { return sel === "[data-open-onboarding]" ? opener : null; },
  };
  s.document.dispatch("click", { target: opener, preventDefault() {} });
  assert.equal(s.call("isOnboardingOpen()"), true);
  assert.match(s.el("#onboarding-card").innerHTML, /Welcome to LinVisor/);
  assert.equal(s.el("#modal").hidden, true, "help modal closes when the guide opens");
  assert.match(s.el("#onboarding-card").innerHTML, /Close welcome guide/);
  s.el("#onboarding").dispatch("keydown", { key: "Escape", preventDefault() {}, stopPropagation() {} });
  assert.equal(s.call("isOnboardingOpen()"), false);
  assert.equal(store.get("linuxDoctor.onboarding"), before);
});
