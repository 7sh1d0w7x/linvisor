// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Overview dashboard + Diagnostics workspace regressions.
 *
 * Executes the built src-gui/index.html script in the same isolated VM style
 * as tests/gui-modules.test.js. No backend, network, sudo or host probes.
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
assert.ok(SCRIPT && SCRIPT.length > 10000, "built dashboard script must exist");

function makeEl() {
  return {
    hidden: false,
    disabled: false,
    value: "",
    textContent: "",
    innerHTML: "",
    open: false,
    className: "",
    dataset: {},
    style: {},
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    addEventListener() {},
    removeEventListener() {},
    setAttribute() {},
    removeAttribute() {},
    getAttribute() { return null; },
    focus() {},
    scrollIntoView() {},
    querySelector() { return null; },
    querySelectorAll() { return []; },
    children: [],
    appendChild() {},
    remove() {},
    closest() { return null; },
    matches() { return false; },
  };
}

function makeSandbox({ storage, staticData, search = "", historyCapture } = {}) {
  const els = new Map();
  const lists = new Map();
  const store = storage || new Map();
  const el = (sel) => {
    if (!els.has(sel)) els.set(sel, makeEl());
    return els.get(sel);
  };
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
    },
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    localStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(k, String(v)),
      removeItem: (k) => store.delete(k),
    },
    navigator: {},
    performance: { now: () => Date.now() },
    requestAnimationFrame: () => 0,
    setInterval: () => 0,
    clearInterval: () => {},
    setTimeout: () => 0,
    clearTimeout: () => {},
    console,
    fetch: () => Promise.resolve({ ok: false }),
    location: { search, pathname: "/" },
    URLSearchParams,
  };
  sandbox.window.location = sandbox.location;
  if (historyCapture) {
    sandbox.history = { replaceState: (_a, _b, url) => { historyCapture.url = url; } };
  }
  if (staticData) sandbox.window.__DATA__ = staticData;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(SCRIPT, ctx, { filename: "gui-bundle.js" });
  return { ctx, el, lists, store };
}

const call = (s, code) => vm.runInContext(code, s.ctx);
const flush = () => new Promise((r) => setImmediate(r));

const SYSTEM = {
  hostname: "lab",
  distro: "Fedora 42",
  kernel: "6.12.1",
  arch: "x86_64",
  kind: "desktop",
  cpuModel: "AMD Ryzen 7",
  cores: "16",
  memTotalBytes: 17179869184,
  desktop: "KDE",
  sessionType: "wayland",
};

const DISK_FINDING = {
  id: 1, check: "disk", code: "disk/full", severity: "high",
  title: "Disk nearly full",
  detail: "The root filesystem is 96% full. Free space soon.",
  evidence: "/dev/sda2 96% used",
  fix: "Remove old logs.",
  confidence: "high",
  urgency: "now",
  provenance: "VERIFIED",
};

const SSH_FINDING = {
  id: 2, check: "ssh", code: "ssh/root-login", severity: "medium",
  title: "SSH allows root login",
  detail: "PermitRootLogin yes is configured. Restrict it.",
  evidence: "PermitRootLogin yes",
  fix: "Set PermitRootLogin prohibit-password.",
  confidence: "high",
  provenance: "VERIFIED",
};

const UNVERIFIED_FINDING = {
  id: 9, check: "services", code: "services/failed", severity: "medium",
  title: "A service failed",
  detail: "A unit entered failed state.",
  evidence: "nginx.service failed",
  fix: "Read the journal, then restart it.",
};

const outcome = (check, state, extra = {}) => ({
  check, state, reasons: [], evidenceComplete: state === "PASS" || state === "FINDINGS",
  findings: [], findingsCount: 0, invalidFindingCount: 0, ...extra,
});

function authoritativeReport(overrides = {}) {
  return {
    schemaVersion: 2,
    tool: "linvisor",
    version: "0.9.2",
    generatedAt: "2026-12-17T10:00:00.000Z",
    system: SYSTEM,
    assessment: {
      status: "COMPLETE",
      scopeKind: "FULL",
      coverage: "FULL",
      counts: {
        selected: 8, applicable: 8, completed: 8, pass: 6, withFindings: 2,
        partial: 0, unavailable: 0,
      },
    },
    score: 82,
    scoreStatus: "AUTHORITATIVE",
    scoreReasons: [],
    scoreDelta: 4,
    previousScore: 78,
    newCount: 1,
    fixedCount: 1,
    unchanged: 2,
    identity: {
      available: true,
      profileId: "desktop",
      profileVersion: 1,
      systemClass: "mutable",
      applicabilityPolicyVersion: 1,
      scopeKind: "FULL",
      evidenceIdentity: "evidence-identity-1234567890",
      scoreIdentity: "score-identity-1234567890",
    },
    catalogVersion: "catalog-version-abcdef",
    checkOutcomes: [
      outcome("disk", "FINDINGS", { findings: [DISK_FINDING], findingsCount: 1 }),
      outcome("memory", "PASS"),
      outcome("max-map-count", "PASS"),
      outcome("network", "PASS"),
      outcome("ntp", "PASS"),
      outcome("ssh", "FINDINGS", { findings: [SSH_FINDING], findingsCount: 1 }),
      outcome("security", "PASS"),
      outcome("services", "PASS"),
    ],
    findings: [DISK_FINDING, SSH_FINDING],
    checkErrors: [],
    skippedChecks: [],
    ...overrides,
  };
}

function withheldReport(overrides = {}) {
  return {
    schemaVersion: 2,
    tool: "linvisor",
    version: "0.9.2",
    generatedAt: "2026-12-17T10:00:00.000Z",
    system: SYSTEM,
    assessment: {
      status: "INCOMPLETE",
      scopeKind: "FULL",
      coverage: "PARTIAL",
      counts: { selected: 2, applicable: 2, completed: 1, partial: 1, unavailable: 1, pass: 0, withFindings: 0 },
    },
    score: null,
    scoreStatus: "WITHHELD",
    scoreReasons: ["PARTIAL_EVIDENCE", "CHECK_UNAVAILABLE"],
    identity: { available: false, reason: "MISSING_CHECK_METADATA" },
    catalogVersion: "catalog-version-abcdef",
    checkOutcomes: [
      outcome("ssh", "PARTIAL", {
        reasons: [{ code: "PARTIAL_EVIDENCE" }],
        evidenceComplete: false,
      }),
      outcome("security", "UNAVAILABLE", {
        reasons: [{ code: "PERMISSION_DENIED" }],
        evidenceComplete: false,
      }),
    ],
    findings: [],
    ...overrides,
  };
}

test("overview: authoritative dashboard renders system, assessment, modules, priority and activity", () => {
  const s = makeSandbox();
  const data = authoritativeReport();
  const html = call(s, `overviewDashboardHtml(${JSON.stringify(data)})`);
  // System summary
  assert.match(html, /Hostname/);
  assert.match(html, /lab/);
  assert.match(html, /Fedora 42/);
  assert.match(html, /6\.12\.1/);
  assert.match(html, /x86_64/);
  assert.match(html, /desktop/);
  assert.match(html, /AMD Ryzen 7 · 16 cores · 16\.0 GB/);
  assert.match(html, /KDE · wayland/);
  assert.match(html, /2026-12-17 10:00 UTC/);
  // Assessment summary
  assert.match(html, /Assessment COMPLETE/);
  assert.match(html, /Score AUTHORITATIVE/);
  assert.match(html, /<span class="ov-score-num">82<\/span><span class="ov-score-out">\/100<\/span>/);
  assert.match(html, /Coverage/);
  assert.match(html, /FULL/);
  assert.match(html, /evidence-identity-1234567890/);
  assert.match(html, /catalog-version-abcdef/);
  assert.match(html, /<b>8<\/b> selected/);
  assert.match(html, /<b>6<\/b> passed/);
  // Module summaries (all five, derived from outcomes/findings)
  for (const label of ["Security", "Infrastructure", "Performance", "Network", "Diagnostics"]) {
    assert.match(html, new RegExp(">" + label + "<|ov-module-kicker\">" + label), `module ${label}`);
  }
  assert.match(html, /data-module="security"[^>]*data-status="attention"/);
  assert.match(html, /data-module="infrastructure"[^>]*data-status="pass"/);
  assert.match(html, /data-module="performance"[^>]*data-status="attention"/);
  assert.match(html, /data-module="network"[^>]*data-status="pass"/);
  assert.match(html, /data-module="diagnostics"[^>]*data-status="attention"/);
  assert.match(html, /data-goto-view="security"/);
  assert.match(html, /data-goto-view="infrastructure"/);
  // Priority findings
  assert.match(html, /Priority findings/);
  assert.match(html, /Disk nearly full/);
  assert.match(html, /SSH allows root login/);
  assert.match(html, /provenance-badge verified/);
  assert.doesNotMatch(html, /provenance-badge unverified/);
  // System activity
  assert.match(html, /System activity/);
  assert.match(html, /Last assessment/);
  assert.match(html, /4 since the previous comparable run \(previous 78\/100\)/);
  assert.match(html, /1 new · 1 fixed · 2 unchanged/);
  // cross-module links
  assert.match(html, /data-goto-view="history"/);
  assert.match(html, /data-goto-view="system"/);
});

test("overview: render() populates dashboard containers and keeps complete banner hidden", () => {
  const s = makeSandbox();
  call(s, `render(${JSON.stringify(authoritativeReport())})`);
  assert.match(s.el("#ov-system").innerHTML, /Hostname/);
  assert.match(s.el("#ov-system").innerHTML, /Fedora 42/);
  assert.match(s.el("#ov-assessment-body").innerHTML, /82/);
  assert.match(s.el("#ov-assessment-body").innerHTML, /AUTHORITATIVE/);
  assert.match(s.el("#ov-modules").innerHTML, /Security/);
  assert.match(s.el("#ov-modules").innerHTML, /Infrastructure/);
  assert.match(s.el("#ov-priority").innerHTML, /Disk nearly full/);
  assert.match(s.el("#ov-activity").innerHTML, /No incomplete or unavailable checks|Checks needing attention/);
  assert.equal(s.el("#assessment-banner").innerHTML, "");
  assert.equal(s.el("#assessment-banner").hidden, true);
  assert.ok(s.el("#ov-modules").innerHTML.includes("data-goto-view=\"security\""));
  assert.ok(s.el("#ov-modules").innerHTML.includes("data-goto-view=\"infrastructure\""));
});

for (const scoreStatus of ["WITHHELD", "UNAVAILABLE"]) {
  test(`overview: ${scoreStatus} score renders status and reasons, never a numeric score or clean claim`, () => {
    const s = makeSandbox();
    const data = withheldReport({ scoreStatus });
    const html = call(s, `overviewDashboardHtml(${JSON.stringify(data)})`);
    assert.match(html, /Assessment INCOMPLETE/);
    assert.match(html, new RegExp("Score " + scoreStatus.toLowerCase(), "i"));
    assert.match(html, /PARTIAL_EVIDENCE/);
    assert.match(html, /CHECK_UNAVAILABLE/);
    assert.match(html, /MISSING_CHECK_METADATA/);
    assert.doesNotMatch(html, /\d+\/100/);
    assert.doesNotMatch(html, /Everything is clean|No issues found on this machine/i);
    assert.match(html, /not a clean result/i);
    call(s, `render(${JSON.stringify(data)})`);
    assert.match(s.el("#assessment-banner").innerHTML, /Assessment INCOMPLETE/);
    assert.match(s.el("#ov-activity").innerHTML, /ssh/);
    assert.match(s.el("#ov-activity").innerHTML, /security/);
    assert.match(s.el("#ov-activity").innerHTML, /PARTIAL|UNAVAILABLE|permission denied/i);
  });
}

test("overview: incomplete assessment hides numeric score even if a number is present", () => {
  const s = makeSandbox();
  const data = withheldReport({
    score: 99,
    scoreStatus: "AUTHORITATIVE",
  });
  const html = call(s, `overviewDashboardHtml(${JSON.stringify(data)})`);
  assert.doesNotMatch(html, /99\/100/);
  assert.doesNotMatch(html, /ov-score-num/);
  assert.match(html, /Assessment INCOMPLETE/);
  assert.match(html, /not a clean result/i);
});

test("overview: empty findings with unavailable checks is never clean", () => {
  const s = makeSandbox();
  const data = withheldReport();
  const html = call(s, `overviewDashboardHtml(${JSON.stringify(data)})`);
  assert.match(html, /No findings listed/);
  assert.match(html, /incomplete|unavailable/i);
  assert.match(html, /not a clean result/i);
  assert.doesNotMatch(html, /No findings reported in this complete assessment/);
  assert.match(html, /data-module="security"[^>]*data-status="incomplete"/);
  assert.match(html, /outcome-badge partial/);
  assert.match(html, /outcome-badge unavailable/);
  // Diagnostics: empty findings still explains incomplete outcomes.
  const diag = call(s, `diagnosticsHtml(${JSON.stringify(data)}, [], {})`);
  assert.match(diag, /outcome-badge partial/);
  assert.match(diag, /outcome-badge unavailable/);
  assert.match(diag, /not a clean result/i);
  assert.doesNotMatch(diag, /outcome-badge pass/);
  assert.match(diag, /No findings listed/);
});

test("overview: module summaries are derived from actual outcomes/findings, not empty arrays", () => {
  const s = makeSandbox();
  const models = call(s, `buildOverviewModuleModels(${JSON.stringify(authoritativeReport())})`);
  assert.deepEqual(Array.from(models, (m) => m.label), ["Security", "Infrastructure", "Performance", "Network", "Diagnostics"]);
  const byKey = Object.fromEntries(models.map((m) => [m.key, m.summary]));
  assert.equal(byKey.security.status, "attention");
  assert.equal(byKey.security.stateCounts.FINDINGS, 1);
  assert.equal(byKey.security.stateCounts.PASS, 1);
  assert.equal(byKey.infrastructure.status, "pass");
  assert.equal(byKey.infrastructure.allPass, true);
  assert.equal(byKey.performance.status, "attention");
  assert.equal(byKey.performance.severityCounts.high, 1);
  assert.equal(byKey.network.status, "pass");
  assert.equal(byKey.diagnostics.status, "attention");
  assert.equal(byKey.diagnostics.totalFindings, 2);

  // Empty findings + unavailable check is not a pass.
  const unavailable = withheldReport();
  const models2 = call(s, `buildOverviewModuleModels(${JSON.stringify(unavailable)})`);
  const sec2 = models2.find((m) => m.key === "security");
  assert.equal(sec2.summary.status, "incomplete");
  assert.equal(sec2.summary.allPass, false);
  assert.ok(sec2.summary.stateCounts.PARTIAL || sec2.summary.stateCounts.UNAVAILABLE);

  // A module with no evidence at all reports no data, never pass/complete.
  const empty = call(s, `buildOverviewModuleModels(${JSON.stringify({ findings: [], checkOutcomes: [] })})`);
  const perf = empty.find((m) => m.key === "performance");
  assert.equal(perf.summary.noData, true);
  assert.equal(perf.summary.status, "unknown");
  assert.notEqual(perf.summary.status, "pass");
});

function diagnosticCatalog() {
  return [
    { id: "alpha", title: "Alpha Disk", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "beta", title: "Beta Network", category: "network", appliesTo: ["desktop"], appliesHere: true },
    { id: "gamma", title: "Gamma Service", category: "software", appliesTo: ["desktop"], appliesHere: false },
  ];
}

function diagnosticReport(overrides = {}) {
  return {
    assessment: {
      status: "INCOMPLETE",
      scopeKind: "FULL",
      coverage: "PARTIAL",
      counts: { selected: 3, applicable: 2, completed: 1, partial: 1 },
    },
    score: null,
    scoreStatus: "WITHHELD",
    scoreReasons: ["PARTIAL_EVIDENCE"],
    checkOutcomes: [
      outcome("alpha", "FINDINGS", {
        findings: [{
          id: 1, check: "alpha", code: "alpha/full", severity: "high",
          title: "Alpha quota exceeded", detail: "Disk quota exceeded on /var.",
          evidence: "quota output", fix: "Free space.", provenance: "VERIFIED",
        }],
        findingsCount: 1,
      }),
      outcome("beta", "PARTIAL", { reasons: [{ code: "PARTIAL_EVIDENCE" }], evidenceComplete: false }),
      outcome("gamma", "NOT_APPLICABLE", { reasons: [{ code: "NOT_APPLICABLE_PROFILE" }], evidenceComplete: false }),
    ],
    findings: [{
      id: 1, check: "alpha", code: "alpha/full", severity: "high",
      title: "Alpha quota exceeded", detail: "Disk quota exceeded on /var.",
      evidence: "quota output", fix: "Free space.", provenance: "VERIFIED",
    }],
    ...overrides,
  };
}

test("diagnostics: search covers check names, identifiers and finding text", () => {
  const s = makeSandbox();
  const data = diagnosticReport();
  const catalog = diagnosticCatalog();
  const model = call(s, `buildDiagnosticModel(${JSON.stringify(data)}, ${JSON.stringify(catalog)})`);
  assert.equal(model.checks.length, 3);
  const byName = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { query: "network" })`);
  assert.deepEqual(Array.from(byName.checks, (c) => c.id), ["beta"]);
  const byId = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { query: "gamma" })`);
  assert.deepEqual(Array.from(byId.checks, (c) => c.id), ["gamma"]);
  const byFinding = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { query: "quota" })`);
  assert.deepEqual(Array.from(byFinding.checks, (c) => c.id), ["alpha"]);
  assert.deepEqual(Array.from(byFinding.findings, (f) => f.code), ["alpha/full"]);
  const misses = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { query: "nothing-matches" })`);
  assert.equal(misses.checks.length, 0);
  assert.equal(misses.findings.length, 0);
});

test("diagnostics: severity/outcome filters and severity/status/category sorting", () => {
  const s = makeSandbox();
  const data = diagnosticReport();
  const catalog = [
    { id: "alpha", title: "Alpha Disk", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "beta", title: "Beta Network", category: "network", appliesTo: ["desktop"], appliesHere: true },
    { id: "gamma", title: "Gamma Service", category: "software", appliesTo: ["desktop"], appliesHere: false },
    { id: "delta", title: "Delta Pass", category: "performance", appliesTo: ["desktop"], appliesHere: true },
  ];
  data.checkOutcomes.push(outcome("delta", "PASS"));
  const model = call(s, `buildDiagnosticModel(${JSON.stringify(data)}, ${JSON.stringify(catalog)})`);

  const high = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { severity: "high" })`);
  assert.deepEqual(Array.from(high.checks, (c) => c.id), ["alpha"]);
  assert.deepEqual(Array.from(high.findings, (f) => f.code), ["alpha/full"]);

  const partial = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { outcome: "PARTIAL" })`);
  assert.deepEqual(Array.from(partial.checks, (c) => c.id), ["beta"]);

  const pass = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { outcome: "PASS" })`);
  assert.deepEqual(Array.from(pass.checks, (c) => c.id), ["delta"]);

  const bySeverity = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { sort: "severity" })`);
  assert.equal(bySeverity.checks[0].id, "alpha", "high finding sorts before pass checks");
  assert.deepEqual(Array.from(bySeverity.checks, (c) => c.id), ["alpha", "beta", "delta", "gamma"]);

  const byCategory = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { sort: "category" })`);
  const cats = Array.from(byCategory.groups, (g) => g.category);
  assert.deepEqual(cats, ["system", "software", "network", "performance"]);

  const byStatus = call(s, `filterDiagnosticModel(${JSON.stringify(model)}, { sort: "status" })`);
  assert.ok(byStatus.checks.findIndex((c) => c.id === "beta") < byStatus.checks.findIndex((c) => c.id === "delta"));
});

test("diagnostics: every supported check outcome stays distinct in model and HTML", () => {
  const s = makeSandbox();
  const states = [
    ["c_pass", "PASS", "PASS"],
    ["c_findings", "FINDINGS", "FINDINGS"],
    ["c_partial", "PARTIAL", "PARTIAL"],
    ["c_unavail", "UNAVAILABLE", "UNAVAILABLE"],
    ["c_skipped", "SKIPPED", "SKIPPED"],
    ["c_na", "NOT_APPLICABLE", "NOT APPLICABLE"],
    ["c_unknown", "UNKNOWN", "UNKNOWN"],
    ["c_invalid", "INVALID_RESULT", "INVALID RESULT"],
    ["c_error", "ERROR", "ERROR"],
    ["c_timeout", "TIMEOUT", "TIMEOUT"],
    ["c_aborted", "ABORTED", "ABORTED"],
  ];
  const catalog = states.map(([id], i) => ({
    id, title: "Check " + id, category: "system", appliesTo: ["desktop"], appliesHere: true,
  }));
  const outcomes = states.map(([id, state]) => outcome(id, state, {
    reasons: state === "PARTIAL" ? [{ code: "PARTIAL_EVIDENCE" }] : [],
  }));
  const finding = {
    id: 1, check: "c_findings", code: "c_findings/x", severity: "medium",
    title: "A finding", detail: "Finding text.", provenance: "VERIFIED",
  };
  const data = {
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 11, applicable: 11, completed: 11 } },
    score: 90, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: outcomes,
    findings: [finding],
  };
  const model = call(s, `buildDiagnosticModel(${JSON.stringify(data)}, ${JSON.stringify(catalog)})`);
  for (const [id, state] of states) {
    assert.equal(model.checkById.get(id).state, state, `${id} state`);
  }
  const html = call(s, `diagnosticsHtml(${JSON.stringify(data)}, ${JSON.stringify(catalog)}, {})`);
  for (const [, , label] of states) {
    assert.ok(html.includes(label), `missing outcome label ${label}`);
  }
  const badgeClasses = ["pass", "findings", "partial", "unavailable", "skipped", "not-applicable", "unknown", "invalid", "error", "timeout", "aborted"];
  for (const cls of badgeClasses) {
    assert.ok(html.includes("outcome-badge " + cls), `missing distinct class ${cls}`);
  }
  assert.match(html, /Check outcomes/);
  assert.match(html, /Findings/);
  assert.ok(html.indexOf('aria-label="Findings"') < html.indexOf('aria-label="Check outcomes"'),
    "Findings appear first so warnings are visible before the full outcomes list");
  assert.doesNotMatch(html, />clean</i);
});

test("diagnostics: section jumps and attention-first collapsible category groups", () => {
  const s = makeSandbox();
  const data = diagnosticReport();
  const catalog = [
    ...diagnosticCatalog(),
    { id: "delta", title: "Delta Pass", category: "performance", appliesTo: ["desktop"], appliesHere: true },
  ];
  data.checkOutcomes.push(outcome("delta", "PASS"));
  const html = call(s, `diagnosticsHtml(${JSON.stringify(data)}, ${JSON.stringify(catalog)}, {})`);
  assert.match(html, /class="view-jump"/);
  for (const id of ["diag-sec-coverage", "diag-sec-findings", "diag-sec-outcomes"]) {
    assert.ok(html.includes(`id="${id}"`), `diagnostics target ${id}`);
    assert.ok(html.includes(`data-jump-target="${id}"`), `diagnostics jump ${id}`);
  }
  assert.match(html, /<details class="diag-group" data-category="system" open>/);
  assert.match(html, /<details class="diag-group" data-category="network" open>/);
  assert.match(html, /<details class="diag-group" data-category="software">/, "NOT_APPLICABLE-only category starts collapsed");
  assert.match(html, /<summary class="diag-group-head">/);
});

test("diagnostics: detail renders all eight sections, evidence, provenance and remediation truthfully", () => {
  const s = makeSandbox();
  const data = diagnosticReport();
  const catalog = diagnosticCatalog();
  const html = call(s, `diagnosticDetailHtml(${JSON.stringify(data)}, "alpha", "alpha/full", ${JSON.stringify(catalog)})`);
  for (let i = 1; i <= 8; i += 1) {
    assert.match(html, new RegExp(i + "\\. "), `section ${i}`);
  }
  assert.match(html, /What was checked/);
  assert.match(html, /Alpha Disk/);
  assert.match(html, /What was observed/);
  assert.match(html, /FINDINGS/);
  assert.match(html, /Alpha quota exceeded/);
  assert.match(html, /Disk quota exceeded/);
  assert.match(html, /\/dev\/sda2|quota output/);
  assert.match(html, /evidence-flag|Evidence complete/);
  assert.match(html, /provenance-badge verified/);
  assert.match(html, /VERIFIED/);
  assert.match(html, /Severity:<\/b> High severity/);
  assert.match(html, /Recommended next step/);
  assert.match(html, /Copy fix/);
  assert.match(html, /verified remediation suggestion/i);
  assert.match(html, /data-diag-detail-close/);

  // PASS check with no findings: no fabricated evidence/remediation/provenance.
  const pass = diagnosticReport({
    checkOutcomes: [outcome("alpha", "PASS")],
    findings: [],
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 1, applicable: 1, completed: 1, pass: 1 } },
    score: 100, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
  });
  const passHtml = call(s, `diagnosticDetailHtml(${JSON.stringify(pass)}, "alpha", "", ${JSON.stringify(catalog)})`);
  assert.match(passHtml, /PASS/);
  assert.match(passHtml, /The check reported complete evidence/);
  assert.match(passHtml, /No finding attached/);
  assert.match(passHtml, /No finding selected; remediation availability is reported per finding/);
  assert.doesNotMatch(passHtml, /provenance-badge verified|Copy fix/);

  // Missing evidence is stated, not invented.
  const noEvidence = {
    findings: [{
      id: 1, check: "alpha", code: "alpha/noev", severity: "medium",
      title: "No evidence finding", detail: "Detail only.", provenance: "VERIFIED",
    }],
    checkOutcomes: [outcome("alpha", "FINDINGS", {
      findings: [{
        id: 1, check: "alpha", code: "alpha/noev", severity: "medium",
        title: "No evidence finding", detail: "Detail only.", provenance: "VERIFIED",
      }],
      findingsCount: 1,
    })],
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 1, applicable: 1, completed: 1, withFindings: 1 } },
    score: 85, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
  };
  const noEvHtml = call(s, `diagnosticDetailHtml(${JSON.stringify(noEvidence)}, "alpha", "alpha/noev", ${JSON.stringify(catalog)})`);
  assert.match(noEvHtml, /No evidence supplied for this finding/);
  assert.match(noEvHtml, /No automated remediation was supplied/);
});

test("diagnostics: missing provenance and legacy payloads stay UNVERIFIED/UNKNOWN", () => {
  const s = makeSandbox();
  const catalog = [{ id: "services", title: "Failed services", category: "software", appliesTo: ["desktop"], appliesHere: true }];
  const legacy = {
    schemaVersion: 1,
    findings: [UNVERIFIED_FINDING],
    // no checkOutcomes / assessment / scoreStatus
  };
  const model = call(s, `buildDiagnosticModel(${JSON.stringify(legacy)}, ${JSON.stringify(catalog)})`);
  const rec = model.checkById.get("services");
  assert.equal(rec.state, "UNKNOWN");
  assert.equal(rec.legacy, true);
  assert.match(rec.outcome.reasons[0].code, /LEGACY_NO_COMPLETENESS_CLAIM/);
  const diag = call(s, `diagnosticsHtml(${JSON.stringify(legacy)}, ${JSON.stringify(catalog)}, {})`);
  assert.match(diag, /outcome-badge unknown/);
  assert.match(diag, /provenance-badge unverified/);
  assert.match(diag, /legacy/);
  assert.doesNotMatch(diag, /outcome-badge pass/);
  const detail = call(s, `diagnosticDetailHtml(${JSON.stringify(legacy)}, "services", "services/failed", ${JSON.stringify(catalog)})`);
  assert.match(detail, /provenance-badge unverified/);
  assert.match(detail, /Provenance is missing \(legacy finding\); treated as UNVERIFIED/);
  assert.match(detail, /Copy suggestion/);
  assert.doesNotMatch(detail, />Copy fix</);
  assert.match(detail, /Completeness metadata was not supplied/);
  // Overview legacy: no clean claim, legacy modules incomplete/unknown.
  const overview = call(s, `overviewDashboardHtml(${JSON.stringify(legacy)})`);
  assert.match(overview, /Assessment Not reported|Assessment status unavailable/i);
  assert.doesNotMatch(overview, /Everything is clean|No findings reported in this complete assessment/i);
  assert.match(overview, /not a clean result|No findings listed/i);
  const mods = call(s, `buildOverviewModuleModels(${JSON.stringify(legacy)})`);
  for (const m of mods) {
    assert.notEqual(m.summary.status, "pass", `${m.key} legacy must not pass`);
    assert.notEqual(m.summary.status, "complete", `${m.key} legacy must not be complete`);
  }
});

test("navigation: legacy view ids, diagnostics alias, detail links and palette stay compatible", async () => {
  const capture = {};
  const s = makeSandbox({ search: "?view=diagnostics", historyCapture: capture });
  assert.equal(call(s, "activeView"), "checks");
  assert.equal(s.el("#view-checks").hidden, false);
  assert.equal(s.el("#view-overview").hidden, true);
  assert.equal(call(s, "readUrlState().view"), "checks");
  await flush();
  assert.match(s.el("#checksview").innerHTML, /All checks/);
  assert.match(s.el("#checksview").innerHTML, /Check outcomes/);
  assert.match(s.el("#checksview").innerHTML, /Findings/);

  for (const old of ["overview", "history", "checks", "system", "schedule", "security", "infrastructure"]) {
    call(s, `switchView(${JSON.stringify(old)})`);
    assert.equal(s.el("#view-" + old).hidden, false, `${old} view remains accessible`);
  }
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Diagnostics')"));
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Security')"));
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Infrastructure')"));
  // Built template carries cross-workspace links and keeps legacy data-view ids.
  assert.match(HTML, /data-goto-view="security"/);
  assert.match(HTML, /data-goto-view="infrastructure"/);
  assert.match(HTML, /data-open-export/);
  assert.match(HTML, /data-view="overview"/);
  assert.match(HTML, /data-view="checks"/);
  assert.match(HTML, /data-view="schedule"/);
  assert.match(HTML, /id="diag-search"/);
  assert.match(HTML, /id="diag-outcome"/);
  assert.match(HTML, /id="diagdetail"/);

  // Opening a priority finding switches to Diagnostics and pins its detail.
  call(s, `render(${JSON.stringify(authoritativeReport())})`);
  call(s, 'openDiagnosticDetail("disk", "disk/full")');
  assert.equal(call(s, "activeView"), "checks");
  assert.equal(s.el("#diagdetail").hidden, false);
  assert.match(s.el("#diagdetail").innerHTML, /Disk space/);
  assert.match(s.el("#diagdetail").innerHTML, /Disk nearly full/);
});

test("themes: dashboard/diagnostics CSS uses the shared theme tokens and responsive/wide rules", () => {
  const css = readFileSync(join(ROOT, "src-gui", "css", "workspaces.css"), "utf8");
  assert.match(css, /\.ovdash/);
  assert.match(css, /\.diag-controls/);
  assert.match(css, /\.diag-detail/);
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(css), "workspaces.css should not hardcode hexadecimal colors");
  assert.ok(!/rgb\(|rgba\(/.test(css), "workspaces.css should use shared theme variables");
  assert.match(css, /@media \(max-width: 900px\)/);
  assert.match(css, /@media \(max-width: 700px\)/);
  assert.match(css, /html\.wide #view-checks \.diag-layout/);
  assert.match(css, /var\(--accent\)/);
  // Theme tokens still present for all three themes (official logo-derived palette).
  for (const token of [':root {', ':root[data-theme="light"]', ':root[data-theme="terminal"]']) {
    assert.ok(HTML.includes(token), `built dashboard missing ${token}`);
  }
  assert.match(HTML, /--accent: #55B5FF/);
  assert.match(HTML, /--accent: #006BD1/);
  assert.match(HTML, /--accent2: #7DC8FF/);
});


test("overview verdict: plain-language answer first, withheld reason explained without jargon", () => {
  const s = makeSandbox();
  const auth = authoritativeReport();
  const authHtml = call(s, `overviewDashboardHtml(${JSON.stringify(auth)})`);
  assert.match(authHtml, /data-verdict="critical"/);
  assert.match(authHtml, /Needs attention now/);
  assert.match(authHtml, /1 high-priority issue and 1 warning found/);
  assert.match(authHtml, /Assessment complete/);
  assert.match(authHtml, /score 82\/100/);

  const withheld = withheldReport();
  const withheldHtml = call(s, `overviewDashboardHtml(${JSON.stringify(withheld)})`);
  assert.match(withheldHtml, /data-verdict="warn"/);
  assert.match(withheldHtml, /Cannot confirm the machine is healthy/);
  assert.match(withheldHtml, /not a clean result/);
  assert.match(withheldHtml, /1 partial · 1 unavailable/);
  assert.match(withheldHtml, /health score is withheld/);
  assert.doesNotMatch(withheldHtml, /\d+\/100/);

  const mediumOnly = withheldReport({
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 1, applicable: 1, completed: 1, withFindings: 1 } },
    score: 88, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: [outcome("ssh", "FINDINGS", { findings: [SSH_FINDING], findingsCount: 1 })],
    findings: [SSH_FINDING],
  });
  const medHtml = call(s, `overviewDashboardHtml(${JSON.stringify(mediumOnly)})`);
  assert.match(medHtml, /Issues need review/);
  assert.match(medHtml, /1 warning found, with no high-priority issues/);
  assert.match(medHtml, /score 88\/100/);

  const clean = withheldReport({
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 1, applicable: 1, completed: 1, pass: 1 } },
    score: 100, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: [outcome("disk", "PASS")],
    findings: [],
  });
  const cleanHtml = call(s, `overviewDashboardHtml(${JSON.stringify(clean)})`);
  assert.match(cleanHtml, /data-verdict="ok"/);
  assert.match(cleanHtml, /No problems found/);
  assert.match(cleanHtml, /score 100\/100/);
});

test("overview/sidebar/history polish: withheld score never reads as clean and history has an empty state", async () => {
  const s = makeSandbox();
  const withheld = withheldReport();
  call(s, `render(${JSON.stringify(withheld)})`);
  // Drain the render-triggered background history refresh before pinning a
  // synthetic history state below.
  for (let i = 0; i < 4; i += 1) await new Promise((r) => setImmediate(r));
  assert.match(s.el("#sb-breakdown").innerHTML, /Score withheld — no penalty breakdown/i);
  assert.doesNotMatch(s.el("#sb-breakdown").innerHTML, /No score penalties/);
  assert.match(s.el("#sb-sevnav").innerHTML, /assessment not complete/i);
  assert.doesNotMatch(s.el("#sb-sevnav").innerHTML, /Nothing needs attention/);
  // Counts live in the assessment banner once instead of being repeated in the body.
  assert.match(s.el("#assessment-banner").innerHTML, /<b>2<\/b> selected/);
  assert.doesNotMatch(s.el("#ov-assessment-body").innerHTML, /Assessment counts/);

  // Withheld health score is explicit on the System view, not a bare dash.
  const sys = call(s, `systemFactsHtml(${JSON.stringify(withheld)})`);
  assert.match(sys, /Health score<\/span><span class="sysfact-v">.*withheld/i);

  // History: stored runs exist but none are comparable -> explain instead of blank.
  call(s, 'lastHistoryMeta = { rawRuns: 5, comparableRuns: 0, error: false };');
  call(s, 'fetchHistory = async () => [];');
  await call(s, 'renderTrend()');
  assert.equal(s.el("#history").hidden, true);
  assert.equal(s.el("#trend").innerHTML, "");
  assert.equal(s.el("#history-empty").hidden, false);
  assert.match(s.el("#history-empty").innerHTML, /No comparable runs yet/);
  assert.match(s.el("#history-empty").innerHTML, /<b>5<\/b> stored runs/);
  assert.match(s.el("#history-empty").innerHTML, /Clear history/);

  // No runs at all -> actionable empty state, still not a blank page.
  call(s, 'lastHistoryMeta = { rawRuns: 0, comparableRuns: 0, error: false };');
  await call(s, 'renderTrend()');
  assert.match(s.el("#history-empty").innerHTML, /No run history yet/);
  assert.match(s.el("#history-empty").innerHTML, /Run checks/);
});

test("layout: all workspaces share one wide content width and the history empty container is present", () => {
  const css = readFileSync(join(ROOT, "src-gui", "css", "workspaces.css"), "utf8");
  assert.match(css, /html\.wide \.maincol > \.view \{ max-width: 1280px/);
  assert.match(css, /html\.wide #view-checks \.diag-layout\.has-detail/);
  assert.match(css, /@media \(max-width: 700px\)[\s\S]*\.sysfact \{ flex-direction: column/);
  assert.match(HTML, /id="history-empty"/);
  assert.match(HTML, /class="ov-findings-head"/);
  assert.match(HTML, /<details id="overview-full-report" class="ov-full-report">/);
  assert.match(HTML, /id="diagdetail"/);
});

test("escaping: overview and diagnostics escape interpolated findings, evidence and system fields", () => {
  const s = makeSandbox();
  const nasty = "<img src=x onerror=alert(1)>";
  const finding = {
    ...DISK_FINDING,
    title: nasty,
    detail: "Detail <script>alert(1)</script>.",
    evidence: "evidence <b>raw</b>",
    fix: "fix <bad>",
  };
  const data = authoritativeReport({
    system: { ...SYSTEM, hostname: "<b>host</b>", distro: "<script>x</script>" },
    findings: [finding],
    checkOutcomes: [outcome("disk", "FINDINGS", { findings: [finding], findingsCount: 1 })],
  });
  const overview = call(s, `overviewDashboardHtml(${JSON.stringify(data)})`);
  assert.ok(!overview.includes("<img src=x"));
  assert.ok(!overview.includes("<script>x"));
  assert.match(overview, /&lt;b&gt;host&lt;\/b&gt;/);
  const diag = call(s, `diagnosticsHtml(${JSON.stringify(data)}, [], {})`);
  assert.ok(!diag.includes("<img src=x"));
  assert.ok(!diag.includes("<script>alert"));
  assert.match(diag, /&lt;img src=x onerror=alert\(1\)&gt;/);
  const detail = call(s, `diagnosticDetailHtml(${JSON.stringify(data)}, "disk", "disk/full", [])`);
  assert.ok(!detail.includes("<img src=x"));
  assert.ok(!detail.includes("<script>alert"));
  assert.match(detail, /evidence &lt;b&gt;raw&lt;\/b&gt;/);
  assert.match(detail, /fix &lt;bad&gt;/);
});
