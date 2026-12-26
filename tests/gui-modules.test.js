// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Security & Infrastructure workspace + evidence-aware UI regressions.
 *
 * The built src-gui/index.html is executed in a stubbed browser VM (same
 * approach as dashboard-state/gui-smoke). No host probes, network or framework.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const HTML = readFileSync(join(ROOT, "src-gui", "index.html"), "utf8");
const scriptMatch = HTML.match(/<script>([\s\S]*?)<\/script>/);
assert.ok(scriptMatch && scriptMatch[1].length > 10000, "built dashboard script must exist");
const SCRIPT = scriptMatch[1];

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
  if (historyCapture) {
    sandbox.history = { replaceState: (_a, _b, url) => { historyCapture.url = url; } };
  }
  sandbox.window.location = sandbox.location;
  if (staticData) sandbox.window.__DATA__ = staticData;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(SCRIPT, ctx, { filename: "gui-bundle.js" });
  return { ctx, el, lists, store };
}

function call(sandbox, code) {
  return vm.runInContext(code, sandbox.ctx);
}

const SSH_FINDING = {
  id: 1, check: "ssh", code: "ssh/root-login", severity: "medium",
  title: "SSH configuration allows direct root login",
  detail: "The declared on-disk SSH configuration permits direct root logins.",
  evidence: "declared PermitRootLogin=yes; sshd -T unavailable",
  fix: "Set PermitRootLogin prohibit-password and restart ssh", confidence: "high",
  provenance: "VERIFIED",
};

const FIREWALL_FINDING = {
  id: 2, check: "security", code: "security/firewall", severity: "info",
  title: "Firewall is active",
  detail: "Active input filtering was observed in the inspected nftables ruleset.",
  evidence: "active rules: nft=restrictive base chain on hook input (policy drop)",
  fix: null, confidence: "high", provenance: "VERIFIED",
};

const APPARMOR_FINDING = {
  id: 3, check: "security", code: "security/apparmor", severity: "info",
  title: "AppArmor is active",
  detail: "AppArmor is enforcing application confinement.",
  evidence: "docker-default (enforce)", fix: null, confidence: "high", provenance: "VERIFIED",
};

function securityReport(overrides = {}) {
  return {
    schemaVersion: 2, tool: "linvisor", version: "0.9.2",
    generatedAt: "2026-12-17T10:00:00.000Z",
    assessment: {
      status: "COMPLETE", scopeKind: "FULL", coverage: "FULL",
      counts: { selected: 2, applicable: 2, completed: 2, withFindings: 2, pass: 0, partial: 0, unavailable: 0 },
    },
    score: 85, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: [
      {
        check: "ssh", state: "FINDINGS", reasons: [], evidenceComplete: true,
        findings: [SSH_FINDING], findingsCount: 1, invalidFindingCount: 0,
      },
      {
        check: "security", state: "FINDINGS", reasons: [], evidenceComplete: true,
        findings: [FIREWALL_FINDING, APPARMOR_FINDING], findingsCount: 2, invalidFindingCount: 0,
      },
    ],
    findings: [SSH_FINDING, FIREWALL_FINDING, APPARMOR_FINDING],
    ...overrides,
  };
}

function infrastructureReport(overrides = {}) {
  const failed = {
    id: 11, check: "services", code: "services/failed", severity: "high",
    title: "1 service failed to start",
    detail: "This service is in a failed state: nginx.service (system). The state is a fact, not a diagnosis.",
    evidence: "nginx.service\tsystem", fix: "Read why it failed: journalctl -u nginx.service -b.",
    confidence: "high", provenance: "VERIFIED",
  };
  const loop = {
    id: 12, check: "services", code: "services/restart-loop", severity: "high",
    title: "1 service stuck in a restart loop",
    detail: 'These units are in an "auto-restart" loop: myapp.service (5 restarts).',
    evidence: "myapp.service (5 restarts)",
    fix: "Find the root error with journalctl -u myapp.service -b.",
    confidence: "high", provenance: "VERIFIED",
  };
  return {
    schemaVersion: 2, tool: "linvisor", version: "0.9.2",
    generatedAt: "2026-12-17T10:00:00.000Z",
    assessment: {
      status: "COMPLETE", scopeKind: "FULL", coverage: "FULL",
      counts: { selected: 1, applicable: 1, completed: 1, withFindings: 1, pass: 0 },
    },
    score: 70, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: [{
      check: "services", state: "FINDINGS", reasons: [], evidenceComplete: true,
      findings: [failed, loop], findingsCount: 2, invalidFindingCount: 0,
    }],
    findings: [failed, loop],
    ...overrides,
  };
}

function infrastructurePass() {
  return {
    schemaVersion: 2, tool: "linvisor", version: "0.9.2",
    generatedAt: "2026-12-17T10:00:00.000Z",
    assessment: {
      status: "COMPLETE", scopeKind: "FULL", coverage: "FULL",
      counts: { selected: 1, applicable: 1, completed: 1, pass: 1, withFindings: 0 },
    },
    score: 100, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: [{
      check: "services", state: "PASS", reasons: [], evidenceComplete: true,
      findings: [], findingsCount: 0, invalidFindingCount: 0,
    }],
    findings: [],
  };
}

test("gui modules: metadata exposes outcome/provenance/assessment primitives", () => {
  const s = makeSandbox();
  assert.equal(call(s, "typeof outcomeBadge"), "function");
  assert.equal(call(s, "typeof provenanceBadge"), "function");
  assert.equal(call(s, "typeof checkOutcomeCardHtml"), "function");
  assert.equal(call(s, "typeof assessmentBannerHtml"), "function");
  assert.equal(call(s, "typeof evidenceDisclosureHtml"), "function");
  assert.equal(call(s, "typeof moduleSummaryHtml"), "function");
  assert.equal(call(s, "typeof moduleOutcomeSummary"), "function");
  assert.equal(call(s, "MODULE_REGISTRY.security.checks.join(',')"), "ssh,security");
  assert.equal(call(s, "MODULE_REGISTRY.infrastructure.checks.join(',')"), "services");
  assert.ok(call(s, "VIEWS.includes('security') && VIEWS.includes('infrastructure')"));
  for (const view of ["overview", "history", "checks", "system", "schedule", "security", "infrastructure"]) {
    assert.ok(call(s, `VIEWS.includes(${JSON.stringify(view)})`), `view preserved: ${view}`);
  }
});

test("gui modules: outcome badges distinguish every terminal state", () => {
  const s = makeSandbox();
  const expectations = [
    ["PASS", "PASS"], ["FINDINGS", "FINDINGS"], ["PARTIAL", "PARTIAL"],
    ["UNAVAILABLE", "UNAVAILABLE"], ["SKIPPED", "SKIPPED"],
    ["NOT_APPLICABLE", "NOT APPLICABLE"], ["UNKNOWN", "UNKNOWN"],
    ["INVALID_RESULT", "INVALID RESULT"], ["ERROR", "ERROR"], ["TIMEOUT", "TIMEOUT"],
  ];
  for (const [state, label] of expectations) {
    const html = call(s, `outcomeBadge(${JSON.stringify(state)})`);
    assert.ok(html.includes(label), `${state} badge should show ${label}: ${html}`);
  }
});

test("gui modules: module outcome summaries are driven by checkOutcomes, not empty findings", () => {
  const s = makeSandbox();
  const passed = infrastructurePass();
  const passSummary = call(s, `moduleOutcomeSummary("infrastructure", ${JSON.stringify(passed)})`);
  assert.equal(passSummary.stateCounts.PASS, 1);
  assert.equal(passSummary.status, "pass");
  assert.equal(passSummary.allPass, true);
  assert.equal(passSummary.totalFindings, 0);
  assert.ok(!passSummary.legacy);

  const legacy = {
    findings: [],
    // no checkOutcomes at all
  };
  const legacySummary = call(s, `moduleOutcomeSummary("infrastructure", ${JSON.stringify(legacy)})`);
  assert.equal(legacySummary.stateCounts.UNKNOWN, 1);
  assert.equal(legacySummary.status, "incomplete");
  assert.equal(legacySummary.allPass, false);
  assert.equal(legacySummary.legacy, true);

  const partial = infrastructureReport({
    checkOutcomes: [{
      check: "services", state: "PARTIAL", reasons: [{ code: "PARTIAL_EVIDENCE" }],
      evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0,
    }],
    findings: [SSH_FINDING],
  });
  const partialSummary = call(s, `moduleOutcomeSummary("infrastructure", ${JSON.stringify(partial)})`);
  assert.equal(partialSummary.stateCounts.PARTIAL, 1);
  assert.equal(partialSummary.status, "incomplete");
  assert.equal(partialSummary.allComplete, false);
  assert.ok(partialSummary.hasIncomplete);

  const passUnconfirmed = infrastructurePass();
  passUnconfirmed.checkOutcomes[0].evidenceComplete = false;
  const unconfirmedSummary = call(s, `moduleOutcomeSummary("infrastructure", ${JSON.stringify(passUnconfirmed)})`);
  assert.equal(unconfirmedSummary.stateCounts.PASS, 1);
  assert.equal(unconfirmedSummary.allPass, false);
  assert.equal(unconfirmedSummary.status, "incomplete");

  const securitySummary = call(s, `moduleOutcomeSummary("security", ${JSON.stringify(securityReport())})`);
  assert.equal(securitySummary.stateCounts.FINDINGS, 2);
  assert.equal(securitySummary.severityCounts.medium, 1);
  assert.equal(securitySummary.severityCounts.info, 2);
  assert.equal(securitySummary.status, "attention");
  assert.equal(securitySummary.totalChecks, 2);
});

test("gui modules: Security workspace integrates SSH, firewall, SELinux/AppArmor and provenance", () => {
  const s = makeSandbox();
  const html = call(s, `moduleViewHtml("security", ${JSON.stringify(securityReport())})`);
  assert.match(html, /Security findings and evidence are shown as reported/);
  assert.match(html, /SSH server configuration/);
  assert.match(html, /Basic security posture/);
  assert.match(html, /SSH configuration allows direct root login/);
  assert.match(html, /Firewall is active/);
  assert.match(html, /AppArmor is active/);
  assert.match(html, /declared PermitRootLogin=yes/);
  assert.match(html, /restrictive base chain on hook input/);
  assert.match(html, /docker-default \(enforce\)/);
  assert.match(html, /outcome-badge findings/);
  assert.match(html, /provenance-badge verified/);
  assert.match(html, /Copy fix/);
  assert.doesNotMatch(html, /Everything is clean|No issues found on this machine/i);
});

test("gui modules: Infrastructure workspace separates PASS, findings, partial and unavailable outcomes", () => {
  const s = makeSandbox();
  const failedHtml = call(s, `moduleViewHtml("infrastructure", ${JSON.stringify(infrastructureReport())})`);
  assert.match(failedHtml, /Failed services/);
  assert.match(failedHtml, /services\/failed/);
  assert.match(failedHtml, /services\/restart-loop/);
  assert.match(failedHtml, /\(system\)/);
  assert.match(failedHtml, /myapp\.service \(5 restarts\)/);
  assert.match(failedHtml, /outcome-badge findings/);
  assert.match(failedHtml, /provenance-badge verified/);
  assert.match(failedHtml, /Copy fix/);

  const passHtml = call(s, `moduleViewHtml("infrastructure", ${JSON.stringify(infrastructurePass())})`);
  assert.match(passHtml, /outcome-badge pass/);
  assert.match(passHtml, /Complete evidence checked; no findings reported/);
  assert.match(passHtml, /All applicable checks returned PASS/);
  assert.match(passHtml, /data-status="pass"/);

  const partialReport = infrastructureReport({
    assessment: {
      status: "INCOMPLETE", scopeKind: "FULL", coverage: "PARTIAL",
      counts: { selected: 1, applicable: 1, completed: 0, partial: 1, unavailable: 0 },
    },
    score: null, scoreStatus: "WITHHELD", scoreReasons: ["PARTIAL_EVIDENCE"],
    checkOutcomes: [{
      check: "services", state: "PARTIAL", reasons: [{ code: "PARTIAL_EVIDENCE" }],
      evidenceComplete: false, findings: [{
        ...infrastructureReport().findings[0], provenance: "UNVERIFIED",
      }], findingsCount: 1, invalidFindingCount: 0,
    }],
    findings: [{ ...infrastructureReport().findings[0], provenance: "UNVERIFIED" }],
  });
  const partialHtml = call(s, `moduleViewHtml("infrastructure", ${JSON.stringify(partialReport)})`);
  assert.match(partialHtml, /outcome-badge partial/);
  assert.match(partialHtml, /provenance-badge unverified/);
  assert.match(partialHtml, /PARTIAL_EVIDENCE/);
  assert.match(partialHtml, /Evidence incomplete/);
  assert.doesNotMatch(partialHtml, /Copy fix/);
  assert.match(partialHtml, /Copy suggestion/);
  assert.match(partialHtml, /Assessment INCOMPLETE/);
  assert.match(partialHtml, /Score withheld/i);
});

test("gui modules: missing provenance and UNVERIFIED findings never look verified or get primary remediation", () => {
  const s = makeSandbox();
  const base = {
    check: "services", code: "services/failed", severity: "high",
    title: "Services failed", detail: "A service failed.", evidence: "nginx.service\tsystem",
    fix: "Restart nginx after reading the log.",
  };
  const unverified = call(s, `renderCard(${JSON.stringify({ ...base, provenance: "UNVERIFIED" })}, "high")`);
  assert.match(unverified, /provenance-badge unverified/);
  assert.match(unverified, /Suggested next step — evidence unverified/);
  assert.match(unverified, /Copy suggestion/);
  assert.doesNotMatch(unverified, />Copy fix</);
  assert.match(unverified, /data-provenance="UNVERIFIED"/);

  const missing = call(s, `renderCard(${JSON.stringify(base)}, "high")`);
  assert.match(missing, /provenance-badge unverified/);
  assert.match(missing, /No explicit verification metadata/);
  assert.match(missing, /Copy suggestion/);
  assert.doesNotMatch(missing, />Copy fix</);
  assert.doesNotMatch(missing, /provenance-badge verified/);

  const verified = call(s, `renderCard(${JSON.stringify({ ...base, provenance: "VERIFIED" })}, "high")`);
  assert.match(verified, /provenance-badge verified/);
  assert.match(verified, /VERIFIED/);
  assert.match(verified, /Recommended next step/);
  assert.match(verified, />Copy fix</);
  assert.match(verified, /data-provenance="VERIFIED"/);

  // START HERE follows the same rule: lookup the finding provenance, never assume.
  const unverifiedNext = {
    findings: [{ ...base, code: "services/failed", provenance: "UNVERIFIED" }],
    nextAction: { code: "services/failed", severity: "high", title: base.title, fix: base.fix },
  };
  call(s, `renderNextStep(${JSON.stringify(unverifiedNext)})`);
  const nh = s.el("#nexthep").innerHTML;
  assert.match(nh, /Suggested next step — evidence unverified/);
  assert.match(nh, /Copy suggestion/);
  assert.doesNotMatch(nh, />Copy fix</);
  assert.match(nh, /UNVERIFIED/);

  const verifiedNext = {
    findings: [{ ...base, code: "services/failed", provenance: "VERIFIED" }],
    nextAction: { code: "services/failed", severity: "high", title: base.title, fix: base.fix },
  };
  call(s, `renderNextStep(${JSON.stringify(verifiedNext)})`);
  const nhv = s.el("#nexthep").innerHTML;
  assert.match(nhv, /Recommended next step/);
  assert.match(nhv, />Copy fix</);
  assert.match(nhv, /VERIFIED/);

  // Legacy static payload without provenance is unverified, not verified.
  const legacyText = call(s, `remediationHtml(${JSON.stringify(base)})`);
  assert.match(legacyText, /Copy suggestion/);
  assert.doesNotMatch(legacyText, />Copy fix</);
});

test("gui modules: null score and incomplete assessments show reasons/counts, never a clean state", () => {
  const s = makeSandbox();
  const incomplete = {
    schemaVersion: 2, tool: "linvisor", version: "0.9.2",
    generatedAt: "2026-12-17T10:00:00.000Z",
    assessment: {
      status: "INCOMPLETE", scopeKind: "FULL", coverage: "PARTIAL",
      counts: { selected: 4, applicable: 4, completed: 1, pass: 0, withFindings: 1, partial: 1, unavailable: 1, skipped: 1 },
    },
    score: null, scoreStatus: "WITHHELD",
    scoreReasons: ["PARTIAL_EVIDENCE", "CHECK_UNAVAILABLE"],
    checkOutcomes: [
      { check: "ssh", state: "PARTIAL", reasons: [{ code: "PARTIAL_EVIDENCE" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0 },
      { check: "security", state: "UNAVAILABLE", reasons: [{ code: "PERMISSION_DENIED" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0 },
    ],
    findings: [],
  };
  const banner = call(s, `assessmentBannerHtml(${JSON.stringify(incomplete)})`);
  assert.match(banner, /Assessment INCOMPLETE/);
  assert.match(banner, /score withheld/i);
  assert.match(banner, /PARTIAL_EVIDENCE/);
  assert.match(banner, /CHECK_UNAVAILABLE/);
  assert.match(banner, /partial/);
  assert.match(banner, /unavailable/);
  assert.match(banner, /<b>4<\/b> selected/);
  assert.doesNotMatch(banner, /0\/100|AUTHORITATIVE/);

  call(s, `render(${JSON.stringify(incomplete)})`);
  const bannerHtml = s.el("#assessment-banner").innerHTML;
  assert.match(bannerHtml, /Assessment INCOMPLETE/);
  assert.match(bannerHtml, /PARTIAL_EVIDENCE/);
  assert.doesNotMatch(s.el("#report").innerHTML, /Everything is clean|No issues found on this machine/i);
  assert.match(s.el("#status").innerHTML, /Assessment incomplete/i);
  assert.match(s.el("#status").innerHTML, /withheld/i);
  assert.doesNotMatch(s.el("#status").innerHTML, /0\/100/);

  const securityHtml = call(s, `moduleViewHtml("security", ${JSON.stringify(incomplete)})`);
  assert.match(securityHtml, /Assessment INCOMPLETE/);
  assert.match(securityHtml, /PARTIAL_EVIDENCE/);
  assert.match(securityHtml, /outcome-badge partial/);
  assert.match(securityHtml, /outcome-badge unavailable/);
  assert.match(securityHtml, /Evidence incomplete/);
  assert.doesNotMatch(securityHtml, /Everything is clean|No issues found on this machine/i);
});

test("gui modules: legacy/static payloads degrade to UNVERIFIED/UNKNOWN, not clean or verified", () => {
  const s = makeSandbox();
  const legacy = {
    schemaVersion: 1, tool: "linvisor", version: "0.3.0",
    generatedAt: "2026-12-17T10:00:00.000Z",
    findings: [{
      check: "ssh", code: "ssh/ok", severity: "info",
      title: "SSH server is configured reasonably",
      detail: "Root login over SSH is restricted.",
      evidence: "PermitRootLogin prohibit-password",
      fix: null,
    }],
  };
  const summary = call(s, `moduleOutcomeSummary("security", ${JSON.stringify(legacy)})`);
  assert.equal(summary.stateCounts.UNKNOWN, 2);
  assert.equal(summary.legacy, true);
  assert.equal(summary.status, "incomplete");

  const html = call(s, `moduleViewHtml("security", ${JSON.stringify(legacy)})`);
  assert.match(html, /Assessment status unavailable/);
  assert.match(html, /Legacy payload/);
  assert.match(html, /outcome-badge unknown/);
  assert.match(html, /provenance-badge unverified/);
  assert.match(html, /legacy finding/i);
  assert.doesNotMatch(html, /provenance-badge verified/);
  assert.doesNotMatch(html, /outcome-badge pass/);
  assert.doesNotMatch(html, /No issues found on this machine|All applicable checks returned PASS/i);

  // Static window.__DATA__ execution still works and renders modules on demand.
  const staticSandbox = makeSandbox({ staticData: legacy });
  assert.doesNotThrow(() => call(staticSandbox, "renderModuleViews(lastReportData)"));
  assert.match(staticSandbox.el("#securityview").innerHTML, /Legacy payload/);

  // Legacy empty-findings payload with a numeric score must not celebrate clean.
  const emptyLegacy = { schemaVersion: 1, score: 100, findings: [] };
  call(s, `render(${JSON.stringify(emptyLegacy)})`);
  assert.doesNotMatch(s.el("#report").innerHTML, /Everything is clean|No issues found on this machine|Nothing to show/i);
  assert.match(s.el("#report").innerHTML, /Assessment unavailable/i);
  assert.doesNotMatch(s.el("#status").innerHTML, />Healthy</);
  assert.match(s.el("#status").innerHTML, /Assessment unavailable/);
  assert.match(s.el("#status").innerHTML, /Score legacy\/unverified/);
  assert.match(s.el("#status").className, /warn/);
  assert.match(s.el("#assessment-banner").innerHTML, /Assessment status unavailable/);
});

test("gui modules: security posture strip is outcome-aware and firewall-unknown is not benign", () => {
  const s = makeSandbox();
  const unknown = {
    findings: [{
      check: "security", code: "security/firewall-unknown", severity: "info",
      title: "Firewall status could not be determined", detail: "No conclusion claimed.",
      evidence: "issues: PERMISSION_DENIED", fix: null, provenance: "UNVERIFIED",
    }],
    checkOutcomes: [{
      check: "security", state: "UNAVAILABLE", reasons: [{ code: "PERMISSION_DENIED" }],
      evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0,
    }],
  };
  call(s, `renderSecurityPosture(${JSON.stringify(unknown)})`);
  const el = s.el("#security-posture");
  assert.equal(el.hidden, false);
  assert.match(el.className, /warn|high/);
  assert.match(el.innerHTML, /firewall status could not be determined|evidence incomplete/i);
  assert.doesNotMatch(el.innerHTML, /no action needed|checks passed/i);

  const clean = {
    findings: [],
    checkOutcomes: [
      { check: "security", state: "PASS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 0, invalidFindingCount: 0 },
      { check: "ssh", state: "PASS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 0, invalidFindingCount: 0 },
    ],
  };
  call(s, `renderSecurityPosture(${JSON.stringify(clean)})`);
  assert.equal(el.hidden, false);
  assert.match(el.innerHTML, /checks passed with complete evidence/);
  assert.doesNotMatch(el.innerHTML, /no action needed|firewall status could not/i);

  // Empty findings + missing outcomes is not a clean claim; the strip stays hidden.
  call(s, `renderSecurityPosture(${JSON.stringify({ findings: [] })})`);
  assert.equal(el.hidden, true);
  assert.equal(el.innerHTML, "");
});

test("gui modules: security domain headers offer a Diagnostics Inspect action", () => {
  const s = makeSandbox();
  const html = call(s, `moduleViewHtml("security", ${JSON.stringify(securityReport())})`);
  assert.match(html, /class="obs-inspect mod-domain-inspect"/);
  assert.match(html, /data-ov-detail-check="ssh"/);
  assert.match(html, /data-ov-detail-code="ssh\/root-login"/);
  assert.match(html, /data-ov-detail-check="security"/);
  assert.match(html, /data-ov-detail-code="security\/firewall"/);
  assert.match(html, /title="Inspect this domain in Diagnostics"/);
});

test("gui modules: Checks matrix reads checkOutcomes and distinguishes incomplete states", () => {
  const s = makeSandbox();
  const checks = [
    { id: "pass", title: "Pass check", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "partial", title: "Partial check", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "unavail", title: "Unavailable check", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "unknown", title: "Unknown check", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "invalid", title: "Invalid check", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "skipped", title: "Skipped check", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "na", title: "Laptop check", category: "system", appliesTo: ["laptop"], appliesHere: true },
    { id: "empty", title: "Empty findings check", category: "system", appliesTo: ["desktop"], appliesHere: true },
  ];
  const data = {
    findings: [],
    checkOutcomes: [
      { check: "pass", state: "PASS", reasons: [], evidenceComplete: true, findings: [], findingsCount: 0, invalidFindingCount: 0 },
      { check: "partial", state: "PARTIAL", reasons: [{ code: "PARTIAL_EVIDENCE" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0 },
      { check: "unavail", state: "UNAVAILABLE", reasons: [{ code: "PERMISSION_DENIED" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0 },
      { check: "unknown", state: "UNKNOWN", reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0 },
      { check: "invalid", state: "INVALID_RESULT", reasons: [{ code: "INVALID_FINDING" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 1 },
      { check: "skipped", state: "SKIPPED", reasons: [{ code: "POLICY_SKIP" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0 },
      { check: "na", state: "NOT_APPLICABLE", reasons: [{ code: "NOT_APPLICABLE_PROFILE" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0 },
      { check: "empty", state: "UNKNOWN", reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }], evidenceComplete: false, findings: [], findingsCount: 0, invalidFindingCount: 0 },
    ],
  };
  const html = call(s, `checksMatrixHtml(${JSON.stringify(data)}, ${JSON.stringify(checks)})`);
  assert.match(html, /8 registered/);
  assert.match(html, /1 passed/);
  assert.match(html, /1 partial evidence/);
  assert.match(html, /1 unavailable/);
  assert.match(html, /2 unknown/);
  assert.match(html, /1 invalid result/);
  assert.match(html, /1 skipped/);
  assert.match(html, /1 not applicable here/);
  assert.match(html, /runs on: laptop/);
  assert.match(html, /unknown outcome/);
  assert.match(html, /not applicable/);
  assert.doesNotMatch(html, />clean</);
  // PASS is not inferred from an empty findings array on UNKNOWN checks.
  const unknownStart = html.indexOf('class="mx-id">unknown<');
  assert.ok(unknownStart >= 0, "unknown row exists");
  const rowUnknown = html.slice(unknownStart, html.indexOf("</div>", unknownStart));
  assert.match(rowUnknown, /unknown outcome/);
  assert.doesNotMatch(rowUnknown, /passed/);
  const invalidStart = html.indexOf('class="mx-id">invalid<');
  assert.ok(invalidStart >= 0, "invalid row exists");
  assert.match(html.slice(invalidStart, html.indexOf("</div>", invalidStart)), /invalid result/);

  // Legacy payload without checkOutcomes: profile/atomic behavior preserved and
  // no-finding checks are unknown, not clean.
  const legacyHtml = call(s, `checksMatrixHtml(${JSON.stringify({
    findings: [],
    checkErrors: [{ check: "broken", error: "boom" }],
    skippedChecks: [{ id: "skip", title: "Skip", reason: "atomic" }],
  })}, ${JSON.stringify([
    { id: "ok", title: "No outcome", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "broken", title: "Broken", category: "system", appliesTo: ["desktop"], appliesHere: true },
    { id: "skip", title: "Skipped", category: "system", appliesTo: ["desktop"], appliesHere: true, skipOnAtomic: true },
    { id: "laptop", title: "Laptop", category: "system", appliesTo: ["laptop"], appliesHere: false },
  ])})`);
  assert.match(legacyHtml, /4 registered/);
  assert.match(legacyHtml, /1 failed to run/);
  assert.match(legacyHtml, /outcome unavailable in legacy payload/);
  assert.match(legacyHtml, /runs on: laptop/);
  assert.match(legacyHtml, /atomic/);
  assert.match(legacyHtml, /0 passed/);
  assert.doesNotMatch(legacyHtml, /mx-state pass/);
});

test("gui modules: navigation, URL, palette and legacy views remain compatible", () => {
  const capture = {};
  const s = makeSandbox({ search: "?view=security", historyCapture: capture });
  assert.equal(call(s, "activeView"), "security");
  assert.equal(s.el("#view-security").hidden, false);
  assert.equal(s.el("#view-overview").hidden, true);
  assert.equal(s.el("#view-history").hidden, true);
  assert.ok(capture.url.includes("view=security") || s.store.get("ld-view") === "security");

  call(s, "switchView('infrastructure')");
  assert.equal(s.el("#view-infrastructure").hidden, false);
  assert.equal(s.el("#view-security").hidden, true);
  assert.equal(s.store.get("ld-view"), "infrastructure");

  for (const old of ["overview", "history", "checks", "system", "schedule"]) {
    call(s, `switchView(${JSON.stringify(old)})`);
    assert.equal(s.el("#view-" + old).hidden, false, `${old} view remains accessible`);
  }
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Security')"));
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Infrastructure')"));
  assert.equal(call(s, "readUrlState().view"), "security");
});

test("gui modules: escapes interpolated evidence/title and keeps remediation copyable only", () => {
  const s = makeSandbox();
  const nasty = securityReport({
    findings: [{
      check: "ssh", code: "ssh/root-login", severity: "medium",
      title: "<img src=x onerror=alert(1)>",
      detail: "Detail <script>alert(1)</script>",
      evidence: "evidence <b>raw</b>",
      fix: "echo <bad>", provenance: "UNVERIFIED",
    }],
    checkOutcomes: [{
      check: "ssh", state: "FINDINGS", reasons: [], evidenceComplete: true,
      findings: [], findingsCount: 1, invalidFindingCount: 0,
    }],
  });
  const html = call(s, `moduleViewHtml("security", ${JSON.stringify(nasty)})`);
  assert.ok(!html.includes("<img src=x"));
  assert.ok(!html.includes("<script>alert"));
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /&lt;b&gt;raw&lt;\/b&gt;/);
  assert.doesNotMatch(html, />Copy fix</);
});

// WCAG relative luminance / contrast for the brand accent tokens.
function luminance(hex) {
  const c = hex.replace("#", "").match(/../g).map((x) => parseInt(x, 16) / 255)
    .map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function contrast(a, b) {
  const l1 = luminance(a), l2 = luminance(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}
function themeBlock(css, selector) {
  const start = css.indexOf(selector);
  assert.ok(start >= 0, `theme block exists: ${selector}`);
  const open = css.indexOf("{", start);
  const close = css.indexOf("}", open);
  return css.slice(open, close);
}
function token(block, name) {
  const m = new RegExp(`--${name}:\\s*(#[0-9a-fA-F]{6})`).exec(block);
  assert.ok(m, `token --${name} exists`);
  return m[1];
}

test("gui modules: brand accent passes contrast validation in dark, light and terminal themes", () => {
  const css = readFileSync(join(ROOT, "src-gui", "css", "tokens.css"), "utf8");
  const themes = [
    ["dark", themeBlock(css, ":root {")],
    ["light", themeBlock(css, ':root[data-theme="light"]')],
    ["terminal", themeBlock(css, ':root[data-theme="terminal"]')],
  ];
  for (const [name, block] of themes) {
    const accent = token(block, "accent");
    const accent2 = token(block, "accent2");
    const onAccent = token(block, "on-accent");
    const text = token(block, "text");
    const bg = token(block, "bg");
    const brandPrimary = token(block, "brand-primary");
    assert.equal(accent.toLowerCase(), brandPrimary.toLowerCase(), `${name}: accent follows brand-primary`);
    assert.ok(contrast(accent, onAccent) >= 4.5, `${name}: accent/on-accent contrast ${contrast(accent, onAccent)}`);
    assert.ok(contrast(accent2, onAccent) >= 4.5, `${name}: accent2/on-accent contrast ${contrast(accent2, onAccent)}`);
    assert.ok(contrast(text, bg) >= 4.5, `${name}: text/bg contrast`);
  }
});
