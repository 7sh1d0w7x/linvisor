// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * LD-PRO-001 — Pro API v1 contract and evidence integration.
 *
 * Every fixture is an isolated synthetic module written to a temp directory.
 * No real Pro package, signing key or host probe is involved.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

import { CORE_API, CORE_VERSION, PRO_API_VERSION, loadProModule, resetProState } from "../src/pro.js";
import { isPro, proInfo } from "../src/license.js";
import { collectReport, jsonOptions } from "../src/cli.js";
import { renderJson } from "../src/report.js";
import { loadThresholds } from "../src/thresholds.js";
import { isComparableRun, SCORING_VERSION } from "../src/history.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(ROOT, "bin", "linvisor.js");
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));
const OMIT = Symbol("omit");

const SYSTEM = { osRelease: { id: "fedora" }, immutable: false, kind: "desktop" };
const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

const ENV_KEYS = [
  "LINVISOR_PRO_MODULE", "LINUX_DOCTOR_PRO_MODULE",
  "LINVISOR_LICENSE", "LINUX_DOCTOR_LICENSE",
  "LINVISOR_PLUGINS", "LINUX_DOCTOR_PLUGINS",
  "LINVISOR_CONFIG", "LINUX_DOCTOR_CONFIG",
  "LINVISOR_HISTORY", "LINUX_DOCTOR_HISTORY",
  "LINVISOR_CACHE", "LINUX_DOCTOR_CACHE",
  "LINVISOR_NO_SAVE", "LINUX_DOCTOR_NO_SAVE",
  "LINVISOR_NO_HISTORY", "LINUX_DOCTOR_NO_HISTORY",
  "LINVISOR_DEBUG", "LINUX_DOCTOR_DEBUG",
  "LINVISOR_RECORD", "LINUX_DOCTOR_RECORD",
];

function snapshotEnv() {
  return Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]));
}

function restoreEnv(snapshot) {
  for (const key of ENV_KEYS) {
    if (snapshot[key] === undefined) delete process.env[key];
    else process.env[key] = snapshot[key];
  }
}

function clearEnv() {
  for (const key of ENV_KEYS) delete process.env[key];
}

const DEFAULT_LICENSING = `{
  isActive: (key) => key === "good-key",
  info: (key) => key === "good-key"
    ? { active: true, tier: "pro", sub: "buyer@example.com", expiresAt: null }
    : { active: false, tier: null, sub: null, expiresAt: null, reason: "invalid signature or format" },
}`;

const DEFAULT_CHECKS = `[defineCheck({
  id: "pro-fixture",
  title: "Fixture Pro check",
  category: "pro",
  premium: true,
  appliesTo: ["desktop", "laptop", "server"],
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: ["cmd:fixture"],
  optionalSources: [],
  async run(ctx) {
    const mode = ctx?.thresholds?.proMode || "pass";
    if (mode === "findings") {
      return checkOutcome("FINDINGS", {
        requiredComplete: true,
        findings: [finding({
          severity: "high",
          code: "pro/fixture-high",
          title: "Fixture Pro finding",
          detail: null,
          evidence: "fixture",
          fix: null,
        })],
      });
    }
    if (mode === "partial") {
      return checkOutcome("FINDINGS", {
        requiredComplete: false,
        findings: [finding({
          severity: "medium",
          code: "pro/fixture-partial",
          title: "Fixture partial finding",
          detail: null,
          evidence: "fixture",
          fix: null,
        })],
      });
    }
    if (mode === "unavailable") return checkOutcome("UNAVAILABLE", { reasons: ["MISSING_TOOL"] });
    if (mode === "legacy") {
      return [finding({
        severity: "medium",
        code: "pro/fixture-legacy",
        title: "Fixture legacy finding",
        detail: null,
        evidence: "fixture",
        fix: null,
      })];
    }
    return checkOutcome("PASS", { requiredComplete: true });
  },
})]`;

const CLI_FINDING_CHECKS = `[defineCheck({
  id: "pro-fixture",
  title: "Fixture Pro check",
  category: "pro",
  premium: true,
  appliesTo: ["desktop", "laptop", "server"],
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: ["cmd:fixture"],
  optionalSources: [],
  async run() {
    return checkOutcome("FINDINGS", {
      requiredComplete: true,
      findings: [finding({
        severity: "info",
        code: "pro/fixture-info",
        title: "Fixture Pro finding",
        detail: null,
        evidence: "fixture",
        fix: null,
      })],
    });
  },
})]`;

function moduleSource({
  apiVersion = PRO_API_VERSION,
  coreVersion = CORE_VERSION,
  metadata = "module",
  checksExpr = DEFAULT_CHECKS,
  licensingExpr = DEFAULT_LICENSING,
  initPrelude = "",
} = {}) {
  const moduleMeta = metadata === "module"
    ? `export const apiVersion = ${JSON.stringify(apiVersion)};\nexport const coreVersion = ${JSON.stringify(coreVersion)};\n`
    : "";
  const resultMeta = metadata === "result"
    ? `apiVersion: ${JSON.stringify(apiVersion)}, coreVersion: ${JSON.stringify(coreVersion)},`
    : "";
  return `${moduleMeta}export function init(core) {
  const { defineCheck, finding, checkOutcome, probeFailureReason, chooseFailureReason } = core;
  ${initPrelude}
  const checks = ${checksExpr};
  const licensing = ${licensingExpr};
  return { ${resultMeta} checks, licensing };
}`;
}

const CHECK_DEFAULTS = {
  id: "pro-fixture",
  title: "Fixture Pro check",
  category: "pro",
  premium: true,
  appliesTo: ["desktop", "laptop", "server"],
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: ["cmd:fixture"],
  optionalSources: [],
};

function checkCode(overrides = {}) {
  const fields = { ...CHECK_DEFAULTS, ...overrides };
  const parts = [];
  for (const [key, value] of Object.entries(fields)) {
    if (value === OMIT) continue;
    parts.push(`${key}: ${JSON.stringify(value)}`);
  }
  parts.push(`run: async () => checkOutcome("PASS", { requiredComplete: true })`);
  return `defineCheck({ ${parts.join(", ")} })`;
}

async function withModule(source, fn, env = {}) {
  const dir = mkdtempSync(join(tmpdir(), "ld-pro-api-"));
  const entry = join(dir, "pro.mjs");
  writeFileSync(entry, source);
  const saved = snapshotEnv();
  try {
    clearEnv();
    process.env.LINVISOR_CONFIG = join(dir, "config.json");
    process.env.LINVISOR_HISTORY = join(dir, "history.json");
    process.env.LINVISOR_PLUGINS = join(dir, "plugins");
    process.env.LINVISOR_CACHE = join(dir, "cache");
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    process.env.LINVISOR_PRO_MODULE = entry;
    resetProState();
    return await fn({ dir, entry });
  } finally {
    restoreEnv(saved);
    resetProState();
    rmSync(dir, { recursive: true, force: true });
  }
}

async function expectRejected(source, pattern) {
  await withModule(source, async () => {
    const state = await loadProModule();
    assert.equal(state.checks.length, 0, "rejected module must not register checks");
    assert.equal(state.licensing, null, "rejected module must not expose licensing");
    assert.match(state.error, pattern);
    assert.equal(proInfo().active, false);
    assert.equal(isPro(), false);
  });
}

function collect(checks, proMode = "pass") {
  return collectReport({
    checkIds: [],
    excludeCheckIds: [],
    checks,
    ignorePatterns: [],
    ignoreCodes: [],
    thresholds: { ...loadThresholds({}), proMode },
    run: async () => ({ ok: true, code: 0, stdout: "", stderr: "" }),
    system: SYSTEM,
    profile: PROFILE,
  });
}

function cliEnv(dir, overrides = {}) {
  const env = { ...process.env };
  for (const key of ENV_KEYS) delete env[key];
  return {
    ...env,
    LINVISOR_CONFIG: join(dir, "config.json"),
    LINUX_DOCTOR_CONFIG: join(dir, "config.json"),
    LINVISOR_HISTORY: join(dir, "history.json"),
    LINUX_DOCTOR_HISTORY: join(dir, "history.json"),
    LINVISOR_PLUGINS: join(dir, "plugins"),
    LINUX_DOCTOR_PLUGINS: join(dir, "plugins"),
    LINVISOR_CACHE: join(dir, "cache"),
    LINUX_DOCTOR_CACHE: join(dir, "cache"),
    ...overrides,
  };
}

test("Pro API v1: apiVersion is independent from the synchronized product version", () => {
  assert.equal(PRO_API_VERSION, 1);
  assert.equal(CORE_API.apiVersion, 1);
  assert.equal(CORE_VERSION, pkg.version);
  assert.equal(CORE_API.coreVersion, pkg.version);
  assert.equal(Object.isFrozen(CORE_API), true, "the injected core API is a stable contract");

  for (const fn of [
    "run", "lines", "num", "shq", "journalLines", "parseSize", "fmtBytes",
    "plural", "defineCheck", "finding", "configuredKey", "checkOutcome",
    "probeFailureReason", "chooseFailureReason", "detectContainer",
    "kernelLogSource", "kernelLogReadable",
  ]) {
    assert.equal(typeof CORE_API[fn], "function", `CORE_API.${fn}`);
  }
  assert.ok(CORE_API.TIMEOUT_MS && typeof CORE_API.TIMEOUT_MS === "object");

  assert.equal(CORE_API.probeFailureReason({ missing: true }), "MISSING_TOOL");
  assert.equal(CORE_API.probeFailureReason({ timedOut: true }), "REQUIRED_SOURCE_TIMEOUT");
  assert.equal(CORE_API.chooseFailureReason([{}, { missing: true }]), "MISSING_TOOL");
  assert.deepEqual(
    CORE_API.checkOutcome("PASS", { requiredComplete: true, reasons: ["POLICY_SKIP"] }),
    { state: "PASS", findings: [], reasons: [{ code: "POLICY_SKIP" }], evidence: { requiredComplete: true } },
  );
});

test("Pro API v1: compatible module loads, injects helpers and relays licensing", async () => {
  await withModule(moduleSource(), async () => {
    process.env.LINVISOR_LICENSE = "good-key";
    const state = await loadProModule();
    assert.equal(state.error, null);
    assert.equal(state.checks.length, 1);
    assert.equal(state.checks[0].id, "pro-fixture");
    assert.equal(state.checks[0].premium, true);
    assert.equal(state.checks[0].contractVersion, 1);
    assert.equal(state.checks[0].detectionVersion, 1);

    assert.equal(isPro(), true);
    assert.equal(proInfo().active, true);
    assert.equal(proInfo().tier, "pro");
    assert.equal(proInfo().sub, "buyer@example.com");
    assert.equal(proInfo().reason, null);

    const out = await state.checks[0].run({ thresholds: {}, run: async () => ({ ok: true, stdout: "", stderr: "" }) });
    assert.equal(out.state, "PASS");
    assert.equal(out.evidence.requiredComplete, true);

    process.env.LINVISOR_LICENSE = "bad-key";
    assert.equal(isPro(), false);
    assert.match(proInfo().reason, /invalid signature or format/);

    delete process.env.LINVISOR_LICENSE;
    assert.equal(proInfo().active, false);
    assert.match(proInfo().reason, /no license key configured/);
  });
});

test("Pro API v1: version metadata may be declared on the init() result too", async () => {
  await withModule(moduleSource({ metadata: "result" }), async () => {
    const state = await loadProModule();
    assert.equal(state.error, null);
    assert.equal(state.checks.length, 1);
  });
});

test("Pro API v1: module API and product-version mismatches are rejected with clear diagnostics", async () => {
  const cases = [
    [moduleSource({ apiVersion: 2 }), /API version 2 is incompatible with PRO_API_VERSION=1/],
    [moduleSource({ apiVersion: "1" }), /API version "1" is incompatible with PRO_API_VERSION=1/],
    [moduleSource({ metadata: "none" }), /must declare Pro API version/],
    [moduleSource({ apiVersion: PRO_API_VERSION, coreVersion: "0.0.0" }),
      /coreVersion "0\.0\.0" does not match LinVisor .*synchronized/],
    [moduleSource({ apiVersion: PRO_API_VERSION, coreVersion: OMIT }), /must declare coreVersion/],
  ];
  for (const [source, pattern] of cases) await expectRejected(source, pattern);
});

test("Pro API v1: malformed module/init and licensing interfaces are rejected", async () => {
  const versionOnly = `export const apiVersion = ${PRO_API_VERSION};\nexport const coreVersion = ${JSON.stringify(CORE_VERSION)};\n`;
  const cases = [
    [versionOnly, /must export init\(core\)/],
    [moduleSource({ initPrelude: 'throw new Error("init boom");' }), /init boom/],
    [moduleSource({ initPrelude: 'return Promise.reject(new Error("async init boom"));' }), /async init boom/],
    [`${versionOnly}export function init() { return null; }`, /init\(\) must return an object/],
    [moduleSource({ checksExpr: "({})" }), /checks/],
    [moduleSource({ checksExpr: "[null]" }), /invalid check/],
    [moduleSource({ licensingExpr: "null" }), /licensing object/],
    [moduleSource({ licensingExpr: "({ isActive: () => true })" }), /licensing interface must expose info/],
    [moduleSource({ licensingExpr: "({ info: () => ({ active: false }), isActive: true })" }), /licensing\.isActive/],
  ];
  for (const [source, pattern] of cases) await expectRejected(source, pattern);

  // A syntactically broken / throwing import is rejected without breaking Free.
  await withModule('throw new Error("import boom");', async () => {
    const state = await loadProModule();
    assert.equal(state.checks.length, 0);
    assert.match(state.error, /import boom/);
  });

  // An explicit missing path surfaces its diagnostic as data.
  const saved = snapshotEnv();
  try {
    clearEnv();
    process.env.LINVISOR_CONFIG = join(tmpdir(), `ld-missing-config-${process.pid}.json`);
    process.env.LINVISOR_PRO_MODULE = join(tmpdir(), `ld-missing-pro-${process.pid}-${Date.now()}.mjs`);
    resetProState();
    const state = await loadProModule();
    assert.equal(state.checks.length, 0);
    assert.equal(state.licensing, null);
    assert.match(state.error, /LINVISOR_PRO_MODULE=/);
  } finally {
    restoreEnv(saved);
    resetProState();
  }
});

test("Pro API v1: malformed licensing.info results never activate Pro", async () => {
  await withModule(moduleSource({ licensingExpr: "({ info: () => ({ active: 'yes' }) })" }), async () => {
    process.env.LINVISOR_LICENSE = "good-key";
    const state = await loadProModule();
    assert.equal(state.error, null, "the interface is valid; its answer is validated too");
    const info = proInfo();
    assert.equal(info.active, false);
    assert.match(info.reason, /malformed license status/);
    assert.equal(isPro(), false);
  });
});

test("Pro API v1: every Pro check needs audited evidence metadata and a unique id", async () => {
  const cases = [
    [checkCode({ contractVersion: OMIT }), /contractVersion/],
    [checkCode({ contractVersion: 0 }), /contractVersion/],
    [checkCode({ detectionVersion: OMIT }), /detectionVersion/],
    [checkCode({ detectionVersion: "1" }), /detectionVersion/],
    [checkCode({ requiredSources: OMIT }), /requiredSources/],
    [checkCode({ optionalSources: OMIT }), /optionalSources/],
    [checkCode({ requiredSources: "cmd:fixture" }), /requiredSources/],
    [checkCode({ optionalSources: [42] }), /optionalSources/],
    [checkCode({ title: OMIT }), /title/],
    [checkCode({ appliesTo: [] }), /appliesTo/],
    [checkCode({ appliesTo: ["plan9"] }), /appliesTo/],
  ];
  for (const [code, pattern] of cases) {
    await expectRejected(moduleSource({ checksExpr: `[${code}]` }), pattern);
  }
  await expectRejected(
    moduleSource({ checksExpr: `[${checkCode({ id: "dup" })}, ${checkCode({ id: "dup" })}]` }),
    /duplicate check id "dup"/,
  );
  await expectRejected(
    moduleSource({ checksExpr: `[${checkCode({ id: "memory" })}]` }),
    /collides with a built-in check/,
  );
  // No partial registration: one malformed check rejects the whole module.
  await expectRejected(
    moduleSource({ checksExpr: `[${checkCode({ id: "ok" })}, ${checkCode({ id: "bad", contractVersion: OMIT })}]` }),
    /contractVersion/,
  );
});

test("Pro evidence: applicability gates Pro checks before execution", async () => {
  await withModule(moduleSource({ checksExpr: `[${checkCode({ id: "server-pro", appliesTo: ["server"] })}]` }), async () => {
    const state = await loadProModule();
    assert.equal(state.error, null);
    const report = await collect(state.checks, "pass");
    assert.equal(report.checksRun, 0);
    assert.equal(report.checkOutcomes[0].check, "server-pro");
    assert.equal(report.checkOutcomes[0].state, "NOT_APPLICABLE");
    assert.deepEqual(report.checkOutcomes[0].reasons.map((r) => r.code), ["NOT_APPLICABLE_PROFILE"]);
    assert.equal(report.assessment.counts.notApplicable, 1);
    assert.equal(report.assessment.counts.applicable, 0);
    assert.equal(report.assessment.coverage, "EMPTY");
  });
});

test("Pro evidence: legacy finding arrays stay UNKNOWN and never authorize completeness or scoring", async () => {
  await withModule(moduleSource(), async () => {
    const state = await loadProModule();
    assert.equal(state.error, null);
    const report = await collect(state.checks, "legacy");
    const [outcome] = report.checkOutcomes;
    assert.equal(outcome.state, "UNKNOWN");
    assert.deepEqual(outcome.reasons.map((r) => r.code), ["LEGACY_NO_COMPLETENESS_CLAIM"]);
    assert.equal(report.assessment.status, "INCOMPLETE");
    assert.equal(report.assessment.counts.completed, 0);
    assert.equal(report.assessment.counts.unknown, 1);
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].provenance, "UNVERIFIED");
    assert.equal(report.verdict.score, null);
    assert.equal(report.verdict.authoritative, false);
    assert.notEqual(report.verdict.scoreStatus, "AUTHORITATIVE");
    assert.ok(report.verdict.scoreReasons.includes("LEGACY_UNKNOWN"));
  });
});

test("Pro evidence: compatible checks participate fully in assessment, identity, JSON and history", async () => {
  await withModule(moduleSource(), async () => {
    const state = await loadProModule();
    assert.equal(state.error, null);

    // Complete FULL PASS → authoritative score and comparable identity.
    const pass = await collect(state.checks, "pass");
    assert.equal(pass.assessment.status, "COMPLETE");
    assert.equal(pass.assessment.scopeKind, "FULL");
    assert.equal(pass.assessment.coverage, "FULL");
    assert.equal(pass.assessment.counts.completed, 1);
    assert.equal(pass.checkOutcomes[0].check, "pro-fixture");
    assert.equal(pass.checkOutcomes[0].state, "PASS");
    assert.equal(pass.checkOutcomes[0].evidenceComplete, true);
    assert.equal(pass.identity.available, true);
    assert.match(pass.identity.evidenceIdentity, /^[0-9a-f]{32}$/);
    assert.match(pass.identity.scoreIdentity, /^[0-9a-f]{32}$/);
    assert.equal(pass.verdict.scoreStatus, "AUTHORITATIVE");
    assert.equal(pass.verdict.score, 100);
    assert.equal(pass.verdict.exitCode, 0);

    const json = JSON.parse(renderJson(pass.findings, pass.system, jsonOptions(pass)));
    assert.equal(json.assessment.status, "COMPLETE");
    assert.equal(json.checkOutcomes[0].check, "pro-fixture");
    assert.equal(json.checkOutcomes[0].state, "PASS");
    assert.equal(json.checkOutcomes[0].evidenceComplete, true);
    assert.equal(json.identity.available, true);
    assert.equal(
      isComparableRun({
        methodology: SCORING_VERSION,
        score: pass.verdict.score,
        scoreStatus: pass.verdict.scoreStatus,
        assessment: pass.assessment,
        identity: pass.identity,
      }),
      true,
      "a complete compatible Pro run is history-comparable",
    );

    // Complete FINDINGS → VERIFIED provenance and authoritative score.
    const findings = await collect(state.checks, "findings");
    assert.equal(findings.assessment.status, "COMPLETE");
    assert.equal(findings.assessment.coverage, "FULL");
    assert.equal(findings.checkOutcomes[0].state, "FINDINGS");
    assert.equal(findings.checkOutcomes[0].evidenceComplete, true);
    assert.equal(findings.checkOutcomes[0].findingsCount, 1);
    assert.equal(findings.findings[0].check, "pro-fixture");
    assert.equal(findings.findings[0].provenance, "VERIFIED");
    assert.equal(findings.verdict.scoreStatus, "AUTHORITATIVE");
    assert.equal(typeof findings.verdict.score, "number");
    assert.equal(findings.verdict.exitCode, 1);

    // Incomplete required evidence → PARTIAL, UNVERIFIED and withheld.
    const partial = await collect(state.checks, "partial");
    assert.equal(partial.checkOutcomes[0].state, "PARTIAL");
    assert.equal(partial.checkOutcomes[0].evidenceComplete, false);
    assert.deepEqual(partial.checkOutcomes[0].reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"]);
    assert.equal(partial.findings.length, 1);
    assert.equal(partial.findings[0].provenance, "UNVERIFIED");
    assert.equal(partial.assessment.status, "INCOMPLETE");
    assert.equal(partial.assessment.coverage, "UNKNOWN");
    assert.equal(partial.verdict.score, null);
    assert.equal(partial.verdict.authoritative, false);
    assert.notEqual(partial.verdict.scoreStatus, "AUTHORITATIVE");
    assert.ok(partial.verdict.scoreReasons.includes("PARTIAL_EVIDENCE"));

    // Unavailable required source → no false PASS and no score.
    const unavailable = await collect(state.checks, "unavailable");
    assert.equal(unavailable.checkOutcomes[0].state, "UNAVAILABLE");
    assert.equal(unavailable.checkOutcomes[0].evidenceComplete, false);
    assert.deepEqual(unavailable.checkOutcomes[0].reasons.map((r) => r.code), ["MISSING_TOOL"]);
    assert.equal(unavailable.assessment.status, "INCOMPLETE");
    assert.equal(unavailable.assessment.counts.unavailable, 1);
    assert.equal(unavailable.verdict.score, null);
    assert.equal(unavailable.verdict.authoritative, false);
  });
});

test("Pro loader: rejected module yields a CLI warning and safe Free fallback", async () => {
  await withModule(moduleSource({ apiVersion: 99 }), async ({ dir, entry }) => {
    const res = spawnSync(process.execPath, [BIN, "--license"], {
      encoding: "utf8",
      timeout: 60000,
      env: cliEnv(dir, { LINVISOR_PRO_MODULE: entry, LINVISOR_LICENSE: "good-key" }),
    });
    assert.equal(res.status, 1, res.stderr);
    assert.match(res.stderr, /Pro add-on rejected: .*PRO_API_VERSION=1/);
    assert.match(res.stdout, /module unavailable/i);
    assert.doesNotMatch(res.stdout, /active/i);
  });
});

test("Pro loader: plugin ids are unique across built-ins, Pro and other plugins", async () => {
  await withModule(moduleSource(), async ({ dir, entry }) => {
    const pluginDir = join(dir, "plugins");
    mkdirSync(pluginDir, { recursive: true });
    const plugin = (id) => `export default { id: ${JSON.stringify(id)}, title: ${JSON.stringify(id)}, category: "custom", async run() { return []; } };\n`;
    writeFileSync(join(pluginDir, "a.js"), plugin("pro-fixture"));
    writeFileSync(join(pluginDir, "b.js"), plugin("dup"));
    writeFileSync(join(pluginDir, "c.js"), plugin("dup"));
    writeFileSync(join(pluginDir, "d.js"), plugin("kept"));

    const res = spawnSync(process.execPath, [BIN, "--plugins"], {
      encoding: "utf8",
      timeout: 60000,
      env: cliEnv(dir, {
        LINVISOR_PRO_MODULE: entry,
        LINVISOR_LICENSE: "good-key",
        LINVISOR_PLUGINS: pluginDir,
      }),
    });
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stderr, /plugin "pro-fixture" collides with a Pro check/);
    assert.match(res.stderr, /plugin "dup" collides with an earlier plugin check/);
    assert.match(res.stdout, new RegExp(`^dup — ${join(pluginDir, "b.js")} — \\(user plugin\\)$`, "m"));
    assert.match(res.stdout, new RegExp(`^kept — ${join(pluginDir, "d.js")} — \\(user plugin\\)$`, "m"));
    assert.doesNotMatch(res.stdout, /pro-fixture/);
    assert.doesNotMatch(res.stdout, /c\.js/);
  });
});

test("Pro CLI/export: compatible Pro check appears in --license, --check-list, JSON and HTML export", async () => {
  await withModule(moduleSource({ checksExpr: CLI_FINDING_CHECKS }), async ({ dir, entry }) => {
    const env = cliEnv(dir, { LINVISOR_PRO_MODULE: entry, LINVISOR_LICENSE: "good-key" });

    const license = spawnSync(process.execPath, [BIN, "--license"], { encoding: "utf8", timeout: 60000, env });
    assert.equal(license.status, 0, license.stderr);
    assert.match(license.stdout, /LinVisor Pro active/);

    const list = spawnSync(process.execPath, [BIN, "--check-list"], { encoding: "utf8", timeout: 60000, env });
    assert.equal(list.status, 0, list.stderr);
    const meta = JSON.parse(list.stdout).find((c) => c.id === "pro-fixture");
    assert.ok(meta);
    assert.equal(meta.premium, true);

    const jsonRes = spawnSync(process.execPath, [BIN, "--check", "pro-fixture", "--json", "--no-history"], {
      encoding: "utf8",
      timeout: 120000,
      env,
    });
    assert.equal(jsonRes.status, 0, jsonRes.stderr);
    const json = JSON.parse(jsonRes.stdout);
    assert.equal(json.schemaVersion, 2);
    assert.equal(json.checkOutcomes[0].check, "pro-fixture");
    assert.equal(json.checkOutcomes[0].state, "FINDINGS");
    assert.equal(json.checkOutcomes[0].evidenceComplete, true);
    assert.equal(json.findings[0].check, "pro-fixture");
    assert.equal(json.findings[0].provenance, "VERIFIED");
    assert.equal(json.assessment.status, "COMPLETE");
    assert.equal(json.identity.available, true);

    const htmlPath = join(dir, "report.html");
    const htmlRes = spawnSync(process.execPath, [BIN, "--check", "pro-fixture", "--html", htmlPath, "--no-history"], {
      encoding: "utf8",
      timeout: 120000,
      env,
    });
    assert.equal(htmlRes.status, 0, htmlRes.stderr);
    const html = readFileSync(htmlPath, "utf8");
    const marker = "window.__DATA__ = ";
    const start = html.indexOf(marker) + marker.length;
    const end = html.indexOf(";\n</script>", start);
    assert.ok(start >= marker.length && end > start, "HTML export must embed the report payload");
    const exported = JSON.parse(html.slice(start, end));
    assert.equal(exported.checkOutcomes[0].check, "pro-fixture");
    assert.equal(exported.checkOutcomes[0].state, "FINDINGS");
    assert.equal(exported.assessment.status, "COMPLETE");
    assert.equal(exported.identity.available, true);
    assert.equal(exported.findings[0].provenance, "VERIFIED");
  });
});
