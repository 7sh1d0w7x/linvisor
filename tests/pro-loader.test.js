// SPDX-License-Identifier: GPL-3.0-or-later
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

import { CORE_VERSION } from "../src/pro.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(ROOT, "bin", "linvisor.js");

function makeProModule() {
  const dir = mkdtempSync(join(tmpdir(), "ld-pro-loader-"));
  const entry = join(dir, "index.mjs");
  writeFileSync(entry, `
    export const apiVersion = 1;
    export const coreVersion = ${JSON.stringify(CORE_VERSION)};
    export function init({ defineCheck, finding, checkOutcome }) {
      return {
        checks: [
          defineCheck({
            id: "pro-demo",
            title: "Demo premium check",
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
                  severity: "high",
                  code: "pro/demo",
                  title: "Demo premium finding",
                  detail: null,
                  evidence: "fixture",
                  fix: null,
                })],
              });
            },
          }),
        ],
        licensing: {
          isActive: (key) => key === "good-key",
          info: (key) => key === "good-key"
            ? { active: true, tier: "pro", sub: "buyer@example.com", expiresAt: null }
            : { active: false, tier: null, sub: null, expiresAt: null, reason: "invalid signature or format" },
        },
      };
    }
  `);
  return { dir, entry };
}

function cleanEnv(overrides = {}) {
  const env = { ...process.env };
  for (const key of [
    "LINVISOR_PRO_MODULE", "LINUX_DOCTOR_PRO_MODULE",
    "LINVISOR_LICENSE", "LINUX_DOCTOR_LICENSE",
    "LINVISOR_PLUGINS", "LINUX_DOCTOR_PLUGINS",
    "LINVISOR_CONFIG", "LINUX_DOCTOR_CONFIG",
    "LINVISOR_HISTORY", "LINUX_DOCTOR_HISTORY",
    "LINVISOR_CACHE", "LINUX_DOCTOR_CACHE",
  ]) delete env[key];
  return { ...env, ...overrides };
}

test("pro-loader: without Pro module, free edition has no premium checks", async () => {
  const { resetProState, loadProModule } = await import("../src/pro.js");
  const { checks } = await import("../src/checks/index.js");
  resetProState();
  delete process.env.LINUX_DOCTOR_PRO_MODULE;
  delete process.env.LINVISOR_PRO_MODULE;
  try {
    const state = await loadProModule();
    assert.equal(state.checks.length, 0, "free edition should have 0 Pro checks");
    const hasPremium = checks.some((c) => c.premium);
    assert.equal(hasPremium, false, "builtin checks should not be premium");
  } finally {
    resetProState();
  }
});

test("pro-loader: with a compatible Pro API v1 module, premium check appears via init()", async () => {
  const { dir, entry } = makeProModule();
  const { resetProState, loadProModule } = await import("../src/pro.js");
  process.env.LINVISOR_PRO_MODULE = entry;
  resetProState();
  try {
    const state = await loadProModule();
    assert.equal(state.error, null);
    assert.equal(state.checks.length, 1);
    assert.equal(state.checks[0].id, "pro-demo");
    assert.equal(state.checks[0].premium, true);

    const produced = await state.checks[0].run({ thresholds: { demoWarn: 0 }, run: async () => ({ ok: true, stdout: "", stderr: "" }) });
    assert.equal(produced.state, "FINDINGS");
    assert.equal(produced.evidence.requiredComplete, true);
    assert.equal(produced.findings[0].code, "pro/demo");
    assert.equal(produced.findings[0].severity, "high");
  } finally {
    delete process.env.LINVISOR_PRO_MODULE;
    resetProState();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("pro-loader: --check-list shows premium flag only with a compatible Pro module", () => {
  const { dir, entry } = makeProModule();
  const stateDir = mkdtempSync(join(tmpdir(), "ld-pro-list-"));
  try {
    const baseEnv = cleanEnv({
      LINVISOR_CONFIG: join(stateDir, "config.json"),
      LINVISOR_HISTORY: join(stateDir, "history.json"),
      LINVISOR_PLUGINS: join(stateDir, "plugins"),
      LINVISOR_CACHE: join(stateDir, "cache"),
    });
    const base = spawnSync(process.execPath, [BIN, "--check-list"], { encoding: "utf8", timeout: 60000, env: baseEnv });
    assert.equal(base.status, 0, base.stderr);
    const baseList = JSON.parse(base.stdout);
    assert.equal(baseList.some((c) => c.premium), false, "without Pro, no premium in --check-list");

    const withPro = spawnSync(process.execPath, [BIN, "--check-list"], {
      encoding: "utf8",
      timeout: 60000,
      env: cleanEnv({
        ...baseEnv,
        LINVISOR_PRO_MODULE: entry,
        LINVISOR_LICENSE: "good-key",
        LINVISOR_CONFIG: join(stateDir, "config.json"),
        LINVISOR_HISTORY: join(stateDir, "history.json"),
        LINVISOR_PLUGINS: join(stateDir, "plugins"),
        LINVISOR_CACHE: join(stateDir, "cache"),
      }),
    });
    assert.equal(withPro.status, 0, withPro.stderr);
    const pro = JSON.parse(withPro.stdout).find((c) => c.id === "pro-demo");
    assert.ok(pro, "pro-demo should appear with Pro");
    assert.equal(pro.premium, true);
  } finally {
    delete process.env.LINVISOR_PRO_MODULE;
    rmSync(dir, { recursive: true, force: true });
    rmSync(stateDir, { recursive: true, force: true });
  }
});

test("pro-loader: licensing relay works", async () => {
  const { dir, entry } = makeProModule();
  const { resetProState, loadProModule } = await import("../src/pro.js");
  const licenseMod = await import("../src/license.js");
  process.env.LINVISOR_PRO_MODULE = entry;
  process.env.LINVISOR_LICENSE = "good-key";
  resetProState();
  try {
    await loadProModule();
    assert.equal(licenseMod.isPro(), true);
    assert.equal(licenseMod.proInfo().tier, "pro");
    process.env.LINVISOR_LICENSE = "bad-key";
    assert.equal(licenseMod.isPro(), false);
    assert.match(licenseMod.proInfo().reason, /invalid signature/);
  } finally {
    delete process.env.LINVISOR_PRO_MODULE;
    delete process.env.LINVISOR_LICENSE;
    resetProState();
    rmSync(dir, { recursive: true, force: true });
  }
});
