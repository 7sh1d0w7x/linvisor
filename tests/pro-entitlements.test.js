// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * LD-PRO-002.1 — granular Pro entitlement enforcement.
 *
 * Synthetic host-independent fixtures only: no real Pro package, production
 * key, external network or host probe. Loopback HTTP is used only to observe
 * whether a guarded execution boundary actually sent a request.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { createServer } from "node:http";

import { loadProModule, resetProState } from "../src/pro.js";
import {
  PRO_ENTITLEMENTS,
  authorizationWaitMs,
  featureAuthorization,
  isFeatureAuthorized,
  isPro,
  proInfo,
} from "../src/license.js";
import { sendAlertIfAuthorized } from "../src/alert.js";
import { pingHeartbeatIfAuthorized } from "../src/heartbeat.js";
import { aiSummary } from "../src/llm.js";
import { runAuthorizedDaemon } from "../src/daemon.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(ROOT, "bin", "linvisor.js");
const pkg = JSON.parse(readFileSync(join(ROOT, "package.json"), "utf8"));

const ALL = Object.freeze([
  PRO_ENTITLEMENTS.AUTOMATED_ALERTS,
  PRO_ENTITLEMENTS.HEARTBEAT,
  PRO_ENTITLEMENTS.DAEMON_EXECUTION,
  PRO_ENTITLEMENTS.INTERVAL_MONITORING,
  PRO_ENTITLEMENTS.ADVANCED_AI_REPORTING,
]);

const ENV_KEYS = [
  "LINVISOR_PRO_MODULE", "LINUX_DOCTOR_PRO_MODULE",
  "LINVISOR_LICENSE", "LINUX_DOCTOR_LICENSE",
  "LINVISOR_CONFIG", "LINUX_DOCTOR_CONFIG",
  "LINVISOR_HISTORY", "LINUX_DOCTOR_HISTORY",
  "LINVISOR_PLUGINS", "LINUX_DOCTOR_PLUGINS",
  "LINVISOR_CACHE", "LINUX_DOCTOR_CACHE",
  "LINVISOR_NO_SAVE", "LINUX_DOCTOR_NO_SAVE",
  "LINVISOR_NO_HISTORY", "LINUX_DOCTOR_NO_HISTORY",
  "LINVISOR_DEBUG", "LINUX_DOCTOR_DEBUG",
  "LINVISOR_RECORD", "LINUX_DOCTOR_RECORD",
  "LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL",
  "FLEET_API_KEY", "NODE_ENV",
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

function proSource(status = {}) {
  const result = {
    active: status.active === undefined ? true : status.active,
    tier: status.tier === undefined ? "pro" : status.tier,
    sub: "fixture-sub",
    expiresAt: status.expiresAt === undefined ? null : status.expiresAt,
    reason: status.reason === undefined
      ? (status.active === false ? "license inactive" : null)
      : status.reason,
  };
  if (Object.prototype.hasOwnProperty.call(status, "entitlements")) {
    result.entitlements = status.entitlements;
  }
  return `
    export const apiVersion = 1;
    export const coreVersion = ${JSON.stringify(pkg.version)};
    export function init() {
      const status = ${JSON.stringify(result)};
      return {
        checks: [],
        licensing: {
          info: () => status,
          isActive: () => status.active,
        },
      };
    }
  `;
}

function makeFixture(status = {}, name = "pro.mjs") {
  const dir = mkdtempSync(join(tmpdir(), "ld-pro-ent-"));
  const entry = join(dir, name);
  writeFileSync(entry, proSource(status));
  mkdirSync(join(dir, "plugins"), { recursive: true });
  return { dir, entry };
}

function stateEnv(dir, overrides = {}) {
  const env = { ...process.env };
  for (const key of ENV_KEYS) delete env[key];
  return {
    ...env,
    NODE_ENV: "test",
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

async function withModule(status, fn, env = {}) {
  const { dir, entry } = makeFixture(status);
  const saved = snapshotEnv();
  try {
    clearEnv();
    const base = stateEnv(dir);
    for (const key of ENV_KEYS) {
      if (key in base) process.env[key] = base[key];
    }
    process.env.LINVISOR_LICENSE = "fixture-license-key";
    process.env.LINVISOR_PRO_MODULE = entry;
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    resetProState();
    await loadProModule();
    return await fn({ dir, entry });
  } finally {
    restoreEnv(saved);
    resetProState();
    rmSync(dir, { recursive: true, force: true });
  }
}

function runCli(env, args) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60000,
    env,
  });
}

function makeReport() {
  return {
    score: 80,
    scoreStatus: "AUTHORITATIVE",
    scoreReasons: [],
    assessment: null,
    counts: { high: 1, medium: 0, info: 0 },
    newCount: 1,
    findings: [{ severity: "high", code: "test/high", title: "Test high", isNew: true }],
  };
}

async function withLoopbackServer(fn) {
  const hits = [];
  const server = createServer((req, res) => {
    hits.push({ method: req.method, url: req.url });
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end("{}");
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    return await fn({
      hits,
      url: `http://127.0.0.1:${server.address().port}/hook`,
    });
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

test("entitlement identifiers are stable, unique and cover all five premium capabilities", () => {
  assert.deepEqual(Object.entries(PRO_ENTITLEMENTS), [
    ["AUTOMATED_ALERTS", "alerting"],
    ["HEARTBEAT", "heartbeat"],
    ["DAEMON_EXECUTION", "daemon-execution"],
    ["INTERVAL_MONITORING", "interval-monitoring"],
    ["ADVANCED_AI_REPORTING", "advanced-ai"],
  ]);
  assert.equal(new Set(Object.values(PRO_ENTITLEMENTS)).size, 5);
  assert.deepEqual(ALL, [
    "alerting",
    "heartbeat",
    "daemon-execution",
    "interval-monitoring",
    "advanced-ai",
  ]);
});

test("featureAuthorization requires active license + exact entitlement; tier alone grants nothing", async () => {
  const future = new Date(Date.now() + 3_600_000).toISOString();

  await withModule({ entitlements: [...ALL], expiresAt: future }, async () => {
    const state = await loadProModule();
    assert.equal(state.error, null);
    assert.equal(isPro(), true);
    for (const entitlement of ALL) {
      const auth = featureAuthorization(entitlement);
      assert.equal(auth.allowed, true, entitlement);
      assert.equal(auth.expiresAt, future);
      assert.equal(auth.reason, null);
      assert.equal(isFeatureAuthorized(entitlement), true);
    }
    assert.equal(featureAuthorization([PRO_ENTITLEMENTS.AUTOMATED_ALERTS, PRO_ENTITLEMENTS.HEARTBEAT]).allowed, true);
    assert.equal(featureAuthorization("unknown-capability").allowed, false);
    assert.equal(featureAuthorization([]).allowed, false);
    assert.equal(featureAuthorization(null).allowed, false);
  });

  await withModule({ entitlements: [PRO_ENTITLEMENTS.AUTOMATED_ALERTS] }, async () => {
    assert.equal(isPro(), true, "license itself is active");
    assert.equal(featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS).allowed, true);
    const missing = featureAuthorization(PRO_ENTITLEMENTS.HEARTBEAT);
    assert.equal(missing.allowed, false);
    assert.deepEqual(missing.missing, [PRO_ENTITLEMENTS.HEARTBEAT]);
    assert.equal(featureAuthorization([
      PRO_ENTITLEMENTS.AUTOMATED_ALERTS,
      PRO_ENTITLEMENTS.HEARTBEAT,
    ]).allowed, false);
  });

  // Active Pro tier with no entitlements property: tier alone fails.
  await withModule({ active: true, tier: "pro" }, async () => {
    assert.equal(proInfo().active, true);
    assert.deepEqual(proInfo().entitlements, []);
    for (const entitlement of ALL) assert.equal(isFeatureAuthorized(entitlement), false);
  });

  // Unknown, empty, non-array and mixed-malformed lists never grant access.
  await withModule({ entitlements: ["unknown-capability"] }, async () => {
    assert.equal(featureAuthorization("unknown-capability").allowed, false);
    for (const entitlement of ALL) assert.equal(isFeatureAuthorized(entitlement), false);
  });
  await withModule({ entitlements: [] }, async () => {
    for (const entitlement of ALL) assert.equal(isFeatureAuthorized(entitlement), false);
  });
  await withModule({ entitlements: "alerting" }, async () => {
    for (const entitlement of ALL) assert.equal(isFeatureAuthorized(entitlement), false);
  });
  await withModule({ entitlements: [PRO_ENTITLEMENTS.AUTOMATED_ALERTS, 42] }, async () => {
    assert.equal(featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS).allowed, false);
    assert.equal(featureAuthorization(PRO_ENTITLEMENTS.HEARTBEAT).allowed, false);
  });

  // Inactive license, missing key and malformed status never grant access.
  await withModule({ active: false, entitlements: [...ALL], reason: "license expired" }, async () => {
    const auth = featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS);
    assert.equal(auth.allowed, false);
    assert.match(auth.reason, /expired/);
    assert.equal(isPro(), false);
  });
  await withModule({ entitlements: [...ALL], expiresAt: new Date(Date.now() - 1).toISOString() }, async () => {
    const auth = featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS);
    assert.equal(auth.allowed, false);
    assert.match(auth.reason, /expired/);
  });
  await withModule({ entitlements: [...ALL] }, async () => {
    assert.equal(featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS).allowed, false);
  }, { LINVISOR_LICENSE: undefined });
  await withModule({ tier: null, entitlements: [...ALL] }, async () => {
    assert.equal(featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS).allowed, false);
  });
  await withModule({ expiresAt: "not-a-date", entitlements: [...ALL] }, async () => {
    assert.equal(featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS).allowed, false);
  });

  // No module at all => Free behavior.
  const saved = snapshotEnv();
  try {
    clearEnv();
    resetProState();
    assert.equal(featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS).allowed, false);
    for (const entitlement of ALL) assert.equal(isFeatureAuthorized(entitlement), false);
  } finally {
    restoreEnv(saved);
    resetProState();
  }
});

test("direct execution boundaries: alert/heartbeat wrappers and premium AI authorize per entitlement", async () => {
  const report = makeReport();
  await withLoopbackServer(async ({ url, hits }) => {
    await withModule({ entitlements: [PRO_ENTITLEMENTS.AUTOMATED_ALERTS] }, async () => {
      const alert = await sendAlertIfAuthorized(url, report);
      assert.equal(alert.skipped, false);
      assert.equal(hits.length, 1);
      assert.equal(hits[0].method, "POST");
      const heartbeat = await pingHeartbeatIfAuthorized(url);
      assert.equal(heartbeat.skipped, true);
      assert.match(heartbeat.reason, /entitlement/);
      assert.equal(hits.length, 1, "missing heartbeat entitlement must not send");
    });

    await withModule({ entitlements: [PRO_ENTITLEMENTS.HEARTBEAT] }, async () => {
      const alert = await sendAlertIfAuthorized(url, report);
      assert.equal(alert.skipped, true);
      assert.match(alert.reason, /entitlement/);
      assert.equal(hits.length, 1, "missing alerting entitlement must not send");
      const heartbeat = await pingHeartbeatIfAuthorized(url);
      assert.equal(heartbeat.skipped, false);
      assert.equal(hits.length, 2);
      assert.equal(hits[1].method, "GET");
    });

    await withModule({ entitlements: [PRO_ENTITLEMENTS.ADVANCED_AI_REPORTING] }, async () => {
      assert.equal((await sendAlertIfAuthorized(url, report)).skipped, true);
      assert.equal((await pingHeartbeatIfAuthorized(url)).skipped, true);
      assert.equal(hits.length, 2, "unrelated entitlements must not send alert/heartbeat");
    });

    await withModule({ active: false, entitlements: [...ALL], reason: "license expired" }, async () => {
      const alert = await sendAlertIfAuthorized(url, report);
      assert.equal(alert.skipped, true);
      assert.match(alert.reason, /expired/);
      assert.equal((await pingHeartbeatIfAuthorized(url)).skipped, true);
      assert.equal(hits.length, 2);
    });
  });

  // Direct aiSummary execution: premium prompt only with active + advanced-ai;
  // otherwise the Free basic summary still works when requested by an active
  // license without that entitlement.
  const origFetch = globalThis.fetch;
  let captured = null;
  globalThis.fetch = async (_url, opts) => {
    captured = JSON.parse(opts.body);
    return { ok: true, json: async () => ({ choices: [{ message: { content: "summary" } }] }) };
  };
  try {
    await withModule({ entitlements: [PRO_ENTITLEMENTS.HEARTBEAT] }, async () => {
      const out = await aiSummary([{ severity: "info", title: "All clear", detail: "" }], { premium: true });
      assert.equal(out, "summary");
      assert.equal(captured.max_tokens, 400);
      assert.doesNotMatch(captured.messages[0].content, /speaking to a Pro user/);
    }, { LLM_API_KEY: "test-key", LLM_BASE_URL: "https://example.com/v1" });

    await withModule({ entitlements: [PRO_ENTITLEMENTS.ADVANCED_AI_REPORTING] }, async () => {
      const out = await aiSummary([{ severity: "info", title: "All clear", detail: "" }], { premium: true });
      assert.equal(out, "summary");
      assert.equal(captured.max_tokens, 700);
      assert.match(captured.messages[0].content, /speaking to a Pro user/);
    }, { LLM_API_KEY: "test-key", LLM_BASE_URL: "https://example.com/v1" });
  } finally {
    globalThis.fetch = origFetch;
  }
});

test("combined CLI flags require every matching entitlement and preserve Pro gate semantics", () => {
  const dir = mkdtempSync(join(tmpdir(), "ld-pro-ent-cli-"));
  const allModule = join(dir, "all.mjs");
  const alertsOnly = join(dir, "alerts-only.mjs");
  writeFileSync(allModule, proSource({ entitlements: [...ALL] }));
  writeFileSync(alertsOnly, proSource({ entitlements: [PRO_ENTITLEMENTS.AUTOMATED_ALERTS] }));

  const combinedArgs = [
    "--schema",
    "--alert", "https://example.com/hook",
    "--heartbeat", "https://example.com/ping",
    "--daemon", "--interval", "60",
  ];
  const allEnv = stateEnv(dir, {
    LINVISOR_PRO_MODULE: allModule,
    LINVISOR_LICENSE: "fixture-license-key",
  });
  try {
    const okCombined = runCli(allEnv, combinedArgs);
    assert.equal(okCombined.status, 0, okCombined.stderr);
    assert.equal(JSON.parse(okCombined.stdout).properties.schemaVersion.const, 2);

    // Each flag maps to its own entitlement: remove only that one from the
    // active Pro-tier module and the gate must reject the command.
    const cases = [
      ["alerting", ["--schema", "--alert", "https://example.com/hook"], PRO_ENTITLEMENTS.AUTOMATED_ALERTS],
      ["heartbeat", ["--schema", "--heartbeat", "https://example.com/ping"], PRO_ENTITLEMENTS.HEARTBEAT],
      ["daemon", ["--schema", "--daemon"], PRO_ENTITLEMENTS.DAEMON_EXECUTION],
      ["interval", ["--schema", "--interval", "60"], PRO_ENTITLEMENTS.INTERVAL_MONITORING],
    ];
    for (const [label, args, required] of cases) {
      const missingModule = join(dir, `missing-${label}.mjs`);
      writeFileSync(missingModule, proSource({ entitlements: ALL.filter((e) => e !== required) }));
      const res = runCli(stateEnv(dir, {
        LINVISOR_PRO_MODULE: missingModule,
        LINVISOR_LICENSE: "fixture-license-key",
      }), args);
      assert.equal(res.status, 2, `${label}: ${res.stderr}`);
      assert.match(res.stderr, /LinVisor Pro features/);
      assert.match(res.stderr, /--alert, --daemon, --heartbeat and --interval/);
      assert.equal(res.stdout.includes("schemaVersion"), false);
    }

    // A valid active license with only alerting passes --alert but not a
    // combined --alert + --heartbeat command.
    const alertsEnv = stateEnv(dir, {
      LINVISOR_PRO_MODULE: alertsOnly,
      LINVISOR_LICENSE: "fixture-license-key",
    });
    assert.equal(runCli(alertsEnv, ["--schema", "--alert", "https://example.com/hook"]).status, 0);
    const combinedMissing = runCli(alertsEnv, [
      "--schema", "--alert", "https://example.com/hook", "--heartbeat", "https://example.com/ping",
    ]);
    assert.equal(combinedMissing.status, 2);
    assert.match(combinedMissing.stderr, /LinVisor Pro features/);

    // Active module + entitlement but no configured license key => Free fallback.
    const noKey = runCli(stateEnv(dir, { LINVISOR_PRO_MODULE: allModule }), [
      "--schema", "--alert", "https://example.com/hook",
    ]);
    assert.equal(noKey.status, 2);
    assert.match(noKey.stderr, /LinVisor Pro features/);
    const freeSchema = runCli(stateEnv(dir, { LINVISOR_PRO_MODULE: allModule }), ["--schema"]);
    assert.equal(freeSchema.status, 0, freeSchema.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("daemon long-running authorization re-evaluates at boundaries and caps sleep at expiry", async () => {
  const start = Date.parse("2026-12-20T12:00:00.000Z");
  const oneSecond = "1970-01-01T00:00:01.000Z";

  assert.equal(authorizationWaitMs(60_000, null, 0), 60_000);
  assert.equal(authorizationWaitMs(60_000, new Date(10_000).toISOString(), 0), 10_000);
  assert.equal(authorizationWaitMs(60_000, new Date(5_000).toISOString(), 0), 5_000);
  assert.equal(authorizationWaitMs(60_000, new Date(0).toISOString(), 1_000), 0);
  assert.equal(authorizationWaitMs(60_000, "not-a-date", 0), 60_000);
  assert.equal(authorizationWaitMs(0, new Date(10_000).toISOString(), 0), 0);

  // Expiry before the configured interval: sleep is capped at expiry and the
  // loop stops before another cycle, with only two authorization checks total
  // (no continuous polling).
  let clock = start;
  const expiry = new Date(start + 5_000).toISOString();
  const sleeps = [];
  const authCalls = [];
  let cycles = 0;
  const stoppedDuringSleep = await runAuthorizedDaemon({
    intervalMs: 60_000,
    authorize: () => {
      authCalls.push(clock);
      return clock < start + 5_000
        ? { allowed: true, expiresAt: expiry, reason: null }
        : { allowed: false, expiresAt: null, reason: "license expired" };
    },
    cycle: async () => { cycles += 1; },
    sleep: async (ms) => { sleeps.push(ms); clock += ms; },
    now: () => clock,
  });
  assert.equal(cycles, 1);
  assert.deepEqual(sleeps, [5_000]);
  assert.equal(authCalls.length, 2, "only boundary checks, not polling during sleep");
  assert.equal(stoppedDuringSleep.stopped, true);
  assert.match(stoppedDuringSleep.reason, /expired/);

  // Interval shorter than expiry: sleep is the interval until the final cycle,
  // then capped to the remaining expiry time.
  clock = start;
  const longExpiry = new Date(start + 10_000).toISOString();
  const sleeps2 = [];
  let cycles2 = 0;
  let authCalls2 = 0;
  const stoppedAtCap = await runAuthorizedDaemon({
    intervalMs: 4_000,
    authorize: () => {
      authCalls2 += 1;
      return clock < start + 10_000
        ? { allowed: true, expiresAt: longExpiry, reason: null }
        : { allowed: false, expiresAt: null, reason: "license expired" };
    },
    cycle: async () => { cycles2 += 1; },
    sleep: async (ms) => { sleeps2.push(ms); clock += ms; },
    now: () => clock,
  });
  assert.equal(cycles2, 3);
  assert.deepEqual(sleeps2, [4_000, 4_000, 2_000]);
  assert.equal(authCalls2, 4);
  assert.equal(stoppedAtCap.stopped, true);

  // A cycle that discovers loss after its long work can stop immediately
  // without sleeping or running another cycle.
  let cycleCalls = 0;
  let sleepCalls = 0;
  const stoppedByCycle = await runAuthorizedDaemon({
    intervalMs: 60_000,
    authorize: () => ({ allowed: true, expiresAt: null, reason: null }),
    cycle: async () => {
      cycleCalls += 1;
      return { stop: true, authorization: { allowed: false, reason: "license expired", expiresAt: null } };
    },
    sleep: async () => { sleepCalls += 1; },
    now: () => clock,
  });
  assert.equal(cycleCalls, 1);
  assert.equal(sleepCalls, 0);
  assert.equal(stoppedByCycle.stopped, true);
  assert.match(stoppedByCycle.reason, /expired/);

  // Initial denial never runs a cycle.
  let deniedCycles = 0;
  const denied = await runAuthorizedDaemon({
    intervalMs: 1_000,
    authorize: () => ({ allowed: false, expiresAt: null, reason: "license is not active" }),
    cycle: async () => { deniedCycles += 1; },
  });
  assert.equal(deniedCycles, 0);
  assert.equal(denied.stopped, true);
  assert.match(denied.reason, /not active/);
});

test("authorization failures never echo the configured license key", async () => {
  const secret = "SECRET-LICENSE-TOKEN-VALUE";
  await withModule({ entitlements: [PRO_ENTITLEMENTS.AUTOMATED_ALERTS] }, async () => {
    const missing = featureAuthorization(PRO_ENTITLEMENTS.HEARTBEAT);
    assert.equal(missing.allowed, false);
    assert.equal(JSON.stringify(missing).includes(secret), false);
    const known = featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS);
    assert.equal(known.allowed, true);
    assert.equal(JSON.stringify(known).includes(secret), false);
    const unknown = featureAuthorization("unknown");
    assert.equal(JSON.stringify(unknown).includes(secret), false);
  }, { LINVISOR_LICENSE: secret });

  await withModule({ active: false, entitlements: [...ALL], reason: "license expired" }, async () => {
    const auth = featureAuthorization(PRO_ENTITLEMENTS.AUTOMATED_ALERTS);
    assert.equal(auth.allowed, false);
    assert.equal(JSON.stringify(auth).includes(secret), false);
  }, { LINVISOR_LICENSE: secret });
});
