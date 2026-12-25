// SPDX-License-Identifier: GPL-3.0-or-later
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { mkdtempSync, rmSync, readFileSync, existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { createServer } from "node:net";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { startWeb } from "../src/web.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const TEST_PAIRING_CODE = "ABCD-EFGH-JKMN-PQRS";

// /api/ignore and /api/history/clear write the config and history files. Point
// both at throwaway paths so a test never touches the developer's real ones.
process.env.LINUX_DOCTOR_CONFIG = join(tmpdir(), `ld-web-test-config-${process.pid}.json`);
process.env.LINUX_DOCTOR_HISTORY = join(tmpdir(), `ld-web-test-history-${process.pid}.json`);

// Raw request helper — fetch() treats Host and Origin as forbidden header
// names, and these tests must control both headers exactly.
function rawRequest(port, path, { method = "GET", headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, path, method, headers }, (res) => {
      let data = "";
      res.on("data", (c) => (data += c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: data }));
    });
    req.on("error", reject);
    if (body !== null) req.write(body);
    req.end();
  });
}

// Is 43901 (the dashboard's default port) currently free? Used to pin the
// default in tests without flaking when a live dashboard is running.
const portFree = (p) =>
  new Promise((resolve) => {
    const s = createServer();
    s.once("error", () => resolve(false));
    s.once("listening", () => s.close(() => resolve(true)));
    s.listen(p, "127.0.0.1");
  });

const CAP_LITERAL_RE = /window\.__LINVISOR_API_CAPABILITY__\s*=\s*["'][0-9a-f]{64}["']/;

function authHeaders(capability, extra = {}) {
  return { ...(extra || {}), "X-LinVisor-Capability": capability };
}

async function pairWith(base, code) {
  const res = await fetch(base + "/api/pair", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  });
  const body = await res.json();
  assert.equal(res.status, 200, JSON.stringify(body));
  assert.equal(body.ok, true);
  assert.match(body.capability, /^[0-9a-f]{64}$/);
  return body.capability;
}

async function startFixture({ pair: pairNow = true, ...opts } = {}) {
  const server = await startWeb({ ...opts, open: false, port: 0, quiet: true });
  const pairingCode = server.pairingCode;
  const base = `http://127.0.0.1:${server.address().port}`;
  const capability = pairNow ? await pairWith(base, pairingCode) : null;
  const api = (path, init = {}) =>
    fetch(base + path, {
      ...init,
      headers: authHeaders(capability, init.headers),
    });
  return { server, base, capability, pairingCode, api };
}

async function withTempState(fn) {
  const dir = mkdtempSync(join(tmpdir(), "ld-web-state-"));
  const prevConfig = process.env.LINUX_DOCTOR_CONFIG;
  const prevHistory = process.env.LINUX_DOCTOR_HISTORY;
  const config = join(dir, "config.json");
  const history = join(dir, "history.json");
  process.env.LINUX_DOCTOR_CONFIG = config;
  process.env.LINUX_DOCTOR_HISTORY = history;
  try {
    return await fn({ dir, config, history });
  } finally {
    if (prevConfig === undefined) delete process.env.LINUX_DOCTOR_CONFIG;
    else process.env.LINUX_DOCTOR_CONFIG = prevConfig;
    if (prevHistory === undefined) delete process.env.LINUX_DOCTOR_HISTORY;
    else process.env.LINUX_DOCTOR_HISTORY = prevHistory;
    rmSync(dir, { recursive: true, force: true });
  }
}

test("web dashboard serves the page and a fresh report via /api/report", async () => {
  const collect = async () => ({
    generatedAt: new Date().toISOString(),
    system: { distro: "Bazzite", kernel: "6.x", cores: "4", uptime: "2h 0m" },
    findings: [
      { id: 1, severity: "high", title: "3 services failed to start", detail: "Some detail.", evidence: "a\tb", fix: "systemctl status x" },
      { id: 2, severity: "info", title: "System is up to date", detail: "No pending updates.", evidence: null, fix: null },
    ],
  });

  const { server, base, api } = await startFixture({ collect });
  try {
    const page = await (await fetch(base + "/")).text();
    assert.match(page, /LinVisor/);
    assert.match(page, /api\/report/);
    assert.match(page, /Re-run checks/);

    const data = await (await api("/api/report")).json();
    assert.equal(data.findings.length, 2);
    assert.equal(data.findings[0].severity, "high");
    assert.equal(data.system.distro, "Bazzite");
  } finally {
    server.close();
  }
});

test("web /api/report can serve the versioned --json envelope via render", async () => {
  const collect = async () => ({
    generatedAt: new Date().toISOString(),
    system: { distro: "Bazzite", kind: "desktop" },
    findings: [{ id: 1, severity: "info", title: "All good", check: "memory", code: "memory/all-good" }],
  });
  // Like cli.js does with renderJson: the render function returns a JSON
  // string, and the server must pass it through without double-encoding.
  const render = (d) => JSON.stringify({ schemaVersion: 1, tool: "linvisor", version: "0.3.0", ...d });
  const { server, api } = await startFixture({ collect, render });
  try {
    const data = await (await api("/api/report")).json();
    assert.equal(data.schemaVersion, 1);
    assert.equal(data.tool, "linvisor");
    assert.equal(data.findings[0].check, "memory");
  } finally {
    server.close();
  }
});

test("web dashboard serves run history via /api/history", async () => {
  const history = () => [{ at: "2026-08-15T00:00:00Z", score: 85 }, { at: "2026-08-16T00:00:00Z", score: 69 }];
  const { server, api } = await startFixture({ collect: async () => ({ findings: [] }), history });
  try {
    const body = await (await api("/api/history")).json();
    assert.equal(body.runs.length, 2);
    assert.equal(body.runs[1].score, 69);
    assert.deepEqual(body.comparableRuns, [], "unstamped runs are preserved, not plotted");
  } finally {
    server.close();
  }
});

test("web dashboard defaults to port 43901 and falls back when it is taken", async () => {
  const collect = async () => ({ findings: [] });
  const first = await startWeb({ collect, open: false, quiet: true });
  const second = await startWeb({ collect, open: false, quiet: true });
  try {
    if (await portFree(43901)) {
      assert.equal(first.address().port, 43901, "default port is 43901 when free");
    }
    assert.notEqual(second.address().port, first.address().port, "second instance falls back to another port");
    assert.notEqual(second.pairingCode, first.pairingCode, "each instance gets its own pairing code");
    const secondBase = `http://127.0.0.1:${second.address().port}`;
    const cap = await pairWith(secondBase, second.pairingCode);
    const ok = await (await fetch(secondBase + "/api/report", { headers: authHeaders(cap) })).ok;
    assert.ok(ok, "fallback server still serves the report");
  } finally {
    first.close();
    second.close();
  }
});

test("POST /api/ignore writes the pattern to the config file", async () => {
  await withTempState(async ({ config }) => {
    const { server, api } = await startFixture({ collect: async () => ({ findings: [] }) });
    try {
      const res = await api("/api/ignore", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pattern: "Suspend hooks are failing" }),
      });
      assert.equal(res.status, 200);
      const saved = JSON.parse(readFileSync(config, "utf8"));
      assert.deepEqual(saved.ignore, ["Suspend hooks are failing"]);
    } finally {
      server.close();
    }
  });
});

test("web rejects non-loopback Host headers (DNS rebinding)", async () => {
  const { server, capability, base } = await startFixture({ collect: async () => ({ findings: [] }) });
  try {
    // An attacker page whose domain rebinds to 127.0.0.1 arrives with an
    // attacker-chosen Host header — it must not be served, even with a valid
    // session capability.
    const rebound = await rawRequest(server.address().port, "/", { headers: { Host: "evil.example" } });
    assert.equal(rebound.status, 403);
    const report = await rawRequest(server.address().port, "/api/report", {
      headers: { Host: "evil.example", "X-LinVisor-Capability": capability },
    });
    assert.equal(report.status, 403);
    // A normal loopback visit keeps working.
    const local = await rawRequest(server.address().port, "/");
    assert.equal(local.status, 200);
    const authorized = await fetch(base + "/api/report", { headers: authHeaders(capability) });
    assert.equal(authorized.status, 200);
  } finally {
    server.close();
  }
});

test("web rejects cross-origin POSTs to config-writing endpoints (CSRF)", async () => {
  await withTempState(async ({ config }) => {
    const { server, capability } = await startFixture({ collect: async () => ({ findings: [] }) });
    const port = server.address().port;
    try {
      // A forged cross-site POST always carries the attacker's Origin. The
      // capability does not override the Origin guard.
      const body = JSON.stringify({ pattern: "Suspend hooks are failing" });
      const forged = await rawRequest(port, "/api/ignore", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
        body,
      });
      assert.equal(forged.status, 403);
      const forgedWithCap = await rawRequest(port, "/api/ignore", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://evil.example", "X-LinVisor-Capability": capability },
        body,
      });
      assert.equal(forgedWithCap.status, 403);
      // A "null" origin (sandboxed iframe) is equally untrusted.
      const nulled = await rawRequest(port, "/api/ignore", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "null", "X-LinVisor-Capability": capability },
        body,
      });
      assert.equal(nulled.status, 403);
      // The dashboard itself posts from a loopback origin with its capability.
      const local = await rawRequest(port, "/api/ignore", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: `http://127.0.0.1:${port}`, "X-LinVisor-Capability": capability },
        body,
      });
      assert.equal(local.status, 200);
      // Non-browser clients send no Origin, but still need the capability.
      const noOriginUnauthorized = await rawRequest(port, "/api/ignore", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body,
      });
      assert.equal(noOriginUnauthorized.status, 401);
      const noOrigin = await rawRequest(port, "/api/ignore", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-LinVisor-Capability": capability },
        body,
      });
      assert.equal(noOrigin.status, 200);
      const saved = JSON.parse(readFileSync(config, "utf8"));
      assert.ok(saved.ignore.includes("Suspend hooks are failing"));
    } finally {
      server.close();
    }
  });
});

test("web serves read-only schedule state via /api/schedule", async () => {
  const sched = { installed: true, enabled: true, active: true, systemd: true };
  const { server, api } = await startFixture({ collect: async () => ({ findings: [] }), schedule: () => sched });
  try {
    const body = await (await api("/api/schedule")).json();
    assert.deepEqual(body.schedule, sched);
  } finally {
    server.close();
  }
});

test("web /api/schedule defaults to the real timer probe with a stable shape", async () => {
  const { server, api } = await startFixture({ collect: async () => ({ findings: [] }) });
  try {
    const body = await (await api("/api/schedule")).json();
    for (const k of ["installed", "enabled", "active", "systemd"]) {
      assert.equal(typeof body.schedule[k], "boolean", `schedule.${k} is a boolean`);
    }
  } finally {
    server.close();
  }
});

test("web: /api/ignore lists the patterns and edits them", async () => {
  await withTempState(async () => {
    const { addIgnore } = await import("../src/ignore.js");
    addIgnore("Volatile title");
    const { server, api } = await startFixture({ collect: async () => ({ generatedAt: "", system: {}, findings: [] }) });
    try {
      const listed = await (await api("/api/ignore")).json();
      assert.ok(listed.patterns.includes("Volatile title"), `expected the pattern: ${JSON.stringify(listed)}`);
      assert.ok(String(listed.path).endsWith(".json"), "the config path is reported");

      const del = await (await api("/api/ignore", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ pattern: "Volatile title", remove: true }) })).json();
      assert.equal(del.ok, true);
      const after = await (await api("/api/ignore")).json();
      assert.ok(!after.patterns.includes("Volatile title"), "the pattern is gone");
    } finally {
      server.close();
    }
  });
});

test("web: /api/history/clear empties the history", async () => {
  await withTempState(async () => {
    const { saveRun, loadHistory } = await import("../src/history.js");
    saveRun({ at: new Date().toISOString(), score: 50, counts: {}, findings: [] });
    assert.ok(loadHistory().length > 0, "precondition: a run is stored");
    const { server, api } = await startFixture({ collect: async () => ({ generatedAt: "", system: {}, findings: [] }), history: loadHistory });
    try {
      const res = await (await api("/api/history/clear", { method: "POST" })).json();
      assert.equal(res.ok, true);
      assert.equal(loadHistory().length, 0, "history is cleared");
    } finally {
      server.close();
    }
  });
});

test("web: GET /api/report is cached and read-only; POST /api/report re-runs and saves explicitly", async () => {
  const saves = [];
  let calls = 0;
  const collect = async (save) => {
    saves.push(!!save);
    calls += 1;
    return { generatedAt: new Date().toISOString(), system: {}, findings: [{ severity: "info", title: `run ${calls}` }] };
  };
  const { server, api } = await startFixture({ collect });
  try {
    const a = await (await api("/api/report")).json();
    const b = await (await api("/api/report")).json();
    assert.equal(calls, 1, "a second request within the TTL must hit the cache");
    assert.equal(a.findings[0].title, b.findings[0].title);

    // GET mutation flags are rejected and never reach collect().
    const saveGet = await api("/api/report?save=1");
    assert.equal(saveGet.status, 400);
    const refreshGet = await api("/api/report?refresh=1");
    assert.equal(refreshGet.status, 400);
    assert.equal(calls, 1, "GET mutation flags must not trigger a scan");

    // The only way to force a fresh run is an authorized POST.
    const rerun = await api("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ save: true }),
    });
    assert.equal(rerun.status, 200);
    const c = await rerun.json();
    assert.equal(calls, 2, "POST /api/report must force a fresh scan");
    assert.equal(c.findings[0].title, "run 2");
    assert.deepEqual(saves, [false, true], "only the POST asked to record history");

    const nextPoll = await (await api("/api/report")).json();
    assert.equal(calls, 2, "the cache was refreshed by the POST");
    assert.equal(nextPoll.findings[0].title, "run 2");
  } finally {
    server.close();
  }
});

test("web: a stale report is served instantly and revalidated in the background", async () => {
  let calls = 0;
  const collect = async () => {
    calls += 1;
    return { generatedAt: "t" + calls, system: {}, findings: [{ severity: "info", title: `run ${calls}` }] };
  };
  const { server, api } = await startFixture({ collect, reportTtlMs: 40 });
  try {
    await (await api("/api/report")).json(); // first paint blocks on the scan
    await new Promise((r) => setTimeout(r, 70)); // let the TTL expire
    const stale = await (await api("/api/report")).json();
    assert.equal(stale.findings[0].title, "run 1", "the stale body is served instantly, not a blocking scan");
    await new Promise((r) => setTimeout(r, 70)); // let the background scan finish
    const fresh = await (await api("/api/report")).json();
    assert.equal(fresh.findings[0].title, "run 2", "the next poll sees the revalidated report");
  } finally {
    server.close();
  }
});

test("web: a Re-run POST is never swallowed by an in-flight background poll", async () => {
  // The SWR background scan calls collect(false). Sharing its single-flight
  // with the explicit POST path meant a Re-run arriving during a background
  // poll awaited that non-saving scan and never recorded history.
  const saves = [];
  let releaseBg;
  const collect = async (save) => {
    saves.push(save);
    if (saves.length === 2) await new Promise((r) => { releaseBg = r; }); // hold the background scan
    return { generatedAt: "t" + saves.length, system: {}, findings: [] };
  };
  const { server, api } = await startFixture({ collect, reportTtlMs: 10 });
  try {
    await api("/api/report"); // first paint: collect(false)
    await new Promise((r) => setTimeout(r, 30)); // let the TTL expire
    const bg = api("/api/report"); // stale poll -> background scan (held)
    await new Promise((r) => setTimeout(r, 20)); // let the background scan start
    const rerun = api("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ save: true }),
    });
    await new Promise((r) => setTimeout(r, 20));
    if (releaseBg) releaseBg();
    await Promise.all([bg, rerun]);
    assert.deepEqual(saves, [false, false, true], `a Re-run must save even during a background poll: ${JSON.stringify(saves)}`);
  } finally {
    server.close();
  }
});

test("web: an explicit POST during a background scan gets a fresh body, not an empty response", async () => {
  // The background scan resolved to undefined in an earlier version. Sharing
  // its single-flight with the POST path served an empty body and poisoned the
  // cache. The explicit path runs on its own and returns complete JSON.
  let releaseBg;
  let calls = 0;
  const collect = async () => {
    calls += 1;
    if (calls === 2) await new Promise((r) => { releaseBg = r; }); // hold the background scan
    return { generatedAt: "t" + calls, system: {}, findings: [{ severity: "info", title: `run ${calls}` }] };
  };
  const { server, api } = await startFixture({ collect, reportTtlMs: 10 });
  try {
    await (await api("/api/report")).json(); // first paint: calls=1
    await new Promise((r) => setTimeout(r, 30)); // TTL expires
    void api("/api/report").catch(() => {}); // stale poll -> background scan (held), calls=2
    await new Promise((r) => setTimeout(r, 20)); // let it start
    const rerun = api("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ save: false }),
    });
    await new Promise((r) => setTimeout(r, 20));
    if (releaseBg) releaseBg();
    const res = await rerun;
    assert.equal(res.status, 200);
    const text = await res.text();
    assert.ok(text.length > 0, "the POST must not be served an empty body");
    const parsed = JSON.parse(text);
    assert.ok(Array.isArray(parsed.findings), `expected a report, got: ${text.slice(0, 80)}`);
    assert.equal(parsed.findings[0].title, "run 3");
  } finally {
    server.close();
  }
});

test("web: explicit Re-run POST records history; GET polls never do", async () => {
  const saves = [];
  const collect = async (save) => {
    saves.push(save);
    return { generatedAt: new Date().toISOString(), system: {}, findings: [] };
  };
  const { server, api } = await startFixture({ collect });
  try {
    await api("/api/report"); // background poll
    await api("/api/report?refresh=1"); // rejected: GET read-only
    await api("/api/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ save: true }),
    });
    assert.deepEqual(saves, [false, true], "only the explicit POST Re-run asks to save");
  } finally {
    server.close();
  }
});

test("web rejects oversized config POST bodies", async () => {
  const { server, capability } = await startFixture({ collect: async () => ({ findings: [] }) });
  try {
    const big = JSON.stringify({ pattern: "x".repeat(70 * 1024) });
    const res = await rawRequest(server.address().port, "/api/ignore", {
      method: "POST",
      headers: authHeaders(capability, { "Content-Type": "application/json" }),
      body: big,
    });
    assert.equal(res.status, 413);
    assert.match(res.body, /request body too large/);
  } finally {
    server.close();
  }
});

test("web requires capability on every sensitive route; unauthorized requests do no work", async () => {
  await withTempState(async ({ config, history }) => {
    writeFileSync(config, JSON.stringify({ ignore: ["keep me"] }));
    writeFileSync(history, JSON.stringify([{ at: "2026-01-01T00:00:00Z", score: 50 }]));
    let collectCalls = 0;
    const calls = { checks: 0, schedule: 0, history: 0, ignore: 0, thresholds: 0, clear: 0 };
    const { server, capability } = await startFixture({
      collect: async () => {
        collectCalls += 1;
        return { findings: [] };
      },
      history: () => {
        calls.history += 1;
        return [];
      },
      checkList: async () => {
        calls.checks += 1;
        return [];
      },
      schedule: () => {
        calls.schedule += 1;
        return { installed: false, enabled: false, active: false, systemd: true };
      },
    });
    const port = server.address().port;
    const routes = [
      ["GET", "/api/report", null],
      ["GET", "/api/history", null],
      ["GET", "/api/checks", null],
      ["GET", "/api/schedule", null],
      ["GET", "/api/ignore", null],
      ["GET", "/api/thresholds", null],
      ["POST", "/api/report", JSON.stringify({ save: true })],
      ["POST", "/api/history/clear", null],
      ["POST", "/api/ignore", JSON.stringify({ pattern: "Noisy" })],
      ["POST", "/api/thresholds", JSON.stringify({ thresholds: { diskFullPct: 50 } })],
      ["HEAD", "/api/report", null],
    ];
    const wrong = "00".repeat(32);
    const short = "abcd";
    const beforeConfig = readFileSync(config, "utf8");
    const beforeHistory = readFileSync(history, "utf8");
    try {
      for (const [method, path, body] of routes) {
        for (const headers of [
          {},
          { "X-LinVisor-Capability": wrong },
          { "X-LinVisor-Capability": short },
        ]) {
          const res = await rawRequest(port, path, {
            method,
            headers: headers,
            body: method === "POST" ? body : null,
          });
          assert.equal(res.status, 401, `${method} ${path} without valid capability`);
          assert.ok(!res.body.includes(capability), "response must not echo the valid capability");
          assert.ok(!(res.headers["x-linvisor-capability"] || "").includes(capability));
        }
      }
      assert.equal(collectCalls, 0, "unauthorized GET/POST/HEAD must not trigger collection");
      assert.deepEqual(calls, { checks: 0, schedule: 0, history: 0, ignore: 0, thresholds: 0, clear: 0 });
      assert.equal(readFileSync(config, "utf8"), beforeConfig, "config untouched");
      assert.equal(readFileSync(history, "utf8"), beforeHistory, "history untouched");
    } finally {
      server.close();
    }
  });
});

test("web pairing code and capability are invalidated across launches (previous session rejected)", async () => {
  const collect = async () => ({ generatedAt: "", system: {}, findings: [] });
  const first = await startFixture({ collect });
  const oldCapability = first.capability;
  const oldPairingCode = first.pairingCode;
  const oldPort = first.server.address().port;
  first.server.close();
  const second = await startFixture({ collect });
  try {
    assert.notEqual(second.pairingCode, oldPairingCode, "each launch gets a fresh pairing code");
    assert.notEqual(second.capability, oldCapability, "each launch gets a fresh capability");
    const old = await rawRequest(second.server.address().port, "/api/report", {
      headers: { "X-LinVisor-Capability": oldCapability },
    });
    assert.equal(old.status, 401, "a capability from a previous launch must be rejected");
    const oldCode = await rawRequest(second.server.address().port, "/api/pair", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: oldPairingCode }),
    });
    assert.equal(oldCode.status, 401, "a pairing code from a previous launch must be rejected");
    assert.ok(!oldCode.body.includes("\"capability\""));
    const fresh = await rawRequest(second.server.address().port, "/api/report", {
      headers: { "X-LinVisor-Capability": second.capability },
    });
    assert.equal(fresh.status, 200);
    assert.notEqual(oldPort, second.server.address().port, "separate instances used separate ports");
  } finally {
    second.server.close();
  }
});

test("web GET/HEAD are read-only; only authorized POST can re-run or mutate", async () => {
  await withTempState(async () => {
    const collects = [];
    const { server, capability } = await startFixture({
      collect: async (save) => {
        collects.push(!!save);
        return { generatedAt: "", system: {}, findings: [] };
      },
    });
    const port = server.address().port;
    const auth = authHeaders(capability);
    try {
      for (const target of ["/api/report?save=1", "/api/report?refresh=1", "/api/report?save=1&refresh=1"]) {
        const res = await rawRequest(port, target, { method: "GET", headers: auth });
        assert.equal(res.status, 400, `GET ${target} must be rejected`);
      }
      for (const target of ["/api/report?save=1", "/api/report", "/api/ignore", "/api/history/clear", "/api/thresholds"]) {
        const res = await rawRequest(port, target, { method: "HEAD", headers: auth });
        assert.equal(res.status, 405, `HEAD ${target} must be rejected`);
      }
      assert.deepEqual(collects, [], "no read-only request may collect before a POST");

      const posted = await rawRequest(port, "/api/report", {
        method: "POST",
        headers: authHeaders(capability, { "Content-Type": "application/json" }),
        body: JSON.stringify({ save: true }),
      });
      assert.equal(posted.status, 200);
      assert.deepEqual(collects, [true], "only POST may request a run/save");
    } finally {
      server.close();
    }
  });
});

test("web HTML is public but exposes no pairing code or session capability", async () => {
  const collect = async () => ({
    generatedAt: "t",
    system: {},
    findings: [{ severity: "info", title: "secret report", detail: "not in HTML" }],
  });
  const server = await startWeb({ collect, open: false, port: 0, quiet: true, pairingCode: TEST_PAIRING_CODE });
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const get = await fetch(base + "/");
    assert.equal(get.status, 200);
    assert.equal(get.headers.get("cache-control"), "no-store");
    assert.equal(get.headers.get("set-cookie"), null);
    assert.equal(get.headers.get("location"), null);
    const html = await get.text();
    assert.match(html, /LinVisor/);
    const normalizedCode = TEST_PAIRING_CODE.replace(/-/g, "");
    assert.ok(!html.includes(TEST_PAIRING_CODE), "raw pairing code must not be in HTML");
    assert.ok(!html.includes(normalizedCode), "normalized pairing code must not be in HTML");
    assert.ok(!CAP_LITERAL_RE.test(html), "no session capability literal may be injected into HTML");
    assert.ok(!html.includes("secret report"), "report data stays behind the API");
    const head = await fetch(base + "/", { method: "HEAD" });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), "");
    const index = await fetch(base + "/index.html");
    assert.equal(index.status, 200);
    assert.ok(!CAP_LITERAL_RE.test(await index.text()));
    const report = await fetch(base + "/api/report");
    assert.equal(report.status, 401, "fetching the public shell grants no API access");
  } finally {
    server.close();
  }
});

test("web pairing exchanges the terminal code for a working session capability", async () => {
  await withTempState(async () => {
    const collects = [];
    const server = await startWeb({
      collect: async (save) => {
        collects.push(!!save);
        return { generatedAt: "", system: {}, findings: [] };
      },
      open: false,
      port: 0,
      quiet: true,
      pairingCode: "abcd efgh jkmn pqrs",
    });
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
      assert.equal(server.pairingCode, TEST_PAIRING_CODE);
      const pairRes = await fetch(base + "/api/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: " abcd-efgh jkmn-pqrs " }),
      });
      assert.equal(pairRes.status, 200);
      assert.equal(pairRes.headers.get("cache-control"), "no-store");
      assert.equal(pairRes.headers.get("set-cookie"), null);
      assert.equal(pairRes.headers.get("location"), null);
      const body = await pairRes.json();
      assert.equal(body.ok, true);
      assert.match(body.capability, /^[0-9a-f]{64}$/);
      assert.notEqual(body.capability, TEST_PAIRING_CODE.replace(/-/g, ""));

      const report = await fetch(base + "/api/report", { headers: authHeaders(body.capability) });
      assert.equal(report.status, 200);
      assert.equal(collects.length, 1);

      // The printed code is reusable for reload/re-pair until expiry, and each
      // successful pairing issues a distinct session capability.
      const second = await pairWith(base, TEST_PAIRING_CODE);
      assert.notEqual(second, body.capability);
      assert.equal((await fetch(base + "/api/report", { headers: authHeaders(second) })).status, 200);
    } finally {
      server.close();
    }
  });
});

test("web rejects an incorrect pairing code without issuing a capability or touching state", async () => {
  await withTempState(async ({ config, history }) => {
    writeFileSync(config, JSON.stringify({ ignore: ["keep me"] }));
    writeFileSync(history, JSON.stringify([{ at: "2026-01-01T00:00:00Z", score: 50 }]));
    let collectCalls = 0;
    const server = await startWeb({
      collect: async () => {
        collectCalls += 1;
        return { generatedAt: "", system: {}, findings: [] };
      },
      open: false,
      port: 0,
      quiet: true,
      pairingCode: TEST_PAIRING_CODE,
    });
    const base = `http://127.0.0.1:${server.address().port}`;
    try {
      const bad = await fetch(base + "/api/pair", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code: "ZZZZ-ZZZZ-ZZZZ-ZZZZ" }),
      });
      assert.equal(bad.status, 401);
      const badBody = await bad.json();
      assert.equal(badBody.ok, false);
      assert.ok(!("capability" in badBody), "failed pairing must not return a capability");
      assert.ok(!JSON.stringify(badBody).includes(TEST_PAIRING_CODE));
      assert.equal(collectCalls, 0);
      assert.equal(readFileSync(config, "utf8"), JSON.stringify({ ignore: ["keep me"] }));
      assert.equal(readFileSync(history, "utf8"), JSON.stringify([{ at: "2026-01-01T00:00:00Z", score: 50 }]));
      assert.equal((await fetch(base + "/api/report")).status, 401);
      assert.equal((await fetch(base + "/api/history")).status, 401);
    } finally {
      server.close();
    }
  });
});

test("web bounds repeated unauthorized pairing attempts and fails closed", async () => {
  let collectCalls = 0;
  const server = await startWeb({
    collect: async () => {
      collectCalls += 1;
      return { generatedAt: "", system: {}, findings: [] };
    },
    open: false,
    port: 0,
    quiet: true,
    pairingCode: TEST_PAIRING_CODE,
    maxPairingAttempts: 3,
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const attempt = (code) => fetch(base + "/api/pair", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
    const statuses = [];
    for (let i = 0; i < 4; i += 1) {
      const res = await attempt(`ZZZZ-ZZZZ-ZZZZ-ZZZ${i}`);
      statuses.push(res.status);
      const body = await res.json();
      assert.ok(!("capability" in body));
    }
    assert.equal(statuses[0], 401);
    assert.equal(statuses[1], 401);
    assert.equal(statuses[2], 429, "third failed attempt locks pairing");
    assert.equal(statuses[3], 429, "subsequent guesses remain locked");
    const correctButLocked = await attempt(TEST_PAIRING_CODE);
    assert.equal(correctButLocked.status, 429, "correct code is fail-closed after lockout");
    assert.ok(!("capability" in await correctButLocked.json()));
    assert.equal(collectCalls, 0);
  } finally {
    server.close();
  }
});

test("web pairing and session capabilities expire fail-closed", async () => {
  const collect = async () => ({ generatedAt: "", system: {}, findings: [] });
  // Expired pairing code.
  const expiredCodeServer = await startWeb({
    collect,
    open: false,
    port: 0,
    quiet: true,
    pairingCode: TEST_PAIRING_CODE,
    pairingTtlMs: 25,
  });
  try {
    await new Promise((r) => setTimeout(r, 60));
    const res = await fetch(`http://127.0.0.1:${expiredCodeServer.address().port}/api/pair`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: TEST_PAIRING_CODE }),
    });
    assert.equal(res.status, 401);
    const body = await res.json();
    assert.match(body.error, /expired/i);
    assert.ok(!("capability" in body));
  } finally {
    expiredCodeServer.close();
  }

  // Expired session capability.
  let collectCalls = 0;
  const expiredSessionServer = await startWeb({
    collect: async () => {
      collectCalls += 1;
      return { generatedAt: "", system: {}, findings: [] };
    },
    open: false,
    port: 0,
    quiet: true,
    pairingCode: TEST_PAIRING_CODE,
    sessionTtlMs: 40,
  });
  const base = `http://127.0.0.1:${expiredSessionServer.address().port}`;
  try {
    const cap = await pairWith(base, TEST_PAIRING_CODE);
    assert.equal((await fetch(base + "/api/report", { headers: authHeaders(cap) })).status, 200);
    await new Promise((r) => setTimeout(r, 70));
    const expired = await fetch(base + "/api/report", { headers: authHeaders(cap) });
    assert.equal(expired.status, 401);
    assert.equal(collectCalls, 1, "expired capability must not trigger another collection");
  } finally {
    expiredSessionServer.close();
  }
});

test("web startWeb fails closed on invalid pairing configuration", async () => {
  const collect = async () => ({ findings: [] });
  await assert.rejects(() => startWeb({ collect, open: false, port: 0, quiet: true, pairingCode: "short" }), /pairingCode/);
  await assert.rejects(() => startWeb({ collect, open: false, port: 0, quiet: true, pairingCode: "IIII-IIII-IIII-IIII" }), /pairingCode/);
  await assert.rejects(() => startWeb({ collect, open: false, port: 0, quiet: true, pairingCode: TEST_PAIRING_CODE, maxPairingAttempts: 0 }), /maxPairingAttempts/);
  await assert.rejects(() => startWeb({ collect, open: false, port: 0, quiet: true, pairingCode: TEST_PAIRING_CODE, sessionTtlMs: 0 }), /sessionTtlMs/);
});

test("web cross-instance and wrong-port credentials stay isolated", async () => {
  const collect = async () => ({ generatedAt: "", system: {}, findings: [] });
  const a = await startFixture({ collect });
  const b = await startFixture({ collect });
  try {
    assert.notEqual(a.server.address().port, b.server.address().port);
    assert.notEqual(a.pairingCode, b.pairingCode, "default pairing codes are unique per launch");
    assert.notEqual(a.capability, b.capability);
    const aBase = `http://127.0.0.1:${a.server.address().port}`;
    const bBase = `http://127.0.0.1:${b.server.address().port}`;
    assert.equal((await fetch(aBase + "/api/report", { headers: authHeaders(a.capability) })).status, 200);
    assert.equal((await fetch(bBase + "/api/report", { headers: authHeaders(b.capability) })).status, 200);
    assert.equal((await fetch(aBase + "/api/report", { headers: authHeaders(b.capability) })).status, 401);
    assert.equal((await fetch(bBase + "/api/report", { headers: authHeaders(a.capability) })).status, 401);
    // Pairing code from one instance must not pair the other instance.
    const crossPair = await fetch(bBase + "/api/pair", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code: a.pairingCode }),
    });
    assert.equal(crossPair.status, 401);
    assert.ok(!("capability" in await crossPair.json()));
  } finally {
    a.server.close();
    b.server.close();
  }
});

test("web rejects cross-origin pairing attempts", async () => {
  const server = await startWeb({
    collect: async () => ({ findings: [] }),
    open: false,
    port: 0,
    quiet: true,
    pairingCode: TEST_PAIRING_CODE,
  });
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const res = await fetch(base + "/api/pair", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
      body: JSON.stringify({ code: TEST_PAIRING_CODE }),
    });
    assert.equal(res.status, 403);
    const text = await res.text();
    assert.ok(!text.includes("capability"), "cross-origin pair attempt must not return a capability");
    assert.equal((await fetch(base + "/api/report")).status, 401);
  } finally {
    server.close();
  }
});

test("web pairing credentials are never logged, baked into HTML, stored in config or reports", async () => {
  await withTempState(async ({ config }) => {
    const logs = [];
    const originalLog = console.log;
    let fixture;
    try {
      console.log = (...args) => logs.push(args.map(String).join(" "));
      const collect = async () => ({ generatedAt: "t", system: {}, findings: [{ severity: "info", title: "ok" }] });
      const server = await startWeb({
        collect,
        open: false,
        port: 0,
        quiet: false,
        pairingCode: TEST_PAIRING_CODE,
      });
      const base = `http://127.0.0.1:${server.address().port}`;
      const page = await (await fetch(base + "/")).text();
      const capability = await pairWith(base, TEST_PAIRING_CODE);
      const report = await (await fetch(base + "/api/report", { headers: authHeaders(capability) })).text();
      fixture = { server, capability, page, report };
    } finally {
      console.log = originalLog;
      if (fixture?.server) fixture.server.close();
    }
    const { capability, page, report } = fixture;
    const logged = logs.join("\n");
    const urlLine = logs.find((line) => line.includes("dashboard:")) || "";
    const codeLine = logs.find((line) => line.includes("Pairing code:")) || "";
    assert.match(urlLine, /http:\/\/127\.0\.0\.1:/, "URL banner still printed");
    assert.match(codeLine, /ABCD-EFGH-JKMN-PQRS/, "terminal pairing code is printed interactively");
    const normalizedCode = TEST_PAIRING_CODE.replace(/-/g, "");
    assert.ok(!urlLine.includes(TEST_PAIRING_CODE) && !urlLine.includes(normalizedCode), "pairing code must never be in the URL");
    assert.ok(!logged.includes(capability), "session capability must never be logged");
    assert.ok(!page.includes(TEST_PAIRING_CODE) && !page.includes(normalizedCode), "pairing code must never be in HTML");
    assert.ok(!CAP_LITERAL_RE.test(page), "capability must never be injected into HTML");
    assert.ok(!report.includes(capability) && !report.includes(TEST_PAIRING_CODE), "credentials must never enter report data");
    assert.ok(!existsSync(config) || (!readFileSync(config, "utf8").includes(capability) && !readFileSync(config, "utf8").includes(TEST_PAIRING_CODE)), "credentials must never enter config state");
    const staticHtml = readFileSync(new URL("../src-gui/index.html", import.meta.url), "utf8");
    assert.ok(!CAP_LITERAL_RE.test(staticHtml), "static dashboard HTML contains no credential literal");
    assert.ok(!/localStorage[^\n]*__LINVISOR_API_CAPABILITY__|__LINVISOR_API_CAPABILITY__[^\n]*localStorage/.test(staticHtml), "capability must not be stored in localStorage");
  });
});

test("CLI --web refuses non-interactive execution without starting or printing credentials", () => {
  const dir = mkdtempSync(join(tmpdir(), "ld-web-cli-"));
  try {
    const env = {
      ...process.env,
      LINUX_DOCTOR_CONFIG: join(dir, "config.json"),
      LINVISOR_CONFIG: join(dir, "config.json"),
      LINUX_DOCTOR_HISTORY: join(dir, "history.json"),
      LINVISOR_HISTORY: join(dir, "history.json"),
      LINUX_DOCTOR_PLUGINS: join(dir, "plugins"),
      LINVISOR_PLUGINS: join(dir, "plugins"),
      LINUX_DOCTOR_NO_HISTORY: "1",
    };
    for (const key of ["LINVISOR_PRO_MODULE", "LINUX_DOCTOR_PRO_MODULE", "LINVISOR_LICENSE", "LINUX_DOCTOR_LICENSE"]) {
      delete env[key];
    }
    const res = spawnSync(process.execPath, [join(ROOT, "bin", "linvisor.js"), "--web"], {
      encoding: "utf8",
      timeout: 30000,
      input: "",
      env,
    });
    assert.equal(res.status, 2);
    assert.match(res.stderr, /interactive terminal/i);
    assert.equal(res.stdout.trim(), "");
    assert.ok(!/Pairing code:|__LINVISOR_API_CAPABILITY__/.test(res.stdout + res.stderr));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
