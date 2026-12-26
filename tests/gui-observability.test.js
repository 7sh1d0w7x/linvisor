// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Performance & Network observability workspaces (LD-UI-002-C).
 * Isolated VM tests against the built src-gui/index.html — no host probes,
 * network, sudo or backend changes.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { redactTelemetry } from "../src/support.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const HTML = readFileSync(join(ROOT, "src-gui", "index.html"), "utf8");
const SCRIPT = (HTML.match(/<script>([\s\S]*?)<\/script>/) || [])[1];
const OBS_CSS = readFileSync(join(ROOT, "src-gui", "css", "observability.css"), "utf8");
assert.ok(SCRIPT && SCRIPT.length > 10000, "built dashboard script exists");

function makeEl() {
  return {
    hidden: false, disabled: false, value: "", textContent: "", innerHTML: "", open: false,
    className: "", dataset: {}, style: {},
    classList: {
      _set: new Set(),
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      toggle(c, f) { if (f === undefined ? !this._set.has(c) : f) this._set.add(c); else this._set.delete(c); return this._set.has(c); },
      contains(c) { return this._set.has(c); },
    },
    addEventListener() {}, removeEventListener() {}, setAttribute() {}, removeAttribute() {},
    getAttribute() { return null; }, focus() {}, scrollIntoView() {},
    querySelector() { return null; }, querySelectorAll() { return []; },
    children: [], appendChild() {}, remove() {}, closest() { return null; }, matches() { return false; },
  };
}

function makeSandbox({ search = "", historyCapture } = {}) {
  const els = new Map();
  const el = (sel) => { if (!els.has(sel)) els.set(sel, makeEl()); return els.get(sel); };
  const document = {
    hidden: false,
    querySelector: (sel) => el(sel),
    querySelectorAll: () => [],
    getElementById: (id) => el("#" + id),
    addEventListener: () => {},
    createElement: () => makeEl(),
    createTextNode: (t) => ({ textContent: t }),
    createDocumentFragment: () => makeEl(),
    createTreeWalker: () => ({ nextNode: () => false }),
    documentElement: makeEl(), body: makeEl(), activeElement: null,
  };
  const sandbox = {
    document,
    window: { matchMedia: () => ({ matches: false, addEventListener: () => {} }), addEventListener: () => {} },
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    localStorage: { _m: new Map(), getItem(k) { return this._m.has(k) ? this._m.get(k) : null; }, setItem(k, v) { this._m.set(k, String(v)); }, removeItem(k) { this._m.delete(k); } },
    navigator: {}, performance: { now: () => Date.now() }, requestAnimationFrame: () => 0,
    setInterval: () => 0, clearInterval: () => {}, setTimeout: () => 0, clearTimeout: () => {},
    console, fetch: () => Promise.resolve({ ok: false }),
    location: { search, pathname: "/" }, URLSearchParams,
  };
  if (historyCapture) sandbox.history = { replaceState: (_a, _b, url) => { historyCapture.url = url; } };
  sandbox.window.location = sandbox.location;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(SCRIPT, ctx, { filename: "gui-bundle.js" });
  return { ctx, el };
}
const call = (s, code) => vm.runInContext(code, s.ctx);
const flush = () => new Promise((r) => setImmediate(r));

const SYSTEM = {
  hostname: "lab", distro: "Fedora 42", kernel: "6.12.1", arch: "x86_64", kind: "desktop",
  cpuModel: "AMD Ryzen 7", cores: "16", memTotalBytes: 16501276672, uptime: "2h",
};

const PERF_CHECKS = ["memory", "load", "disk", "inodes", "fs", "raid", "containerdisk", "cache", "zram", "oom", "processes", "thermal", "gpu", "gpu-errors", "gpu-usage", "max-map-count", "fds"];
const NET_CHECKS = ["network", "ntp", "wifi", "ports"];

const outcome = (check, state, extra = {}) => ({
  check, state, reasons: [], evidenceComplete: state === "PASS" || state === "FINDINGS",
  findings: [], findingsCount: 0, invalidFindingCount: 0, ...extra,
});

function perfOutcomes(state = "UNKNOWN", evidenceComplete = false) {
  return PERF_CHECKS.map((id) => outcome(id, state, { evidenceComplete }));
}

function basePerfReport(overrides = {}) {
  return {
    schemaVersion: 2, generatedAt: "2026-12-17T10:00:00.000Z", system: SYSTEM,
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 17, applicable: 17, completed: 17 } },
    score: 80, scoreStatus: "AUTHORITATIVE", scoreReasons: [],
    checkOutcomes: perfOutcomes("UNKNOWN", false),
    findings: [],
    ...overrides,
  };
}

const FINDINGS = {
  cache: {
    id: 1, check: "cache", code: "cache/large", severity: "medium",
    title: "User caches are very large (14.3 GB)",
    detail: "Caches are using 14.3 GB, 2.5 GB of it in Flatpak app caches. Browser caches accumulate over time.",
    evidence: "~/.cache: 11.9 GB\nFlatpak app caches: 2.5 GB", provenance: "UNVERIFIED",
  },
  zram: {
    id: 2, check: "zram", code: "zram/ok", severity: "info",
    title: "zram swap is healthy",
    detail: "Compressed swap has room. Swappiness is above 60, so consider lowering it to keep the kernel in RAM.",
    evidence: "4806MiB used of 15736MiB zram (31%), swappiness 180", provenance: "UNVERIFIED",
  },
  memswap: {
    id: 3, check: "memory", code: "memory/swap", severity: "info",
    title: "Swap is in use",
    detail: "4.7 GB of 15.4 GB compressed zram swap is in use. zram lives in RAM, so this is compression, not disk I/O.",
    evidence: "NAME TYPE SIZE USED PRIO\n/dev/zram0 partition 16500387840 5039808512 100", provenance: "UNVERIFIED",
  },
  processes: {
    id: 4, check: "processes", code: "processes/ok", severity: "info",
    title: "Top memory consumers", detail: "The largest memory users right now are listed below.",
    evidence: "brave\t4.3 GB\nopencode\t812.2 MB", provenance: "UNVERIFIED",
  },
  thermal: {
    id: 5, check: "thermal", code: "thermal/ok", severity: "info",
    title: "Temperatures look fine",
    detail: "The hottest thermal zone (x86_pkg_temp) is at 39°C, which is well within normal range.",
    evidence: "x86_pkg_temp: 39°C", provenance: "UNVERIFIED",
  },
  oomOk: {
    id: 6, check: "oom", code: "oom/ok", severity: "info",
    title: "No out-of-memory kills detected",
    detail: "The kernel has not killed any process for running out of memory in the recent log window.",
    evidence: "journalctl -k + dmesg: no OOM signature in last 500 lines", provenance: "UNVERIFIED",
  },
  gpuDriver: {
    id: 7, check: "gpu", code: "gpu/driver", severity: "info",
    title: "Graphics driver is working",
    detail: "Your AMD GPU is using the standard open-source driver (amdgpu).",
    evidence: "module: amdgpu", provenance: "UNVERIFIED",
  },
  gpuUsage: {
    id: 8, check: "gpu-usage", code: "gpu-usage/active", severity: "info",
    title: "GPU VRAM in use (6%)",
    detail: "VRAM usage across 1 GPU.",
    evidence: "NVIDIA GPU0: 512/8192 MiB (6%)", provenance: "UNVERIFIED",
  },
  fsOk: {
    id: 9, check: "fs", code: "fs/ok", severity: "info",
    title: "No filesystem errors in the recent log",
    detail: "No EXT4/BTRFS/XFS I/O errors were seen in the last 500 kernel messages.",
    evidence: "journalctl -k + dmesg: no FS error in last 500 lines", provenance: "UNVERIFIED",
  },
};

function networkReport(overrides = {}) {
  const netFinding = {
    id: 20, check: "network", code: "network/ok", severity: "info",
    title: "Network and DNS look healthy",
    detail: "There is a default route and the system resolver works (kernel.org resolved in 5ms).",
    evidence: "default via 192.168.100.1 dev br0 proto dhcp src 192.168.100.27 metric 425",
    provenance: "UNVERIFIED",
  };
  const ntpFinding = {
    id: 21, check: "ntp", code: "ntp/ok", severity: "info",
    title: "Time is synchronized", detail: "The system clock is kept in sync over the network (NTP).",
    evidence: "NTPSynchronized=yes", provenance: "UNVERIFIED",
  };
  const wifiFinding = {
    id: 22, check: "wifi", code: "wifi/no-adapter", severity: "info",
    title: "No WiFi adapter detected",
    detail: "No wireless network adapter was found. This is normal on desktops without WiFi hardware.",
    evidence: "lspci: no wireless adapter · rfkill: no device", provenance: "UNVERIFIED",
  };
  return {
    schemaVersion: 2, generatedAt: "2026-12-17T10:00:00.000Z", system: SYSTEM,
    assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "PARTIAL", counts: { selected: 4, applicable: 3, completed: 1 } },
    score: null, scoreStatus: "WITHHELD", scoreReasons: ["LEGACY_UNKNOWN"],
    checkOutcomes: [
      outcome("network", "UNKNOWN", { reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }], evidenceComplete: false }),
      outcome("ntp", "UNKNOWN", { reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }], evidenceComplete: false }),
      outcome("wifi", "UNKNOWN", { reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }], evidenceComplete: false }),
      outcome("ports", "NOT_APPLICABLE", { reasons: [{ code: "NOT_APPLICABLE_PROFILE" }], evidenceComplete: false }),
    ],
    findings: [netFinding, ntpFinding, wifiFinding],
    ...overrides,
  };
}

test("capabilities: performance and network matrices classify real, unavailable, unsupported and planned capabilities", () => {
  const s = makeSandbox();
  const perf = call(s, `buildPerformanceModel(${JSON.stringify(basePerfReport({
    findings: [FINDINGS.zram, FINDINGS.thermal, FINDINGS.processes],
  }))})`);
  const caps = Object.fromEntries(Array.from(perf.capabilities, (c) => [c.id, c.status]));
  assert.equal(caps["cpu-identity"], "available");
  assert.equal(caps["cpu-load"], "unavailable");
  assert.equal(caps["cpu-utilization"], "unsupported");
  assert.equal(caps["memory-total"], "available");
  assert.equal(caps["memory-usage"], "unavailable");
  assert.equal(caps["swap-usage"], "available");
  assert.equal(caps["filesystem-capacity"], "unavailable");
  assert.equal(caps["disk-io"], "unsupported");
  assert.equal(caps["cgroup-limits"], "unsupported");
  assert.equal(caps["time-series"], "planned");
  assert.equal(caps["thermal"], "available");

  const net = call(s, `extractNetworkModel(${JSON.stringify(networkReport())})`);
  const ncs = Object.fromEntries(Array.from(net.capabilities, (c) => [c.id, c.status]));
  assert.equal(ncs["default-route"], "available");
  assert.equal(ncs["interfaces"], "available");
  assert.equal(ncs["interface-type"], "unsupported");
  assert.equal(ncs["dns-resolution"], "available");
  assert.equal(ncs["dns-config"], "unsupported");
  assert.equal(ncs["ports"], "unavailable"); // desktop profile: server-only check
  assert.equal(ncs["socket-table"], "unsupported");
  assert.equal(ncs["topology"], "planned");
});

test("performance: parses real metrics from system fields and check evidence, never invents missing ones", () => {
  const s = makeSandbox();
  const report = basePerfReport({
    findings: [FINDINGS.zram, FINDINGS.thermal, FINDINGS.processes, FINDINGS.gpuUsage, FINDINGS.oomOk],
    checkOutcomes: perfOutcomes("UNKNOWN", false),
  });
  const model = call(s, `buildPerformanceModel(${JSON.stringify(report)})`);
  assert.equal(model.cpu.cores, 16);
  assert.equal(model.cpu.model, "AMD Ryzen 7");
  assert.equal(model.cpu.load, null);
  assert.equal(model.memory.totalBytes, 16501276672);
  assert.equal(model.memory.availableBytes, null); // not reported ≠ 0
  assert.equal(model.memory.swap.pct, 31);
  assert.equal(model.memory.swap.swappiness, 180);
  assert.equal(model.memory.topConsumers[0].name, "brave");
  assert.equal(model.memory.topConsumers[0].display, "4.3 GB");
  assert.equal(model.thermal.celsius, 39);
  assert.equal(model.thermal.zone, "x86_pkg_temp");
  assert.equal(model.gpu.usage[0].pct, 6);
  assert.equal(model.oom.status, "none");

  const html = call(s, `performanceWorkspaceHtml(${JSON.stringify(report)})`);
  assert.match(html, /Resource observatory|Snapshot/);
  assert.match(html, /not continuous monitoring/);
  assert.match(html, /15\.4 GB/);
  assert.match(html, /31%/);
  assert.match(html, /39°C/);
  assert.match(html, /6%/);
  assert.match(html, /brave/);
  assert.match(html, /No OOM kills detected/);
  assert.match(html, /Load average not reported in this snapshot/);
  assert.match(html, /Used \/ available RAM\s+not reported|Used \/ available RAM not reported/);
  assert.match(html, /CPU utilization % not reported/);
  assert.doesNotMatch(html, /0%|0 GB|0°C/);
  assert.match(html, /<details class="obs-capabilities">/);
});

test("performance: load, memory pressure, disk rows, OOM timeline and GPU parse only when evidence exists", () => {
  const s = makeSandbox();
  const loadFinding = {
    id: 30, check: "load", code: "load/busy", severity: "medium",
    title: "Load is elevated but not critical",
    detail: "Load average is 1.20 on 16 cores.",
    evidence: "load average: 1.20 1.10 0.95 1/123 456\ncores: 16\nPSI some avg10: cpu 12.50%, io 1.20%, memory 0.50%",
    provenance: "VERIFIED",
  };
  const lowMem = {
    id: 31, check: "memory", code: "memory/low", severity: "high",
    title: "System is low on usable memory",
    detail: "Your system has 16 GB of RAM, but only 2 GB is usable right now (14 GB in use and 1 GB is held in compressed zram swap).",
    evidence: "total used free shared buff/cache available\nMem: 17179869184 15032385536 2147483648 0 2147483648 2147483648",
    provenance: "VERIFIED",
  };
  const disk = {
    id: 32, check: "disk", code: "disk/full", severity: "high",
    title: "Root partition is nearly full",
    detail: "The root partition (/) is 91% full with only 9 GB free. A full disk can slow the system and break updates.",
    evidence: "/dev/nvme0n1p3 512000000 465920000 46080000 91% /", provenance: "VERIFIED",
  };
  const oom = {
    id: 33, check: "oom", code: "oom/kills", severity: "high",
    title: "1 OOM kill(s) in the recent kernel log",
    detail: "The kernel killed a process to free memory.",
    evidence: "Dec 17 03:12:45 lab kernel: Out of memory: Killed process 1234 (firefox) total-vm:900MB\nDec 17 03:12:46 lab kernel: oom_reaper: reaped process 1234 (firefox)",
    provenance: "VERIFIED",
  };
  const serviceFinding = {
    id: 34, check: "services", code: "services/restart-loop", severity: "high",
    title: "1 service stuck in a restart loop",
    detail: "These units are in an auto-restart loop: myapp.service — this is usually an out-of-memory kill (exit 137).",
    evidence: "myapp.service (5 restarts)", provenance: "VERIFIED",
  };
  const containerFinding = {
    id: 35, check: "containers", code: "containers/oom", severity: "medium",
    title: "1 container killed by out-of-memory",
    detail: "This container exited with code 137 (SIGKILL from the OOM killer): api.",
    evidence: "api\texit 137 (OOM)", provenance: "UNVERIFIED",
  };
  const report = basePerfReport({ findings: [loadFinding, lowMem, disk, oom, serviceFinding, containerFinding] });
  const model = call(s, `buildPerformanceModel(${JSON.stringify(report)})`);
  assert.equal(model.cpu.load.one, 1.2);
  assert.equal(model.cpu.psi.cpu, 12.5);
  assert.equal(model.cpu.psi.memory, 0.5);
  assert.equal(model.memory.totalBytes, 17179869184);
  assert.equal(model.memory.usedBytes, 15032385536);
  assert.equal(model.memory.availableBytes, 2147483648);
  assert.equal(model.memory.pct, 88);
  assert.equal(model.storage.diskRows.length, 1);
  assert.equal(model.storage.diskRows[0].mount, "/");
  assert.equal(model.storage.diskRows[0].pct, 91);
  assert.equal(model.oom.status, "events");
  assert.equal(model.oom.events.length, 2);
  assert.equal(model.oom.events[0].timed, true);
  assert.equal(model.oom.events[0].time, "Dec 17 03:12:45");
  const html = call(s, `performanceWorkspaceHtml(${JSON.stringify(report)})`);
  assert.match(html, /Load 1m <b>1\.20<\/b>/);
  assert.match(html, /PSI cpu 12\.5%/);
  assert.match(html, /91%/);
  assert.match(html, /\/dev\/nvme0n1p3/);
  assert.match(html, /<time>Dec 17 03:12:45<\/time>/);
  assert.match(html, /OOM kill/);
  assert.equal(model.oom.serviceFindings.length, 1);
  assert.equal(model.oom.containerFindings.length, 1);
  assert.match(html, /Service OOM-related findings/);
  assert.match(html, /Container OOM evidence/);
  const caps = Object.fromEntries(Array.from(model.capabilities, (c) => [c.id, c.status]));
  assert.equal(caps["cpu-load"], "available");
  assert.equal(caps["memory-usage"], "available");
  assert.equal(caps["filesystem-capacity"], "available");
  assert.equal(caps["oom-timeline"], "available");
});

test("performance: empty snapshot degrades to unavailable metrics and not a clean result", () => {
  const s = makeSandbox();
  const empty = { findings: [], checkOutcomes: [] };
  const html = call(s, `performanceWorkspaceHtml(${JSON.stringify(empty)})`);
  assert.match(html, /Not reported/);
  assert.match(html, /No filesystem capacity rows in this snapshot/);
  assert.match(html, /No OOM check result in this report/);
  assert.match(html, /not a clean result/i);
  assert.doesNotMatch(html, /Everything is clean|All applicable checks returned PASS/i);
  assert.doesNotMatch(html, /perf-bar-fill/); // no invented progress/chart values
  const model = call(s, `buildPerformanceModel(${JSON.stringify(empty)})`);
  assert.equal(model.cpu.cores, null);
  assert.equal(model.memory.totalBytes, null);
  assert.equal(model.memory.swap, null);
  assert.equal(model.thermal.celsius, null);
  assert.equal(model.gpu.usage.length, 0);
  assert.equal(model.storage.diskRows.length, 0);
});

test("performance: module summary derives pass/incomplete/attention from actual outcomes", () => {
  const s = makeSandbox();
  const passReport = basePerfReport({
    checkOutcomes: perfOutcomes("PASS", true),
    findings: [],
  });
  const passSummary = call(s, `moduleOutcomeSummary("performance", ${JSON.stringify(passReport)})`);
  assert.equal(passSummary.status, "pass");
  assert.equal(passSummary.allPass, true);
  assert.equal(passSummary.totalChecks, PERF_CHECKS.length);

  const partial = basePerfReport({
    checkOutcomes: [outcome("memory", "PARTIAL", { reasons: [{ code: "PARTIAL_EVIDENCE" }], evidenceComplete: false })],
    findings: [],
  });
  const partialSummary = call(s, `moduleOutcomeSummary("performance", ${JSON.stringify(partial)})`);
  assert.equal(partialSummary.status, "incomplete");
  assert.ok(partialSummary.stateCounts.PARTIAL >= 1);

  const findingsHtml = call(s, `performanceWorkspaceHtml(${JSON.stringify(partial)})`);
  assert.match(findingsHtml, /No findings attached, but .*incomplete or unavailable evidence — this is not a clean result/i);

  const attention = basePerfReport({ findings: [FINDINGS.cache], checkOutcomes: perfOutcomes("UNKNOWN", false) });
  const attentionSummary = call(s, `moduleOutcomeSummary("performance", ${JSON.stringify(attention)})`);
  assert.equal(attentionSummary.status, "attention");
  assert.equal(attentionSummary.severityCounts.medium, 1);
});

test("network: interface cards, route path, DNS and routing tables render from reported evidence", () => {
  const s = makeSandbox();
  const report = networkReport();
  const model = call(s, `extractNetworkModel(${JSON.stringify(report)})`);
  assert.equal(model.route.gateway, "192.168.100.1");
  assert.equal(model.route.iface, "br0");
  assert.equal(model.route.src, "192.168.100.27");
  assert.equal(model.route.proto, "dhcp");
  assert.equal(model.route.metric, 425);
  assert.equal(model.interfaces.length, 1);
  assert.equal(model.interfaces[0].name, "br0");
  assert.equal(model.interfaces[0].type, null);
  assert.equal(model.dns.status, "working");
  assert.equal(model.dns.ms, 5);
  assert.equal(model.dns.target, "kernel.org");
  const html = call(s, `networkWorkspaceHtml(${JSON.stringify(report)})`);
  assert.match(html, /Connectivity summary/);
  assert.match(html, /Route path/);
  assert.match(html, /192\.168\.100\.1 via br0/);
  assert.match(html, /<h3>br0<\/h3>/);
  assert.match(html, /Default gateway/);
  assert.match(html, /192\.168\.100\.27/);
  assert.match(html, /Interface type<\/span><b>Not reported/);
  assert.match(html, /DNS/);
  assert.match(html, /Working/);
  assert.match(html, /kernel\.org/);
  assert.match(html, /Resolver nameservers<\/span><b>Not reported/);
  assert.match(html, /Routing table is not included|Routing<\/h2>/);
  assert.match(html, /default<\/td><td class="mono">192\.168\.100\.1/);
  assert.match(html, /dhcp/);
  assert.match(html, /425/);
  assert.match(html, /not the full routing table/);

  const noRoute = networkReport({
    findings: [{
      id: 40, check: "network", code: "network/no-route", severity: "medium",
      title: "No default network route",
      detail: "The system has no default gateway, so it cannot reach the internet. Active interface: eth0.",
      evidence: "interfaces: eth0, wlan0\nroute: none", provenance: "VERIFIED",
    }],
  });
  const noRouteModel = call(s, `extractNetworkModel(${JSON.stringify(noRoute)})`);
  assert.equal(noRouteModel.routeStatus, "no-route");
  assert.deepEqual(Array.from(noRouteModel.interfaces, (i) => i.name), ["eth0", "wlan0"]);
  const noRouteHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(noRoute)})`);
  assert.match(noRouteHtml, /No default route reported/);
  assert.match(noRouteHtml, /eth0/);
  assert.match(noRouteHtml, /wlan0/);
  assert.doesNotMatch(noRouteHtml, /net-flow/);
});

test("network: listening ports are reported by bind scope, never labelled as Internet-exposed", () => {
  const s = makeSandbox();
  const serverSystem = { ...SYSTEM, kind: "server" };
  const exposed = networkReport({
    system: serverSystem,
    checkOutcomes: [
      outcome("network", "UNKNOWN", { reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }], evidenceComplete: false }),
      outcome("ntp", "UNKNOWN", { reasons: [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }], evidenceComplete: false }),
      outcome("wifi", "NOT_APPLICABLE", { reasons: [{ code: "NOT_APPLICABLE_PROFILE" }], evidenceComplete: false }),
      outcome("ports", "FINDINGS", { reasons: [], evidenceComplete: true }),
    ],
    findings: [
      ...networkReport().findings,
      {
        id: 50, check: "ports", code: "ports/exposed-risky", severity: "medium",
        title: "1 risky service exposed with no firewall",
        detail: "These services accept connections from outside this machine and no active firewall was detected: Redis on :6379 (all interfaces). Databases on a public interface are a routine entry point for automated attacks.",
        evidence: "Redis\t:6379\tall interfaces", provenance: "VERIFIED",
      },
    ],
  });
  const model = call(s, `extractNetworkModel(${JSON.stringify(exposed)})`);
  assert.equal(model.ports.status, "risky-listener");
  assert.equal(model.ports.riskyRows.length, 1);
  assert.equal(model.ports.riskyRows[0].service, "Redis");
  assert.equal(model.ports.riskyRows[0].port, 6379);
  assert.equal(model.ports.riskyRows[0].addr, "all interfaces");
  const html = call(s, `networkWorkspaceHtml(${JSON.stringify(exposed)})`);
  assert.match(html, /Redis/);
  assert.match(html, /:6379/);
  assert.match(html, /all interfaces/);
  assert.match(html, /Reported non-loopback listener/);
  assert.match(html, /not proof of public reachability/);
  assert.doesNotMatch(html, /Internet-exposed|internet exposed|internet-exposed/i);
  const caps = Object.fromEntries(Array.from(model.capabilities, (c) => [c.id, c.status]));
  assert.equal(caps["ports"], "available");

  const firewalled = networkReport({
    system: serverSystem,
    checkOutcomes: exposed.checkOutcomes,
    findings: [
      ...networkReport().findings,
      {
        id: 51, check: "ports", code: "ports/ok", severity: "info",
        title: "Risky services are firewalled",
        detail: "These services listen on non-loopback interfaces but a firewall is active, so exposure is controlled: Redis :6379.",
        evidence: "Redis\t:6379\tall interfaces", provenance: "UNVERIFIED",
      },
    ],
  });
  const fwHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(firewalled)})`);
  assert.match(fwHtml, /Risky listener present · firewall reported active/);
  assert.match(fwHtml, /Reported non-loopback listener/);
  assert.doesNotMatch(fwHtml, /Internet-exposed|internet exposed|internet-exposed/i);

  const safe = networkReport({
    system: serverSystem,
    checkOutcomes: exposed.checkOutcomes,
    findings: [
      ...networkReport().findings,
      {
        id: 52, check: "ports", code: "ports/ok", severity: "info",
        title: "No risky services exposed",
        detail: "5 listening TCP sockets checked — none of the commonly-abused service ports is reachable from outside this machine.",
        evidence: "5 listening sockets, 0 risky exposed", provenance: "UNVERIFIED",
      },
    ],
  });
  const safeHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(safe)})`);
  assert.match(safeHtml, /5 listening TCP sockets checked/);
  assert.match(safeHtml, /No risky service ports reported/);
  assert.match(safeHtml, /No risky non-loopback service rows are listed/);
});

test("network: DNS states, server-only ports profile applicability and empty state are truthful", () => {
  const s = makeSandbox();
  const desktop = networkReport();
  const desktopModel = call(s, `extractNetworkModel(${JSON.stringify(desktop)})`);
  assert.equal(desktopModel.ports.status, "not-applicable");
  const desktopHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(desktop)})`);
  assert.match(desktopHtml, /Not evaluated on this profile/);
  assert.match(desktopHtml, /server profiles only/);

  const dnsFailing = networkReport({
    findings: [
      {
        id: 60, check: "network", code: "network/dns", severity: "medium",
        title: "DNS resolution is failing",
        detail: "There is a default route, but the system resolver could not look up kernel.org.",
        evidence: "getent ahostsv4 kernel.org → no result", provenance: "VERIFIED",
      },
    ],
  });
  const failHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(dnsFailing)})`);
  assert.match(failHtml, /Failing/);
  assert.match(failHtml, /DNS resolution is failing/);
  const dnsSlow = networkReport({
    findings: [{
      id: 61, check: "network", code: "network/dns-slow", severity: "medium",
      title: "DNS resolution is slow (750ms)",
      detail: "kernel.org resolved in 750ms — normal is under 100ms.",
      evidence: "getent ahostsv4 kernel.org → 192.0.2.1 (750ms)", provenance: "VERIFIED",
    }],
  });
  const slowModel = call(s, `extractNetworkModel(${JSON.stringify(dnsSlow)})`);
  assert.equal(slowModel.dns.status, "slow");
  assert.equal(slowModel.dns.ms, 750);

  const empty = { findings: [], checkOutcomes: [] };
  const emptyHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(empty)})`);
  assert.match(emptyHtml, /No interface details are present in this report/);
  assert.match(emptyHtml, /Routing table is not included/);
  assert.match(emptyHtml, /No DNS result|Not reported/);
  assert.match(emptyHtml, /not a clean result/i);
  assert.doesNotMatch(emptyHtml, /Everything is clean|All applicable checks returned PASS/i);
});

test("trust: provenance, incomplete outcomes and verified remediation behave in observability detail", () => {
  const s = makeSandbox();
  const verifiedDisk = {
    id: 70, check: "disk", code: "disk/full", severity: "high",
    title: "Root partition is nearly full",
    detail: "The root partition (/) is 91% full with only 9 GB free.",
    evidence: "/dev/nvme0n1p3 512000000 465920000 46080000 91% /",
    fix: "Free space with `journalctl --vacuum-size=500M`.",
    provenance: "VERIFIED",
  };
  const missingProv = {
    id: 71, check: "thermal", code: "thermal/ok", severity: "info",
    title: "Temperatures look fine",
    detail: "The hottest thermal zone (x86_pkg_temp) is at 39°C.",
    evidence: "x86_pkg_temp: 39°C", fix: null,
  };
  const report = basePerfReport({
    findings: [verifiedDisk, missingProv],
    checkOutcomes: perfOutcomes("UNKNOWN", false),
  });
  const html = call(s, `performanceWorkspaceHtml(${JSON.stringify(report)})`);
  assert.match(html, /provenance-badge verified/);
  assert.match(html, /provenance-badge unverified/);
  assert.match(html, /legacy finding/i);
  assert.doesNotMatch(html, /Copy fix/); // remediation stays in detail, not duplicated in rows

  const detailVerified = call(s, `diagnosticDetailHtml(${JSON.stringify(report)}, "disk", "disk/full", [])`);
  assert.match(detailVerified, /Recommended next step/);
  assert.match(detailVerified, /Copy fix/);
  const detailUnverified = call(s, `diagnosticDetailHtml(${JSON.stringify(report)}, "thermal", "thermal/ok", [])`);
  assert.match(detailUnverified, /provenance-badge unverified/);
  assert.match(detailUnverified, /Completeness not reported|Completeness metadata was not supplied/);
  assert.doesNotMatch(detailUnverified, />Copy fix</);
});

test("navigation: Performance and Network views, URL aliases, module links and detail pane wiring", async () => {
  const capture = {};
  const s = makeSandbox({ search: "?view=performance", historyCapture: capture });
  assert.equal(call(s, "activeView"), "performance");
  assert.equal(s.el("#view-performance").hidden, false);
  assert.equal(s.el("#view-overview").hidden, true);
  const allViews = call(s, "VIEWS.join(',')");
  for (const v of ["overview", "security", "infrastructure", "performance", "network", "history", "checks", "system", "schedule"]) {
    assert.ok(allViews.includes(v), `view ${v} present`);
  }
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Performance')"));
  assert.ok(call(s, "paletteCommands().some((c) => c.label === 'Network')"));
  assert.match(HTML, /data-view="performance"/);
  assert.match(HTML, /data-view="network"/);
  assert.match(HTML, /id="view-performance"/);
  assert.match(HTML, /id="view-network"/);
  assert.match(HTML, /id="performanceview"/);
  assert.match(HTML, /id="networkview"/);

  call(s, 'switchView("network")');
  assert.equal(s.el("#view-network").hidden, false);
  assert.equal(s.el("#view-performance").hidden, true);
  await flush();

  const perfReport = basePerfReport({ findings: [FINDINGS.zram, FINDINGS.thermal], checkOutcomes: perfOutcomes("UNKNOWN", false) });
  call(s, `renderModuleViews(${JSON.stringify(perfReport)})`);
  assert.match(s.el("#performanceview").innerHTML, /Resource snapshot|obs-layout/);
  assert.match(s.el("#performanceview").innerHTML, /Memory &amp; OOM/);
  assert.match(s.el("#networkview").innerHTML, /Connectivity summary/);

  call(s, `render(${JSON.stringify(perfReport)})`);
  call(s, 'openObservabilityDetail("performance", "disk", "disk/full")');
  assert.equal(s.el("#perfdetail").hidden, false);
  assert.match(s.el("#perfdetail").innerHTML, /Diagnostic detail/);
  assert.match(s.el("#perfdetail").innerHTML, /DETAIL|dp-kicker|diag-detail/);
  const toggled = s.el("#perf-layout").classList.contains("has-detail");
  assert.equal(toggled, true);
  call(s, 'closeObservabilityDetail("performance")');
  assert.equal(s.el("#perfdetail").hidden, true);
  assert.equal(s.el("#perf-layout").classList.contains("has-detail"), false);

  call(s, `render(${JSON.stringify(networkReport())})`);
  call(s, 'openObservabilityDetail("network", "network", "network/ok")');
  assert.equal(s.el("#netdetail").hidden, false);
  assert.match(s.el("#netdetail").innerHTML, /Network connectivity and DNS|Network/);
  call(s, 'closeObservabilityDetail("network")');
  assert.equal(s.el("#netdetail").hidden, true);
});

test("themes and responsive: observability CSS uses shared tokens and responsive breakpoints", () => {
  assert.ok(OBS_CSS.includes(".perf-metrics"));
  assert.ok(OBS_CSS.includes(".net-summary"));
  assert.ok(OBS_CSS.includes("var(--accent)"));
  assert.ok(OBS_CSS.includes("var(--blue)"));
  assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(OBS_CSS), "observability.css must not hard-code hex colours");
  assert.match(OBS_CSS, /@media \(max-width: 1100px\)/);
  assert.match(OBS_CSS, /@media \(max-width: 900px\)/);
  assert.match(OBS_CSS, /@media \(max-width: 700px\)/);
  assert.match(OBS_CSS, /\.obs-layout\.has-detail/);
  assert.match(HTML, /:root\[data-theme="light"\]/);
  assert.match(HTML, /:root\[data-theme="terminal"\]/);
  assert.ok(HTML.includes("observability.css") || OBS_CSS.includes(".kind-network"));
  const s = makeSandbox();
  const darkHtml = call(s, `performanceWorkspaceHtml(${JSON.stringify(basePerfReport({ findings: [FINDINGS.thermal] }))})`);
  assert.match(darkHtml, /obs-snapshot/);
  assert.match(darkHtml, /perf-metric/);
  const netHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(networkReport())})`);
  assert.match(netHtml, /net-summary-tile/);
  assert.match(netHtml, /net-flow/);
  assert.doesNotMatch(netHtml, /style="[^"]*color:/, "no inline arbitrary colours");
});

test("escaping: performance and network escape interpolated values", () => {
  const s = makeSandbox();
  const nasty = "<img src=x onerror=alert(1)>";
  const report = basePerfReport({
    system: { ...SYSTEM, cpuModel: nasty, distro: "<script>x</script>" },
    findings: [{
      ...FINDINGS.cache,
      title: nasty,
      detail: "Detail <script>alert(1)</script>.",
      evidence: "evidence <b>raw</b>",
    }],
  });
  const html = call(s, `performanceWorkspaceHtml(${JSON.stringify(report)})`);
  assert.ok(!html.includes("<img src=x"));
  assert.ok(!html.includes("<script>x"));
  assert.ok(!html.includes("<script>alert"));
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  const net = networkReport({
    system: { ...SYSTEM, kind: "server", hostname: nasty },
    findings: [{
      id: 80, check: "ports", code: "ports/exposed-risky", severity: "medium",
      title: nasty, detail: "Detail <script>x</script>",
      evidence: "Redis\t:6379\t" + nasty, provenance: "UNVERIFIED",
    }],
  });
  const netHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(net)})`);
  assert.ok(!netHtml.includes("<img src=x"));
  assert.ok(!netHtml.includes("<script>alert"));
  assert.match(netHtml, /&lt;img src=x onerror=alert\(1\)&gt;/);
});

/* === LD-DATA-001 structured telemetry integration === */

function richTelemetry() {
  return {
    version: 1,
    collectedAt: "2026-12-18T10:00:00.500Z",
    status: "available",
    reason: null,
    sample: {
      startedAt: "2026-12-18T10:00:00.250Z",
      endedAt: "2026-12-18T10:00:00.500Z",
      intervalMs: 250,
      requestedIntervalMs: 250,
      minimumIntervalMs: 50,
      maximumIntervalMs: 60000,
      status: "available",
      reason: null,
    },
    performance: {
      status: "available", reason: null,
      cpu: {
        status: "available", reason: null,
        source: "proc:/proc/stat + proc:/proc/loadavg",
        utilizationSource: "proc:/proc/stat", loadSource: "proc:/proc/loadavg",
        utilizationStatus: "available", utilizationReason: null,
        loadStatus: "available", loadReason: null,
        logicalCores: 8, utilizationPct: 25,
        loadAverage: { one: 1.2, five: 0.9, fifteen: 0.6 },
      },
      pressure: {
        status: "available", reason: null, source: "proc:/proc/pressure",
        cpu: { status: "available", reason: null, some: { avg10: 1.5, avg60: 0.9, avg300: 0.4, totalUs: 1234 }, full: { avg10: 0.1, avg60: 0.1, avg300: 0.1, totalUs: 56 } },
        memory: { status: "available", reason: null, some: { avg10: 0.25, avg60: 0.2, avg300: 0.1, totalUs: 900 }, full: { avg10: 0.05, avg60: 0.04, avg300: 0.03, totalUs: 20 } },
        io: { status: "available", reason: null, some: { avg10: 3.2, avg60: 2.0, avg300: 0.8, totalUs: 2400 }, full: { avg10: 0.4, avg60: 0.3, avg300: 0.2, totalUs: 90 } },
      },
      memory: {
        status: "available", reason: null, source: "cmd:free -b",
        totalBytes: 17179869184, availableBytes: 8589934592, usedBytes: 8589934592, utilizationPct: 50,
        swap: {
          status: "available", reason: null,
          source: "cmd:swapon --show --bytes",
          totalBytes: 4294967296, usedBytes: 1073741824, freeBytes: 3221225472,
          utilizationPct: 25, kind: "zram",
        },
      },
      storage: {
        status: "available", reason: null,
        capacity: {
          status: "available", reason: null, source: "cmd:df -P -B1",
          filesystems: [
            { device: "/dev/nvme0n1p3", mount: "/", sizeBytes: 536870912000, usedBytes: 268435456000, availableBytes: 268435456000, utilizationPct: 50 },
            { device: "/dev/nvme0n1p2", mount: "/home/alice/data", sizeBytes: 1099511627776, usedBytes: 109951162777, availableBytes: 989560465000, utilizationPct: 10 },
          ],
        },
        io: {
          status: "available", reason: null,
          source: "proc:/proc/diskstats + sysfs:/sys/block",
          intervalMs: 250, deviceCount: 1,
          readBytesPerSec: 1024000, writeBytesPerSec: 2048000,
          readOpsPerSec: 100, writeOpsPerSec: 200, utilizationPct: 20,
        },
      },
      temperatures: {
        status: "available", reason: null, source: "sysfs:/sys/class/thermal",
        sensors: [{ label: "x86_pkg_temp", celsius: 39 }, { label: "acpitz", celsius: 35 }],
        maxCelsius: 39,
      },
      gpu: {
        status: "available", reason: null, source: "nvidia-smi",
        devices: [
          { label: "NVIDIA GPU 0", vendor: "nvidia", utilizationPct: 17, utilizationStatus: "available", utilizationReason: null, vramUsedBytes: 1073741824, vramTotalBytes: 8589934592, vramStatus: "available", vramReason: null },
        ],
      },
    },
    network: {
      status: "available", reason: null,
      interfaces: {
        status: "available", reason: null,
        source: "sysfs:/sys/class/net + proc:/proc/net/dev + cmd:ip -o addr show",
        items: [
          {
            name: "lo", operstate: "unknown", carrier: null, mtu: 65536, speedMbps: null, duplex: null,
            addresses: { ipv4: ["127.0.0.1/8"], ipv6: ["::1/128"] },
            addressStatus: "available", addressReason: null,
            rxBytes: 2000, txBytes: 2000, rxPackets: 20, txPackets: 20,
            rxBytesPerSec: 4000, txBytesPerSec: 4000, trafficStatus: "available", trafficReason: null,
          },
          {
            name: "eth0", operstate: "up", carrier: true, mtu: 1500, speedMbps: 1000, duplex: "full",
            addresses: { ipv4: ["192.0.2.10/24"], ipv6: ["2001:db8::10/64", "fe80::1/64"] },
            addressStatus: "available", addressReason: null,
            rxBytes: 110000, txBytes: 70000, rxPackets: 1100, txPackets: 700,
            rxBytesPerSec: 400000, txBytesPerSec: 200000, trafficStatus: "available", trafficReason: null,
          },
        ],
      },
      routes: {
        status: "available", reason: null, source: "cmd:ip route show + cmd:ip -6 route show",
        defaultGateways: [
          { family: "ipv4", gateway: "192.0.2.1", interface: "eth0", metric: 600, sourceAddress: "192.0.2.10", protocol: "dhcp" },
          { family: "ipv6", gateway: "fe80::1", interface: "eth0", metric: 1024, sourceAddress: null, protocol: "ra" },
        ],
        items: [
          { family: "ipv4", destination: "default", gateway: "192.0.2.1", interface: "eth0", metric: 600, protocol: "dhcp", scope: null, sourceAddress: "192.0.2.10" },
          { family: "ipv4", destination: "192.0.2.0/24", gateway: null, interface: "eth0", metric: 600, protocol: "kernel", scope: "link", sourceAddress: "192.0.2.10" },
          { family: "ipv6", destination: "default", gateway: "fe80::1", interface: "eth0", metric: 1024, protocol: "ra", scope: null, sourceAddress: null },
        ],
      },
      dns: {
        status: "available", reason: null, source: "file:/etc/resolv.conf",
        servers: ["192.0.2.53", "2001:db8::53"],
        searchDomains: ["corp.example", "lab.example"],
        domain: null, options: ["edns0", "trust-ad"],
      },
      listening: {
        status: "available", reason: null, source: "cmd:ss -tlnH + cmd:ss -ulnH",
        items: [
          { protocol: "tcp", bindAddress: "127.0.0.53", port: 53, scope: "loopback", interface: "lo", reachability: "local-only" },
          { protocol: "tcp", bindAddress: "0.0.0.0", port: 22, scope: "all-interfaces", interface: null, reachability: "all-interfaces-not-tested" },
          { protocol: "tcp", bindAddress: "192.0.2.10", port: 8443, scope: "address", interface: "eth0", reachability: "interface-bound-not-tested" },
          { protocol: "udp", bindAddress: "0.0.0.0", port: 5353, scope: "all-interfaces", interface: null, reachability: "all-interfaces-not-tested" },
        ],
        counts: { total: 4, loopback: 1, address: 1, allInterfaces: 2, interfaceBound: 2 },
      },
    },
  };
}

function telemetryPerfReport(tel) {
  return basePerfReport({
    generatedAt: "2026-12-18T10:00:01.000Z",
    telemetry: tel,
    findings: [FINDINGS.thermal, FINDINGS.processes],
    checkOutcomes: perfOutcomes("UNKNOWN", false),
  });
}

function telemetryNetworkReport(tel) {
  return networkReport({
    generatedAt: "2026-12-18T10:00:01.000Z",
    telemetry: tel,
    findings: [],
  });
}

test("observability: snapshot times are explicit UTC and long workspaces expose section jumps", () => {
  const s = makeSandbox();
  assert.equal(call(s, 'obsFormatIsoShort("2026-12-17T10:00:00.000Z")'), "2026-12-17 10:00:00 UTC");
  const perf = call(s, `performanceWorkspaceHtml(${JSON.stringify(basePerfReport({ findings: [FINDINGS.zram] }))})`);
  assert.match(perf, /class="view-jump"/);
  assert.match(perf, /10:00 UTC/);
  for (const id of ["perf-sec-metrics", "perf-sec-memory", "perf-sec-storage", "perf-sec-diagnostics", "perf-sec-findings", "perf-sec-coverage"]) {
    assert.ok(perf.includes(`id="${id}"`), `performance target ${id}`);
    assert.ok(perf.includes(`data-jump-target="${id}"`), `performance jump ${id}`);
  }
  const net = call(s, `networkWorkspaceHtml(${JSON.stringify(networkReport())})`);
  assert.match(net, /class="view-jump"/);
  for (const id of ["net-sec-summary", "net-sec-route", "net-sec-interfaces", "net-sec-dns", "net-sec-routing", "net-sec-ports", "net-sec-misc", "net-sec-findings", "net-sec-coverage"]) {
    assert.ok(net.includes(`id="${id}"`), `network target ${id}`);
    assert.ok(net.includes(`data-jump-target="${id}"`), `network jump ${id}`);
  }
});

test("telemetry: performance model, charts-free metrics and capabilities use structured snapshot", () => {
  const s = makeSandbox();
  const tel = richTelemetry();
  const report = telemetryPerfReport(tel);
  const model = call(s, `buildPerformanceModel(${JSON.stringify(report)})`);
  assert.equal(model.cpu.cores, 8);
  assert.equal(model.cpu.utilization, 25);
  assert.equal(model.cpu.utilizationStatus, "available");
  assert.equal(model.cpu.load.one, 1.2);
  assert.equal(model.cpu.pressure.memory.some.avg10, 0.25);
  assert.equal(model.memory.totalBytes, 17179869184);
  assert.equal(model.memory.availableBytes, 8589934592);
  assert.equal(model.memory.usedBytes, 8589934592);
  assert.equal(model.memory.pct, 50);
  assert.equal(model.memory.source, "cmd:free -b");
  assert.equal(model.memory.swap.pct, 25);
  assert.equal(model.memory.swap.kind, "zram");
  assert.equal(model.storage.diskRows.length, 2);
  assert.equal(model.storage.diskRows[1].mount, "/home/alice/data");
  assert.equal(model.storage.io.writeBytesPerSec, 2048000);
  assert.equal(model.thermal.celsius, 39);
  assert.equal(model.thermal.sensors.length, 2);
  assert.equal(model.gpu.devices[0].utilizationPct, 17);

  const caps = Object.fromEntries(Array.from(model.capabilities, (c) => [c.id, c.status]));
  assert.equal(caps["cpu-utilization"], "available");
  assert.equal(caps["cpu-load"], "available");
  assert.equal(caps["cpu-pressure"], "available");
  assert.equal(caps["memory-pressure"], "available");
  assert.equal(caps["io-pressure"], "available");
  assert.equal(caps["swap-usage"], "available");
  assert.equal(caps["filesystem-capacity"], "available");
  assert.equal(caps["disk-io"], "available");
  assert.equal(caps["thermal"], "available");
  assert.equal(caps["gpu-utilization"], "available");
  assert.equal(caps["gpu-vram"], "available");
  assert.equal(caps["time-series"], "planned");

  const html = call(s, `performanceWorkspaceHtml(${JSON.stringify(report)})`);
  assert.match(html, /Telemetry v1/);
  assert.match(html, /250 ms/);
  assert.match(html, /25%/);
  assert.match(html, /8 logical cores · sampled over 250 ms/);
  assert.match(html, /Load 1m <b>1\.20<\/b>/);
  assert.match(html, /Pressure \(PSI\)/);
  assert.match(html, /CPU<\/td><td><span class="obs-tel-status status-available">Available<\/span><\/td>/);
  assert.match(html, /Disk I\/O/);
  assert.match(html, /Read<\/span><span class="perf-breakdown-val">1000\.0 KB\/s/);
  assert.match(html, /Write<\/span><span class="perf-breakdown-val">2\.0 MB\/s/);
  assert.match(html, /GPU telemetry/);
  assert.match(html, /NVIDIA GPU 0/);
  assert.match(html, /17%/);
  assert.match(html, /Source: proc:\/proc\/stat \+ proc:\/proc\/loadavg/);
  assert.match(html, /Thermal sensors/);
  assert.match(html, /class="obs-table-wrap" tabindex="0" role="region" aria-label="Pressure stall table"/);
  assert.match(html, /class="obs-table-wrap" tabindex="0" role="region" aria-label="Filesystem capacity table"/);
  assert.doesNotMatch(html, /CPU utilization % not reported by the report schema/);
  assert.match(html, /not continuous monitoring/);
  assert.doesNotMatch(html, /<svg[^>]*trendchart|fake chart/i);
});

test("telemetry: network model and capabilities render interfaces, addresses, traffic, routes, DNS and sockets", () => {
  const s = makeSandbox();
  const tel = richTelemetry();
  // Keep the legacy DNS resolution finding too, as a real report would.
  const report = telemetryNetworkReport(tel);
  report.findings = networkReport().findings;
  const model = call(s, `extractNetworkModel(${JSON.stringify(report)})`);
  assert.equal(model.route.gateway, "192.0.2.1");
  assert.equal(model.route.iface, "eth0");
  assert.equal(model.route.src, "192.0.2.10");
  assert.equal(model.telemetryRoutes.items.length, 3);
  assert.equal(model.telemetryDns.servers.length, 2);
  assert.equal(model.telemetryListening.counts.total, 4);
  const eth = model.interfaces.find((i) => i.name === "eth0");
  assert.equal(eth.operstate, "up");
  assert.equal(eth.speedMbps, 1000);
  assert.deepEqual(Array.from(eth.addresses.ipv4), ["192.0.2.10/24"]);
  assert.equal(eth.rxBytesPerSec, 400000);

  const caps = Object.fromEntries(Array.from(model.capabilities, (c) => [c.id, c.status]));
  assert.equal(caps["default-route"], "available");
  assert.equal(caps["interfaces"], "available");
  assert.equal(caps["ip-configuration"], "available");
  assert.equal(caps["dns-config"], "available");
  assert.equal(caps["traffic-rates"], "available");
  assert.equal(caps["link-speed"], "available");
  assert.equal(caps["ports"], "available");
  assert.equal(caps["socket-table"], "available");
  assert.equal(caps["topology"], "planned");

  const html = call(s, `networkWorkspaceHtml(${JSON.stringify(report)})`);
  assert.match(html, /Telemetry v1/);
  assert.match(html, /250 ms/);
  assert.match(html, /Traffic &amp; link/);
  assert.match(html, /eth0/);
  assert.match(html, /192\.0\.2\.10\/24/);
  assert.match(html, /2001:db8::10\/64/);
  assert.match(html, /1000 Mb\/s · full/);
  assert.match(html, /RX\/TX counters and interval rates/);
  assert.match(html, /Configured resolvers/);
  assert.match(html, /Nameservers/);
  assert.match(html, /192\.0\.2\.53/);
  assert.match(html, /full routing table|Routing table from ip route/i);
  assert.match(html, /Listening sockets/);
  assert.match(html, /127\.0\.0\.53/);
  assert.match(html, /Local only/);
  assert.match(html, /All interfaces · reachability not tested/);
  assert.match(html, /Interface-bound · reachability not tested/);
  assert.match(html, /do not prove public reachability/i);
  assert.match(html, /class="obs-table-wrap" tabindex="0" role="region" aria-label="Network traffic and link table"/);
  assert.match(html, /class="obs-table-wrap" tabindex="0" role="region" aria-label="Routing table entries"/);
  assert.match(html, /class="obs-table-wrap" tabindex="0" role="region" aria-label="Listening sockets table"/);
  assert.doesNotMatch(html, /Internet-exposed|internet exposed|internet-exposed/i);
});

test("telemetry: stale, unsupported, permission-denied and redacted states are truthful", () => {
  const s = makeSandbox();
  const stale = richTelemetry();
  stale.status = "stale"; stale.reason = "SAMPLE_INTERVAL_TOO_LONG";
  stale.sample.status = "stale"; stale.sample.reason = "SAMPLE_INTERVAL_TOO_LONG";
  stale.performance.status = "partial"; stale.performance.cpu.status = "partial";
  stale.performance.cpu.utilizationStatus = "stale"; stale.performance.cpu.utilizationPct = null;
  stale.performance.cpu.utilizationReason = "SAMPLE_INTERVAL_TOO_LONG";
  stale.performance.storage.status = "partial"; stale.performance.storage.io.status = "stale";
  stale.performance.storage.io.reason = "SAMPLE_INTERVAL_TOO_LONG";
  stale.performance.storage.io.readBytesPerSec = null; stale.performance.storage.io.writeBytesPerSec = null;
  stale.network.status = "partial";
  stale.network.interfaces.items[1].trafficStatus = "stale"; stale.network.interfaces.items[1].trafficReason = "SAMPLE_INTERVAL_TOO_LONG";
  stale.network.interfaces.items[1].rxBytesPerSec = null; stale.network.interfaces.items[1].txBytesPerSec = null;
  const staleHtml = call(s, `performanceWorkspaceHtml(${JSON.stringify(telemetryPerfReport(stale))})`);
  assert.match(staleHtml, /Telemetry snapshot is stale/);
  assert.match(staleHtml, /status="stale"/);
  assert.match(staleHtml, /CPU utilization Stale/);
  assert.match(staleHtml, /Disk I\/O Stale/);
  const netHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(telemetryNetworkReport(stale))})`);
  assert.match(netHtml, /Telemetry snapshot is stale/);
  assert.match(netHtml, /Stale/);

  const unsupported = richTelemetry();
  unsupported.performance.status = "partial";
  unsupported.performance.temperatures = { status: "unsupported", reason: "NO_THERMAL_ZONES", source: "sysfs:/sys/class/thermal", sensors: [], maxCelsius: null };
  unsupported.performance.gpu = { status: "unsupported", reason: "NO_SUPPORTED_GPU", source: "nvidia-smi | sysfs:/sys/class/drm", devices: [] };
  unsupported.network.listening = { status: "permission-denied", reason: "PERMISSION_DENIED", source: "cmd:ss -tlnH + cmd:ss -ulnH", items: [], counts: { total: 0, loopback: 0, address: 0, allInterfaces: 0, interfaceBound: 0 } };
  unsupported.network.dns = { status: "permission-denied", reason: "PERMISSION_DENIED", source: "file:/etc/resolv.conf", servers: [], searchDomains: [], domain: null, options: [] };
  const unsupportedReport = telemetryPerfReport(unsupported);
  const model = call(s, `buildPerformanceModel(${JSON.stringify(unsupportedReport)})`);
  const caps = Object.fromEntries(Array.from(model.capabilities, (c) => [c.id, c.status]));
  assert.equal(caps["thermal"], "unsupported");
  assert.equal(caps["gpu-utilization"], "unsupported");
  const unsupportedHtml = call(s, `performanceWorkspaceHtml(${JSON.stringify(unsupportedReport)})`);
  assert.match(unsupportedHtml, /Temperature Unsupported/);
  assert.match(unsupportedHtml, /GPU metrics Unsupported/);
  assert.match(unsupportedHtml, /GPU utilization\/VRAM: Unsupported/);
  assert.doesNotMatch(unsupportedHtml, /0°C/);

  const netState = telemetryNetworkReport(unsupported);
  const netModel = call(s, `extractNetworkModel(${JSON.stringify(netState)})`);
  const netCaps = Object.fromEntries(Array.from(netModel.capabilities, (c) => [c.id, c.status]));
  assert.equal(netCaps["ports"], "permission-denied");
  assert.equal(netCaps["dns-config"], "permission-denied");
  const netStateHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(netState)})`);
  assert.match(netStateHtml, /Permission denied/);
  assert.match(netStateHtml, /Listening sockets Permission denied/);

  const redacted = redactTelemetry(richTelemetry());
  const redHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(telemetryNetworkReport(redacted))})`);
  assert.match(redHtml, /Shared redaction is active/);
  assert.match(redHtml, /Listening socket rows were redacted/);
  assert.match(redHtml, /interface-1-redacted/);
  assert.doesNotMatch(redHtml, /192\.0\.2\.10|192\.0\.2\.53|corp\.example|eth0/);
});

test("telemetry: assessment summaries stay check-driven and UI escaping/export privacy remain intact", () => {
  const s = makeSandbox();
  const plainReport = basePerfReport({ findings: [FINDINGS.thermal], checkOutcomes: perfOutcomes("UNKNOWN", false) });
  const telReport = telemetryPerfReport(richTelemetry());
  telReport.findings = plainReport.findings;
  telReport.checkOutcomes = plainReport.checkOutcomes;
  const plainSummary = call(s, `moduleOutcomeSummary("performance", ${JSON.stringify(plainReport)})`);
  const telSummary = call(s, `moduleOutcomeSummary("performance", ${JSON.stringify(telReport)})`);
  assert.deepEqual(telSummary, plainSummary, "telemetry must not alter module assessment summary");

  const nasty = "<img src=x onerror=alert(1)>";
  const tel = richTelemetry();
  tel.performance.temperatures.sensors[0].label = nasty;
  tel.performance.gpu.devices[0].label = nasty;
  tel.network.interfaces.items[1].name = nasty;
  tel.network.interfaces.items[1].addresses.ipv4 = [nasty];
  tel.network.dns.searchDomains = [nasty];
  tel.network.listening.items[0].bindAddress = nasty;
  const perfHtml = call(s, `performanceWorkspaceHtml(${JSON.stringify(telemetryPerfReport(tel))})`);
  const netHtml = call(s, `networkWorkspaceHtml(${JSON.stringify(telemetryNetworkReport(tel))})`);
  for (const html of [perfHtml, netHtml]) {
    assert.equal(html.includes("<img src=x"), false);
    assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  }

  // Share-ready Markdown export ignores telemetry (so it cannot leak raw network data).
  const markdown = call(s, `reportMarkdown(${JSON.stringify(telemetryNetworkReport(richTelemetry()))})`);
  assert.match(markdown, /LinVisor report/);
  assert.doesNotMatch(markdown, /192\.0\.2\.|2001:db8|corp\.example|8443/);
});
