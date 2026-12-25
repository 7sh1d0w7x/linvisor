// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * LD-DATA-001 — structured performance & network telemetry tests.
 * Fully isolated: every collector test injects a deterministic run() fixture
 * and a fake clock/sleep; no live host probe, network access or timer wait.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, rmSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";

import {
  TELEMETRY_VERSION,
  collectTelemetry,
  unavailableTelemetry,
  probeStatus,
  combineStatus,
  parseCpuStat,
  parseLoadAverage,
  parsePressureFile,
  parseFreeBytes,
  parseMeminfo,
  parseSwapon,
  parseDf,
  parseDiskstats,
  parseThermalZones,
  parseNvidiaGpuQuery,
  parseAmdGpu,
  parseNetSysfs,
  parseIpAddr,
  parseNetDev,
  parseRoutes,
  parseResolvConf,
  parseSsListening,
} from "../src/telemetry.js";
import { reportSchema } from "../src/schema.js";
import { redactTelemetry, scrubReportForShare, buildSupportBundle } from "../src/support.js";
import { renderJson } from "../src/report.js";
import { collectReport, jsonOptions } from "../src/cli.js";
import { loadThresholds } from "../src/thresholds.js";
import { saveRun, loadHistory } from "../src/history.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const ok = (stdout) => ({ ok: true, code: 0, stdout, stderr: "" });
const fail = (overrides = {}) => ({ ok: false, code: 1, stdout: "", stderr: "", ...overrides });

/* === Rich deterministic fixture === */

const STAT1 = "cpu  100 0 50 850 0 0 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0 0 0\ncpu1 50 0 25 425 0 0 0 0 0 0\n";
const STAT2 = "cpu  125 0 50 925 0 0 0 0 0 0\ncpu0 62 0 25 463 0 0 0 0 0 0\ncpu1 63 0 25 462 0 0 0 0 0 0\n";
const DISK1 = "259 0 nvme0n1 100 0 2000 50 200 0 4000 60 0 1000 100 0 0 0 0 0 0\n";
const DISK2 = "259 0 nvme0n1 125 0 2500 50 250 0 5000 60 0 1050 100 0 0 0 0 0 0\n";
const NET_HEAD = "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n";
const NET1 = NET_HEAD + "    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0\n  eth0: 10000 100 0 0 0 0 0 0 20000 200 0 0 0 0 0 0\n";
const NET2 = NET_HEAD + "    lo: 2000 20 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n  eth0: 110000 1100 0 0 0 0 0 0 70000 700 0 0 0 0 0 0\n";
const pressure = (v) => `some avg10=${v} avg60=0.50 avg300=0.25 total=1234\nfull avg10=0.10 avg60=0.20 avg300=0.30 total=567\n`;
const DF_OUT = "Filesystem 1-blocks Used Available Capacity Mounted on\n" +
  "/dev/nvme0n1p3 512000000 256000000 256000000 50% /\n" +
  "/dev/nvme0n1p2 1073741824 107374182 966367642 10% /home/alice/data\n" +
  "/dev/loop0 100 100 0 100% /tmp/.mount_LinVisor123\n" +
  "composefs 512000000 512000000 0 100% /\n";
const NET_SYSFS = "iface|lo\nattr|operstate|unknown\nattr|carrier|\nattr|speed|\nattr|duplex|\nattr|mtu|65536\n" +
  "iface|eth0\nattr|operstate|up\nattr|carrier|1\nattr|speed|1000\nattr|duplex|full\nattr|mtu|1500\n";
const IP_ADDR = "1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever\n" +
  "1: lo    inet6 ::1/128 scope host \\       valid_lft forever preferred_lft forever\n" +
  "2: eth0    inet 192.0.2.10/24 brd 192.0.2.255 scope global dynamic eth0\\       valid_lft 3600sec preferred_lft 3600sec\n" +
  "2: eth0    inet6 2001:db8::10/64 scope global \\       valid_lft 3600sec preferred_lft 3600sec\n" +
  "2: eth0    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever\n";

function richFixture() {
  return {
    stat: [ok(STAT1), ok(STAT2)],
    load: ok("0.50 0.40 0.30 2/100 1234\n"),
    pressureCpu: ok(pressure("1.00")),
    pressureMemory: ok(pressure("0.20")),
    pressureIo: ok(pressure("0.30")),
    free: ok("              total        used        free      shared  buff/cache   available\nMem:    17179869184  8589934592  4294967296           0  4294967296  8589934592\nSwap:    4294967296  1073741824  3221225472\n"),
    meminfo: ok("MemTotal:       16777216 kB\nMemAvailable:    8388608 kB\n"),
    swapon: ok("NAME TYPE SIZE USED PRIO\n/dev/zram0 partition 4294967296 1073741824 100\n"),
    df: ok(DF_OUT),
    diskstats: [ok(DISK1), ok(DISK2)],
    thermal: ok("x86_pkg_temp:39000\nacpitz:35000\n"),
    nvidiaBin: ok("/usr/bin/nvidia-smi\n"),
    nvidiaQuery: ok("17, 1024, 8192\n"),
    amdGpu: ok(""),
    netSysfs: ok(NET_SYSFS),
    netDev: [ok(NET1), ok(NET2)],
    ipAddr: ok(IP_ADDR),
    ipRoute4: ok("default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 600\n192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10 metric 600\n"),
    ipRoute6: ok("default via fe80::1 dev eth0 proto ra metric 1024 pref medium\n"),
    resolv: ok("# comment\nnameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch corp.example lab.example\noptions edns0 trust-ad\n"),
    ssTcp: ok("LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::1]:631 [::]:*\nLISTEN 0 128 192.0.2.10%eth0:8443 0.0.0.0:*\n"),
    ssUdp: ok("UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*\n"),
  };
}

function fixtureRun(state) {
  const counters = new Map();
  const calls = [];
  const keyFor = (cmd) => {
    if (cmd === "cat /proc/stat") return "stat";
    if (cmd === "cat /proc/loadavg") return "load";
    if (cmd.startsWith("cat /proc/pressure/cpu")) return "pressureCpu";
    if (cmd.startsWith("cat /proc/pressure/memory")) return "pressureMemory";
    if (cmd.startsWith("cat /proc/pressure/io")) return "pressureIo";
    if (cmd === "free -b") return "free";
    if (cmd === "cat /proc/meminfo") return "meminfo";
    if (cmd === "swapon --show --bytes") return "swapon";
    if (cmd.startsWith("df -P -B1")) return "df";
    if (cmd.startsWith("for d in /sys/block/")) return "diskstats";
    if (cmd.startsWith("for z in /sys/class/thermal/")) return "thermal";
    if (cmd === "command -v nvidia-smi 2>/dev/null") return "nvidiaBin";
    if (cmd.startsWith("nvidia-smi --query-gpu")) return "nvidiaQuery";
    if (cmd.startsWith("for d in /sys/class/drm/")) return "amdGpu";
    if (cmd.startsWith("for d in /sys/class/net/")) return "netSysfs";
    if (cmd === "cat /proc/net/dev") return "netDev";
    if (cmd === "ip -o addr show") return "ipAddr";
    if (cmd === "ip route show") return "ipRoute4";
    if (cmd === "ip -6 route show") return "ipRoute6";
    if (cmd === "cat /etc/resolv.conf") return "resolv";
    if (cmd === "ss -tlnH 2>/dev/null") return "ssTcp";
    if (cmd === "ss -ulnH 2>/dev/null") return "ssUdp";
    return null;
  };
  const direct = {
    "systemd-detect-virt --container 2>/dev/null": state.containerVirt ?? fail({ code: 127, missing: true }),
    "test -f /.dockerenv -o -f /run/.containerenv && echo container 2>/dev/null": state.containerMarker ?? fail({ code: 1 }),
  };
  const run = async (cmd) => {
    if (cmd in direct) {
      calls.push({ cmd, key: "container" });
      return direct[cmd];
    }
    const key = keyFor(cmd);
    calls.push({ cmd, key });
    if (!key || !(key in state)) return fail({ code: 127, missing: true });
    const idx = counters.get(key) || 0;
    counters.set(key, idx + 1);
    const value = state[key];
    if (Array.isArray(value)) return value[Math.min(idx, value.length - 1)];
    return value;
  };
  return { run, calls, counters };
}

function fakeClock(start = Date.parse("2026-12-18T10:00:00.000Z")) {
  let t = start;
  return {
    now: () => t,
    sleep: async (ms) => { t += ms; },
    advance: (ms) => { t += ms; },
    get: () => t,
  };
}

async function collectRich(overrides = {}, options = {}) {
  const state = { ...richFixture(), ...overrides };
  const { run } = fixtureRun(state);
  const clock = options.clock || fakeClock();
  return collectTelemetry({ run, now: clock.now, sleep: options.sleep || clock.sleep, ...(options.extra || {}) });
}

/* === Minimal schema walker for emitted telemetry === */

function checkSchema(value, schema, path = "$") {
  if (!schema || typeof schema !== "object") return;
  if (schema.$ref) {
    const name = schema.$ref.replace("#/definitions/", "");
    return checkSchema(value, reportSchema.definitions[name], path);
  }
  if (schema.const !== undefined) assert.equal(value, schema.const, `${path}: const`);
  if (schema.enum) assert.ok(schema.enum.includes(value), `${path}: ${JSON.stringify(value)} not in enum`);
  if (schema.type) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    const actual = value === null ? "null" : Array.isArray(value) ? "array" : Number.isInteger(value) ? "integer" : typeof value;
    const okType = types.some((t) => t === actual || (t === "number" && actual === "integer"));
    assert.ok(okType, `${path}: expected ${types.join("|")}, got ${actual}`);
  }
  if (value === null || value === undefined) return;
  if (typeof value === "number") {
    if (schema.minimum !== undefined) assert.ok(value >= schema.minimum, `${path}: below minimum`);
    if (schema.maximum !== undefined) assert.ok(value <= schema.maximum, `${path}: above maximum`);
  }
  if (typeof value === "string" && schema.format === "date-time") {
    assert.ok(!Number.isNaN(Date.parse(value)), `${path}: invalid date-time ${value}`);
  }
  if (Array.isArray(value) && schema.items) {
    value.forEach((item, i) => checkSchema(item, schema.items, `${path}[${i}]`));
  }
  if (value && typeof value === "object" && !Array.isArray(value)) {
    if (schema.required) for (const key of schema.required) assert.ok(key in value, `${path}: missing ${key}`);
    if (schema.properties) {
      for (const [key, v] of Object.entries(value)) {
        assert.ok(key in schema.properties, `${path}: undocumented key ${key}`);
        checkSchema(v, schema.properties[key], `${path}.${key}`);
      }
    }
  }
}

/* === Parser tests === */

test("telemetry parsers: CPU, load, PSI, memory, swap, df and diskstats", () => {
  const cpu = parseCpuStat(STAT1);
  assert.equal(cpu.total, 1000);
  assert.equal(cpu.idle, 850);
  assert.equal(cpu.logicalCores, 2);
  assert.equal(parseCpuStat("garbage\n"), null);
  assert.equal(parseCpuStat("cpu 1 2 x 4\n"), null);

  assert.deepEqual(parseLoadAverage("0.50 0.40 0.30 2/100 1234\n"), { one: 0.5, five: 0.4, fifteen: 0.3 });
  assert.equal(parseLoadAverage("not-a-load"), null);

  const psi = parsePressureFile(pressure("1.25"));
  assert.equal(psi.some.avg10, 1.25);
  assert.equal(psi.full.totalUs, 567);
  assert.deepEqual(parsePressureFile("some avg10=1.00\n"), null);
  assert.equal(parsePressureFile("garbage"), null);

  assert.deepEqual(parseFreeBytes("total used free shared buff/cache available\nMem: 1000 400 100 0 500 600\n"), {
    totalBytes: 1000, availableBytes: 600, usedBytes: 400,
  });
  assert.equal(parseFreeBytes("Mem: 1000 400 600\n"), null, "missing availability must not guess");
  const mi = parseMeminfo("MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 200 kB\nSwapFree: 50 kB\n");
  assert.equal(mi.totalBytes, 1024000);
  assert.equal(mi.availableBytes, 409600);
  assert.equal(mi.swapTotalBytes, 204800);

  const sw = parseSwapon("NAME TYPE SIZE USED PRIO\n/dev/zram0 partition 1000 250 100\n/dev/zram1 partition 1000 0 100\n");
  assert.equal(sw.totalBytes, 2000);
  assert.equal(sw.usedBytes, 250);
  assert.equal(sw.utilizationPct, 12.5);
  assert.equal(sw.kind, "zram");
  assert.equal(sw.deviceCount, 2);
  assert.equal(parseSwapon("NAME TYPE SIZE USED PRIO\n").kind, "none");
  assert.equal(parseSwapon("NAME TYPE SIZE USED PRIO\nbroken row\n"), null);
  assert.equal(parseSwapon("noheader 1 100 20 1\n").kind, "disk");

  const df = parseDf(DF_OUT);
  assert.equal(df.length, 4);
  assert.equal(df[1].mount, "/home/alice/data");
  assert.equal(df[0].utilizationPct, 50);
  assert.equal(parseDf("Filesystem 1-blocks Used Available Capacity Mounted on\nbad line\n"), null);
  assert.equal(parseDf("Filesystem\n"), null);

  const ds = parseDiskstats(DISK1 + "bad\n");
  assert.equal(ds.length, 1);
  assert.equal(ds[0].name, "nvme0n1");
  assert.equal(ds[0].sectorsRead, 2000);
  assert.equal(ds[0].msIo, 1000);
  assert.deepEqual(parseDiskstats("garbage\n"), []);
});

test("telemetry parsers: thermal, GPU, network interfaces, routes, DNS and sockets", () => {
  const th = parseThermalZones("x86_pkg_temp:39000\nbroken\nacpitz:35000\nzero:0\n");
  assert.deepEqual(th.sensors, [{ label: "x86_pkg_temp", celsius: 39 }, { label: "acpitz", celsius: 35 }]);
  assert.equal(th.malformed, 2);

  const nv = parseNvidiaGpuQuery("17, 1024, 8192\n");
  assert.equal(nv.devices.length, 1);
  assert.equal(nv.devices[0].utilizationPct, 17);
  assert.equal(nv.devices[0].vramUsedBytes, 1024 * 1024 * 1024);
  assert.equal(nv.devices[0].vramTotalBytes, 8192 * 1024 * 1024);
  const nvPartial = parseNvidiaGpuQuery("[N/A], 512, 4096\n");
  assert.equal(nvPartial.devices[0].utilizationStatus, "unsupported");
  assert.equal(nvPartial.devices[0].vramStatus, "available");
  assert.equal(nvPartial.devices[0].utilizationPct, null);

  const amd = parseAmdGpu("amd|card0|33|NA|NA\n");
  assert.equal(amd.devices[0].label, "AMD GPU card0");
  assert.equal(amd.devices[0].utilizationPct, 33);
  assert.equal(amd.devices[0].vramStatus, "unsupported");
  assert.equal(amd.devices[0].vramTotalBytes, null);
  assert.equal(parseAmdGpu("garbage\n").malformed, 1);

  const sy = parseNetSysfs(NET_SYSFS);
  assert.equal(sy.length, 2);
  assert.equal(sy[1].name, "eth0");
  assert.equal(sy[1].attrs.speed, "1000");

  const addr = parseIpAddr(IP_ADDR);
  assert.equal(addr.items.filter((x) => x.interface === "eth0" && x.family === "ipv4").length, 1);
  assert.equal(addr.items.filter((x) => x.interface === "eth0" && x.family === "ipv6").length, 2);
  assert.equal(parseIpAddr("bad address line\n").malformed, 1);

  const nd = parseNetDev(NET1);
  assert.equal(nd.items.find((i) => i.name === "eth0").rxBytes, 10000);
  assert.equal(nd.items.find((i) => i.name === "eth0").txPackets, 200);
  assert.equal(parseNetDev(NET_HEAD + "  bad: nope\n").malformed, 1);

  const r4 = parseRoutes("default via 192.0.2.1 dev eth0 proto dhcp src 192.0.2.10 metric 600\n192.0.2.0/24 dev eth0 proto kernel scope link src 192.0.2.10 metric 600\n", "ipv4");
  assert.equal(r4.routes.length, 2);
  assert.equal(r4.routes[0].gateway, "192.0.2.1");
  assert.equal(r4.routes[1].scope, "link");
  assert.equal(parseRoutes("garbage line\n", "ipv4").malformed, 1);

  const dns = parseResolvConf("nameserver 192.0.2.53\nnameserver 2001:db8::53\nsearch corp.example\noptions edns0\n");
  assert.deepEqual(dns.servers, ["192.0.2.53", "2001:db8::53"]);
  assert.deepEqual(dns.searchDomains, ["corp.example"]);
  assert.equal(parseResolvConf("nameserver not-an-ip\n"), null);

  const tcp = parseSsListening("State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 128 [::1]:631 [::]:*\nLISTEN 0 128 192.0.2.10%eth0:8443 0.0.0.0:*\n", "tcp");
  assert.deepEqual(tcp.items.map((x) => x.scope), ["loopback", "all-interfaces", "loopback", "address"]);
  assert.equal(tcp.items[0].interface, "lo");
  assert.equal(tcp.items[0].reachability, "local-only");
  assert.equal(tcp.items[1].reachability, "all-interfaces-not-tested");
  assert.equal(tcp.items[3].reachability, "interface-bound-not-tested");
  assert.equal(parseSsListening("garbage\n", "udp").malformed, 1);

  assert.equal(probeStatus({ ok: false, code: 1, stderr: "Permission denied" }).status, "permission-denied");
  assert.equal(probeStatus({ ok: false, code: 127, missing: true }).reason, "MISSING_TOOL");
  assert.equal(probeStatus({ ok: false, timedOut: true }).reason, "SOURCE_TIMEOUT");
  assert.equal(combineStatus(["available", "partial"]), "partial");
});

/* === Collector tests === */

test("telemetry collector: rich fixture produces structured units, provenance and valid interval rates", async () => {
  const clock = fakeClock();
  const tel = await collectRich({}, { clock });
  assert.equal(tel.version, TELEMETRY_VERSION);
  assert.equal(tel.status, "available");
  assert.equal(tel.sample.status, "available");
  assert.equal(tel.sample.intervalMs, 250);
  assert.equal(tel.sample.startedAt, "2026-12-18T10:00:00.000Z");
  assert.equal(tel.sample.endedAt, "2026-12-18T10:00:00.250Z");
  assert.equal(tel.collectedAt, "2026-12-18T10:00:00.250Z");

  assert.equal(tel.performance.cpu.logicalCores, 2);
  assert.equal(tel.performance.cpu.utilizationPct, 25);
  assert.equal(tel.performance.cpu.utilizationStatus, "available");
  assert.deepEqual(tel.performance.cpu.loadAverage, { one: 0.5, five: 0.4, fifteen: 0.3 });
  assert.equal(tel.performance.pressure.cpu.some.avg10, 1);
  assert.equal(tel.performance.pressure.memory.some.avg10, 0.2);
  assert.equal(tel.performance.pressure.io.some.avg10, 0.3);

  assert.equal(tel.performance.memory.totalBytes, 17179869184);
  assert.equal(tel.performance.memory.availableBytes, 8589934592);
  assert.equal(tel.performance.memory.usedBytes, 8589934592);
  assert.equal(tel.performance.memory.utilizationPct, 50);
  assert.equal(tel.performance.memory.source, "cmd:free -b");
  assert.equal(tel.performance.memory.swap.kind, "zram");
  assert.equal(tel.performance.memory.swap.totalBytes, 4294967296);
  assert.equal(tel.performance.memory.swap.utilizationPct, 25);

  assert.equal(tel.performance.storage.capacity.filesystems.length, 2);
  assert.equal(tel.performance.storage.capacity.filesystems[0].mount, "/");
  assert.equal(tel.performance.storage.capacity.filesystems[1].mount, "/home/alice/data");
  assert.equal(tel.performance.storage.io.intervalMs, 250);
  assert.equal(tel.performance.storage.io.readBytesPerSec, 1024000);
  assert.equal(tel.performance.storage.io.writeBytesPerSec, 2048000);
  assert.equal(tel.performance.storage.io.readOpsPerSec, 100);
  assert.equal(tel.performance.storage.io.writeOpsPerSec, 200);
  assert.equal(tel.performance.storage.io.utilizationPct, 20);

  assert.equal(tel.performance.temperatures.maxCelsius, 39);
  assert.equal(tel.performance.temperatures.sensors.length, 2);
  assert.equal(tel.performance.gpu.devices[0].utilizationPct, 17);
  assert.equal(tel.performance.gpu.devices[0].vramUsedBytes, 1073741824);
  assert.equal(tel.performance.gpu.devices[0].vramTotalBytes, 8589934592);

  const ifaces = tel.network.interfaces.items;
  assert.equal(ifaces.length, 2);
  const eth = ifaces.find((i) => i.name === "eth0");
  assert.equal(eth.operstate, "up");
  assert.equal(eth.carrier, true);
  assert.equal(eth.mtu, 1500);
  assert.equal(eth.speedMbps, 1000);
  assert.equal(eth.duplex, "full");
  assert.deepEqual(eth.addresses.ipv4, ["192.0.2.10/24"]);
  assert.deepEqual(eth.addresses.ipv6, ["2001:db8::10/64", "fe80::1/64"]);
  assert.equal(eth.rxBytes, 110000);
  assert.equal(eth.txBytes, 70000);
  assert.equal(eth.rxBytesPerSec, 400000);
  assert.equal(eth.txBytesPerSec, 200000);

  assert.equal(tel.network.routes.defaultGateways.length, 2);
  assert.equal(tel.network.routes.defaultGateways[0].gateway, "192.0.2.1");
  assert.equal(tel.network.routes.items.length, 3);
  assert.deepEqual(tel.network.dns.servers, ["192.0.2.53", "2001:db8::53"]);
  assert.deepEqual(tel.network.dns.searchDomains, ["corp.example", "lab.example"]);
  assert.deepEqual(tel.network.dns.options, ["edns0", "trust-ad"]);

  const listening = tel.network.listening;
  assert.deepEqual(listening.counts, { total: 5, loopback: 2, address: 1, allInterfaces: 2, interfaceBound: 2 });
  assert.equal(listening.items.find((x) => x.port === 22).reachability, "all-interfaces-not-tested");
  assert.equal(listening.items.find((x) => x.port === 8443).interface, "eth0");
  assert.equal(listening.items.find((x) => x.port === 8443).reachability, "interface-bound-not-tested");

  // Every emitted key is documented in schema, types/ranges/enums agree.
  checkSchema(tel, reportSchema.properties.telemetry.properties ? { $ref: "#/definitions/telemetry" } : null);
  assert.equal(JSON.parse(JSON.stringify(tel)).version, 1);
});

test("telemetry collector: missing and malformed sources stay truthful, no zero fabrication", async () => {
  const missingState = Object.fromEntries(Object.keys(richFixture()).map((k) => [k, fail({ code: 127, missing: true })]));
  const missingRun = fixtureRun(missingState);
  const clock = fakeClock();
  const missing = await collectTelemetry({ run: missingRun.run, now: clock.now, sleep: clock.sleep });
  assert.equal(missing.sample.status, "unavailable");
  assert.equal(missing.sample.intervalMs, null);
  assert.equal(missing.sample.reason, "NO_RATE_SOURCES");
  assert.equal(missing.performance.cpu.utilizationPct, null);
  assert.equal(missing.performance.cpu.utilizationStatus, "unavailable");
  assert.equal(missing.performance.cpu.utilizationReason, "MISSING_TOOL");
  assert.equal(missing.performance.memory.totalBytes, null);
  assert.equal(missing.performance.memory.swap.totalBytes, null);
  assert.equal(missing.performance.storage.io.readBytesPerSec, null);
  assert.equal(missing.performance.gpu.status, "unavailable");
  assert.equal(missing.network.interfaces.items.length, 0);
  assert.equal(missing.network.routes.defaultGateways.length, 0);
  assert.equal(missing.network.dns.servers.length, 0);
  assert.equal(missing.network.listening.counts.total, 0);
  assert.equal(missing.sample.status === "unavailable", true);
  checkSchema(missing, { $ref: "#/definitions/telemetry" });

  assert.equal((await collectTelemetry({ run: undefined })).status, "unavailable");
  checkSchema(unavailableTelemetry("TEST"), { $ref: "#/definitions/telemetry" });

  // Fallback memory source + unsupported optional features
  const noSwap = await collectRich({
    free: fail({ code: 127, missing: true }),
    swapon: ok("NAME TYPE SIZE USED PRIO\n"),
    pressureCpu: fail(),
    pressureMemory: fail(),
    pressureIo: fail(),
    thermal: ok(""),
    nvidiaBin: ok(""),
    amdGpu: ok(""),
  });
  assert.equal(noSwap.performance.memory.source, "proc:/proc/meminfo");
  assert.equal(noSwap.performance.memory.totalBytes, 17179869184);
  assert.equal(noSwap.performance.memory.swap.kind, "none");
  assert.equal(noSwap.performance.memory.swap.totalBytes, 0);
  assert.equal(noSwap.performance.memory.swap.utilizationPct, null);
  assert.equal(noSwap.performance.pressure.status, "unsupported");
  assert.equal(noSwap.performance.pressure.cpu.reason, "PSI_UNAVAILABLE");
  assert.equal(noSwap.performance.temperatures.status, "unsupported");
  assert.equal(noSwap.performance.temperatures.reason, "NO_THERMAL_ZONES");
  assert.equal(noSwap.performance.gpu.status, "unsupported");
  assert.equal(noSwap.performance.gpu.reason, "NO_SUPPORTED_GPU");

  // Malformed sources and malformed thermal/GPU/routes/sockets
  const malformed = await collectRich({
    stat: [ok("cpu not numbers\n"), ok("cpu not numbers\n")],
    free: ok("garbage\n"),
    meminfo: ok("garbage\n"),
    df: ok("Filesystem 1-blocks Used Available Capacity Mounted on\nbad row\n"),
    thermal: ok("broken\nzero:0\n"),
    nvidiaQuery: ok("garbage\n"),
    netSysfs: ok("garbage"),
    netDev: [ok(NET_HEAD + "bad\n"), ok(NET_HEAD + "bad\n")],
    ipAddr: ok("garbage\n"),
    ipRoute4: ok("garbage\n"),
    ipRoute6: ok("garbage\n"),
    resolv: ok("nameserver not-an-ip\n"),
    ssTcp: ok("garbage\n"),
    ssUdp: ok("garbage\n"),
  });
  assert.equal(malformed.performance.cpu.utilizationStatus, "unavailable");
  assert.equal(malformed.performance.cpu.utilizationReason, "MALFORMED_SOURCE");
  assert.equal(malformed.performance.memory.totalBytes, null);
  assert.equal(malformed.performance.storage.capacity.status, "unavailable");
  assert.equal(malformed.performance.storage.capacity.reason, "MALFORMED_SOURCE");
  assert.equal(malformed.performance.temperatures.status, "unavailable");
  assert.equal(malformed.performance.temperatures.reason, "NO_READABLE_SENSORS");
  assert.equal(malformed.performance.gpu.status, "unavailable");
  assert.equal(malformed.performance.gpu.reason, "MALFORMED_SOURCE");
  assert.equal(malformed.network.routes.status, "unavailable");
  assert.equal(malformed.network.dns.status, "unavailable");
  assert.equal(malformed.network.dns.reason, "MALFORMED_SOURCE");
  assert.equal(malformed.network.listening.status, "unavailable");
  assert.equal(malformed.network.listening.reason, "MALFORMED_SOURCE");
  checkSchema(malformed, { $ref: "#/definitions/telemetry" });
});

test("telemetry collector: privilege denial and timeout/truncation are explicit", async () => {
  const denied = await collectRich({
    df: fail({ stderr: "df: Permission denied" }),
    resolv: fail({ stderr: "cat: /etc/resolv.conf: Permission denied" }),
    pressureCpu: fail({ stderr: "Permission denied" }),
    pressureMemory: fail({ stderr: "Permission denied" }),
    pressureIo: fail({ stderr: "Permission denied" }),
    nvidiaBin: ok("/usr/bin/nvidia-smi\n"),
    nvidiaQuery: fail({ stderr: "Permission denied" }),
    amdGpu: ok(""),
    ssTcp: fail({ stderr: "Permission denied" }),
    ssUdp: fail({ stderr: "Permission denied" }),
  });
  assert.equal(denied.performance.storage.capacity.status, "permission-denied");
  assert.equal(denied.performance.storage.capacity.reason, "PERMISSION_DENIED");
  assert.equal(denied.performance.pressure.status, "permission-denied");
  assert.equal(denied.performance.gpu.status, "permission-denied");
  assert.equal(denied.network.dns.status, "permission-denied");
  assert.equal(denied.network.listening.status, "permission-denied");
  assert.equal(denied.network.listening.items.length, 0);
  assert.equal(denied.performance.memory.status, "available", "unrelated healthy metrics remain available");
  checkSchema(denied, { $ref: "#/definitions/telemetry" });

  const timedOut = await collectRich({
    df: fail({ timedOut: true }),
    thermostat: undefined,
    thermal: fail({ timedOut: true }),
    ipRoute4: fail({ truncated: true }),
    ipRoute6: fail({ truncated: true }),
  });
  assert.equal(timedOut.performance.storage.capacity.reason, "SOURCE_TIMEOUT");
  assert.equal(timedOut.performance.temperatures.reason, "SOURCE_TIMEOUT");
  assert.equal(timedOut.network.routes.reason, "SOURCE_TRUNCATED");
});

test("telemetry collector: counter resets and invalid/stale intervals are never calculated as rates", async () => {
  const cpuReset = await collectRich({
    stat: [ok(STAT1), ok("cpu 10 0 5 85 0 0 0 0 0 0\ncpu0 5 0 2 43 0 0 0 0 0 0\ncpu1 5 0 3 42 0 0 0 0 0 0\n")],
  });
  assert.equal(cpuReset.performance.cpu.utilizationPct, null);
  assert.equal(cpuReset.performance.cpu.utilizationStatus, "unavailable");
  assert.equal(cpuReset.performance.cpu.utilizationReason, "COUNTER_RESET");

  const diskReset = await collectRich({
    diskstats: [ok(DISK1), ok("259 0 nvme0n1 90 0 1900 50 180 0 3900 60 0 900 100 0 0 0 0 0 0\n")],
  });
  assert.equal(diskReset.performance.storage.io.status, "unavailable");
  assert.equal(diskReset.performance.storage.io.reason, "COUNTER_RESET");
  assert.equal(diskReset.performance.storage.io.readBytesPerSec, null);
  assert.equal(diskReset.performance.storage.io.writeBytesPerSec, null);
  assert.equal(diskReset.performance.storage.io.utilizationPct, null);

  const netReset = await collectRich({
    netDev: [ok(NET1), ok(NET_HEAD + "    lo: 2000 20 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n  eth0: 5000 50 0 0 0 0 0 0 70000 700 0 0 0 0 0 0\n")],
  });
  const eth = netReset.network.interfaces.items.find((i) => i.name === "eth0");
  assert.equal(eth.trafficStatus, "unavailable");
  assert.equal(eth.trafficReason, "COUNTER_RESET");
  assert.equal(eth.rxBytesPerSec, null);
  assert.equal(eth.txBytesPerSec, null);
  assert.equal(eth.rxBytes, 5000, "current counter is shown, rate is withheld");
  checkSchema(netReset, { $ref: "#/definitions/telemetry" });

  // Zero-elapsed interval: no second sample is executed and no rate is claimed.
  const clockZero = { value: Date.parse("2026-12-18T10:00:00Z") };
  const zeroState = richFixture();
  const zeroRun = fixtureRun(zeroState);
  const zero = await collectTelemetry({
    run: zeroRun.run,
    now: () => clockZero.value,
    sleep: async () => {},
  });
  assert.equal(zero.sample.status, "unavailable");
  assert.equal(zero.sample.reason, "INVALID_SAMPLE_INTERVAL");
  assert.equal(zero.performance.cpu.utilizationPct, null);
  assert.equal(zero.performance.cpu.utilizationStatus, "unavailable");
  assert.equal(zero.performance.storage.io.readBytesPerSec, null);
  assert.equal(zero.network.interfaces.items.find((i) => i.name === "eth0").rxBytesPerSec, null);
  assert.equal(zeroRun.counters.get("stat"), 1, "no second CPU sample without a valid interval");

  const tooShort = await collectTelemetry({
    run: fixtureRun(richFixture()).run,
    now: (() => { let t = 0; return () => t; })(),
    sleep: async () => {},
    intervalMs: 250,
    minIntervalMs: 100,
  });
  assert.equal(tooShort.sample.status, "unavailable");
  assert.equal(tooShort.sample.reason, "INVALID_SAMPLE_INTERVAL");

  let shortT = 0;
  const short = await collectTelemetry({
    run: fixtureRun(richFixture()).run,
    now: () => shortT,
    sleep: async () => { shortT += 10; },
    intervalMs: 250,
    minIntervalMs: 50,
  });
  assert.equal(short.sample.status, "unavailable");
  assert.equal(short.sample.reason, "INSUFFICIENT_INTERVAL");
  assert.equal(short.performance.cpu.utilizationPct, null);

  const staleClock = { sleep: async () => { staleClock.now = () => Date.parse("2026-12-18T10:05:00Z"); } };
  const stale = await collectTelemetry({
    run: fixtureRun(richFixture()).run,
    now: () => (staleClock.now ? staleClock.now() : Date.parse("2026-12-18T10:00:00Z")),
    sleep: staleClock.sleep,
  });
  assert.equal(stale.sample.status, "stale");
  assert.equal(stale.sample.reason, "SAMPLE_INTERVAL_TOO_LONG");
  assert.equal(stale.status, "stale");
  assert.equal(stale.performance.cpu.utilizationStatus, "stale");
  assert.equal(stale.performance.cpu.utilizationPct, null);
  assert.equal(stale.performance.storage.io.status, "stale");
  assert.equal(stale.performance.storage.io.readBytesPerSec, null);
  assert.equal(stale.network.interfaces.items.find((i) => i.name === "eth0").trafficStatus, "stale");
  assert.equal(stale.network.interfaces.items.find((i) => i.name === "eth0").rxBytesPerSec, null);
  assert.equal(stale.performance.memory.totalBytes, 17179869184, "static memory remains labelled by timestamp/source");
  checkSchema(stale, { $ref: "#/definitions/telemetry" });

  // No rate-capable baseline means no wait/sleep at all, but static metrics still parse.
  let slept = false;
  const noRate = await collectTelemetry({
    run: fixtureRun({ ...richFixture(), stat: fail({ code: 127, missing: true }), diskstats: ok(""), netDev: fail({ code: 127, missing: true }) }).run,
    now: () => Date.parse("2026-12-18T10:00:00Z"),
    sleep: async () => { slept = true; },
  });
  assert.equal(slept, false);
  assert.equal(noRate.sample.status, "unavailable");
  assert.equal(noRate.sample.reason, "NO_RATE_SOURCES");
  assert.equal(noRate.sample.intervalMs, null);
  assert.equal(noRate.performance.memory.totalBytes, 17179869184);
  assert.equal(noRate.network.dns.servers.length, 2);
});

test("telemetry collector: container skips host-scoped proc/sysfs metrics but keeps namespace network data", async () => {
  const tel = await collectRich({ containerMarker: ok("container\n") });
  assert.equal(tel.performance.status, "partial", "container capacity may remain valid while host-scoped sections are unavailable");
  assert.equal(tel.performance.reason, "CONTAINER_HOST_SCOPE");
  assert.equal(tel.performance.cpu.status, "unavailable");
  assert.equal(tel.performance.cpu.utilizationStatus, "unavailable");
  assert.equal(tel.performance.cpu.utilizationReason, "CONTAINER_HOST_SCOPE");
  assert.equal(tel.performance.cpu.logicalCores, null);
  assert.equal(tel.performance.cpu.utilizationPct, null);
  assert.equal(tel.performance.memory.totalBytes, null);
  assert.equal(tel.performance.memory.swap.totalBytes, null);
  assert.equal(tel.performance.memory.reason, "CONTAINER_HOST_SCOPE");
  assert.equal(tel.performance.storage.io.status, "unavailable");
  assert.equal(tel.performance.storage.io.reason, "CONTAINER_HOST_SCOPE");
  assert.equal(tel.performance.storage.io.readBytesPerSec, null);
  assert.equal(tel.performance.temperatures.status, "unavailable");
  assert.equal(tel.performance.temperatures.sensors.length, 0);
  assert.equal(tel.performance.gpu.status, "unavailable");
  assert.equal(tel.performance.gpu.devices.length, 0);
  // Network namespace data remains truthful and available.
  assert.equal(tel.network.interfaces.status, "available");
  assert.equal(tel.network.interfaces.items.find((i) => i.name === "eth0").rxBytesPerSec, 400000);
  assert.equal(tel.network.routes.status, "available");
  assert.equal(tel.network.dns.status, "available");
  assert.equal(tel.network.listening.status, "available");
  assert.equal(tel.sample.status, "available");
  checkSchema(tel, { $ref: "#/definitions/telemetry" });
});

test("telemetry collector: partial GPU/network sources and route/socket partials are truthful", async () => {
  const amd = await collectRich({
    nvidiaBin: fail({ code: 127, missing: true }),
    amdGpu: ok("amd|card0|33|NA|NA\n"),
  });
  assert.equal(amd.performance.gpu.source, "sysfs:/sys/class/drm");
  assert.equal(amd.performance.gpu.devices[0].utilizationPct, 33);
  assert.equal(amd.performance.gpu.devices[0].vramStatus, "unsupported");
  assert.equal(amd.performance.gpu.status, "partial");

  const nvPartial = await collectRich({ nvidiaQuery: ok("[N/A], 512, 4096\n") });
  assert.equal(nvPartial.performance.gpu.devices[0].utilizationStatus, "unsupported");
  assert.equal(nvPartial.performance.gpu.devices[0].vramStatus, "available");
  assert.equal(nvPartial.performance.gpu.status, "partial");

  const partialRoutes = await collectRich({ ipRoute6: fail({ code: 127, missing: true }) });
  assert.equal(partialRoutes.network.routes.status, "partial");
  assert.equal(partialRoutes.network.routes.reason, "MISSING_TOOL");
  assert.equal(partialRoutes.network.routes.items.length, 2);

  const partialSockets = await collectRich({ ssUdp: fail({ stderr: "Permission denied" }) });
  assert.equal(partialSockets.network.listening.status, "partial");
  assert.equal(partialSockets.network.listening.reason, "PERMISSION_DENIED");
  assert.equal(partialSockets.network.listening.items.length, 4);
});

/* === Schema, assessment, privacy and export tests === */

test("schema compatibility: telemetry is optional, additive and schemaVersion stays 2", () => {
  assert.equal(reportSchema.properties.schemaVersion.const, 2);
  assert.ok(reportSchema.properties.telemetry, "telemetry top-level property documented");
  assert.equal(reportSchema.required.includes("telemetry"), false, "telemetry must remain optional for old payloads");
  assert.equal(reportSchema.definitions.telemetry.properties.version.const, 1);
  assert.ok(reportSchema.definitions.telemetry.properties.redacted);
  const payload = JSON.parse(renderJson([], { distro: "Test", kernel: "6.1", cores: 2, uptime: "1h" }, {
    generatedAt: "2026-12-18T10:00:00.000Z",
    telemetry: {
      version: 1, collectedAt: "2026-12-18T10:00:00.000Z", status: "unavailable", reason: "TEST",
      sample: { startedAt: "2026-12-18T10:00:00.000Z", endedAt: "2026-12-18T10:00:00.000Z", intervalMs: null, requestedIntervalMs: 250, minimumIntervalMs: 50, maximumIntervalMs: 60000, status: "unavailable", reason: "TEST" },
    },
  }));
  assert.equal(payload.schemaVersion, 2);
  assert.equal(payload.telemetry.version, 1);
  assert.equal("telemetry" in JSON.parse(renderJson([], null, { generatedAt: "2026-12-18T10:00:00.000Z" })), false, "old payload shape remains valid");
});

test("CLI JSON options carry telemetry into --json/--html/web payloads and share scrubbing", async () => {
  const rich = await collectRich();
  const report = await collectReport({
    checkIds: [], excludeCheckIds: [],
    checks: [{
      id: "noop", title: "Noop", category: "system", appliesTo: ["desktop"], contractVersion: 1, detectionVersion: 1,
      requiredSources: [], optionalSources: [],
      async run() { return { state: "PASS", evidence: { requiredComplete: true } }; },
    }],
    ignorePatterns: [], ignoreCodes: [], thresholds: loadThresholds({}),
    includeTelemetry: true, telemetry: rich,
    system: { osRelease: { ID: "fedora" }, immutable: false, kind: "desktop" },
    profile: { kind: "desktop", hasBattery: false, hasSession: true },
  });
  const payload = JSON.parse(renderJson(report.findings, report.system, jsonOptions(report, { durationMs: 5 })));
  assert.equal(payload.telemetry.version, 1);
  assert.equal(payload.telemetry.performance.cpu.utilizationPct, 25);
  assert.equal(payload.schemaVersion, 2);
  assert.equal("telemetry" in JSON.parse(renderJson(report.findings, report.system, jsonOptions({ ...report, telemetry: undefined }, {}))), false);
  const share = scrubReportForShare(payload);
  assert.equal(JSON.stringify(share).includes("192.0.2.10"), false);
  assert.equal(share.telemetry.redacted, true);
});

test("assessment invariant: telemetry availability/failure cannot alter findings, outcomes, score or remediation", async () => {
  const checks = [
    {
      id: "disk", title: "Disk space", category: "system", appliesTo: ["desktop"], contractVersion: 1, detectionVersion: 1,
      requiredSources: ["file:/proc/meminfo"], optionalSources: [],
      async run() {
        return {
          state: "FINDINGS",
          evidence: { requiredComplete: true },
          findings: [{
            severity: "high", code: "disk/full", title: "Root partition is nearly full",
            detail: "The root partition is full.", evidence: "disk evidence", fix: "free space", confidence: "high",
          }],
        };
      },
    },
    {
      id: "load", title: "CPU load", category: "system", appliesTo: ["desktop"], contractVersion: 1, detectionVersion: 1,
      requiredSources: ["file:/proc/loadavg"], optionalSources: [],
      async run() { return { state: "PASS", evidence: { requiredComplete: true } }; },
    },
  ];
  const base = {
    checkIds: [], excludeCheckIds: [], checks,
    ignorePatterns: [], ignoreCodes: [], thresholds: loadThresholds({}),
    run: async () => fail({ code: 127, missing: true }),
    system: { osRelease: { ID: "fedora" }, immutable: false, kind: "desktop" },
    profile: { kind: "desktop", hasBattery: false, hasSession: true },
  };
  const withoutTelemetry = await collectReport({ ...base, includeTelemetry: true, telemetry: null });
  const rich = await collectRich();
  const withTelemetry = await collectReport({ ...base, includeTelemetry: true, telemetry: rich });
  const unavailable = await collectReport({ ...base, includeTelemetry: true, telemetry: unavailableTelemetry("TEST") });

  for (const other of [withTelemetry, unavailable]) {
    assert.deepEqual(other.findings, withoutTelemetry.findings);
    assert.deepEqual(other.canonicalFindings, withoutTelemetry.canonicalFindings);
    assert.deepEqual(other.checkOutcomes, withoutTelemetry.checkOutcomes);
    assert.deepEqual(other.assessment, withoutTelemetry.assessment);
    assert.deepEqual(other.verdict, withoutTelemetry.verdict);
    assert.deepEqual(other.identity, withoutTelemetry.identity);
    assert.deepEqual(other.checkErrors, withoutTelemetry.checkErrors);
    assert.deepEqual(other.scoreBreakdown, withoutTelemetry.scoreBreakdown);
    assert.equal(other.checksRun, withoutTelemetry.checksRun);
  }
  assert.equal(withTelemetry.telemetry, rich);
  assert.equal(withoutTelemetry.telemetry, null);

  // A throwing telemetry seam is swallowed into unavailable telemetry; checks still succeed.
  const throwing = await collectReport({
    ...base,
    includeTelemetry: true,
    run: async () => { throw new Error("telemetry seam exploded"); },
  });
  assert.equal(throwing.telemetry.status, "unavailable");
  assert.deepEqual(throwing.checkOutcomes, withoutTelemetry.checkOutcomes);
  assert.deepEqual(throwing.findings, withoutTelemetry.findings);
});

test("privacy: share export scrubs IPs, hostnames, routes, DNS, interface names and socket bindings while preserving metrics", async () => {
  const tel = await collectRich();
  const raw = JSON.stringify(tel);
  for (const secret of ["192.0.2.10", "192.0.2.1", "2001:db8::10", "2001:db8::53", "corp.example", "lab.example"]) {
    assert.ok(raw.includes(secret), `fixture should contain ${secret}`);
  }
  const payload = JSON.parse(renderJson([], { hostname: "secret-host", distro: "LinVisor Demo OS", kernel: "6.0", cores: 2, uptime: "1h" }, { generatedAt: "2026-12-18T10:00:00Z", telemetry: tel }));
  const share = scrubReportForShare(payload);
  const shareJson = JSON.stringify(share);
  assert.equal(share.system.hostname, "<hostname-redacted>");
  assert.equal(share.telemetry.redacted, true);
  for (const secret of ["secret-host", "192.0.2.10", "192.0.2.1", "192.0.2.53", "2001:db8::10", "2001:db8::53", "corp.example", "lab.example", "eth0", "192.0.2.0/24", "8443"]) {
    assert.equal(shareJson.includes(secret), false, `share payload leaked ${secret}`);
  }
  assert.equal(shareJson.includes("/home/alice"), false, "home path user segment scrubbed");
  assert.equal(share.telemetry.performance.cpu.utilizationPct, 25, "numeric telemetry remains useful");
  assert.equal(share.telemetry.performance.memory.totalBytes, 17179869184);
  assert.equal(share.telemetry.network.listening.items.length, 0);
  assert.equal(share.telemetry.network.listening.counts.total, 5, "aggregate socket counts remain useful");
  assert.equal(share.telemetry.network.routes.status, "available");
  assert.equal(share.telemetry.network.dns.servers.every((s) => s === "<ip-redacted>"), true);
  checkSchema(share.telemetry, { $ref: "#/definitions/telemetry" });

  // Supporting/export surfaces never emit raw telemetry blocks.
  const bundle = buildSupportBundle({ system: { distro: "LinVisor Demo OS", family: "fedora" }, findings: [] });
  assert.equal("telemetry" in bundle, false);
  assert.equal(JSON.stringify(bundle).includes("192.0.2.53"), false);
});

test("history boundary: saved runs do not carry telemetry or copied network identifiers", () => {
  const dir = mkdtempSync(join(tmpdir(), "linvisor-tel-history-"));
  const file = join(dir, "history.json");
  try {
    saveRun({
      at: "2026-12-18T10:00:00.000Z",
      score: 92,
      scoreStatus: "AUTHORITATIVE",
      findings: [{ code: "disk/full", severity: "high", title: "Root partition is nearly full", provenance: "VERIFIED" }],
    }, file);
    const raw = readFileSync(file, "utf8");
    assert.equal(raw.includes("telemetry"), false);
    assert.equal(raw.includes("192.0.2."), false);
    assert.equal(loadHistory(file).length, 1);
    // The CLI's saveRun literal selects only summary fields; guard against accidentally adding telemetry there.
    const cliSrc = readFileSync(join(ROOT, "src", "cli.js"), "utf8");
    const start = cliSrc.indexOf("saveRun({");
    const block = cliSrc.slice(start, cliSrc.indexOf("});", start));
    assert.ok(start >= 0);
    assert.equal(/telemetry|network|hostname/.test(block), false, "history writer must not persist telemetry");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
