// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Evidence-contract tests for the first migrated system/storage checks.
 *
 * Isolated: collectReport runs the batch against a deterministic command map
 * with injected system/profile. No real host commands run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { memory } from "../src/checks/memory.js";
import { load } from "../src/checks/load.js";
import { disk } from "../src/checks/disk.js";
import { inodes } from "../src/checks/inodes.js";
import { fs } from "../src/checks/fs.js";
import { raid, RAID_EVIDENCE_COMMANDS as RAID } from "../src/checks/raid.js";
import { oom } from "../src/checks/oom.js";
import { processes } from "../src/checks/processes.js";
import { journald } from "../src/checks/journald.js";
import { zram } from "../src/checks/zram.js";
import { kernel } from "../src/checks/kernel.js";
import { inotify } from "../src/checks/inotify.js";
import { thermal } from "../src/checks/thermal.js";
import { locales } from "../src/checks/locales.js";
import { checkFingerprint } from "../src/assessment.js";
import { collectReport } from "../src/cli.js";
import { detectDistro } from "../src/distro.js";
import { loadThresholds } from "../src/thresholds.js";

const BATCH = { memory, load, disk, inodes, fs, raid, oom, processes, journald, zram, kernel, inotify, thermal, locales };
const BATCH_CHECKS = Object.values(BATCH);

const SYSTEM = { osRelease: { id: "fedora" }, immutable: false, kind: "server" };
const PROFILE = { kind: "server", hasBattery: false, hasSession: true };

const NO_FAIL = { ok: false, code: 1, stdout: "", stderr: "" };
const ok = (stdout = "") => ({ ok: true, code: 0, stdout, stderr: "" });

function mapRun(handler) {
  return async (cmd) => {
    if (!(cmd in handler)) return NO_FAIL;
    const value = handler[cmd];
    if (value && typeof value === "object") return value;
    return ok(String(value));
  };
}

function runFrom(handler) {
  return typeof handler === "function" ? handler : mapRun(handler);
}

function ctxFor(handler) {
  return {
    osRelease: { id: "fedora" },
    dist: detectDistro({ id: "fedora" }),
    thresholds: loadThresholds({}),
    run: runFrom(handler),
  };
}

function cleanRun(cmd) {
  if (cmd === "systemd-detect-virt --container 2>/dev/null") return ok("");
  if (cmd === "test -f /.dockerenv -o -f /run/.containerenv && echo container 2>/dev/null") return ok("");
  if (cmd === "free -b") return ok("              total        used        free      shared  buff/cache   available\nMem:    16106127360  4000000000 1000000000  300000000  7000000000  11000000000\nSwap:   8267812045         0 8267812045\n");
  if (cmd === "swapon --show --bytes") return ok("");
  if (cmd === "cat /proc/loadavg") return ok("0.10 0.10 0.10 1/100 1\n");
  if (cmd === "nproc") return ok("4\n");
  if (cmd.startsWith("df -P -B1 ")) return ok("Filesystem     1024-blocks        Used   Available Capacity Mounted on\n/dev/sda2     100000000000 30000000000 70000000000 30% /\n");
  if (cmd.startsWith("df -iP ")) return ok("Filesystem     Inodes IUsed IFree IUse% Mounted on\n/dev/sda2     1000000 100000 900000 10% /\n");
  if (cmd === "journalctl -k -n0 >/dev/null 2>&1" || cmd === "dmesg >/dev/null 2>&1") return ok("");
  if (/journalctl -k .*EXT4-fs error|dmesg .*EXT4-fs error|Remounting filesystem read-only/.test(cmd)) return ok("");
  if (/Out of memory|oom-killer/.test(cmd)) return ok("");
  if (cmd === "ps -eo pid=,rss=,args= 2>/dev/null") return ok("1 500000 plasma\n");
  if (cmd === "journalctl --disk-usage 2>/dev/null") return ok("Archived and active journals take up 18.2M in the file system.\n");
  if (cmd === "cat /proc/sys/vm/swappiness") return ok("60\n");
  if (cmd === "cat /proc/sys/kernel/tainted 2>/dev/null") return ok("0\n");
  if (cmd === "command -v find 2>/dev/null") return ok("/usr/bin/find\n");
  if (cmd === "test -r /proc/self/fdinfo 2>/dev/null && echo ok") return ok("ok\n");
  if (cmd === "cat /proc/sys/fs/inotify/max_user_watches 2>/dev/null") return ok("1000\n");
  if (cmd === "cat /proc/sys/fs/inotify/max_user_instances 2>/dev/null") return ok("100\n");
  if (cmd === "cat /proc/sys/fs/inotify/max_queued_events 2>/dev/null") return ok("16384\n");
  if (cmd.includes("grep -h '^inotify wd:'") || cmd.includes("grep -l '^inotify wd:'") || cmd.startsWith("ls -l /dev/null")) return ok("");
  if (cmd.includes("/sys/class/thermal/thermal_zone*")) return ok("x86_pkg_temp:45000\n");
  if (cmd.startsWith('journalctl -g "clock throttl"')) return ok("");
  if (cmd === RAID.mdstat) return ok("__MDSTAT_ABSENT__\n");
  if (cmd === RAID.zpoolBin) return ok("");
  if (cmd === "env -u LC_ALL locale 2>&1") return ok("LANG=en_US.UTF-8\nLC_ALL=\n");
  return NO_FAIL;
}

function collect(checks, handler) {
  return collectReport({
    checkIds: [],
    excludeCheckIds: [],
    checks,
    ignorePatterns: [],
    ignoreCodes: [],
    thresholds: loadThresholds({}),
    run: runFrom(handler),
    system: SYSTEM,
    profile: PROFILE,
    skipStaleIgnoreWarning: true,
  });
}

test("system evidence: all 14 checks publish contract metadata and fingerprints", () => {
  assert.equal(Object.keys(BATCH).length, 14);
  for (const [id, c] of Object.entries(BATCH)) {
    assert.equal(c.id, id);
    assert.equal(c.contractVersion, 1, `${id} contractVersion`);
    assert.equal(c.detectionVersion, 1, `${id} detectionVersion`);
    assert.ok(Array.isArray(c.requiredSources) && c.requiredSources.length > 0, `${id} requiredSources`);
    assert.ok(Array.isArray(c.optionalSources), `${id} optionalSources`);
    assert.match(checkFingerprint(c), /^[0-9a-f]{32}$/);
  }
});

test("system evidence: all 14 checks together yield a COMPLETE FULL authoritative report", async () => {
  const report = await collect(BATCH_CHECKS, cleanRun);
  assert.deepEqual(report.checkErrors, []);
  assert.equal(report.identity.available, true);
  assert.equal(report.assessment.status, "COMPLETE");
  assert.equal(report.assessment.scopeKind, "FULL");
  assert.equal(report.assessment.coverage, "FULL");
  assert.equal(report.assessment.counts.selected, 14);
  assert.equal(report.assessment.counts.completed, 14);
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.score, 100);
  assert.equal(report.verdict.exitCode, 0);
  for (const o of report.checkOutcomes) {
    assert.ok(["PASS", "FINDINGS"].includes(o.state), `${o.check} should be complete, got ${o.state}`);
    assert.equal(o.evidenceComplete, true, `${o.check} evidenceComplete`);
  }
  assert.ok(report.findings.length > 0, "informational clean findings are still reported");
  for (const f of report.findings) assert.equal(f.provenance, "VERIFIED", `${f.code} provenance`);
});

test("system evidence: container policy skips are SKIPPED/POLICY_SKIP, never PASS", async () => {
  const container = (cmd) => {
    if (cmd.startsWith("test -f /.dockerenv")) return ok("container\n");
    if (cmd === "systemd-detect-virt --container 2>/dev/null") return ok("docker\n");
    return cleanRun(cmd);
  };
  for (const check of [memory, load, zram]) {
    const out = await check.run(ctxFor(container));
    assert.equal(out.state, "SKIPPED", check.id);
    assert.deepEqual(out.reasons.map((r) => r.code), ["POLICY_SKIP"], check.id);
    assert.equal(out.evidence.requiredComplete, false, check.id);
    assert.ok(out.findings.some((f) => f.code === `${check.id}/skipped`), check.id);
  }
});

test("system evidence: missing or unreadable sources are UNAVAILABLE with reason codes, not silent", async () => {
  const cases = [
    [memory, { "free -b": { ok: false, code: 127, stdout: "", stderr: "", missing: true } }, "MISSING_TOOL", "memory/skipped"],
    [disk, {}, "SOURCE_UNREADABLE", "disk/skipped"],
    [inodes, {}, "SOURCE_UNREADABLE", "inodes/skipped"],
    [fs, {}, "SOURCE_UNREADABLE", "fs/skipped"],
    [oom, {}, "SOURCE_UNREADABLE", "oom/skipped"],
    [journald, {}, "SOURCE_UNREADABLE", "journald/skipped"],
    [processes, { "ps -eo pid=,rss=,args= 2>/dev/null": { ok: false, code: 127, stdout: "", stderr: "", missing: true } }, "MISSING_TOOL", "processes/skipped"],
    [kernel, {}, "SOURCE_UNREADABLE", null],
    [locales, { "env -u LC_ALL locale 2>&1": NO_FAIL }, "SOURCE_UNREADABLE", null],
  ];
  for (const [check, overrides, reason, findingCode] of cases) {
    const handler = async (cmd) => (cmd in overrides ? overrides[cmd] : NO_FAIL);
    const out = await check.run(ctxFor(handler));
    assert.equal(out.state, "UNAVAILABLE", check.id);
    assert.equal(out.reasons[0].code, reason, check.id);
    assert.equal(out.evidence.requiredComplete, false, check.id);
    if (findingCode) assert.ok(out.findings.some((f) => f.code === findingCode), `${check.id} skip finding`);
  }
});

test("system evidence: complete findings are FINDINGS with requiredComplete true", async () => {
  const cases = [
    [memory, { "free -b": "total used free shared buff/cache available\nMem: 1000 900 10 0 0 50\n" }, "memory/low"],
    [load, { "cat /proc/loadavg": "8.50 6.00 4.00 2/300 1234\n", nproc: "4\n" }, "load/overloaded"],
    [disk, { "df -P -B1 --exclude-type=tmpfs --exclude-type=devtmpfs --exclude-type=squashfs --exclude-type=overlay --exclude-type=proc --exclude-type=sysfs --exclude-type=cgroup2": "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100000000000 95000000000 5000000000 95% /data\n" }, "disk/full"],
    [inodes, { "df -iP --exclude-type=tmpfs --exclude-type=devtmpfs --exclude-type=squashfs --exclude-type=overlay --exclude-type=proc --exclude-type=sysfs --exclude-type=cgroup2": "Filesystem Inodes IUsed IFree IUse% Mounted on\n/dev/sda1 100 98 2 98% /data\n" }, "inodes/full"],
    [journald, { "journalctl --disk-usage 2>/dev/null": "Archived and active journals take up 3.2G in the file system.\n" }, "journald/large"],
    [zram, { "cat /proc/sys/vm/swappiness": "60\n", "swapon --show --bytes": "NAME TYPE SIZE USED PRIO\n/dev/zram0 partition 8388608000 7717519360 100\n" }, "zram/full"],
    [thermal, { "for z in /sys/class/thermal/thermal_zone*; do [ -f \"$z/type\" ] && [ -f \"$z/temp\" ] && echo \"$(cat \"$z/type\"):$(cat \"$z/temp\")\"; done 2>/dev/null": "x86_pkg_temp:95000\n" }, "thermal/hot"],
    [locales, { "env -u LC_ALL locale 2>&1": "locale: Cannot set LC_CTYPE to default locale: No such file or directory\n" }, "locales/broken"],
  ];
  for (const [check, overrides, code] of cases) {
    const out = await check.run(ctxFor(mapRun(overrides)));
    assert.equal(out.state, "FINDINGS", check.id);
    assert.equal(out.evidence.requiredComplete, true, check.id);
    assert.ok(out.findings.some((f) => f.code === code), `${check.id}: expected ${code}`);
  }
});

test("system evidence: processes degrades to PARTIAL when the memory denominator is unreadable", async () => {
  const handler = {
    "ps -eo pid=,rss=,args= 2>/dev/null": "1 500000 plasma\n",
    "free -b": NO_FAIL,
  };
  const out = await processes.run(ctxFor(handler));
  assert.equal(out.state, "PARTIAL");
  assert.deepEqual(out.reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"]);
  assert.equal(out.evidence.requiredComplete, false);
  assert.deepEqual(out.findings, []);
});

test("system evidence: zram preserves a supported finding as PARTIAL when swappiness is unreadable", async () => {
  const handler = {
    "swapon --show --bytes": "NAME TYPE SIZE USED PRIO\n/dev/zram0 partition 1000 950 100\n",
  };
  const out = await zram.run(ctxFor(handler));
  assert.equal(out.state, "PARTIAL");
  assert.equal(out.evidence.requiredComplete, false);
  assert.ok(out.findings.some((f) => f.code === "zram/full"));
});

test("system evidence: raid distinguishes absent mdstat from unreadable sources", async () => {
  const clean = await raid.run(ctxFor({
    [RAID.mdstat]: "__MDSTAT_ABSENT__\n",
    [RAID.zpoolBin]: "",
  }));
  assert.equal(clean.state, "PASS");
  assert.equal(clean.evidence.requiredComplete, true);

  const absentUnreadable = await raid.run(ctxFor({
    [RAID.mdstat]: "__MDSTAT_UNREADABLE__\n",
    [RAID.zpoolBin]: "",
  }));
  assert.equal(absentUnreadable.state, "UNAVAILABLE");
  assert.equal(absentUnreadable.reasons[0].code, "PERMISSION_DENIED");
  assert.ok(absentUnreadable.findings.some((f) => f.code === "raid/skipped"));

  const unreadableZpool = await raid.run(ctxFor({
    [RAID.mdstat]: "__MDSTAT_ABSENT__\n",
    [RAID.zpoolBin]: "/usr/sbin/zpool\n",
    [RAID.zpoolList]: "tank\n",
  }));
  assert.equal(unreadableZpool.state, "UNAVAILABLE");
  assert.equal(unreadableZpool.reasons[0].code, "SOURCE_UNREADABLE");
  assert.ok(unreadableZpool.findings.some((f) => f.code === "raid/skipped"));

  const partial = await raid.run(ctxFor({
    [RAID.mdstat]: "md0 : active raid1 sda1[0] sdb1[1]\n  1048576 blocks [2/1] [U_]\n",
    [RAID.zpoolBin]: "/usr/sbin/zpool\n",
    [RAID.zpoolList]: "tank\n",
  }));
  assert.equal(partial.state, "PARTIAL");
  assert.equal(partial.evidence.requiredComplete, false);
  assert.ok(partial.findings.some((f) => f.code === "raid/degraded"));
});

test("system evidence: inotify exposes complete, partial and unavailable states", async () => {
  const base = {
    "command -v find 2>/dev/null": "/usr/bin/find\n",
    "test -r /proc/self/fdinfo 2>/dev/null && echo ok": "ok\n",
    "cat /proc/sys/fs/inotify/max_user_watches 2>/dev/null": "1000\n",
    "cat /proc/sys/fs/inotify/max_user_instances 2>/dev/null": "100\n",
    "cat /proc/sys/fs/inotify/max_queued_events 2>/dev/null": "16384\n",
  };
  const healthy = await inotify.run(ctxFor(base));
  assert.equal(healthy.state, "PASS");
  assert.equal(healthy.evidence.requiredComplete, true);

  const baseRun = mapRun(base);
  const partial = await inotify.run(ctxFor(async (cmd) => {
    if (cmd.includes("grep -h '^inotify wd:'")) return { ok: false, code: 2, stdout: "inotify wd:1 ino:2\n".repeat(900) + "grep: /proc/10/fdinfo/9: Permission denied\n", stderr: "" };
    if (cmd.includes("grep -l '^inotify wd:'")) return { ok: true, code: 0, stdout: "/proc/10/fdinfo/3\n", stderr: "" };
    if (cmd.startsWith("ls -l /dev/null")) return ok("anon_inode:inotify\n");
    return baseRun(cmd);
  }));
  assert.equal(partial.state, "PARTIAL");
  assert.equal(partial.evidence.requiredComplete, false);
  assert.ok(partial.findings.some((f) => f.code === "inotify/watches-low"));

  const unavailable = await inotify.run(ctxFor({ ...base, "command -v find 2>/dev/null": { ok: false, code: 127, stdout: "", stderr: "", missing: true } }));
  assert.equal(unavailable.state, "UNAVAILABLE");
  assert.equal(unavailable.reasons[0].code, "MISSING_TOOL");
  assert.ok(unavailable.findings.some((f) => f.code === "inotify/skipped"));
});

test("system evidence: thermal no-zone skip and unreadable sensors stay distinct", async () => {
  const zonesCmd = 'for z in /sys/class/thermal/thermal_zone*; do [ -f "$z/type" ] && [ -f "$z/temp" ] && echo "$(cat "$z/type"):$(cat "$z/temp")"; done 2>/dev/null';
  const noZones = await thermal.run(ctxFor({ [zonesCmd]: NO_FAIL }));
  assert.equal(noZones.state, "SKIPPED");
  assert.deepEqual(noZones.reasons.map((r) => r.code), ["POLICY_SKIP"]);
  assert.ok(noZones.findings.some((f) => f.code === "thermal/skipped"));

  const unreadable = await thermal.run(ctxFor({ [zonesCmd]: "x86_pkg_temp:not-a-number\nacpitz:0\n" }));
  assert.equal(unreadable.state, "UNAVAILABLE");
  assert.equal(unreadable.reasons[0].code, "SOURCE_UNREADABLE");
  assert.ok(unreadable.findings.some((f) => f.code === "thermal/skipped"));
});

test("system evidence: log checks require a readable kernel log for fs/ok and oom/ok", async () => {
  for (const [check, okCode] of [[fs, "fs/ok"], [oom, "oom/ok"]]) {
    const out = await check.run(ctxFor({
      "journalctl -k -n0 >/dev/null 2>&1": ok(""),
      "dmesg >/dev/null 2>&1": ok(""),
    }));
    assert.equal(out.state, "FINDINGS", check.id);
    assert.equal(out.evidence.requiredComplete, true, check.id);
    assert.ok(out.findings.some((f) => f.code === okCode), check.id);
  }
});
