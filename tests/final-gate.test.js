// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * LD-FINAL-001 integration-gate regressions — deterministic, no host probes.
 *
 * Pins the confirmed defects fixed at the final gate:
 *   - evidence semantics: timeout/unreadable probes never become complete
 *     clean or absence claims (kernel logs, WiFi, Wayland, battery, Bluetooth,
 *     Secure Boot, autologin, audio, backup, container storage);
 *   - cache entries are bound to the check fingerprint and runtime context;
 *   - the public schema documents the dashboard payload's checkDurations;
 *   - production registry assessment counts/withheld scoring/exit precedence;
 *   - remediation plans only VERIFIED findings from complete audited evidence.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { hardware } from "../src/checks/hardware.js";
import { bringup } from "../src/checks/bringup.js";
import { wifi } from "../src/checks/wifi.js";
import { wayland } from "../src/checks/wayland.js";
import { battery } from "../src/checks/battery.js";
import { bluetooth } from "../src/checks/bluetooth.js";
import { secureboot } from "../src/checks/secureboot.js";
import { autologin } from "../src/checks/autologin.js";
import { audio } from "../src/checks/audio.js";
import { backup } from "../src/checks/backup.js";
import { containerdisk } from "../src/checks/containerdisk.js";
import { updates } from "../src/checks/updates.js";
import { checks as PRODUCTION_CHECKS } from "../src/checks/index.js";
import { checkFingerprint, orderScoreReasons } from "../src/assessment.js";
import { collectReport } from "../src/cli.js";
import { detectDistro } from "../src/distro.js";
import { loadThresholds } from "../src/thresholds.js";
import { SESSION_PROBE } from "../src/profile.js";
import { readCache, writeCache, cacheOptions } from "../src/cache.js";
import { planFixes } from "../src/fix.js";
import { reportSchema } from "../src/schema.js";

const NO = { ok: false, code: 1, stdout: "", stderr: "" };
const ok = (stdout = "") => ({ ok: true, code: 0, stdout, stderr: "" });
const fail = (overrides = {}) => ({ ...NO, ...overrides });
const timeout = () => fail({ timedOut: true });

function mapRun(handler) {
  return async (cmd) => {
    const stripped = cmd.replaceAll("'", "");
    const entry = Object.prototype.hasOwnProperty.call(handler, cmd)
      ? handler[cmd]
      : Object.prototype.hasOwnProperty.call(handler, stripped)
        ? handler[stripped]
        : undefined;
    if (entry === undefined) return NO;
    if (entry && typeof entry === "object") return entry;
    return ok(String(entry));
  };
}

function ctxFor(handler = {}) {
  return {
    osRelease: { id: "fedora", id_like: "fedora" },
    dist: detectDistro({ id: "fedora", id_like: "fedora" }),
    thresholds: loadThresholds({}),
    profile: { kind: "desktop", hasBattery: true, hasSession: true },
    run: typeof handler === "function" ? handler : mapRun(handler),
  };
}

const AUTOLOGIN_CMD = autologin.requiredSources[0].replace(/^cmd:/, "");
const HARDWARE_DMESG_CMD = 'dmesg 2>/dev/null | grep -iE "mce|machine check|hardware error|edac|corrected error|ecc error"';
const BRINGUP_DMESG_CMD = 'dmesg 2>/dev/null | grep -iE "failed to load firmware|firmware load for|direct firmware load|unable to enumerate usb|device descriptor read|device not accepting address|maybe the usb cable is bad|cannot enable port"';
const WAYLAND_SHOW_CMD = "loginctl show-session '3' -p Type -p Desktop 2>/dev/null";
const COMPOSITOR_CMD = "pgrep -a -f 'kwin_[w]ayland|gnome-[s]hell|[s]way|[h]yprland|[r]iver|[w]ayfire|[l]abwc|[n]iri|cosmic-[c]omp|[m]utter|[w]eston|[c]age' 2>/dev/null | head -1";
const BT_DIR_CMD = "test -d /sys/class/bluetooth 2>/dev/null && echo present || echo absent";
const EFI_DIR_CMD = "test -d /sys/firmware/efi 2>/dev/null && echo present || echo absent";

test("evidence: hardware/bringup read dmesg when journalctl is unreadable, never infer ok", async () => {
  const hw = await hardware.run(ctxFor({
    "dmesg >/dev/null 2>&1": ok(""),
    [HARDWARE_DMESG_CMD]: ok("[  1.0] mce: [Hardware Error]: Machine check events logged\n"),
  }));
  assert.equal(hw.state, "FINDINGS");
  assert.equal(hw.evidence.requiredComplete, true);
  assert.equal(hw.findings[0].code, "hardware/mce");

  const hwClean = await hardware.run(ctxFor({
    "dmesg >/dev/null 2>&1": ok(""),
    [HARDWARE_DMESG_CMD]: ok(""),
  }));
  assert.equal(hwClean.state, "FINDINGS");
  assert.equal(hwClean.evidence.requiredComplete, true);
  assert.equal(hwClean.findings[0].code, "hardware/ok");
  assert.match(hwClean.findings[0].evidence, /dmesg/);

  const br = await bringup.run(ctxFor({
    "dmesg >/dev/null 2>&1": ok(""),
    [BRINGUP_DMESG_CMD]: ok("[  2.0] device: failed to load firmware for wifi.bin\n"),
    "lspci -nnk 2>/dev/null": ok(""),
  }));
  assert.equal(br.state, "FINDINGS");
  assert.equal(br.evidence.requiredComplete, true);
  assert.equal(br.findings[0].code, "bringup/firmware");

  const hwTimeout = await hardware.run(ctxFor({
    "journalctl -k -n0 >/dev/null 2>&1": ok(""),
    'journalctl -k --since "-7 days" --no-pager -o short 2>/dev/null | grep -iE "mce|machine check|hardware error|edac|corrected error|ecc error"': timeout(),
  }));
  assert.equal(hwTimeout.state, "UNAVAILABLE");
  assert.equal(hwTimeout.evidence.requiredComplete, false);
  assert.deepEqual(hwTimeout.reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);
});

test("evidence: timeout probes never become complete clean/absence claims", async () => {
  const runTimeout = async () => timeout();
  const cases = [
    ["wifi", wifi],
    ["secureboot", secureboot],
    ["autologin", autologin],
    ["bluetooth", bluetooth],
    ["audio", audio],
    ["backup", backup],
    ["containerdisk", containerdisk],
  ];
  for (const [id, check] of cases) {
    const out = await check.run(ctxFor(runTimeout));
    assert.equal(out.state, "UNAVAILABLE", `${id} timeout must be unavailable`);
    assert.equal(out.evidence.requiredComplete, false, `${id} timeout must not complete`);
    assert.ok(out.reasons.some((r) => r.code === "REQUIRED_SOURCE_TIMEOUT"), `${id} reason`);
  }
});

test("evidence: absence claims require readable probes (wifi, battery, bluetooth, secureboot)", async () => {
  const wifiFail = await wifi.run(ctxFor({}));
  assert.equal(wifiFail.state, "UNAVAILABLE");
  assert.equal(wifiFail.evidence.requiredComplete, false);
  const wifiNone = await wifi.run(ctxFor({
    "rfkill list wifi 2>/dev/null; rfkill list wlan 2>/dev/null": ok(""),
    "nmcli radio wifi 2>/dev/null; nmcli device status 2>/dev/null | grep -i wifi": ok(""),
    "lspci -nn 2>/dev/null | grep -iE 'network|wireless|wlan'": ok(""),
  }));
  assert.equal(wifiNone.state, "FINDINGS");
  assert.equal(wifiNone.evidence.requiredComplete, true);
  assert.equal(wifiNone.findings[0].code, "wifi/no-adapter");

  const battUnreadable = await battery.run(ctxFor({
    "ls /sys/class/power_supply/ 2>/dev/null": ok("BAT0\n"),
    "cat /sys/class/power_supply/BAT0/type 2>/dev/null": NO,
  }));
  assert.equal(battUnreadable.state, "UNAVAILABLE");
  assert.equal(battUnreadable.evidence.requiredComplete, false);
  const battMains = await battery.run(ctxFor({
    "ls /sys/class/power_supply/ 2>/dev/null": ok("BAT0\n"),
    "cat /sys/class/power_supply/BAT0/type 2>/dev/null": ok("Mains\n"),
  }));
  assert.equal(battMains.state, "FINDINGS");
  assert.equal(battMains.evidence.requiredComplete, true);
  assert.equal(battMains.findings[0].code, "battery/none");

  const btLsFail = await bluetooth.run(ctxFor({
    "ls /sys/class/bluetooth 2>/dev/null": fail({ code: 2 }),
  }));
  assert.equal(btLsFail.state, "UNAVAILABLE");
  const btPresent = await bluetooth.run(ctxFor({
    "ls /sys/class/bluetooth 2>/dev/null": fail({ code: 2 }),
    [BT_DIR_CMD]: ok("present\n"),
  }));
  assert.equal(btPresent.state, "UNAVAILABLE");
  assert.deepEqual(btPresent.reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);
  const btAbsent = await bluetooth.run(ctxFor({
    "ls /sys/class/bluetooth 2>/dev/null": fail({ code: 2 }),
    [BT_DIR_CMD]: ok("absent\n"),
  }));
  assert.equal(btAbsent.state, "FINDINGS");
  assert.equal(btAbsent.evidence.requiredComplete, true);
  assert.equal(btAbsent.findings[0].code, "bluetooth/none");

  const bios = await secureboot.run(ctxFor({
    "ls /sys/firmware/efi 2>/dev/null | head -1": ok(""),
    [EFI_DIR_CMD]: ok("absent\n"),
  }));
  assert.equal(bios.state, "FINDINGS");
  assert.equal(bios.evidence.requiredComplete, true);
  assert.equal(bios.findings[0].code, "secureboot/bios");
  const efiUnreadable = await secureboot.run(ctxFor({
    "ls /sys/firmware/efi 2>/dev/null | head -1": fail({ code: 1 }),
    [EFI_DIR_CMD]: ok("present\n"),
    "mokutil --sb-state 2>/dev/null": ok("SecureBoot enabled\n"),
    "ls /sys/class/tpm/tpm0 2>/dev/null": ok("tpm0\n"),
  }));
  assert.equal(efiUnreadable.state, "PARTIAL");
  assert.equal(efiUnreadable.evidence.requiredComplete, false);
  assert.deepEqual(efiUnreadable.reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);
});

test("evidence: wayland missing session Type is unreadable, and compositor timeouts are incomplete", async () => {
  for (const show of ["", "Desktop=gnome\n", "Type=unspecified\n"]) {
    const out = await wayland.run(ctxFor({
      [SESSION_PROBE]: ok("3\n"),
      [WAYLAND_SHOW_CMD]: ok(show),
    }));
    assert.equal(out.state, "UNAVAILABLE", `show-session output ${JSON.stringify(show)}`);
    assert.equal(out.evidence.requiredComplete, false);
  }
  const tty = await wayland.run(ctxFor({
    [SESSION_PROBE]: ok("3\n"),
    [WAYLAND_SHOW_CMD]: ok("Type=tty\n"),
  }));
  assert.equal(tty.state, "FINDINGS");
  assert.equal(tty.evidence.requiredComplete, true);
  assert.equal(tty.findings[0].code, "wayland/not-graphical");

  const compTimeout = await wayland.run(ctxFor({
    [SESSION_PROBE]: ok("3\n"),
    [WAYLAND_SHOW_CMD]: ok("Type=wayland\nDesktop=gnome\n"),
    [COMPOSITOR_CMD]: timeout(),
  }));
  assert.equal(compTimeout.state, "UNAVAILABLE");
  assert.deepEqual(compTimeout.reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);
});

test("evidence: autologin timeout/code-1 probes are unavailable, not clean", async () => {
  for (const result of [fail({ code: 1 }), timeout()]) {
    const out = await autologin.run(ctxFor({ [AUTOLOGIN_CMD]: result }));
    assert.equal(out.state, "UNAVAILABLE");
    assert.equal(out.evidence.requiredComplete, false);
  }
  const clean = await autologin.run(ctxFor({ [AUTOLOGIN_CMD]: ok("") }));
  assert.equal(clean.state, "PASS");
  assert.equal(clean.evidence.requiredComplete, true);
});

test("evidence: audio no-server claim still needs readable probes", async () => {
  const nonContainer = (result) => async (cmd) => {
    if (cmd === "systemd-detect-virt --container 2>/dev/null" || cmd.includes("/.dockerenv")) return NO;
    return result;
  };
  const down = await audio.run(ctxFor(nonContainer(ok("down\n"))));
  assert.equal(down.state, "FINDINGS");
  assert.equal(down.evidence.requiredComplete, true);
  assert.equal(down.findings[0].code, "audio/no-server");
  const missing = await audio.run(ctxFor(nonContainer(fail({ code: 127, missing: true }))));
  assert.equal(missing.state, "UNAVAILABLE");
  assert.equal(missing.evidence.requiredComplete, false);
});

test("cache: entries are bound to check fingerprint and runtime/privilege context", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ld-final-cache-"));
  const prevCache = process.env.LINUX_DOCTOR_CACHE;
  const prevTtl = process.env.LINUX_DOCTOR_UPDATES_TTL_MS;
  process.env.LINUX_DOCTOR_CACHE = dir;
  process.env.LINUX_DOCTOR_UPDATES_TTL_MS = "3600000";
  try {
    const outcome = {
      state: "FINDINGS",
      reasons: [],
      findings: [{ severity: "info", code: "x/y", title: "x" }],
      evidence: { requiredComplete: true },
    };
    const opts = { fingerprint: "a".repeat(32), context: { uid: 1000, distro: "fedora" } };
    writeCache("bound", outcome, opts);
    assert.deepEqual(readCache("bound", 60000, opts), outcome);
    assert.equal(readCache("bound", 60000, { ...opts, fingerprint: "b".repeat(32) }), null);
    assert.equal(readCache("bound", 60000, { ...opts, context: { uid: 0, distro: "fedora" } }), null);
    writeCache("legacy", outcome);
    assert.equal(readCache("legacy", 60000, opts), null, "unbound entries are rejected when identity is required");
    assert.deepEqual(readCache("legacy", 60000), outcome);
    writeCache("ordered", outcome, { fingerprint: opts.fingerprint, context: { distro: "fedora", uid: 1000 } });
    assert.deepEqual(readCache("ordered", 60000, opts), outcome, "context compares canonically");

    let fedoraCalls = 0;
    const fedoraRun = async (cmd) => {
      fedoraCalls += 1;
      if (cmd.startsWith("dnf check-update")) return fail({ code: 100, stdout: "firefox.x86_64 130.0-1 fedora\n" });
      return NO;
    };
    const firstCtx = ctxFor(fedoraRun);
    const first = await updates.run(firstCtx);
    assert.equal(first.state, "FINDINGS");
    assert.equal(fedoraCalls, 1);
    assert.equal(cacheOptions(updates, firstCtx).fingerprint, checkFingerprint(updates));
    assert.equal(cacheOptions(updates, firstCtx).context.uid, typeof process.getuid === "function" ? process.getuid() : null);

    let cachedCalls = 0;
    const second = await updates.run(ctxFor(async (cmd) => {
      cachedCalls += 1;
      return fedoraRun(cmd);
    }));
    assert.equal(second.state, "FINDINGS");
    assert.equal(cachedCalls, 0, "same identity/context uses the cache");

    let debianCalls = 0;
    const debianCtx = ctxFor(async (cmd) => {
      debianCalls += 1;
      if (cmd.startsWith("apt-get -s upgrade")) return fail({ code: 1 });
      return NO;
    });
    debianCtx.dist = detectDistro({ id: "debian", id_like: "debian" });
    const otherDistro = await updates.run(debianCtx);
    assert.equal(otherDistro.state, "UNAVAILABLE", "different distro context must not reuse the cached outcome");
    assert.equal(debianCalls, 1);

    writeCache("updates", outcome); // legacy unbound entry
    let retryCalls = 0;
    const retry = await updates.run(ctxFor(async (cmd) => {
      retryCalls += 1;
      return fedoraRun(cmd);
    }));
    assert.equal(retry.state, "FINDINGS");
    assert.equal(retryCalls, 1, "legacy cache entries are ignored and re-probed");
  } finally {
    if (prevCache === undefined) delete process.env.LINUX_DOCTOR_CACHE;
    else process.env.LINUX_DOCTOR_CACHE = prevCache;
    if (prevTtl === undefined) delete process.env.LINUX_DOCTOR_UPDATES_TTL_MS;
    else process.env.LINUX_DOCTOR_UPDATES_TTL_MS = prevTtl;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("schema: dashboard checkDurations is documented in the public report schema", () => {
  const prop = reportSchema.properties.checkDurations;
  assert.ok(prop, "reportSchema must document checkDurations");
  assert.equal(prop.type, "array");
  assert.ok(prop.items.required.includes("check"));
  assert.ok(prop.items.required.includes("ms"));
});

test("production registry: FULL/SUBSET assessment counts, withheld scoring and exit precedence", async () => {
  const dir = mkdtempSync(join(tmpdir(), "ld-final-registry-"));
  const prevCache = process.env.LINUX_DOCTOR_CACHE;
  const prevUpdates = process.env.LINUX_DOCTOR_UPDATES_TTL_MS;
  const prevPackages = process.env.LINUX_DOCTOR_PACKAGES_TTL_MS;
  process.env.LINUX_DOCTOR_CACHE = dir;
  process.env.LINUX_DOCTOR_UPDATES_TTL_MS = "0";
  process.env.LINUX_DOCTOR_PACKAGES_TTL_MS = "0";
  try {
    assert.equal(PRODUCTION_CHECKS.length, 55);
    assert.equal(new Set(PRODUCTION_CHECKS.map((c) => c.id)).size, 55);
    for (const c of PRODUCTION_CHECKS) assert.match(checkFingerprint(c), /^[0-9a-f]{32}$/);

    const system = { osRelease: { id: "fedora", id_like: "fedora" }, immutable: false, kind: "desktop" };
    const profile = { kind: "desktop", hasBattery: false, hasSession: true };
    const base = {
      checkIds: [], excludeCheckIds: [], ignorePatterns: [], ignoreCodes: [],
      thresholds: loadThresholds({}), checks: PRODUCTION_CHECKS, system, profile,
      skipStaleIgnoreWarning: true,
    };

    const allFail = await collectReport({ ...base, run: async () => NO });
    assert.equal(allFail.assessment.scopeKind, "FULL");
    assert.equal(allFail.assessment.counts.catalogued, 55);
    assert.equal(allFail.assessment.counts.selected, 55);
    assert.equal(allFail.assessment.counts.notApplicable, 5, "server-only checks plus battery are profile-not-applicable on desktop");
    assert.equal(allFail.checkOutcomes.length, 55);
    assert.deepEqual(allFail.checkErrors, []);
    assert.ok(allFail.checkOutcomes.every((o) => !["UNKNOWN", "INVALID_RESULT"].includes(o.state)));
    assert.equal(allFail.identity.available, true);
    assert.match(allFail.identity.evidenceIdentity, /^[0-9a-f]{32}$/);
    assert.match(allFail.catalogVersion, /^[0-9a-f]{32}$/);
    assert.equal(allFail.assessment.status, "INCOMPLETE");
    assert.equal(allFail.verdict.authoritative, false);
    assert.equal(allFail.verdict.score, null);
    assert.equal(allFail.verdict.scoreStatus, "WITHHELD");
    assert.deepEqual(allFail.verdict.scoreReasons, orderScoreReasons(allFail.verdict.scoreReasons));
    const expectedExit = allFail.canonicalFindings.some((f) => f.severity === "high" || f.severity === "medium") ? 1 : 3;
    assert.equal(allFail.verdict.exitCode, expectedExit);

    let calls = 0;
    const subset = await collectReport({
      ...base,
      checkIds: ["updates"],
      run: async (cmd) => {
        calls += 1;
        if (cmd.startsWith("dnf check-update")) return ok("");
        return NO;
      },
    });
    assert.equal(calls, 1);
    assert.equal(subset.assessment.scopeKind, "SUBSET");
    assert.equal(subset.assessment.status, "COMPLETE");
    assert.equal(subset.assessment.coverage, "FULL");
    assert.equal(subset.assessment.counts.catalogued, 55);
    assert.equal(subset.assessment.counts.selected, 1);
    assert.equal(subset.assessment.counts.unrequested, 54);
    assert.equal(subset.assessment.counts.applicable, 1);
    assert.equal(subset.assessment.counts.completed, 1);
    assert.equal(subset.identity.available, true);
    assert.equal(subset.identity.scoreIdentity, null);
    assert.equal(subset.identity.selectedSetHash, subset.identity.setFingerprint);
    assert.equal(subset.verdict.authoritative, false);
    assert.equal(subset.verdict.score, null);
    assert.equal(subset.verdict.scoreStatus, "WITHHELD");
    assert.deepEqual(subset.verdict.scoreReasons, ["SUBSET_SCOPE"]);
    assert.equal(subset.verdict.exitCode, 0);
    assert.equal(subset.findings.find((f) => f.check === "updates").provenance, "VERIFIED");
  } finally {
    if (prevCache === undefined) delete process.env.LINUX_DOCTOR_CACHE;
    else process.env.LINUX_DOCTOR_CACHE = prevCache;
    if (prevUpdates === undefined) delete process.env.LINUX_DOCTOR_UPDATES_TTL_MS;
    else process.env.LINUX_DOCTOR_UPDATES_TTL_MS = prevUpdates;
    if (prevPackages === undefined) delete process.env.LINUX_DOCTOR_PACKAGES_TTL_MS;
    else process.env.LINUX_DOCTOR_PACKAGES_TTL_MS = prevPackages;
    rmSync(dir, { recursive: true, force: true });
  }
});

test("remediation: partial and legacy evidence never enters the fix plan", async () => {
  const check = (id, result) => ({
    id,
    title: id,
    category: "test",
    appliesTo: ["desktop", "laptop", "server"],
    contractVersion: 1,
    detectionVersion: 1,
    requiredSources: [],
    optionalSources: [],
    async run() {
      return result;
    },
  });
  const report = await collectReport({
    checkIds: [],
    excludeCheckIds: [],
    checks: [
      check("complete-check", {
        state: "FINDINGS",
        reasons: [],
        findings: [{ severity: "info", code: "cache/large", title: "Cache large" }],
        evidence: { requiredComplete: true },
      }),
      check("partial-check", {
        state: "FINDINGS",
        reasons: [{ code: "PARTIAL_EVIDENCE" }],
        findings: [{ severity: "high", code: "disk/full", title: "Disk full" }],
        evidence: { requiredComplete: false },
      }),
      check("legacy-check", [
        { severity: "medium", code: "updates/pending", title: "Updates pending" },
      ]),
    ],
    ignorePatterns: [],
    ignoreCodes: [],
    thresholds: loadThresholds({}),
    run: async () => ok(""),
    system: { osRelease: { id: "fedora" }, immutable: false, kind: "desktop" },
    profile: { kind: "desktop", hasBattery: false, hasSession: true },
    skipStaleIgnoreWarning: true,
  });
  const byCheck = new Map(report.findings.map((f) => [f.check, f]));
  assert.equal(byCheck.get("complete-check").provenance, "VERIFIED");
  assert.equal(byCheck.get("partial-check").provenance, "UNVERIFIED");
  assert.equal(byCheck.get("legacy-check").provenance, "UNVERIFIED");
  const plan = planFixes(report.findings, { system: { family: "fedora" } });
  assert.deepEqual(plan.map((p) => p.code), ["cache/large"]);
});
