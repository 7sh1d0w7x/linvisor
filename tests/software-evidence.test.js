// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Evidence-contract tests for the updates/software/package/crash batch.
 *
 * Isolated: collectReport runs the batch against a deterministic command map
 * with injected system/profile. No real host commands run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { updates } from "../src/checks/updates.js";
import { ostree } from "../src/checks/ostree.js";
import { snap } from "../src/checks/snap.js";
import { firmware } from "../src/checks/firmware.js";
import { flatpak } from "../src/checks/flatpak.js";
import { reboot } from "../src/checks/reboot.js";
import { packages } from "../src/checks/packages.js";
import { timers } from "../src/checks/timers.js";
import { journal } from "../src/checks/journal.js";
import { suspend } from "../src/checks/suspend.js";
import { containers } from "../src/checks/containers.js";
import { containerdisk } from "../src/checks/containerdisk.js";
import { crash } from "../src/checks/crash.js";
import { checkFingerprint } from "../src/assessment.js";
import { collectReport } from "../src/cli.js";
import { detectDistro } from "../src/distro.js";
import { loadThresholds } from "../src/thresholds.js";

// This replay must use the deterministic command map, never the shared cache:
// a concurrent real CLI run can seed updates with a pending-updates finding.
process.env.LINVISOR_UPDATES_TTL_MS = "0";
process.env.LINUX_DOCTOR_UPDATES_TTL_MS = "0";

const BATCH = {
  updates, ostree, snap, firmware, flatpak, reboot, packages, timers,
  journal, suspend, containers, containerdisk, crash,
};
const BATCH_CHECKS = Object.values(BATCH);
const SYSTEM = { osRelease: { id: "fedora", id_like: "fedora" }, immutable: false, kind: "desktop" };
const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

const NO_FAIL = { ok: false, code: 1, stdout: "", stderr: "" };
const ok = (stdout = "") => ({ ok: true, code: 0, stdout, stderr: "" });
const fail = (overrides = {}) => ({ ...NO_FAIL, ...overrides });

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
    osRelease: { id: "fedora", id_like: "fedora" },
    dist: detectDistro({ id: "fedora", id_like: "fedora" }),
    thresholds: loadThresholds({}),
    run: runFrom(handler),
  };
}

const TIMER_LIST = (() => {
  const cols = (vals) => vals.map((v) => String(v).padEnd(20)).join("");
  return [
    cols(["NEXT", "LEFT", "LAST", "PASSED", "UNIT", "ACTIVATES"]),
    cols(["Mon 2026-12-18 00:00", "1h left", "Mon 2026-12-17 00:00", "1h ago", "dnf-makecache.timer", "dnf-makecache.service"]),
  ].join("\n") + "\n";
})();

function cleanRun(cmd) {
  if (cmd === "dnf check-update --quiet 2>/dev/null") return ok("");
  if (cmd === "command -v snap 2>/dev/null") return ok("/usr/bin/snap\n");
  if (cmd === "snap refresh --list 2>/dev/null") return ok("All snaps up to date.\n");
  if (cmd === "systemctl list-timers snapd.* --no-pager 2>/dev/null") return ok("Mon 2026-12-18 00:00 UTC snapd.refresh.timer\n");
  if (cmd === "command -v fwupdmgr 2>/dev/null") return ok("/usr/bin/fwupdmgr\n");
  if (cmd === "systemctl is-active fwupd 2>/dev/null") return ok("active\n");
  if (cmd === "fwupdmgr get-updates 2>/dev/null") return ok("No updates available\n");
  if (cmd === "flatpak remote-ls --updates --columns=application,version 2>/dev/null") return ok("");
  if (cmd === "uname -r 2>/dev/null") return ok("6.12.0\n");
  if (cmd === "for f in /boot/vmlinuz-*; do readlink -f \"$f\"; done 2>/dev/null | sort -u | sed 's|.*/vmlinuz-||'") return ok("6.12.0\n");
  if (cmd === "dnf check 2>&1") return ok("");
  if (cmd === "systemctl list-timers --all --no-pager --plain 2>/dev/null") return ok(TIMER_LIST);
  if (cmd === "journalctl -p err --since \"-24 hours\" --no-pager -o short 2>/dev/null") return ok("");
  if (cmd === "journalctl -g \"system-sleep.*failed\" --since \"-7 days\" --no-pager -o short 2>/dev/null") return ok("");
  if (cmd === "command -v podman 2>/dev/null") return ok("/usr/bin/podman\n");
  if (cmd === "podman info >/dev/null 2>&1 && echo ok || echo fail") return ok("ok\n");
  if (cmd === "podman ps -a --format '{{.Names}} {{.Status}}' 2>/dev/null") return ok("web1 Up 3 hours\n");
  if (cmd === "podman system df 2>/dev/null") return ok("TYPE           TOTAL   ACTIVE  SIZE      RECLAIMABLE\nImages             2      1    1.0GB     500MB (50%)\n");
  if (cmd === "journalctl --list-boots -o json --no-pager 2>/dev/null") return ok("[]\n");
  if (cmd === 'coredumpctl list --json=short --since "24 hours ago" --no-pager 2>/dev/null') return ok("[]\n");
  if (cmd === 'coredumpctl list --since "24 hours ago" --no-pager 2>/dev/null | tail -n +2') return ok("");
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

test("software evidence: all 13 checks publish contract metadata and fingerprints", () => {
  assert.equal(Object.keys(BATCH).length, 13);
  for (const [id, c] of Object.entries(BATCH)) {
    assert.equal(c.id, id);
    assert.equal(c.contractVersion, 1, `${id} contractVersion`);
    assert.equal(c.detectionVersion, 1, `${id} detectionVersion`);
    assert.ok(Array.isArray(c.requiredSources) && c.requiredSources.length > 0, `${id} requiredSources`);
    assert.ok(Array.isArray(c.optionalSources), `${id} optionalSources`);
    assert.match(checkFingerprint(c), /^[0-9a-f]{32}$/);
  }
});

test("software evidence: all 13 checks together yield a COMPLETE FULL authoritative report", async () => {
  const report = await collect(BATCH_CHECKS, cleanRun);
  assert.deepEqual(report.checkErrors, []);
  assert.equal(report.identity.available, true);
  assert.equal(report.assessment.status, "COMPLETE");
  assert.equal(report.assessment.scopeKind, "FULL");
  assert.equal(report.assessment.coverage, "FULL");
  assert.equal(report.assessment.counts.selected, 13);
  assert.equal(report.assessment.counts.completed, 13);
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.score, 100);
  assert.equal(report.verdict.exitCode, 0);
  for (const o of report.checkOutcomes) {
    assert.ok(["PASS", "FINDINGS"].includes(o.state), `${o.check} should be complete, got ${o.state}`);
    assert.equal(o.evidenceComplete, true, `${o.check} evidenceComplete`);
  }
  for (const f of report.findings) assert.equal(f.provenance, "VERIFIED", `${f.code} provenance`);
});

test("software evidence: positive absences are PASS (snap/ostree absent, flatpak missing tool)", async () => {
  const absentSnap = await snap.run(ctxFor({ "command -v snap 2>/dev/null": fail() }));
  assert.equal(absentSnap.state, "PASS");
  assert.equal(absentSnap.evidence.requiredComplete, true);
  const absentOstree = await ostree.run(ctxFor({}));
  assert.equal(absentOstree.state, "PASS");
  const absentFlatpak = await flatpak.run(ctxFor({
    "flatpak remote-ls --updates --columns=application,version 2>/dev/null": fail({ code: 127, missing: true }),
  }));
  assert.equal(absentFlatpak.state, "PASS");
  const absentFw = await firmware.run(ctxFor({ "command -v fwupdmgr 2>/dev/null": fail() }));
  assert.equal(absentFw.state, "PASS");
});

test("software evidence: unreadable/partial sources are explicit, not clean", async () => {
  const snapPartial = await snap.run(ctxFor({
    "command -v snap 2>/dev/null": "/usr/bin/snap\n",
    "snap refresh --list 2>/dev/null": "",
    "systemctl list-timers snapd.* --no-pager 2>/dev/null": FAIL_TIMER,
  }));
  assert.equal(snapPartial.state, "PARTIAL");
  assert.equal(snapPartial.evidence.requiredComplete, false);

  const fwInactive = await firmware.run(ctxFor({
    "command -v fwupdmgr 2>/dev/null": "/usr/bin/fwupdmgr\n",
    "systemctl is-active fwupd 2>/dev/null": "inactive\n",
  }));
  assert.equal(fwInactive.state, "SKIPPED");
  assert.deepEqual(fwInactive.reasons.map((r) => r.code), ["POLICY_SKIP"]);
  assert.ok(fwInactive.findings.some((f) => f.code === "firmware/not-checked"));

  const fwUnknown = await firmware.run(ctxFor({
    "command -v fwupdmgr 2>/dev/null": "/usr/bin/fwupdmgr\n",
    "systemctl is-active fwupd 2>/dev/null": "active\n",
    "fwupdmgr get-updates 2>/dev/null": "unrecognized fwupd text\n",
  }));
  assert.equal(fwUnknown.state, "UNAVAILABLE");

  const fpFailed = await flatpak.run(ctxFor({
    "flatpak remote-ls --updates --columns=application,version 2>/dev/null": fail({ code: 2 }),
  }));
  assert.equal(fpFailed.state, "UNAVAILABLE");
  assert.ok(fpFailed.findings.some((f) => f.code === "flatpak/skipped"));

  const ostreeBad = await ostree.run(ctxFor({
    "command -v rpm-ostree 2>/dev/null": "/usr/bin/rpm-ostree\n",
    "rpm-ostree status --json 2>/dev/null": "{bad json",
  }));
  assert.equal(ostreeBad.state, "UNAVAILABLE");
});

const FAIL_TIMER = fail();

test("software evidence: reboot, containers and containerdisk keep truthful states", async () => {
  const container = await reboot.run(ctxFor(async (cmd) => {
    if (cmd === "systemd-detect-virt --container 2>/dev/null") return fail();
    if (cmd.startsWith("test -f /.dockerenv")) return ok("container\n");
    return NO_FAIL;
  }));
  assert.equal(container.state, "SKIPPED");
  assert.deepEqual(container.reasons.map((r) => r.code), ["POLICY_SKIP"]);

  const dockerStopped = await containers.run(ctxFor({
    "command -v docker 2>/dev/null": "/usr/bin/docker\n",
    "systemctl is-active docker 2>/dev/null": "inactive\n",
  }));
  assert.equal(dockerStopped.state, "FINDINGS");
  assert.equal(dockerStopped.evidence.requiredComplete, true);
  assert.ok(dockerStopped.findings.some((f) => f.code === "containers/docker-stopped"));

  const noRuntime = await containerdisk.run(ctxFor({}));
  assert.equal(noRuntime.state, "FINDINGS");
  assert.equal(noRuntime.evidence.requiredComplete, true);
  assert.ok(noRuntime.findings.some((f) => f.code === "containerdisk/skipped"));

  const diskUnreadable = await containerdisk.run(ctxFor({
    "command -v podman 2>/dev/null": "/usr/bin/podman\n",
    "podman system df 2>/dev/null": fail(),
  }));
  assert.equal(diskUnreadable.state, "UNAVAILABLE");
  assert.ok(diskUnreadable.findings.some((f) => f.code === "containerdisk/skipped"));
});

test("software evidence: packages distinguishes healthy, partial needs-root and unavailable", async () => {
  const healthy = await packages.run(ctxFor({ "dnf check 2>&1": "" }));
  assert.equal(healthy.state, "FINDINGS");
  assert.equal(healthy.evidence.requiredComplete, true);
  assert.ok(healthy.findings.some((f) => f.code === "packages/ok"));

  const needsRoot = await packages.run(ctxFor({
    "dnf check 2>&1": "filesystem error: cannot create directories: Permission denied [/.local/state]\n",
  }));
  assert.equal(needsRoot.state, "PARTIAL");
  assert.equal(needsRoot.evidence.requiredComplete, false);
  assert.ok(needsRoot.findings.some((f) => f.code === "packages/ok"));

  const failed = await packages.run(ctxFor({ "dnf check 2>&1": fail({ code: 1 }) }));
  assert.equal(failed.state, "UNAVAILABLE");
  assert.deepEqual(failed.findings, []);
});

test("software evidence: journal and suspend require readable logs for clean claims", async () => {
  const jOk = await journal.run(ctxFor({
    "journalctl -p err --since \"-24 hours\" --no-pager -o short 2>/dev/null": "",
  }));
  assert.equal(jOk.state, "PASS");
  assert.equal(jOk.evidence.requiredComplete, true);

  const jMissing = await journal.run(ctxFor({
    "journalctl -p err --since \"-24 hours\" --no-pager -o short 2>/dev/null": fail({ missing: true, code: 127 }),
  }));
  assert.equal(jMissing.state, "UNAVAILABLE");
  assert.ok(jMissing.findings.some((f) => f.code === "journal/skipped"));

  const sOk = await suspend.run(ctxFor({
    "journalctl -g \"system-sleep.*failed\" --since \"-7 days\" --no-pager -o short 2>/dev/null": "",
  }));
  assert.equal(sOk.state, "PASS");
  const sMissing = await suspend.run(ctxFor({
    "journalctl -g \"system-sleep.*failed\" --since \"-7 days\" --no-pager -o short 2>/dev/null": fail({ missing: true, code: 127 }),
  }));
  assert.equal(sMissing.state, "UNAVAILABLE");
});

test("software evidence: crash partial vs complete and timers partial", async () => {
  const crashPartial = await crash.run(ctxFor({
    "journalctl --list-boots -o json --no-pager 2>/dev/null": ok("[]\n"),
    "coredumpctl list --json=short --since \"24 hours ago\" --no-pager 2>/dev/null": fail(),
    "coredumpctl list --since \"24 hours ago\" --no-pager 2>/dev/null | tail -n +2": fail(),
  }));
  assert.equal(crashPartial.state, "PARTIAL");
  assert.equal(crashPartial.evidence.requiredComplete, false);

  const crashComplete = await crash.run(ctxFor({
    "journalctl --list-boots -o json --no-pager 2>/dev/null": ok("[]\n"),
    "coredumpctl list --json=short --since \"24 hours ago\" --no-pager 2>/dev/null": ok("[]\n"),
  }));
  assert.equal(crashComplete.state, "PASS");

  const tcols = (vals) => vals.map((v) => String(v).padEnd(20)).join("");
  const neverRun = [
    tcols(["NEXT", "LEFT", "LAST", "PASSED", "UNIT", "ACTIVATES"]),
    tcols(["-", "-", "-", "-", "borg-backup.timer", "borg-backup.service"]),
  ].join("\n") + "\n";
  const timersPartial = await timers.run(ctxFor({
    "systemctl list-timers --all --no-pager --plain 2>/dev/null": neverRun,
  }));
  // A failed is-enabled probe on a never-run timer stays partial/unreadable.
  assert.equal(timersPartial.state, "PARTIAL");
  assert.equal(timersPartial.evidence.requiredComplete, false);
  assert.ok(timersPartial.findings.some((f) => f.code === "timers/skipped"));
});
