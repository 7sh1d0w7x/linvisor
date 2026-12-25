// SPDX-License-Identifier: GPL-3.0-or-later
import { lines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { svcCmd, svcLogs } from "../distro.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Checks Bluetooth health: whether any controller exists, whether the
 * Bluetooth service is in a failed state, and whether the daemon process is
 * actually running. All reads are from sysfs or process state — we deliberately
 * avoid `bluetoothctl`, because talking to it can auto-activate a socket-started
 * daemon (a side effect), and its power state is often a deliberate user choice
 * anyway.
 */

export const bluetooth = defineCheck({
  id: "bluetooth",
  title: "Bluetooth",
  category: "hardware",
  appliesTo: ["desktop", "laptop"],
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:ls /sys/class/bluetooth 2>/dev/null",
    "cmd:test -d /sys/class/bluetooth 2>/dev/null && echo present || echo absent (fallback when the listing probe fails)",
    "cmd:systemctl is-failed bluetooth 2>/dev/null",
    "cmd:pgrep -x bluetoothd 2>/dev/null",
  ],
  optionalSources: [],
  async run(ctx) {
    const findings = [];

    const [controllers, isFailed, daemon] = await Promise.all([
      ctx.run("ls /sys/class/bluetooth 2>/dev/null"),
      ctx.run("systemctl is-failed bluetooth 2>/dev/null"),
      ctx.run("pgrep -x bluetoothd 2>/dev/null"),
    ]);

    if (controllers.missing || controllers.timedOut || controllers.truncated) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(controllers)] });
    }
    let ctrls = lines(controllers.stdout);
    if (!controllers.ok) {
      // ls returned empty because it failed (missing path, permission, ...).
      // Only a confirmed absent /sys/class/bluetooth is positive absence;
      // an existing-but-unreadable directory is incomplete evidence.
      const dir = await ctx.run("test -d /sys/class/bluetooth 2>/dev/null && echo present || echo absent");
      if (dir.timedOut || dir.truncated || dir.missing) {
        return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(dir)] });
      }
      const state = dir.ok ? dir.stdout.trim() : "";
      if (state === "present") {
        return checkOutcome("UNAVAILABLE", { reasons: ["SOURCE_UNREADABLE"] });
      }
      if (state !== "absent") {
        return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(controllers)] });
      }
      ctrls = [];
    }

    if (ctrls.length === 0) {
      findings.push(finding({
        severity: "info",
        code: "bluetooth/none",
        title: "No Bluetooth hardware detected",
        detail: "No Bluetooth controllers were found. This is normal on desktops and most servers — the Bluetooth check does not apply.",
        evidence: "no /sys/class/bluetooth entries",
        fix: null,
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    if (isFailed.timedOut || isFailed.truncated) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(isFailed)] });
    }
    if (daemon.timedOut || daemon.truncated) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(daemon)] });
    }

    if (isFailed.ok && isFailed.stdout.trim() === "failed") {
      findings.push(finding({
        severity: "medium",
        code: "bluetooth/failed",
        title: "Bluetooth service is in a failed state",
        detail: `The Bluetooth service failed to start, even though the controller (${ctrls[0]}) is present. Bluetooth will not work until this is fixed.`,
        evidence: "systemctl is-failed bluetooth → failed",
        fix: `See why it failed with \`${svcCmd(ctx.dist, "status", "bluetooth")}\` and \`${svcLogs(ctx.dist, "bluetooth")}\`, then fix the cause and restart it with \`${svcCmd(ctx.dist, "restart", "bluetooth")}\`.`,
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    if (!(daemon.ok && daemon.stdout.trim() !== "")) {
      findings.push(finding({
        severity: "medium",
        code: "bluetooth/stopped",
        title: "Bluetooth service is not running",
        detail: `A Bluetooth controller (${ctrls[0]}) is present, but the bluetoothd daemon is not running, so Bluetooth devices cannot connect.`,
        evidence: "controller: " + ctrls[0] + "\nbluetoothd: not running",
        fix: `Start it with \`${svcCmd(ctx.dist, "enable-now", "bluetooth")}\`.`,
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    findings.push(finding({
      severity: "info",
      code: "bluetooth/ok",
      title: "Bluetooth daemon is running",
      detail: `A Bluetooth controller (${ctrls.join(", ")}) is present and the bluetoothd daemon is running. Radio block state and device connectivity were not checked.`,
      evidence: "controller: " + ctrls.join(", ") + "\nbluetoothd: running",
      fix: null,
      confidence: "high",
    }));
    return checkOutcome("FINDINGS", { findings, requiredComplete: true });
  },
});
