// SPDX-License-Identifier: GPL-3.0-or-later
import { lines, plural, shq, TIMEOUT_MS } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { pkgInstall } from "../distro.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Disk health via SMART. smartctl needs root to read most devices, so this
 * check degrades gracefully: missing smartmontools → silent; permission
 * denied → an informational finding telling the user to re-run with sudo;
 * unreadable for any other reason → silent.
 */

export const smart = defineCheck({
  id: "smart",
  title: "Disk health (SMART)",
  category: "hardware",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:smartctl --scan 2>/dev/null",
    "cmd:smartctl -H -c <device> (up to 4 scanned devices)",
  ],
  optionalSources: [],
  async run(ctx) {
    const findings = [];

    const scan = await ctx.run("smartctl --scan 2>/dev/null");
    if (scan.missing) {
      findings.push(finding({
        severity: "info",
        code: "smart/skipped",
        title: "SMART disk health not checked (smartmontools missing)",
        detail: "`smartctl` is not installed, so disk SMART health could not be checked.",
        evidence: "smartctl: not found",
        fix: `Install smartmontools (${pkgInstall(ctx.dist, "smartmontools")}) and re-run.`,
        confidence: "high",
      }));
      return checkOutcome("UNAVAILABLE", { reasons: ["MISSING_TOOL"], findings });
    }
    if (!scan.ok) return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(scan)] });
    if (scan.stdout.trim() === "") {
      // smartctl present but no SMART-capable devices — nothing to check.
      return checkOutcome("PASS", { requiredComplete: true });
    }

    const devices = [...new Set(lines(scan.stdout).map((l) => l.split(/\s+/)[0]).filter(Boolean))];

    let checked = 0;
    let blocked = false;
    let unreadable = false;
    for (const dev of devices.slice(0, 4)) {
      const res = await ctx.run(`smartctl -H -c ${shq(dev)}`, { timeoutMs: TIMEOUT_MS.SMART });
      const text = res.stdout || "";
      // smartctl exits non-zero when the device is FAILING (exit status bit 3),
      // not only on errors — so the health string must be inspected BEFORE the
      // !ok branch, or a failing disk is silently skipped.
      if (/FAILING_NOW|FAILED/.test(text)) {
        findings.push(finding({
          severity: "high",
          code: "smart/failing",
          title: `${dev} reports failing SMART health`,
          detail:
            "The disk's self-assessment reports a failing or failing-now status. This is a strong warning that the drive may fail soon.",
          evidence: text.split("\n").filter((l) => /health|FAILED|FAILING/i.test(l)).join("\n").slice(0, 400),
          fix: `Back up everything on this disk immediately, then test it with \`sudo smartctl -t long ${dev}\`. Replace the drive if the test fails.`,
          confidence: "high",
        }));
        continue;
      }
      if (!res.ok) {
        // Permission denied (SMART reads usually need root) — say so once.
        // smartctl prints this to stdout on some versions, stderr on others.
        unreadable = true;
        if (/permission|operation not permitted/i.test(`${res.stdout || ""}\n${res.stderr || ""}`)) blocked = true;
        continue; // unsupported device — skip silently
      }
      if (/PASSED|OK/.test(text)) {
        checked += 1;
      }
    }

    if (findings.length === 0 && checked > 0) {
      findings.push(finding({
        severity: "info",
        code: "smart/good",
        title: "Disk health is good",
        detail: `SMART reports healthy status for ${plural(checked, "disk")}.`,
        evidence: `${plural(checked, "device")} passed`,
        fix: null,
        confidence: "high",
      }));
    } else if (findings.length === 0 && blocked && checked === 0) {
      findings.push(finding({
        severity: "info",
        code: "smart/needs-root",
        title: "SMART disk health not checked (needs root)",
        detail:
          "smartctl is installed, but reading SMART status requires root. Re-run with `sudo linvisor` to enable disk health checks.",
        evidence: "smartctl: could not read device status without root",
        fix: null,
        confidence: "high",
      }));
      return checkOutcome("PARTIAL", { reasons: ["PERMISSION_DENIED"], findings });
    }
    if (findings.length > 0) {
      return unreadable
        ? checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"], findings })
        : checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }
    if (devices.length > 0) {
      return checkOutcome("UNAVAILABLE", { reasons: ["SOURCE_UNREADABLE"] });
    }
    return checkOutcome("PASS", { requiredComplete: true });
  },
});
