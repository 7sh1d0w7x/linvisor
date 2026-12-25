// SPDX-License-Identifier: GPL-3.0-or-later
import { fmtBytes, parseSize, TIMEOUT_MS } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Journal (systemd log) disk usage. A runaway journal is a classic cause of
 * "my disk filled up overnight" — the log grows silently until it hits its
 * size cap, and there is no visible warning. Reads only.
 */

export const journald = defineCheck({
  id: "journald",
  title: "Journal (systemd log) size",
  category: "system",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: ["cmd:journalctl --disk-usage 2>/dev/null"],
  optionalSources: [],
  async run(ctx) {
    const skippedFinding = (detail, evidence) => finding({
      severity: "info",
      code: "journald/skipped",
      title: "Journal size check skipped",
      detail,
      evidence,
      fix: null,
      confidence: "high",
    });

    const res = await ctx.run("journalctl --disk-usage 2>/dev/null", { timeoutMs: TIMEOUT_MS.JOURNAL });
    if (res.missing) {
      return checkOutcome("UNAVAILABLE", {
        reasons: ["MISSING_TOOL"],
        findings: [skippedFinding(
          "`journalctl` is not available on this system (no systemd journal), so log disk usage could not be checked.",
          "journalctl: not found",
        )],
      });
    }
    if (!res.ok) {
      const reason = probeFailureReason(res);
      return checkOutcome("UNAVAILABLE", {
        reasons: [reason],
        findings: [skippedFinding(
          "`journalctl --disk-usage` could not be read, so log disk usage could not be checked. No clean result is claimed.",
          `journalctl --disk-usage: ${reason}`,
        )],
      });
    }

    const size = parseSize(res.stdout);
    if (size <= 0) {
      return checkOutcome("UNAVAILABLE", {
        reasons: ["SOURCE_UNREADABLE"],
        findings: [skippedFinding(
          "`journalctl --disk-usage` did not return a parseable size, so log disk usage could not be checked. No clean result is claimed.",
          "journalctl --disk-usage: unparseable output",
        )],
      });
    }

    const friendly = fmtBytes(size);
    if (size >= ctx.thresholds.journalWarnBytes) {
      return checkOutcome("FINDINGS", {
        requiredComplete: true,
        findings: [finding({
          severity: "medium",
          code: "journald/large",
          title: "System journal is large",
          detail: `The systemd journal is using ${friendly}. It grows until it hits its size limit, and a runaway journal is a common cause of full disks.`,
          evidence: res.stdout.trim(),
          fix: "Trim it now with `sudo journalctl --vacuum-size=500M`, then cap it permanently: add `SystemMaxUse=500M` to /etc/systemd/journald.conf and run `sudo systemctl restart systemd-journald`.",
          confidence: "high",
        })],
      });
    }
    return checkOutcome("FINDINGS", {
      requiredComplete: true,
      findings: [finding({
        severity: "info",
        code: "journald/ok",
        title: "Journal size is fine",
        detail: `The systemd journal is using ${friendly}, which is well within normal range.`,
        evidence: res.stdout.trim(),
        fix: null,
        confidence: "high",
      })],
    });
  },
});
