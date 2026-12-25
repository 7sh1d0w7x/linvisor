// SPDX-License-Identifier: GPL-3.0-or-later
import { lines, num } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { detectContainer, checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Swap / zram health. Swappiness over 100 tells the kernel to swap eagerly
 * (lag on any disk), and compressed swap at ~90% is a real hang risk.
 */

export const zram = defineCheck({
  id: "zram",
  title: "Swap and zram health",
  category: "system",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "file:/proc/sys/vm/swappiness",
    "cmd:swapon --show --bytes",
    "cmd:systemd-detect-virt --container + /.dockerenv,/run/.containerenv container markers",
  ],
  optionalSources: [],
  async run(ctx) {
    // `/proc/swaps` and `swappiness` are not namespaced: in a container they
    // describe the HOST's swap, not this container's.
    const { inContainer, virtType } = await detectContainer(ctx);
    if (inContainer) {
      return checkOutcome("SKIPPED", {
        reasons: ["POLICY_SKIP"],
        findings: [finding({
          severity: "info",
          code: "zram/skipped",
          title: "Swap check skipped (container)",
          detail: "Inside a container `swapon` and `swappiness` describe the HOST's swap, not this container's, so the check stays quiet. Run it on the host for a real number.",
          evidence: `container detected: ${virtType && virtType !== "none" ? virtType : "container marker"}`,
          fix: null,
          confidence: "high",
        })],
      });
    }

    const findings = [];
    const issues = [];
    const swappiness = await ctx.run("cat /proc/sys/vm/swappiness");
    const sw = swappiness.ok ? Number(swappiness.stdout.trim()) : null;
    if (!swappiness.ok) issues.push(probeFailureReason(swappiness));

    const swap = await ctx.run("swapon --show --bytes");
    let zramTotal = 0;
    let zramUsed = 0;
    if (!swap.ok) issues.push(probeFailureReason(swap));
    if (swap.ok) {
      for (const l of lines(swap.stdout).slice(1)) {
        const p = l.trim().split(/\s+/);
        if (p[0] && p[0].includes("zram")) {
          zramTotal += num(p[2]);
          zramUsed += num(p[3]);
        }
      }
    }

    if (zramTotal > 0 && zramUsed / zramTotal >= 0.9) {
      findings.push(finding({
        severity: "medium",
        code: "zram/full",
        title: "zram swap is nearly full",
        detail: "Compressed swap is at least 90% used, leaving little room to compress more anonymous pages; reclaim can become aggressive and the machine can feel frozen.",
        evidence: `${fmtMiB(zramUsed)} used of ${fmtMiB(zramTotal)} zram`,
        fix: "Close the apps using the most memory (`linvisor --check processes`). If it is chronic, raise the zram size (see your distro's zram docs) or add RAM.",
        confidence: "high",
      }));
    } else if (zramTotal > 0) {
      // High occupancy is not a fault by itself: zram is meant to be used, and
      // cold pages stay compressed there for days. But calling 60% "healthy"
      // hides the thing that matters, which is that the kernel is compressing
      // a lot of memory to keep up. Say what it means and where to look,
      // without inflating the severity (that would be grading by distance
      // from normal).
      const pct = Math.round((zramUsed / zramTotal) * 100);
      const busy = zramUsed / zramTotal >= 0.5;
      findings.push(finding({
        severity: "info",
        code: "zram/ok",
        title: busy ? "Compressed swap is doing real work" : "zram swap is healthy",
        detail: busy
          ? `Compressed swap is holding ${fmtMiB(zramUsed)} of ${fmtMiB(zramTotal)} (${pct}%). zram is meant to be used and pages stay compressed until something touches them, so this is not a fault by itself. Occupancy alone does not prove the machine is slow; if it feels slow, the processes check can show the biggest memory consumers.`
          : sw === null
            ? "Compressed swap has room, but swappiness could not be read."
            : sw > 60
              ? `Compressed swap has room (${pct}% used). Swappiness is ${sw}; with zram, a high value is commonly intentional because swapped pages stay compressed in RAM rather than hitting disk — no change is recommended on this reading alone.`
              : `Compressed swap has room (${pct}% used) and swappiness is ${sw}.`,
        evidence: `${fmtMiB(zramUsed)} used of ${fmtMiB(zramTotal)} zram (${pct}%), swappiness ${sw ?? "?"}`,
        fix: null,
        confidence: "high",
      }));
    } else if (sw !== null && sw >= 100) {
      findings.push(finding({
        severity: "info",
        code: "zram/swappiness",
        title: "Swappiness is set very high",
        detail: "Swappiness ≥ 100 weights anonymous-memory reclaim heavily. Without zram, this can increase disk swap I/O and cause lag during memory pressure; most distros default to 60.",
        evidence: `vm.swappiness = ${sw}`,
        fix: "If the high value was not intentional, lower it with `sudo sysctl vm.swappiness=60` and persist it in /etc/sysctl.d/.",
        confidence: "high",
      }));
    }

    if (issues.length === 0) {
      if (findings.length > 0) return checkOutcome("FINDINGS", { findings, requiredComplete: true });
      return checkOutcome("PASS", { requiredComplete: true });
    }
    if (findings.length > 0) {
      return checkOutcome("PARTIAL", { findings, reasons: ["PARTIAL_EVIDENCE"] });
    }
    const reason = issues.includes("REQUIRED_SOURCE_TIMEOUT")
      ? "REQUIRED_SOURCE_TIMEOUT"
      : issues.includes("PERMISSION_DENIED")
        ? "PERMISSION_DENIED"
        : issues.includes("MISSING_TOOL")
          ? "MISSING_TOOL"
          : "SOURCE_UNREADABLE";
    return checkOutcome("UNAVAILABLE", {
      reasons: [reason],
      findings: [finding({
        severity: "info",
        code: "zram/skipped",
        title: "Swap check skipped",
        detail: "`swapon` or `swappiness` could not be read, so swap/zram state could not be checked. No clean result is claimed.",
        evidence: `swap probe unavailable: ${reason}`,
        fix: null,
        confidence: "medium",
      })],
    });
  },
});

function fmtMiB(bytes) {
  return `${(bytes / 1024 / 1024).toFixed(0)}MiB`;
}
