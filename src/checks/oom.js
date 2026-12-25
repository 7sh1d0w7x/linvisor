// SPDX-License-Identifier: GPL-3.0-or-later
import { lines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { kernelLogReadable, checkOutcome } from "./shared.js";

/**
 * OOM kills — the #1 cause of "my app just disappeared" on 8–16 GB desktops.
 * Memory check catches pressure, but OOM is the hard kill that follows it.
 * Read-only: journalctl -k + dmesg, with fallbacks when journal is not available.
 */
export const oom = defineCheck({
  id: "oom",
  title: "Out-of-memory kills",
  category: "system",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:kernel log readability probes (journalctl -k -n0, dmesg)",
    "cmd:journalctl -k -n 500 --no-pager | grep OOM signatures",
    "cmd:dmesg | grep OOM signatures",
  ],
  optionalSources: [],
  async run(ctx) {
    const hasLog = await kernelLogReadable(ctx);
    const [kmsg, dmsg] = await Promise.all([
      ctx.run("journalctl -k --no-pager -n 500 2>/dev/null | grep -iE 'Out of memory|Killed process|oom-killer|oom_reaper' | tail -n 20"),
      ctx.run("dmesg 2>/dev/null | grep -iE 'Out of memory|Killed process|oom-killer' | tail -n 20"),
    ]);

    const combined = [...lines(kmsg.stdout), ...lines(dmsg.stdout)];
    // Deduplicate identical lines (journal + dmesg often duplicate)
    const uniq = [...new Set(combined)].filter(Boolean);

    if (uniq.length === 0) {
      if (!hasLog) {
        return checkOutcome("UNAVAILABLE", {
          reasons: ["SOURCE_UNREADABLE"],
          findings: [finding({
            severity: "info",
            code: "oom/skipped",
            title: "OOM log could not be read",
            detail: "Neither the kernel journal nor dmesg is readable by this user, so out-of-memory kills could not be checked. A zero here would not mean none happened.",
            evidence: "journalctl -k and dmesg: not readable",
            fix: "Re-run as a user in the systemd-journal group, or with `sudo linvisor`.",
            confidence: "high",
          })],
        });
      }
      return checkOutcome("FINDINGS", {
        requiredComplete: true,
        findings: [finding({
          severity: "info",
          code: "oom/ok",
          title: "No out-of-memory kills detected",
          detail: "The kernel has not logged an out-of-memory kill in the recent kernel log (journal + dmesg). If the system recently froze, no OOM kill appears in this log window; older rotated logs are not checked.",
          evidence: "journalctl -k (last 500 lines) + dmesg: no OOM signature",
          fix: null,
          confidence: "high",
        })],
      });
    }

    // Count distinct KILL EVENTS, not log lines: one OOM produces both a
    // "Killed process <pid>" and an "oom_reaper: reaped process <pid>" line,
    // which used to be counted as two kills (title + high severity wrong).
    const pidOf = (l) => {
      const m = l.match(/(?:Killed|reaped) process\s+(\d+)/i) || l.match(/oom-kill:.*\bpid=(\d+)/i);
      return m ? m[1] : null;
    };
    const pids = new Set(uniq.map(pidOf).filter(Boolean));
    const events = pids.size > 0 ? pids.size : uniq.length;

    // Show the most recent kills — the fix is the same regardless, but the
    // count tells the user if it is a one-off or a pattern.
    const sample = uniq.slice(-5).join("\n");
    const isRecent = events >= 2; // multiple kills = pattern = more urgent
    return checkOutcome("FINDINGS", {
      requiredComplete: true,
      findings: [finding({
        severity: isRecent ? "high" : "medium",
        code: "oom/kills",
        title: `${events} OOM kill(s) in the recent kernel log`,
        detail: events === 1
          ? "The kernel killed a process to free memory. This is usually the direct cause of an app or desktop session disappearing under memory pressure."
          : `The kernel killed ${events} processes recently to free memory. Repeated OOM kills mean the system is consistently overcommitted — the heaviest app is being sacrificed.`,
        evidence: sample,
        fix: "Close the heaviest apps (check `systemd-cgtop` or `ps aux --sort=-%mem | head`), enable zram (`zramctl` or `systemd-zram-generator`), or add RAM. Keep the kernel log as evidence for now — do not wipe it; it shows which processes were killed.",
        confidence: "high",
      })],
    });
  },
});
