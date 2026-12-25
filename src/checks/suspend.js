// SPDX-License-Identifier: GPL-3.0-or-later
import { journalLines } from "../utils.js";

import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

export const suspend = defineCheck({
  id: "suspend",
  title: "Suspend / resume",
  category: "software",
  appliesTo: ["desktop", "laptop"],
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:journalctl -g \"system-sleep.*failed\" --since \"-7 days\" --no-pager -o short 2>/dev/null",
  ],
  optionalSources: [],
  async run(ctx) {
    // journalctl -g prints "-- Boot ... --" separators for every boot in the
    // window even when nothing matches, so without the filter this check would
    // report a failure on any system that booted more than once in 7 days.
    const res = await ctx.run(`journalctl -g "system-sleep.*failed" --since "-7 days" --no-pager -o short 2>/dev/null`);
    // journalctl -g can exit 1 when there are no matching entries even though
    // the journal was read successfully; separator-only / "No entries" output
    // is a clean result, not an unreadable source.
    const entries = res.stdout.trim() ? journalLines(res.stdout, { tail: 5 }) : [];
    if (entries.length === 0) {
      if (res.missing) return checkOutcome("UNAVAILABLE", { reasons: ["MISSING_TOOL"] });
      if (!res.ok && !res.stdout.trim()) {
        return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(res)] });
      }
      return checkOutcome("PASS", { requiredComplete: true });
    }
    return checkOutcome("FINDINGS", {
      requiredComplete: true,
      findings: [finding({
        severity: "medium",
        code: "suspend/failed",
        title: "Suspend hooks are failing",
        detail: "Some scripts that run when the system suspends or wakes up are failing. On laptops this usually means fan control, power management, or driver setup does not re-apply after waking up.",
        evidence: entries.join("\n"),
        fix: "Find the failing hook in the log above and read its script first. Prefer disabling or fixing the hook in `/etc/systemd/system-sleep/` or the package config; avoid deleting package-owned files under `/usr/lib/systemd/system-sleep/` since package updates restore them.",
        confidence: "high",
        // Shared with the journal check's deferred system-sleep lines: if that
        // finding ever reappears, dedupe() keeps this specialized one.
        dedupeKey: "system-sleep-hooks",
      })],
    });
  },
});
