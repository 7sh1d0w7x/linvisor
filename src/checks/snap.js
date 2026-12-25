// SPDX-License-Identifier: GPL-3.0-or-later
import { lines, plural, TIMEOUT_MS } from "../utils.js";
import { readCache, writeCache, cacheOptions } from "../cache.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { envValue } from "../env.js";
import { checkOutcome, probeFailureReason, chooseFailureReason } from "./shared.js";

const SNAP_CACHE_MS = 30 * 60 * 1000;

function cachedOutcome(ttlMs, ctx) {
  const cached = readCache("snap", ttlMs, cacheOptions(snap, ctx));
  return cached && typeof cached === "object" && !Array.isArray(cached) && typeof cached.state === "string"
    ? cached
    : null;
}

/**
 * Snap package health. `snap refresh --list` only lists available refreshes —
 * it never applies them — so it is safe to run read-only.
 */

export const snap = defineCheck({
  id: "snap",
  title: "Snap updates and refresh timer",
  category: "updates",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:command -v snap 2>/dev/null (absence = snap not used)",
    "cmd:snap refresh --list 2>/dev/null",
    "cmd:systemctl list-timers snapd.* --no-pager 2>/dev/null",
  ],
  optionalSources: [
    "cmd:snap list 2>/dev/null (fallback when refresh --list fails)",
  ],
  async run(ctx) {
    const ttlMs = Number(envValue("UPDATES_TTL_MS") || SNAP_CACHE_MS);
    const isTest = process.argv.includes("--test") || process.env.NODE_ENV === "test" || !!process.env.VITEST || !!process.env.NODE_TEST_CONTEXT;
    const useCache = Number.isFinite(ttlMs) && ttlMs > 0 && !isTest;
    if (useCache) {
      const cached = cachedOutcome(ttlMs, ctx);
      if (cached) return cached;
    }
    const findings = [];

    const hasSnap = await ctx.run("command -v snap 2>/dev/null");
    if (hasSnap.missing || hasSnap.timedOut || hasSnap.truncated) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(hasSnap)] });
    }
    if (!hasSnap.ok) {
      const outcome = checkOutcome("PASS", { requiredComplete: true });
      if (useCache) writeCache("snap", outcome, cacheOptions(snap, ctx));
      return outcome;
    }

    const pending = await ctx.run("snap refresh --list 2>/dev/null", { timeoutMs: TIMEOUT_MS.JOURNAL });
    let count = null;
    if (pending.ok) {
      // `snap refresh --list` prints "All snaps up to date." on a clean
      // machine; counting that line as a package claimed one pending update.
      if (/all snaps up to date/i.test(pending.stdout)) {
        count = 0;
      } else {
        count = lines(pending.stdout).filter((l) => l.trim() !== "" && !/^Name\b/.test(l.trim())).length;
      }
    } else if (pending.missing || pending.timedOut || pending.truncated) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(pending)] });
    } else {
      // --list needs root on some installs; at least confirm snap is in use,
      // but do not turn an unreadable refresh list into "up to date".
      const any = await ctx.run("snap list 2>/dev/null");
      if (!any.ok || any.stdout.trim() === "") {
        return checkOutcome("UNAVAILABLE", {
          reasons: [chooseFailureReason([pending, any])],
        });
      }
    }

    const timer = await ctx.run("systemctl list-timers snapd.* --no-pager 2>/dev/null");
    const timerActive = timer.ok && /snapd\.(refresh|daily)\.timer/.test(timer.stdout);

    if (count === null) {
      findings.push(finding({
        severity: "info",
        code: "snap/skipped",
        title: "Snap updates could not be checked",
        detail: "Snap is installed, but `snap refresh --list` did not return a usable result. That is not the same as being up to date; the command may need root or the snap store may be unavailable.",
        evidence: "snap refresh --list: failed",
        fix: "Run `sudo snap refresh --list` manually to see the error.",
        confidence: "medium",
      }));
    } else if (count > 0) {
      findings.push(finding({
        severity: count > 5 ? "medium" : "info",
        code: "snap/pending",
        title: `${plural(count, "Snap update")} available`,
        detail: `${count === 1 ? "1 snap refresh is" : `${count} snap refreshes are`} waiting. Pending refreshes include fixes that are not active until applied.`,
        evidence: `snap refresh --list: ${count} pending`,
        fix: "Apply with `sudo snap refresh`.",
        confidence: "high",
      }));
    }
    if (timer.ok && !timerActive) {
      findings.push(finding({
        severity: "medium",
        code: "snap/no-timer",
        title: "Snap auto-refresh timer is disabled",
        detail: "Snap is installed but its auto-refresh systemd timer is not active, so snaps will go stale unless you refresh them manually.",
        evidence: timer.stdout.trim() || "no active snapd refresh/daily timer found",
        fix: "Enable with `sudo systemctl enable --now snapd.refresh.timer`.",
        confidence: "medium",
      }));
    }
    if (count === 0 && timerActive) {
      findings.push(finding({
        severity: "info",
        code: "snap/ok",
        title: "Snaps are up to date",
        detail: "No pending snap refreshes and the auto-refresh timer is active.",
        evidence: "snap: 0 pending, timer active",
        fix: null,
        confidence: "medium",
      }));
    }

    let outcome;
    if (count === null) {
      outcome = checkOutcome("UNAVAILABLE", {
        reasons: [probeFailureReason(pending)],
        findings,
      });
    } else if (!timer.ok) {
      outcome = checkOutcome("PARTIAL", {
        reasons: ["PARTIAL_EVIDENCE"],
        findings,
      });
    } else {
      outcome = checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }
    if (useCache && count !== null) writeCache("snap", outcome, cacheOptions(snap, ctx));
    return outcome;
  },
});
