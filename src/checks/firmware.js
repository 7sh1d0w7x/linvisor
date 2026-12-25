// SPDX-License-Identifier: GPL-3.0-or-later
import { lines, plural, TIMEOUT_MS } from "../utils.js";
import { readCache, writeCache, cacheOptions } from "../cache.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { svcCmd } from "../distro.js";
import { envValue } from "../env.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

const FIRMWARE_CACHE_MS = 30 * 60 * 1000;

function cachedOutcome(ttlMs, ctx) {
  const cached = readCache("firmware", ttlMs, cacheOptions(firmware, ctx));
  return cached && typeof cached === "object" && !Array.isArray(cached) && typeof cached.state === "string"
    ? cached
    : null;
}

/**
 * Checks for pending firmware (BIOS/UEFI/device) updates via fwupd.
 * Only read-only commands are used: fwupdmgr get-updates just lists what is
 * available; applying updates is left to the user (and needs a reboot).
 * fwupdmgr talks to the fwupd daemon, which can block for a long time when it
 * is not running — so we check the daemon state first and skip the call.
 */

export const firmware = defineCheck({
  id: "firmware",
  title: "Firmware updates (fwupd)",
  category: "updates",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:command -v fwupdmgr 2>/dev/null (absence = fwupd not installed)",
    "cmd:systemctl is-active fwupd 2>/dev/null",
    "cmd:fwupdmgr get-updates 2>/dev/null",
  ],
  optionalSources: [],
  async run(ctx) {
    const ttlMs = Number(envValue("UPDATES_TTL_MS") || FIRMWARE_CACHE_MS);
    const isTest = process.argv.includes("--test") || process.env.NODE_ENV === "test" || !!process.env.VITEST || !!process.env.NODE_TEST_CONTEXT;
    const useCache = Number.isFinite(ttlMs) && ttlMs > 0 && !isTest;
    if (useCache) {
      const cached = cachedOutcome(ttlMs, ctx);
      if (cached) return cached;
    }
    const findings = [];

    const [daemon, fwupdmgrBin] = await Promise.all([
      ctx.run("systemctl is-active fwupd 2>/dev/null"),
      ctx.run("command -v fwupdmgr 2>/dev/null"),
    ]);

    if (fwupdmgrBin.missing || fwupdmgrBin.timedOut || fwupdmgrBin.truncated) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(fwupdmgrBin)] });
    }
    if (!fwupdmgrBin.stdout.trim()) {
      // Positive absence of fwupdmgr: fwupd is not installed on this machine.
      const outcome = checkOutcome("PASS", { requiredComplete: true });
      if (useCache) writeCache("firmware", outcome, cacheOptions(firmware, ctx));
      return outcome;
    }

    if (!(daemon.ok && daemon.stdout.trim() === "active")) {
      findings.push(finding({
        severity: "info",
        code: "firmware/not-checked",
        title: "Firmware updates not checked",
        detail: "fwupd is not active, or its service state could not be determined, so firmware updates could not be checked.",
        evidence: daemon.stdout.trim() || "fwupd inactive or unknown",
        fix: `Start it with: \`${svcCmd(ctx.dist, "enable-now", "fwupd")}\``,
        confidence: "medium",
      }));
      const outcome = checkOutcome("SKIPPED", {
        reasons: ["POLICY_SKIP"],
        findings,
      });
      if (useCache) writeCache("firmware", outcome, cacheOptions(firmware, ctx));
      return outcome;
    }

    const updates = await ctx.run("fwupdmgr get-updates 2>/dev/null", { timeoutMs: TIMEOUT_MS.DAEMON });

    const text = updates.stdout || "";
    // Pending first: modern fwupd prints a "Devices with no available firmware
    // updates" section even when another device does have one, so checking the
    // no-update headers first would hide a real update.
    const pending = lines(text).filter((l) => /has updates|→/.test(l));
    if (pending.length > 0) {
      findings.push(finding({
        severity: "medium",
        code: "firmware/pending",
        title: `${plural(pending.length, "firmware update")} available`,
        detail: "Firmware updates fix hardware bugs and security issues that packages cannot. They are applied with fwupd; some updates need a reboot to take effect.",
        evidence: pending.slice(0, 4).join("\n"),
        fix: "Apply them with: `sudo fwupdmgr update` (then reboot)",
        confidence: "high",
      }));
      const outcome = checkOutcome("FINDINGS", { findings, requiredComplete: true });
      if (useCache) writeCache("firmware", outcome, cacheOptions(firmware, ctx));
      return outcome;
    }

    // fwupd 2.x no longer says "No updates available": it lists devices with
    // no available update and devices already at the latest version.
    if (
      /no (?:updates?|updatable devices?) available/i.test(text) ||
      /no available firmware updates/i.test(text) ||
      /devices with the latest available firmware version/i.test(text)
    ) {
      findings.push(finding({
        severity: "info",
        code: "firmware/none",
        title: "No pending firmware updates detected",
        detail: "No pending firmware updates were found via fwupd for the devices it supports.",
        evidence: lines(text).slice(0, 2).join("\n"),
        fix: null,
        confidence: "high",
      }));
      const outcome = checkOutcome("FINDINGS", { findings, requiredComplete: true });
      if (useCache) writeCache("firmware", outcome, cacheOptions(firmware, ctx));
      return outcome;
    }

    // fwupdmgr ran but we could not interpret the output — no clean claim.
    return checkOutcome("UNAVAILABLE", {
      reasons: [updates.ok ? "SOURCE_UNREADABLE" : probeFailureReason(updates)],
    });
  },
});
