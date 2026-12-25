// SPDX-License-Identifier: GPL-3.0-or-later
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * rpm-ostree deployment health, for image-based systems (Silverblue, Kinoite,
 * Bazzite, CoreOS, bootc hosts that still use rpm-ostree).
 *
 * Two facts matter and neither is visible from `updates`:
 *
 *  - an update can be **staged** and waiting for a reboot. The system is not
 *    running it yet, so "up to date" in the report and "the fix is not active"
 *    are both true at once.
 *  - the **booted image can be old** — a machine that never reboots (a kiosk, a
 *    server) keeps running a deployment from months ago while newer ones exist.
 *
 * Read-only: `rpm-ostree status --json` needs no privileges.
 */

const STATUS = "rpm-ostree status --json 2>/dev/null";
const DAY_MS = 86400000;

function daysSince(unixSeconds) {
  if (!Number.isFinite(unixSeconds) || unixSeconds <= 0) return null;
  return Math.floor((Date.now() - unixSeconds * 1000) / DAY_MS);
}

export const ostree = defineCheck({
  id: "ostree",
  title: "Image deployment health",
  category: "updates",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:command -v rpm-ostree 2>/dev/null (absence = not an rpm-ostree host)",
    "cmd:rpm-ostree status --json 2>/dev/null",
  ],
  optionalSources: [],
  async run(ctx) {
    const bin = await ctx.run("command -v rpm-ostree 2>/dev/null");
    if (bin.missing || bin.timedOut || bin.truncated) {
      return checkOutcome("UNAVAILABLE", {
        reasons: [probeFailureReason(bin)],
      });
    }
    if (!bin.ok || !bin.stdout.trim()) {
      // Positive absence of rpm-ostree: this host does not use image deployments.
      return checkOutcome("PASS", { requiredComplete: true });
    }

    const res = await ctx.run(STATUS);
    if (res.missing) return checkOutcome("UNAVAILABLE", { reasons: ["MISSING_TOOL"] });
    if (!res.ok || !res.stdout.trim().startsWith("{")) {
      return checkOutcome("UNAVAILABLE", {
        reasons: [res.ok ? "SOURCE_UNREADABLE" : probeFailureReason(res)],
      });
    }

    let deployments = [];
    try {
      deployments = JSON.parse(res.stdout).deployments || [];
    } catch {
      return checkOutcome("UNAVAILABLE", { reasons: ["SOURCE_UNREADABLE"] });
    }
    if (!Array.isArray(deployments) || deployments.length === 0) {
      return checkOutcome("UNAVAILABLE", { reasons: ["SOURCE_UNREADABLE"] });
    }

    const booted = deployments.find((d) => d.booted) || null;
    const staged = deployments.find((d) => d.staged) || null;

    if (staged) {
      const bootedVersion = booted?.version || "unknown";
      const stagedVersion = staged.version || "unknown";
      // rpm-ostree can stage a deployment whose version string is unchanged:
      // a layered-package change, an override, or a rebuild. Calling that an
      // "image update" is misleading; the reboot advice is the same.
      const sameVersion = stagedVersion !== "" && bootedVersion !== "unknown" && stagedVersion === bootedVersion;
      return checkOutcome("FINDINGS", {
        requiredComplete: true,
        findings: [finding({
          severity: "info",
          code: "ostree/staged",
          title: sameVersion
            ? "A new deployment is staged — reboot to apply"
            : `New deployment ${stagedVersion} is staged — reboot to apply`,
          detail: sameVersion
            ? `A new deployment with the same image version (${bootedVersion}) is staged. It may contain layered packages, overrides, or a rebuild of the same image; none of it is active until the reboot, so "up to date" and "not applied" are both true here.`
            : `A different deployment (${stagedVersion}) is staged while the system is still running ${bootedVersion}. It may be an update or a rollback; until the reboot, changes in the staged deployment are not active — "up to date" and "not applied" can both be true here.`,
          evidence: `booted: ${bootedVersion}\nstaged: ${stagedVersion || "unknown"}`,
          fix: "Reboot when convenient: `systemctl reboot`. On a server, `sudo rpm-ostree apply-live` can apply parts of the update without a reboot, but a reboot is the supported path.",
          confidence: "high",
        })],
      });
    }

    if (!booted) {
      return checkOutcome("UNAVAILABLE", { reasons: ["SOURCE_UNREADABLE"] });
    }

    const age = daysSince(booted.timestamp);
    const limit = ctx.thresholds.ostreeStaleDays ?? 30;
    if (age !== null && age > limit) {
      return checkOutcome("FINDINGS", {
        requiredComplete: true,
        findings: [finding({
          severity: "medium",
          code: "ostree/stale",
          title: `Booted image is ${age} days old`,
          detail: `The running deployment was created ${age} days ago and nothing newer is staged. Image-based systems only change on reboot, so a machine that stays up keeps running an old image — including old kernel, drivers, and security fixes.`,
          evidence: `booted: ${booted.version || "unknown"} · ${age} days old`,
          fix: "Update and reboot: `sudo rpm-ostree upgrade && systemctl reboot`. If the machine must not reboot, check whether an update is available first with `rpm-ostree upgrade --check`.",
          confidence: "high",
        })],
      });
    }

    return checkOutcome("PASS", { requiredComplete: true });
  },
});
