// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Pro licensing — public side.
 *
 * This repository is the FREE edition. LinVisor Pro ships as a separate,
 * proprietary add-on package ("@linvisor/pro", never published openly);
 * all key signing/verification lives THERE, where the signing secret can
 * actually be kept private. Here we only relay what the installed module
 * reports: without it, this is a fully-functional free product and the
 * premium features simply do not exist (not listed, not run, not gated
 * behind nag screens).
 */
import { proState } from "./pro.js";
import { configuredKey } from "./config.js";

export { configuredKey };

/**
 * True when an installed Pro module says the configured key unlocks it.
 * The module owns verification; with no module installed there is nothing
 * to unlock, by design.
 */
export function isPro() {
  return proInfo().active;
}

function actual(value) {
  return typeof value === "string" ? value : null;
}

function expiry(value) {
  return value === null || typeof value === "string" ? value : null;
}

/**
 * Human-readable license status for `--license` and --self-test.
 * Synchronous on purpose: cli.js awaits loadProModule() once at startup,
 * after which this reflects the module's verdict (or its absence).
 */
export function proInfo() {
  const state = proState();
  if (!state.loaded || !state.licensing) {
    return {
      active: false,
      tier: null,
      sub: null,
      expiresAt: null,
      reason: state.error
        ? `LinVisor Pro module unavailable: ${state.error}`
        : "LinVisor Pro is not installed — it ships as a separate add-on (see README #tiers)",
    };
  }
  const key = configuredKey();
  if (!key) {
    return { active: false, tier: null, sub: null, expiresAt: null, reason: "no license key configured (set LINVISOR_LICENSE or config.licenseKey)" };
  }
  try {
    const result = state.licensing.info(key);
    if (result === null || typeof result !== "object" || Array.isArray(result)
      || typeof result.active !== "boolean") {
      return { active: false, tier: null, sub: null, expiresAt: null, reason: "Pro module returned a malformed license status" };
    }
    return {
      active: result.active,
      tier: actual(result.tier),
      sub: actual(result.sub),
      expiresAt: expiry(result.expiresAt),
      reason: actual(result.reason) ?? (result.active ? null : "license inactive"),
    };
  } catch (err) {
    return { active: false, tier: null, sub: null, expiresAt: null, reason: `Pro module error: ${err?.message || err}` };
  }
}
