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

/** Stable entitlement identifiers for the existing Pro execution capabilities. */
export const PRO_ENTITLEMENTS = Object.freeze({
  AUTOMATED_ALERTS: "alerting",
  HEARTBEAT: "heartbeat",
  DAEMON_EXECUTION: "daemon-execution",
  INTERVAL_MONITORING: "interval-monitoring",
  ADVANCED_AI_REPORTING: "advanced-ai",
});

const KNOWN_ENTITLEMENTS = new Set(Object.values(PRO_ENTITLEMENTS));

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

function normalizedEntitlements(value) {
  if (!Array.isArray(value)) return [];
  if (!value.every((item) => typeof item === "string" && item.length > 0)) return [];
  return [...value];
}

/**
 * Human-readable license status for `--license` and --self-test.
 * Synchronous on purpose: cli.js awaits loadProModule() once at startup,
 * after which this reflects the module's verdict (or its absence).
 *
 * `entitlements` is copied only from a structurally valid string array;
 * unknown names are harmless data and never grant a known feature here.
 */
export function proInfo() {
  const state = proState();
  if (!state.loaded || !state.licensing) {
    return {
      active: false,
      tier: null,
      sub: null,
      expiresAt: null,
      entitlements: [],
      reason: state.error
        ? `LinVisor Pro module unavailable: ${state.error}`
        : "LinVisor Pro is not installed — it ships as a separate add-on (see README #tiers)",
    };
  }
  const key = configuredKey();
  if (!key) {
    return { active: false, tier: null, sub: null, expiresAt: null, entitlements: [], reason: "no license key configured (set LINVISOR_LICENSE or config.licenseKey)" };
  }
  try {
    const result = state.licensing.info(key);
    if (result === null || typeof result !== "object" || Array.isArray(result)
      || typeof result.active !== "boolean") {
      return { active: false, tier: null, sub: null, expiresAt: null, entitlements: [], reason: "Pro module returned a malformed license status" };
    }
    return {
      active: result.active,
      tier: actual(result.tier),
      sub: actual(result.sub),
      expiresAt: expiry(result.expiresAt),
      entitlements: normalizedEntitlements(result.entitlements),
      reason: actual(result.reason) ?? (result.active ? null : "license inactive"),
    };
  } catch (err) {
    return { active: false, tier: null, sub: null, expiresAt: null, entitlements: [], reason: `Pro module error: ${err?.message || err}` };
  }
}

function normalizeRequiredEntitlements(required) {
  const list = Array.isArray(required) ? required : [required];
  if (list.length === 0) return null;
  const unique = [];
  for (const entitlement of list) {
    if (typeof entitlement !== "string" || !KNOWN_ENTITLEMENTS.has(entitlement)) return null;
    if (!unique.includes(entitlement)) unique.push(entitlement);
  }
  return unique;
}

/**
 * Centralized feature authorization boundary.
 *
 * Access requires BOTH a valid active license (`proInfo().active`) AND every
 * requested known entitlement explicitly present in the verified status.
 * Tier alone never grants access; missing/malformed lists grant nothing.
 * Never returns the license key. `expiresAt` is exposed so long-running
 * operations can wake at expiry instead of polling continuously.
 */
export function featureAuthorization(required) {
  const needed = normalizeRequiredEntitlements(required);
  if (!needed) {
    return {
      allowed: false,
      expiresAt: null,
      reason: "unknown or invalid entitlement",
      entitlements: [],
      missing: [],
    };
  }
  const info = proInfo();
  if (info.active !== true) {
    return {
      allowed: false,
      expiresAt: null,
      reason: info.reason || "Pro license is not active",
      entitlements: [],
      missing: needed,
    };
  }
  if (typeof info.tier !== "string" || info.tier.length === 0) {
    return {
      allowed: false,
      expiresAt: null,
      reason: "Pro license status is malformed",
      entitlements: [],
      missing: needed,
    };
  }
  if (info.expiresAt !== null
    && (typeof info.expiresAt !== "string" || !Number.isFinite(Date.parse(info.expiresAt)))) {
    return {
      allowed: false,
      expiresAt: null,
      reason: "Pro license status is malformed",
      entitlements: [],
      missing: needed,
    };
  }
  if (info.expiresAt !== null && Date.parse(info.expiresAt) <= Date.now()) {
    return {
      allowed: false,
      expiresAt: info.expiresAt,
      reason: "license expired",
      entitlements: [...info.entitlements],
      missing: needed,
    };
  }
  if (!Array.isArray(info.entitlements)
    || !info.entitlements.every((item) => typeof item === "string" && item.length > 0)) {
    return {
      allowed: false,
      expiresAt: null,
      reason: "Pro license entitlements are malformed",
      entitlements: [],
      missing: needed,
    };
  }
  const missing = needed.filter((entitlement) => !info.entitlements.includes(entitlement));
  if (missing.length > 0) {
    return {
      allowed: false,
      expiresAt: info.expiresAt,
      reason: `license does not include required entitlement: ${missing.join(", ")}`,
      entitlements: [...info.entitlements],
      missing,
    };
  }
  return {
    allowed: true,
    expiresAt: info.expiresAt,
    reason: null,
    entitlements: [...info.entitlements],
    missing: [],
  };
}

/** Boolean form of featureAuthorization(). */
export function isFeatureAuthorized(required) {
  return featureAuthorization(required).allowed;
}

/**
 * Delay before the next authorization check for a long-running operation.
 * Sleep only until the next scheduled cycle or the license expiry, whichever
 * comes first; no continuous polling is needed.
 */
export function authorizationWaitMs(intervalMs, expiresAt, nowMs = Date.now()) {
  if (!Number.isFinite(intervalMs) || intervalMs <= 0) return 0;
  if (typeof expiresAt !== "string" || expiresAt === "") return intervalMs;
  const end = Date.parse(expiresAt);
  if (!Number.isFinite(end) || !Number.isFinite(nowMs)) return intervalMs;
  return Math.max(0, Math.min(intervalMs, end - nowMs));
}
