// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Tiny TTL cache for slow checks — currently the `updates` check, whose dnf
 * metadata refresh takes seconds. Cache is a bonus, never a dependency: if
 * the file cannot be read or written, checks simply run uncached.
 *
 * Location: ~/.cache/linvisor/<key>.json (override LINVISOR_CACHE).
 * Each cache entry is { at: ISO timestamp, findings: [...], outcome?: {...},
 * fingerprint?, context? }. Entries written by checks carry the check's
 * contract fingerprint and the privilege/distro context that produced them;
 * a changed detection version, source list, uid or distro context invalidates
 * the entry instead of serving a stale result from another identity.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { atomicWrite } from "./fsx.js";
import { cacheDir } from "./paths.js";
import { canonicalJson, checkFingerprint } from "./assessment.js";

export { cacheDir };

export function cacheFile(key) {
  return join(cacheDir(), `${key}.json`);
}

/**
 * Context that changes what a cached check result means: the effective user
 * (root vs non-root probes differ), plus the distro profile passed to checks
 * that choose package-manager commands. Extra keys may be supplied by callers.
 */
export function cacheContext(ctx = {}, extra = {}) {
  return {
    uid: typeof process.getuid === "function" ? process.getuid() : null,
    euid: typeof process.geteuid === "function" ? process.geteuid() : null,
    distro: ctx?.dist?.id ?? null,
    family: ctx?.dist?.family ?? null,
    imageBased: !!ctx?.dist?.imageBased,
    ...extra,
  };
}

/** Options binding a cache entry to one check contract and runtime context. */
export function cacheOptions(check, ctx = {}, extra = {}) {
  return {
    fingerprint: checkFingerprint(check),
    context: cacheContext(ctx, extra),
  };
}

function matchesOptions(data, options = {}) {
  const expectedFingerprint = typeof options?.fingerprint === "string" && options.fingerprint !== ""
    ? options.fingerprint
    : null;
  const hasExpectedContext = options && Object.prototype.hasOwnProperty.call(options, "context") && options.context != null;
  const storedFingerprint = typeof data.fingerprint === "string" && data.fingerprint !== "" ? data.fingerprint : null;
  const storedContext = data.context && typeof data.context === "object" ? data.context : null;

  if (expectedFingerprint) {
    if (storedFingerprint !== expectedFingerprint) return false;
  } else if (storedFingerprint !== null) {
    // A bound entry requires the caller to present the same identity.
    return false;
  }
  if (hasExpectedContext) {
    if (!storedContext || canonicalJson(storedContext) !== canonicalJson(options.context)) return false;
  } else if (storedContext !== null) {
    return false;
  }
  return true;
}

/** Cached value when fresh and matching the expected identity/context; null when absent, stale, corrupt or mismatched.
 * Array writes return findings arrays as before; outcome-envelope writes
 * return the envelope (checks then read state/findings from it). */
export function readCache(key, maxAgeMs, options = {}) {
  try {
    const data = JSON.parse(readFileSync(cacheFile(key), "utf8"));
    if (!data || !Array.isArray(data.findings)) return null;
    const age = Date.now() - new Date(data.at).getTime();
    if (!Number.isFinite(age) || age < 0 || age > maxAgeMs) return null;
    if (!matchesOptions(data, options)) return null;
    if (data.outcome && typeof data.outcome === "object" && typeof data.outcome.state === "string") {
      return data.outcome;
    }
    return data.findings;
  } catch {
    return null;
  }
}

/** Persist findings or an outcome envelope under key. Returns false on any failure (never throws). */
export function writeCache(key, payload, options = {}) {
  const isEnvelope = payload && typeof payload === "object" && !Array.isArray(payload)
    && typeof payload.state === "string" && Array.isArray(payload.findings);
  const meta = {};
  if (typeof options?.fingerprint === "string" && options.fingerprint !== "") meta.fingerprint = options.fingerprint;
  if (options && Object.prototype.hasOwnProperty.call(options, "context") && options.context != null) {
    meta.context = options.context;
  }
  const entry = {
    at: new Date().toISOString(),
    ...meta,
    findings: isEnvelope ? payload.findings : payload,
    ...(isEnvelope ? { outcome: payload } : {}),
  };
  return atomicWrite(cacheFile(key), JSON.stringify(entry));
}
