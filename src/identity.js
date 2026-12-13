// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Evidence identity: profile/applicability version registries.
 *
 * The frozen contract versions the two inputs that decide *what* was measured,
 * independently of the catalog and of the findings:
 *
 *   - PROFILE_VERSIONS: one version per machine profile;
 *   - APPLICABILITY_VERSIONS: one policy version per profile × system class
 *     (mutable vs atomic).
 *
 * Version resolution is explicit and fail-closed: a missing or malformed key is
 * a fatal contract error, never a silent default. Catalog provenance (how many
 * checks exist, which were selected) stays in the assessment counts and is
 * never hashed here: identity is a function of the effective applicable set
 * only, so unrelated catalog changes cannot move it.
 *
 * This module has no I/O. `resolveEvidenceIdentity` reuses the Assessment
 * Core's `applicabilityFingerprint()` so the hash contract has one owner.
 */
import { checkFingerprint, applicabilityFingerprint, hashFingerprint } from "./assessment.js";

/** Frozen profile registry. */
export const PROFILE_VERSIONS = Object.freeze({
  desktop: 1,
  laptop: 1,
  server: 1,
});

/** Frozen applicability-policy registry, per profile and system class. */
export const APPLICABILITY_VERSIONS = Object.freeze({
  desktop: Object.freeze({ mutable: 1, atomic: 1 }),
  laptop: Object.freeze({ mutable: 1, atomic: 1 }),
  server: Object.freeze({ mutable: 1, atomic: 1 }),
});

/**
 * Deterministic catalog provenance: the approved hash of the complete
 * registered catalog, as sorted (id, category) pairs. Registry order and
 * unrelated object fields do not matter; a renamed category or id does.
 * This is NOT an evidence or score identity input and must never be compared
 * as one.
 */
export function catalogFingerprint(checks = []) {
  const pairs = (Array.isArray(checks) ? checks : [])
    .map((c) => [String(c?.id ?? ""), String(c?.category ?? "")])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return hashFingerprint(pairs);
}

const PROFILES = Object.freeze(["desktop", "laptop", "server"]);
const SYSTEM_CLASSES = Object.freeze(["mutable", "atomic"]);

function contractError(message) {
  const err = new Error(message);
  err.code = "IDENTITY_CONTRACT";
  return err;
}

function assertProfile(profileId) {
  if (!PROFILES.includes(profileId)) {
    throw contractError(`unknown profile "${profileId}" — not in PROFILE_VERSIONS`);
  }
}

function positiveInteger(value, label) {
  if (!Number.isInteger(value) || value < 1) {
    throw contractError(`${label} must be a positive integer`);
  }
  return value;
}

/**
 * Resolve the profile version. `registry` exists so tests can prove a missing
 * key is fatal; production callers use the frozen registry.
 */
export function resolveProfileVersion(profileId, registry = PROFILE_VERSIONS) {
  assertProfile(profileId);
  if (!Object.prototype.hasOwnProperty.call(registry, profileId)) {
    throw contractError(`PROFILE_VERSIONS is missing profile "${profileId}"`);
  }
  return positiveInteger(registry[profileId], `PROFILE_VERSIONS["${profileId}"]`);
}

/**
 * Resolve the applicability-policy version for one profile × system class.
 * A missing profile entry or a missing class entry is fatal.
 */
export function resolveApplicabilityPolicyVersion(profileId, systemClass, registry = APPLICABILITY_VERSIONS) {
  assertProfile(profileId);
  if (!SYSTEM_CLASSES.includes(systemClass)) {
    throw contractError(`unknown system class "${systemClass}" — expected mutable or atomic`);
  }
  if (!Object.prototype.hasOwnProperty.call(registry, profileId)) {
    throw contractError(`APPLICABILITY_VERSIONS is missing profile "${profileId}"`);
  }
  const byClass = registry[profileId];
  if (byClass === null || typeof byClass !== "object" || !Object.prototype.hasOwnProperty.call(byClass, systemClass)) {
    throw contractError(`APPLICABILITY_VERSIONS["${profileId}"] is missing system class "${systemClass}"`);
  }
  return positiveInteger(
    byClass[systemClass],
    `APPLICABILITY_VERSIONS["${profileId}"]["${systemClass}"]`
  );
}

/**
 * Build the identity for one run.
 *
 * `checks` must be the effective applicable set: selected, profile-applicable
 * and not skipped by the atomic policy. The resolver never substitutes,
 * fabricates or zero-fills check metadata. Legacy checks without
 * contractVersion/detectionVersion make the identity unavailable instead of
 * crashing ordinary M0 reporting; an unavailable identity carries no
 * fingerprint and no comparability claim.
 */
export function resolveEvidenceIdentity({
  profileId,
  systemClass,
  scopeKind = "FULL",
  checks = [],
} = {}) {
  // Version resolution comes first and is fatal when a registry key is absent.
  const profileVersion = resolveProfileVersion(profileId);
  const applicabilityPolicyVersion = resolveApplicabilityPolicyVersion(profileId, systemClass);
  const versions = { profileId, profileVersion, systemClass, applicabilityPolicyVersion, scopeKind };

  if (!Array.isArray(checks)) {
    throw contractError("checks must be an array of effective applicable checks");
  }

  // Validate metadata with the core's own per-check contract. The first
  // failing check makes the whole identity unavailable: a partial fingerprint
  // would claim comparability the input cannot support.
  const problems = [];
  for (const check of checks) {
    try {
      checkFingerprint(check);
    } catch (err) {
      problems.push({ check: check?.id ?? null, error: err.message });
    }
  }
  if (problems.length > 0) {
    return {
      available: false,
      reason: "MISSING_CHECK_METADATA",
      ...versions,
      // Explicit nulls: known versions are retained, no fingerprint is
      // fabricated, and no consumer can compare this identity by accident.
      setFingerprint: null,
      evidenceIdentity: null,
      scoreIdentity: null,
      selectedSetHash: null,
      checks: checks.map((c) => c?.id ?? null),
      problems,
    };
  }

  const fingerprint = applicabilityFingerprint({
    profileId,
    profileVersion,
    systemClass,
    applicabilityPolicyVersion,
    checks,
    scopeKind,
  });
  return { available: true, ...versions, ...fingerprint };
}
