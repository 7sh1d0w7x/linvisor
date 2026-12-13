// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * B2.2 — applicability versions and evidence identity.
 *
 * The version registries are the frozen contract; identity is reused from the
 * Assessment Core (no second hash implementation). Integration tests drive the
 * real collectReport() with injected systems and deterministic fake checks, so
 * no host probe runs.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  PROFILE_VERSIONS,
  APPLICABILITY_VERSIONS,
  resolveProfileVersion,
  resolveApplicabilityPolicyVersion,
  resolveEvidenceIdentity,
  catalogFingerprint,
} from "../src/identity.js";
import { collectReport } from "../src/cli.js";
import { loadThresholds } from "../src/thresholds.js";

const PROFILES = ["desktop", "laptop", "server"];
const CLASSES = ["mutable", "atomic"];

function check(id, extra = {}) {
  return {
    id,
    title: id,
    category: "test",
    appliesTo: ["desktop", "laptop", "server"],
    contractVersion: 1,
    detectionVersion: 1,
    requiredSources: [],
    optionalSources: [],
    async run() {
      return [];
    },
    ...extra,
  };
}

const SYSTEM = { osRelease: { id: "fedora" }, immutable: false, kind: "desktop" };
const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

function collect(overrides = {}) {
  return collectReport({
    checkIds: [],
    excludeCheckIds: [],
    ignorePatterns: [],
    ignoreCodes: [],
    thresholds: loadThresholds({}),
    run: async () => ({ ok: true, code: 0, stdout: "", stderr: "" }),
    system: SYSTEM,
    profile: PROFILE,
    ...overrides,
  });
}

test("version registries cover every profile and system class with frozen integers", () => {
  assert.ok(Object.isFrozen(PROFILE_VERSIONS));
  assert.ok(Object.isFrozen(APPLICABILITY_VERSIONS));
  assert.deepEqual({ ...PROFILE_VERSIONS }, { desktop: 1, laptop: 1, server: 1 });
  for (const profile of PROFILES) {
    assert.ok(Object.isFrozen(APPLICABILITY_VERSIONS[profile]), `${profile} registry must be frozen`);
    assert.equal(resolveProfileVersion(profile), 1);
    for (const systemClass of CLASSES) {
      assert.equal(resolveApplicabilityPolicyVersion(profile, systemClass), 1);
    }
  }
});

test("missing or malformed registry keys are fatal contract errors", () => {
  assert.throws(
    () => resolveProfileVersion("desktop", {}),
    /PROFILE_VERSIONS is missing profile "desktop"/
  );
  assert.throws(
    () => resolveProfileVersion("plan9"),
    /unknown profile "plan9"/
  );
  assert.throws(
    () => resolveProfileVersion("desktop", { desktop: 0 }),
    /PROFILE_VERSIONS\["desktop"\] must be a positive integer/
  );
  assert.throws(
    () => resolveApplicabilityPolicyVersion("desktop", "mutable", {}),
    /APPLICABILITY_VERSIONS is missing profile "desktop"/
  );
  assert.throws(
    () => resolveApplicabilityPolicyVersion("desktop", "mutable", { desktop: {} }),
    /APPLICABILITY_VERSIONS\["desktop"\] is missing system class "mutable"/
  );
  assert.throws(
    () => resolveApplicabilityPolicyVersion("desktop", "quantum"),
    /unknown system class "quantum"/
  );
  assert.throws(
    () => resolveApplicabilityPolicyVersion("desktop", "atomic", { desktop: { atomic: 0 } }),
    /APPLICABILITY_VERSIONS\["desktop"\]\["atomic"\] must be a positive integer/
  );
});

test("catalog fingerprint is deterministic, order-independent and category-sensitive", () => {
  const a = catalogFingerprint([{ id: "a", category: "system" }, { id: "b", category: "security" }]);
  const b = catalogFingerprint([{ id: "b", category: "security" }, { id: "a", category: "system" }]);
  assert.equal(a, b, "registry order must not matter");
  assert.match(a, /^[0-9a-f]{32}$/);
  assert.notEqual(a, catalogFingerprint([{ id: "a", category: "system" }, { id: "b", category: "hardware" }]));
  assert.notEqual(a, catalogFingerprint([{ id: "a", category: "system" }, { id: "c", category: "security" }]));
});

test("catalog fingerprint: fixed golden vector pins the serialization", () => {
  const catalog = [
    { id: "memory", category: "hardware" },
    { id: "disk", category: "system" },
    { id: "services", category: "system" },
  ];
  assert.equal(catalogFingerprint(catalog), "314706585337a3429bfcad8fe7d3dee6");
  assert.equal(catalogFingerprint([...catalog].reverse()), "314706585337a3429bfcad8fe7d3dee6");
});

test("evidence identity reuses the Assessment Core golden vector", () => {
  // Same check inputs and versions as tests/assessment.test.js: no new hash
  // constants, and the core remains the only fingerprint implementation.
  const memory = check("memory", {
    requiredSources: ["cmd:free", "proc:meminfo"],
    optionalSources: ["cmd:sensors"],
  });
  const disk = check("disk", { detectionVersion: 2, requiredSources: ["cmd:df"] });
  const identity = resolveEvidenceIdentity({
    profileId: "server",
    systemClass: "mutable",
    scopeKind: "FULL",
    checks: [memory, disk],
  });

  assert.equal(identity.available, true);
  assert.equal(identity.profileVersion, 1);
  assert.equal(identity.applicabilityPolicyVersion, 1);
  assert.equal(identity.setFingerprint, "8b179970de7ca57e25336b330a6e7ad2");
  assert.equal(identity.evidenceIdentity, "df8d638210e2082028c3739e26d44987");
  assert.equal(identity.scoreIdentity, "aea08bca6cf658fb66799ff0b766e94c");
  assert.equal(identity.selectedSetHash, null);
});

test("FULL and SUBSET expose different scoring scopes", () => {
  const base = { profileId: "laptop", systemClass: "atomic", checks: [check("memory")] };
  const full = resolveEvidenceIdentity({ ...base, scopeKind: "FULL" });
  const subset = resolveEvidenceIdentity({ ...base, scopeKind: "SUBSET" });

  assert.equal(typeof full.scoreIdentity, "string");
  assert.equal(full.selectedSetHash, null);
  assert.equal(subset.scoreIdentity, null);
  assert.equal(subset.selectedSetHash, subset.setFingerprint);
  assert.notEqual(subset.evidenceIdentity, full.evidenceIdentity);
});

test("legacy check metadata makes identity unavailable without fabricating a hash", () => {
  const legacy = { id: "legacy", title: "Legacy", async run() { return []; } };
  const identity = resolveEvidenceIdentity({
    profileId: "desktop",
    systemClass: "mutable",
    scopeKind: "FULL",
    checks: [legacy],
  });

  assert.equal(identity.available, false);
  assert.equal(identity.reason, "MISSING_CHECK_METADATA");
  assert.deepEqual(identity.checks, ["legacy"]);
  assert.equal(identity.problems.length, 1);
  assert.match(identity.problems[0].error, /contractVersion is required/);
  // Explicit nulls, not missing keys: known metadata is retained and no hash
  // can be compared by accident.
  assert.equal(identity.setFingerprint, null);
  assert.equal(identity.evidenceIdentity, null);
  assert.equal(identity.scoreIdentity, null);
  assert.equal(identity.selectedSetHash, null);
  assert.equal(identity.catalogVersion, undefined, "catalog provenance stays outside identity");
});

test("collectReport: legacy metadata does not crash ordinary M0 reporting", async () => {
  const legacy = {
    id: "legacy",
    title: "Legacy",
    category: "test",
    appliesTo: ["desktop", "laptop", "server"],
    async run() {
      return [{ severity: "info", code: "legacy/note", title: "A legacy finding" }];
    },
  };
  const report = await collect({ checks: [legacy] });

  assert.equal(report.identity.available, false);
  assert.equal(report.identity.reason, "MISSING_CHECK_METADATA");
  assert.equal(report.identity.scoreIdentity, null);
  assert.equal(report.identity.evidenceIdentity, null);
  assert.equal(report.catalogVersion, catalogFingerprint([{ id: "legacy", category: "test" }]),
    "catalog provenance is the top-level deterministic hash, independent of identity");
  assert.equal(report.assessment.counts.selected, 1);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].check, "legacy");
});

test("collectReport: FULL and SUBSET identities use the effective applicable set", async () => {
  const a = check("a");
  const b = check("b");
  const full = await collect({ checks: [a, b] });
  const subset = await collect({ checks: [a, b], checkIds: ["a"] });

  assert.equal(full.identity.available, true);
  assert.equal(full.identity.scopeKind, "FULL");
  assert.equal(typeof full.identity.scoreIdentity, "string");
  assert.equal(full.identity.selectedSetHash, null);

  assert.equal(subset.identity.scopeKind, "SUBSET");
  assert.equal(subset.identity.scoreIdentity, null);
  assert.equal(subset.identity.selectedSetHash, subset.identity.setFingerprint);
  assert.notEqual(subset.identity.evidenceIdentity, full.identity.evidenceIdentity);
});

test("collectReport: atomic-skipped checks are outside the evidence set", async () => {
  const normal = check("normal");
  const atomicSkip = check("atomic-skip", { skipOnAtomic: true });
  const atomicSystem = { ...SYSTEM, immutable: true };

  const atomic = await collect({ checks: [normal, atomicSkip], system: atomicSystem });
  const mutable = await collect({ checks: [normal, atomicSkip] });
  const mutableWithout = await collect({ checks: [normal] });

  assert.equal(atomic.identity.available, true);
  assert.equal(atomic.identity.systemClass, "atomic");
  assert.notEqual(atomic.identity.setFingerprint, mutable.identity.setFingerprint,
    "the atomic-skipped check must leave the effective set");
  assert.equal(atomic.identity.setFingerprint, mutableWithout.identity.setFingerprint,
    "the atomic effective set is exactly the runnable checks");
  assert.notEqual(atomic.identity.evidenceIdentity, mutableWithout.identity.evidenceIdentity,
    "system class remains an identity input");
});

test("collectReport: unrelated catalog and inapplicable changes cannot move identity", async () => {
  const a = check("a");
  const serverOnly = check("server-only", { appliesTo: ["server"], contractVersion: 3, detectionVersion: 9 });
  const base = await collect({ checks: [a] });
  // Registration order reversed and an inapplicable check added: catalog
  // provenance changes, evidence identity must not.
  const wider = await collect({ checks: [serverOnly, a] });

  assert.equal(wider.identity.available, true);
  assert.equal(wider.identity.evidenceIdentity, base.identity.evidenceIdentity);
  assert.equal(wider.identity.setFingerprint, base.identity.setFingerprint);
  assert.equal(wider.assessment.counts.catalogued, 2, "catalog provenance is tracked separately");
  assert.notEqual(wider.assessment.counts.catalogued, base.assessment.counts.catalogued);

  // Changing the inapplicable check's metadata is equally irrelevant.
  const changedServer = check("server-only", { appliesTo: ["server"], contractVersion: 99, detectionVersion: 99 });
  const afterUnrelatedChange = await collect({ checks: [a, changedServer] });
  assert.equal(afterUnrelatedChange.identity.evidenceIdentity, base.identity.evidenceIdentity);

  // Changing an effective check does move it.
  const aV2 = check("a", { detectionVersion: 2 });
  const bumped = await collect({ checks: [aV2] });
  assert.notEqual(bumped.identity.evidenceIdentity, base.identity.evidenceIdentity);
});
