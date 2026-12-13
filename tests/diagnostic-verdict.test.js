// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * B2.3 — internal diagnostic verdict (R1 contract alignment).
 *
 * Drives the real collectReport() with deterministic fake checks (some with
 * contract metadata, some legacy) and no host probes. PASS/FINDINGS envelopes
 * must now pass the evidence/metadata audit before they can make an assessment
 * COMPLETE. Scoring keeps the displayed-findings semantics; exit uses canonical
 * pre-story findings.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { collectReport } from "../src/cli.js";
import { buildDiagnosticVerdict, VERDICT_GAPS } from "../src/verdict.js";
import { score } from "../src/history.js";
import { loadThresholds } from "../src/thresholds.js";

const SYSTEM = { osRelease: { id: "fedora" }, immutable: false, kind: "desktop" };
const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

const PASS = { state: "PASS", evidence: { requiredComplete: true } };
const findingsResult = (findings) => ({
  state: "FINDINGS",
  findings,
  evidence: { requiredComplete: true },
});

/** Check with the full audited metadata contract. */
function auditedCheck(id, result, extra = {}) {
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
      return typeof result === "function" ? result() : result;
    },
    ...extra,
  };
}

/** Legacy check: array result, no contract metadata. */
function legacyCheck(id, result) {
  return {
    id,
    title: id,
    category: "test",
    appliesTo: ["desktop", "laptop", "server"],
    async run() {
      return typeof result === "function" ? result() : result;
    },
  };
}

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

const HIGH = (code, title) => ({ severity: "high", code, title });
const MEDIUM = (code, title) => ({ severity: "medium", code, title });
const INFO = { severity: "info", code: "legacy/info", title: "An informational finding" };

test("verdict: T03-08 internal verdict is INCOMPLETE/FULL/UNKNOWN with frozen reasons and exit 3", async () => {
  const report = await collect({
    checks: [legacyCheck("boom", () => { throw new Error("kaboom"); })],
  });
  const verdict = report.verdict;

  assert.equal(report.assessment.status, "INCOMPLETE");
  assert.equal(report.assessment.scopeKind, "FULL");
  assert.equal(report.assessment.coverage, "UNKNOWN");
  assert.equal(verdict.score, null);
  assert.notEqual(typeof verdict.score, "number");
  assert.equal(verdict.scoreStatus, "UNAVAILABLE");
  assert.deepEqual(verdict.scoreBreakdown, []);
  assert.deepEqual(verdict.scoreReasons,
    ["CHECK_ERROR", "NO_COMPLETED_EVIDENCE", "NO_SCORING_EVIDENCE"]);
  assert.equal(verdict.exitCode, 3);
  assert.equal(verdict.authoritative, false);
  assert.equal(verdict.contractGap, null);
});

test("verdict: legacy UNKNOWN with valid findings stays non-authoritative; findings decide exit", async () => {
  const medium = await collect({ checks: [legacyCheck("legacy", [MEDIUM("legacy/medium", "Medium finding")])] });
  assert.equal(medium.assessment.status, "INCOMPLETE");
  assert.equal(medium.assessment.coverage, "UNKNOWN");
  assert.equal(medium.verdict.score, null);
  assert.equal(medium.verdict.scoreStatus, "WITHHELD");
  assert.deepEqual(medium.verdict.scoreReasons, ["LEGACY_UNKNOWN", "NO_COMPLETED_EVIDENCE"]);
  assert.equal(medium.verdict.exitCode, 1, "a canonical MEDIUM finding still exits 1");

  const info = await collect({ checks: [legacyCheck("legacy", [INFO])] });
  assert.equal(info.verdict.score, null);
  assert.deepEqual(info.verdict.scoreReasons, ["LEGACY_UNKNOWN", "NO_COMPLETED_EVIDENCE"]);
  assert.equal(info.verdict.exitCode, 3, "no HIGH/MEDIUM and INCOMPLETE exits 3");
});

test("verdict: COMPLETE SUBSET is withheld with SUBSET_SCOPE", async () => {
  const pass = await collect({
    checks: [auditedCheck("a", PASS), auditedCheck("b", PASS)],
    checkIds: ["a"],
  });
  assert.equal(pass.assessment.status, "COMPLETE");
  assert.equal(pass.assessment.scopeKind, "SUBSET");
  assert.equal(pass.verdict.score, null);
  assert.equal(pass.verdict.scoreStatus, "WITHHELD");
  assert.deepEqual(pass.verdict.scoreReasons, ["SUBSET_SCOPE"]);
  assert.deepEqual(pass.verdict.scoreBreakdown, []);
  assert.equal(pass.verdict.exitCode, 0);

  const high = await collect({
    checks: [auditedCheck("high", findingsResult([HIGH("disk/full", "Disk full")]))],
    checkIds: ["high"],
  });
  assert.equal(high.assessment.status, "COMPLETE");
  assert.equal(high.assessment.scopeKind, "SUBSET");
  assert.equal(high.verdict.score, null);
  assert.deepEqual(high.verdict.scoreReasons, ["SUBSET_SCOPE"]);
  assert.equal(high.verdict.exitCode, 1, "SUBSET scope does not hide a canonical HIGH finding");
});

test("verdict: COMPLETE FULL with audited evidence is authoritative", async () => {
  const clean = await collect({
    checks: [auditedCheck("a", PASS), auditedCheck("b", PASS)],
  });
  assert.equal(clean.assessment.status, "COMPLETE");
  assert.equal(clean.assessment.scopeKind, "FULL");
  assert.equal(clean.assessment.coverage, "FULL");
  assert.equal(clean.identity.available, true);
  assert.equal(clean.verdict.scoreStatus, "AUTHORITATIVE");
  assert.equal(clean.verdict.score, 100);
  assert.deepEqual(clean.verdict.scoreBreakdown, []);
  assert.deepEqual(clean.verdict.scoreReasons, []);
  assert.equal(clean.verdict.exitCode, 0);

  const withFinding = await collect({
    checks: [
      auditedCheck("disk", findingsResult([HIGH("disk/full", "Disk full")])),
      auditedCheck("other", PASS),
    ],
  });
  assert.equal(withFinding.assessment.status, "COMPLETE");
  assert.equal(withFinding.verdict.scoreStatus, "AUTHORITATIVE");
  assert.equal(withFinding.verdict.score, score(withFinding.findings));
  assert.equal(withFinding.verdict.scoreBreakdown.length, withFinding.findings.length);
  assert.notEqual(withFinding.verdict.score, 100);
  assert.equal(withFinding.verdict.exitCode, 1);
});

test("verdict: unsupported completeness claims cannot produce COMPLETE or authorize scoring", async (t) => {
  t.mock.method(console, "error", () => {});

  // 1. PASS envelope from a legacy check: no audited metadata.
  const noMetadata = await collect({
    checks: [legacyCheck("legacy-pass", { state: "PASS", evidence: { requiredComplete: true } })],
  });
  assert.equal(noMetadata.assessment.status, "INCOMPLETE");
  assert.equal(noMetadata.assessment.counts.invalidResult, 1);
  assert.equal(noMetadata.verdict.score, null);
  assert.equal(noMetadata.verdict.scoreStatus, "UNAVAILABLE");
  assert.deepEqual(noMetadata.verdict.scoreReasons,
    ["INVALID_RESULT", "NO_COMPLETED_EVIDENCE", "NO_SCORING_EVIDENCE"]);
  assert.equal(noMetadata.verdict.exitCode, 3);
  assert.match(noMetadata.checkErrors[0].error, /without audited check metadata/);

  // 2. PASS envelope that does not claim required evidence complete.
  const unverified = await collect({
    checks: [auditedCheck("pass-unverified", { state: "PASS", evidence: { requiredComplete: false } })],
  });
  assert.equal(unverified.assessment.status, "INCOMPLETE");
  assert.equal(unverified.assessment.counts.partial, 1);
  assert.equal(unverified.checkOutcomes[0].state, "PARTIAL");
  assert.equal(unverified.verdict.score, null);
  assert.deepEqual(unverified.verdict.scoreReasons,
    ["PARTIAL_EVIDENCE", "NO_COMPLETED_EVIDENCE", "NO_SCORING_EVIDENCE"]);
  assert.equal(unverified.verdict.contractGap, null);

  // 3. PASS envelope with findings: contradictory completeness claim.
  const passWithFindings = await collect({
    checks: [auditedCheck("pass-with-findings", {
      state: "PASS",
      findings: [HIGH("disk/full", "Disk full")],
      evidence: { requiredComplete: true },
    })],
  });
  assert.equal(passWithFindings.assessment.status, "INCOMPLETE");
  assert.equal(passWithFindings.assessment.counts.invalidResult, 1);
  assert.match(passWithFindings.checkErrors[0].error, /PASS envelope declared findings/);

  // 4. FINDINGS envelope with no valid finding.
  const emptyFindings = await collect({
    checks: [auditedCheck("empty-findings", findingsResult([]))],
  });
  assert.equal(emptyFindings.assessment.status, "INCOMPLETE");
  assert.equal(emptyFindings.assessment.counts.invalidResult, 1);
  assert.match(emptyFindings.checkErrors[0].error, /contained no valid finding/);
});

test("verdict: malformed siblings are INVALID_RESULT, not PARTIAL, and keep valid siblings", async (t) => {
  t.mock.method(console, "error", () => {});
  const report = await collect({
    checks: [auditedCheck("mixed", findingsResult([
      MEDIUM("mixed/good", "A valid finding"),
      { severity: "catastrophic", title: "An invalid finding" },
    ]))],
  });

  assert.equal(report.assessment.status, "INCOMPLETE");
  assert.equal(report.assessment.counts.invalidResult, 1);
  assert.equal(report.assessment.counts.partial, 0, "PARTIAL is reserved for incomplete evidence");
  assert.equal(report.checkOutcomes[0].state, "INVALID_RESULT");
  assert.deepEqual(report.checkOutcomes[0].reasons.map((r) => r.code), ["INVALID_FINDING"]);
  assert.equal(report.checkOutcomes[0].invalidFindingCount, 1);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].code, "mixed/good");
  assert.equal(report.findings[0].provenance, "UNVERIFIED");
  assert.equal(report.checkErrors.length, 1);
  assert.equal(report.checkErrors[0].reasonCode, "INVALID_FINDING");
  assert.equal(report.verdict.score, null);
  assert.equal(report.verdict.scoreStatus, "WITHHELD");
  assert.deepEqual(report.verdict.scoreReasons, ["INVALID_RESULT", "NO_COMPLETED_EVIDENCE"]);
});

test("verdict: canonical findings drive exit while displayed findings drive scoring", async () => {
  const report = await collect({
    checks: [
      auditedCheck("services", findingsResult([HIGH("services/failed", "Services failed")])),
      auditedCheck("timers", findingsResult([MEDIUM("timers/broken", "Timers broken")])),
    ],
  });

  assert.equal(report.assessment.status, "COMPLETE");
  assert.equal(report.assessment.scopeKind, "FULL");
  assert.equal(report.canonicalFindings.length, 2, "canonical keeps both members");
  assert.equal(report.findings.length, 1, "the display set folds them into one story");
  assert.equal(report.findings[0].code, "story/services");
  assert.equal(report.findings[0].severity, "high", "the story retains the maximum severity");

  assert.equal(report.verdict.exitCode, 1);
  assert.equal(report.verdict.score, score(report.findings),
    "the authoritative score keeps displayed-findings semantics");
  assert.equal(report.verdict.scoreBreakdown.length, report.findings.length,
    "authoritative breakdown reconciles with displayed findings");
  assert.notEqual(report.verdict.score, score(report.canonicalFindings),
    "story folding changes the score, as approved");
});

test("verdict: defensive gap branches never return empty score reasons", () => {
  const assessment = { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { completed: 1, applicable: 1 }, abortKind: null };
  const outcomes = [{ state: "PASS", evidenceComplete: true }];

  const identityGap = buildDiagnosticVerdict({
    assessment,
    identity: { available: false },
    outcomes,
    canonicalFindings: [],
    score: 100,
    scoreBreakdown: [],
  });
  assert.equal(identityGap.score, null);
  assert.deepEqual(identityGap.scoreReasons, ["INVALID_RESULT"]);
  assert.equal(identityGap.contractGap, VERDICT_GAPS.IDENTITY_UNAVAILABLE);
  assert.equal(identityGap.exitCode, 0);

  const evidenceGap = buildDiagnosticVerdict({
    assessment,
    identity: { available: true },
    outcomes: [{ state: "PASS", evidenceComplete: false }],
    canonicalFindings: [],
    score: 100,
    scoreBreakdown: [],
  });
  assert.equal(evidenceGap.score, null);
  assert.deepEqual(evidenceGap.scoreReasons, ["PARTIAL_EVIDENCE"]);
  assert.equal(evidenceGap.contractGap, VERDICT_GAPS.UNVERIFIED_EVIDENCE);
});

test("verdict: no usable assessment exits 2 and never invents a score", () => {
  const verdict = buildDiagnosticVerdict({});
  assert.equal(verdict.score, null);
  assert.equal(verdict.scoreStatus, "UNAVAILABLE");
  assert.deepEqual(verdict.scoreReasons, []);
  assert.deepEqual(verdict.scoreBreakdown, []);
  assert.equal(verdict.exitCode, 2);
  assert.equal(verdict.authoritative, false);
  assert.equal(verdict.contractGap, VERDICT_GAPS.NO_USABLE_ASSESSMENT);
});
