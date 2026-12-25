// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * B2.3 — single internal diagnostic verdict.
 *
 * One place decides whether this run may carry an authoritative numeric score
 * and what its process exit code is. The decision vocabulary is the Assessment
 * Core's: `scoreEligibility()` owns score authorization and `exitCodeFor()`
 * owns exit precedence. This module adds only the frozen inputs the core does
 * not inspect:
 *
 *   - `identity.available` — audited profile/applicability metadata;
 *   - `outcomes[].evidenceComplete` — verified evidence for completed checks.
 *
 * Both are fail-closed. A COMPLETE FULL run with missing identity or
 * unverified evidence cannot be authorized. The frozen score-reason registry
 * has no code for either condition, so such a verdict is returned WITHHELD
 * with an empty reason list and a separate internal `contractGap` marker; the
 * public contract for that state is deliberately left open (see B2.3 report).
 *
 * The CLI, JSON report payload, history entries and dashboard consume the
 * resulting assessment/verdict; the fail-closed rules above are part of the
 * public contract, not just an internal helper.
 */
import { scoreEligibility, exitCodeFor } from "./assessment.js";

const VERIFIED_STATES = new Set(["PASS", "FINDINGS"]);

export const VERDICT_GAPS = Object.freeze({
  IDENTITY_UNAVAILABLE: "IDENTITY_UNAVAILABLE",
  UNVERIFIED_EVIDENCE: "UNVERIFIED_EVIDENCE",
  NO_USABLE_ASSESSMENT: "NO_USABLE_ASSESSMENT",
  INTERNAL_CONTRADICTION: "INTERNAL_CONTRADICTION",
});

/** Every applicable outcome must be completed from verified evidence. */
function evidenceVerified(outcomes) {
  return outcomes.every((outcome) =>
    outcome.state === "NOT_APPLICABLE"
    || (VERIFIED_STATES.has(outcome.state) && outcome.evidenceComplete === true));
}

/**
 * Build the internal verdict.
 *
 * `score` and `scoreBreakdown` keep the approved DISPLAYED-findings semantics
 * (the existing history/scoring arithmetic, after story aggregation); this
 * module never recomputes penalties. `canonicalFindings` alone drives the exit
 * code, so story presentation cannot change exit precedence.
 */
export function buildDiagnosticVerdict({
  assessment,
  identity,
  outcomes,
  canonicalFindings,
  score = null,
  scoreBreakdown = [],
} = {}) {
  // No usable assessment is a fatal pipeline failure, not an assessment
  // result: the caller must exit 2 rather than invent completeness.
  if (!assessment || !Array.isArray(outcomes) || !Array.isArray(canonicalFindings)) {
    return {
      score: null,
      scoreStatus: "UNAVAILABLE",
      scoreBreakdown: [],
      scoreReasons: [],
      exitCode: 2,
      authoritative: false,
      contractGap: VERDICT_GAPS.NO_USABLE_ASSESSMENT,
    };
  }

  const exitCode = exitCodeFor({ assessment, canonicalFindings });
  const completeFull = assessment.status === "COMPLETE" && assessment.scopeKind === "FULL";

  if (completeFull) {
    const audited = identity?.available === true;
    const verified = evidenceVerified(outcomes);
    if (!audited || !verified) {
      // scoreEligibility() would authorize this run (it only sees assessment
      // shape). The frozen reason registry cannot express identity/evidence
      // failure, so fail closed explicitly instead of silently assigning
      // authority or inventing a score reason.
      // Source-side validation (captureEnvelope) makes this branch
      // unreachable for a COMPLETE FULL assessment. Keep it fail-closed, and
      // use existing vocabulary only: an unaudited result is INVALID_RESULT,
      // incomplete evidence is PARTIAL_EVIDENCE. Never invent a reason code
      // and never return a withheld verdict with an empty reason list.
      return {
        score: null,
        scoreStatus: "WITHHELD",
        scoreBreakdown: [],
        scoreReasons: [audited ? "PARTIAL_EVIDENCE" : "INVALID_RESULT"],
        exitCode,
        authoritative: false,
        contractGap: !audited
          ? VERDICT_GAPS.IDENTITY_UNAVAILABLE
          : VERDICT_GAPS.UNVERIFIED_EVIDENCE,
      };
    }
  }

  const result = scoreEligibility({
    assessment,
    findings: canonicalFindings,
    score,
    scoreBreakdown,
  });
  if (completeFull && result.scoreStatus !== "AUTHORITATIVE") {
    // COMPLETE+FULL must authorize; anything else is an internal contract
    // contradiction. Fail closed instead of publishing a contradictory verdict.
    return {
      score: null,
      scoreStatus: "WITHHELD",
      scoreBreakdown: [],
      scoreReasons: ["INVALID_RESULT"],
      exitCode,
      authoritative: false,
      contractGap: VERDICT_GAPS.INTERNAL_CONTRADICTION,
    };
  }
  return {
    ...result,
    exitCode,
    authoritative: result.scoreStatus === "AUTHORITATIVE",
    contractGap: null,
  };
}
