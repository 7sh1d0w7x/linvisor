// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * JSON Schema (draft-07) for `linvisor --json` output, schemaVersion 2.
 * `linvisor --schema` prints this document, so fleet servers, monitoring
 * integrations, and CI pipelines can validate reports before consuming them.
 *
 * Versioning policy: ADDITIVE changes — new optional properties, never a
 * new requirement and never a narrowed type — do NOT bump schemaVersion.
 * Consumers must ignore unknown properties; producers must keep every
 * emitted top-level key documented here (enforced by
 * tests/output-drift.test.js). Incompatible shape changes bump the version
 * and update this document in the same change.
 */
import { PRODUCT_NAME, SLUG } from "./brand.js";

export const reportSchema = {
  $schema: "http://json-schema.org/draft-07/schema#",
  title: `${PRODUCT_NAME} report`,
  description: `Output of \`${SLUG} --json\` (schemaVersion 2).`,
  type: "object",
  required: ["schemaVersion", "tool", "version", "generatedAt", "findings"],
  properties: {
    schemaVersion: { const: 2 },
    tool: { const: SLUG },
    version: { type: "string", description: "linvisor package version" },
    generatedAt: { type: "string", format: "date-time" },
    durationMs: { type: "number", minimum: 0 },
    durations: {
      type: "object",
      description: "per-check wall-clock milliseconds; present only with --profile",
      additionalProperties: { type: "number", minimum: 0 },
    },
    newCount: { type: "integer", minimum: 0 },
    fixedCount: { type: "integer", minimum: 0 },
    unchanged: { type: "integer", minimum: 0, description: "top-level mirror of diffSinceLast.unchanged (current findings also present in the previous run)" },
    ignoredCount: { type: "integer", minimum: 0, description: "findings hidden by ignore patterns this run" },
    checksRun: { type: "integer", minimum: 0, description: "how many checks actually ran" },
    checksSkipped: { type: "integer", minimum: 0, description: "checks skipped by appliesTo gating (full runs only)" },
    score: { type: ["integer", "null"], minimum: 0, maximum: 100, description: "numeric only when scoreStatus is AUTHORITATIVE; null otherwise" },
    scoreStatus: { enum: ["AUTHORITATIVE", "WITHHELD", "UNAVAILABLE"] },
    scoreReasons: {
      type: "array",
      description: "deterministic reasons from the frozen registry, in canonical order; empty only for an authoritative score",
      items: {
        enum: [
          "SUBSET_SCOPE", "PARTIAL_EVIDENCE", "CHECK_ERROR", "CHECK_TIMEOUT",
          "CHECK_UNAVAILABLE", "INVALID_RESULT", "CHECK_SKIPPED",
          "RUN_ABORTED_BEFORE_START", "RUN_ABORTED_MID_RUN", "LEGACY_UNKNOWN",
          "NO_APPLICABLE_CHECKS", "NO_COMPLETED_EVIDENCE", "NO_SCORING_EVIDENCE",
        ],
      },
    },
    catalogVersion: { type: "string", pattern: "^[0-9a-f]{32}$", description: "deterministic hash of sorted catalog (id, category) pairs; independent of evidence/score identity" },
    assessment: {
      type: "object",
      required: ["status", "scopeKind", "coverage", "counts"],
      properties: {
        status: { enum: ["COMPLETE", "INCOMPLETE"] },
        scopeKind: { enum: ["FULL", "SUBSET"] },
        coverage: { enum: ["EMPTY", "UNKNOWN", "PARTIAL", "FULL"] },
        abortKind: { type: ["string", "null"] },
        counts: {
          type: "object",
          additionalProperties: { type: "integer", minimum: 0 },
          properties: {
            catalogued: { type: "integer", minimum: 0 },
            selected: { type: "integer", minimum: 0 },
            unrequested: { type: "integer", minimum: 0 },
            explicitlyExcluded: { type: "integer", minimum: 0 },
            applicable: { type: "integer", minimum: 0 },
            notApplicable: { type: "integer", minimum: 0 },
            attempted: { type: "integer", minimum: 0 },
            completed: { type: "integer", minimum: 0 },
            pass: { type: "integer", minimum: 0 },
            withFindings: { type: "integer", minimum: 0 },
            partial: { type: "integer", minimum: 0 },
            error: { type: "integer", minimum: 0 },
            timeout: { type: "integer", minimum: 0 },
            unavailable: { type: "integer", minimum: 0 },
            invalidResult: { type: "integer", minimum: 0 },
            unknown: { type: "integer", minimum: 0 },
            skipped: { type: "integer", minimum: 0 },
            aborted: { type: "integer", minimum: 0 },
          },
        },
      },
    },
    checkOutcomes: {
      type: "array",
      description: "exactly one terminal outcome per selected check",
      items: {
        type: "object",
        required: ["check", "state", "reasons", "findings", "findingsCount", "invalidFindingCount", "evidenceComplete"],
        properties: {
          check: { type: ["string", "null"] },
          state: {
            enum: ["PASS", "FINDINGS", "PARTIAL", "ERROR", "TIMEOUT", "UNAVAILABLE", "INVALID_RESULT", "UNKNOWN", "SKIPPED", "ABORTED", "NOT_APPLICABLE"],
          },
          reasons: { type: "array", items: { type: "object" } },
          findings: { type: "array", items: { $ref: "#/definitions/outcomeFinding" } },
          findingsCount: { type: "integer", minimum: 0 },
          invalidFindingCount: { type: "integer", minimum: 0 },
          evidenceComplete: { type: "boolean" },
        },
      },
    },
    identity: {
      type: "object",
      description: "profile/applicability versions and effective-set evidence identity; fingerprint fields are null when unavailable",
      properties: {
        available: { type: "boolean" },
        profileId: { enum: ["desktop", "laptop", "server"] },
        profileVersion: { type: "integer", minimum: 1 },
        systemClass: { enum: ["mutable", "atomic"] },
        applicabilityPolicyVersion: { type: "integer", minimum: 1 },
        scopeKind: { enum: ["FULL", "SUBSET"] },
        setFingerprint: { type: ["string", "null"] },
        evidenceIdentity: { type: ["string", "null"] },
        scoreIdentity: { type: ["string", "null"] },
        selectedSetHash: { type: ["string", "null"] },
        reason: { type: "string" },
        checks: { type: "array", items: { type: ["string", "null"] } },
        problems: { type: "array", items: { type: "object" } },
      },
    },
    scoreBreakdown: {
      type: "array",
      description: "per-finding penalty behind the health score, in finding order; info findings are listed with penalty 0. `100 − Σpenalty === score` holds by construction.",
      items: {
        type: "object",
        required: ["severity", "penalty"],
        properties: {
          code: { type: ["string", "null"], description: "stable finding code, or null when the source carried none" },
          severity: { enum: ["high", "medium", "info"] },
          title: { type: ["string", "null"] },
          penalty: { type: "integer", minimum: 0 },
        },
      },
    },
    scoreDelta: { type: ["integer", "null"], description: "score minus the previous run's score; null when there is no history or history is disabled (can be negative)" },
    previousScore: { type: ["integer", "null"], minimum: 0, description: "the most recent stored run's score, or null" },
    lastRunAt: { type: ["string", "null"], format: "date-time", description: "when the previous recorded run happened, or null" },
    cleanStreak: { type: "integer", minimum: 0, description: "consecutive trailing clean runs including this one; 0 when this run has high/medium findings or history is off" },
    checkErrors: {
      type: "array",
      description: "checks that threw while running; the run continued without them",
      items: {
        type: "object",
        required: ["check", "error"],
        properties: {
          check: { type: "string" },
          error: { type: "string" },
          reasonCode: { type: "string", description: "stable outcome reason, e.g. CHECK_THREW or CHECK_DEADLINE" },
        },
      },
    },
    counts: {
      type: "object",
      properties: {
        high: { type: "integer", minimum: 0 },
        medium: { type: "integer", minimum: 0 },
        info: { type: "integer", minimum: 0 },
      },
    },
    diffSinceLast: {
      type: "object",
      properties: {
        added: { type: "array", items: { $ref: "#/definitions/briefFinding" } },
        fixed: { type: "array", items: { $ref: "#/definitions/briefFinding" } },
        unchanged: { type: "integer", minimum: 0, description: "current findings whose key also appeared in the previous run" },
        firstRun: { type: "boolean", description: "true when there was no previous run to compare against, so added/fixed/unchanged are all zero" },
      },
    },
    historyDisabled: {
      type: "boolean",
      description: "true when --no-history / LINVISOR_NO_HISTORY suppressed history read+write this run",
    },
    changeMessage: {
      type: ["string", "null"],
      description: "human one-liner summarizing the change since the last run, or null when nothing changed",
    },
    nextAction: {
      type: ["object", "null"],
      description: "the ▶ START HERE pick as data — highest-severity finding that comes with a fix; the dashboard renders this instead of recomputing. null when nothing has a fix.",
      required: ["severity", "title"],
      properties: {
        code: { type: ["string", "null"] },
        severity: { enum: ["high", "medium", "info"] },
        title: { type: "string" },
        fix: { type: ["string", "null"] },
      },
    },
    skippedChecks: {
      type: "array",
      description: "checks that were intentionally skipped (not failed) with a reason — e.g. not applicable on an immutable system",
      items: {
        type: "object",
        required: ["id", "title", "reason"],
        properties: {
          id: { type: "string" },
          title: { type: "string" },
          reason: { type: "string" },
        },
      },
    },
    checksAtomicSkipped: {
      type: "integer",
      minimum: 0,
      description: "checks skipped because they do not apply to an immutable/atomic system",
    },
    system: {
      type: "object",
      properties: {
        distro: { type: "string" },
        family: { type: "string" },
        kind: { enum: ["desktop", "laptop", "server"] },
        kernel: { type: "string" },
        cores: { type: ["integer", "string"], description: "CPU core count (string when nproc is unavailable)" },
        uptime: { type: "string" },
        arch: { type: ["string", "null"], description: "machine architecture from uname -m" },
        hostname: { type: ["string", "null"], description: "system hostname (local-only detail, also surfaced in alerts)" },
        cpuModel: { type: ["string", "null"], description: "CPU model name from /proc/cpuinfo" },
        memTotalBytes: { type: ["integer", "null"], description: "total RAM in bytes from /proc/meminfo" },
        desktop: { type: ["string", "null"], description: "desktop environment from XDG_CURRENT_DESKTOP/DESKTOP_SESSION" },
        sessionType: { type: ["string", "null"], description: "session type from XDG_SESSION_TYPE (wayland/x11/tty…)" },
        immutable: { type: "boolean" },
        imageBased: { type: "boolean" },
        hasSystemd: { type: "boolean", description: "true when the running init is systemd (/run/systemd/system exists); some fix commands are systemd-only and are withheld when false" },
        atomicVariant: { type: ["string", "null"], description: "specific atomic variant (bazzite, silverblue, ...) or null" },
        osRelease: {
          type: "object",
          description: "parsed /etc/os-release key/value pairs, as emitted by the runtime",
          additionalProperties: { type: "string" },
        },
        atomic: {
          type: "object",
          description: "structured immutable/atomic profile so consumers adapt once",
          properties: {
            immutable: { type: "boolean" },
            imageBased: { type: "boolean" },
            bootc: { type: "boolean" },
            variant: { type: ["string", "null"] },
            pkg: { type: "string" },
          },
        },
      },
    },
    findings: { type: "array", items: { $ref: "#/definitions/finding" } },
  },
  definitions: {
    finding: {
      type: "object",
      required: ["id", "check", "code", "severity", "title"],
      properties: {
        id: { type: "integer", minimum: 1 },
        check: { type: "string", description: "which check produced this finding" },
        code: { type: "string", description: "stable machine key for scripting and ignore rules" },
        dedupeKey: { type: "string", description: "root cause shared with another check's finding" },
        severity: { enum: ["high", "medium", "info"] },
        title: { type: "string" },
        detail: { type: ["string", "null"] },
        evidence: { type: ["string", "null"] },
        fix: { type: ["string", "null"] },
        confidence: { enum: ["high", "medium", "low"] },
        isNew: { type: "boolean" },
        provenance: {
          enum: ["VERIFIED", "UNVERIFIED"],
          description: "VERIFIED only for audited envelope evidence; legacy arrays and partial/invalid results are UNVERIFIED",
        },
        story: {
          type: ["string", "null"],
          description: "correlation story this finding belongs to (memory, disk, services), even when it did not fold",
        },
        urgency: {
          enum: ["now", "watch", "fyi"],
          description: "whether a human has to act now; derived from severity and code, never from wording",
        },
        children: {
          type: "array",
          description: "findings folded into a correlated story (story/* codes only)",
          items: { $ref: "#/definitions/finding" },
        },
      },
    },
    outcomeFinding: {
      type: "object",
      required: ["check", "code", "severity", "title"],
      properties: {
        check: { type: "string" },
        code: { type: "string" },
        dedupeKey: { type: "string" },
        severity: { enum: ["high", "medium", "info"] },
        title: { type: "string" },
        detail: { type: ["string", "null"] },
        evidence: { type: ["string", "null"] },
        fix: { type: ["string", "null"] },
        confidence: { enum: ["high", "medium", "low"] },
        provenance: { enum: ["VERIFIED", "UNVERIFIED"] },
      },
    },
    briefFinding: {
      type: "object",
      required: ["severity", "title"],
      properties: {
        severity: { enum: ["high", "medium", "info"] },
        title: { type: "string" },
        code: { type: "string", description: "stable identity used for new/fixed change detection" },
      },
    },
  },
};
