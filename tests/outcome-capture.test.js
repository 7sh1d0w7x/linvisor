// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * B2.1 — outcome capture inside collectReport().
 *
 * These tests drive the real pipeline with deterministic fake checks and an
 * injected system/profile, so no host probe, command or fixture is touched.
 * They pin the contract that B2.2/B2.3 will consume:
 *   - one terminal outcome per selected check;
 *   - legacy arrays are UNKNOWN (empty included), never PASS;
 *   - a throw is ERROR, a real deadline is TIMEOUT, an invalid return is
 *     INVALID_RESULT; a message that merely looks like a timeout is not one;
 *   - invalid findings do not erase their valid siblings;
 *   - selected/applicable/attempted/completed reconcile.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { collectReport } from "../src/cli.js";
import { loadThresholds } from "../src/thresholds.js";

const SYSTEM = { osRelease: { id: "fedora" }, immutable: false, kind: "desktop" };
const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

function fakeCheck(id, extra = {}) {
  return {
    id,
    title: id,
    category: "test",
    appliesTo: ["desktop", "laptop", "server"],
    async run() {
      return [];
    },
    ...extra,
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

function assertCountsReconcile(assessment) {
  const c = assessment.counts;
  assert.equal(c.catalogued, c.selected + c.unrequested + c.explicitlyExcluded,
    "catalogued = selected + unrequested + explicitlyExcluded");
  assert.equal(c.selected, c.applicable + c.notApplicable,
    "selected = applicable + notApplicable");
  assert.equal(c.applicable, c.attempted + c.skipped + c.aborted,
    "applicable = attempted + skipped + aborted");
  assert.equal(c.attempted,
    c.pass + c.withFindings + c.partial + c.error + c.timeout
      + c.unavailable + c.invalidResult + c.unknown,
    "attempted = sum of terminal attempts");
  assert.equal(c.completed, c.pass + c.withFindings,
    "completed = pass + withFindings");
}

test("outcome capture: a legacy empty array is UNKNOWN, never PASS", async () => {
  const report = await collect({ checks: [fakeCheck("empty")] });
  assert.equal(report.checkOutcomes.length, 1);
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.check, "empty");
  assert.equal(outcome.state, "UNKNOWN");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["LEGACY_NO_COMPLETENESS_CLAIM"]);
  assert.deepEqual(outcome.findings, []);

  const c = report.assessment.counts;
  assert.equal(c.pass, 0, "an empty legacy array must not be inferred as PASS");
  assert.equal(c.completed, 0);
  assert.equal(c.unknown, 1);
  assert.equal(report.assessment.status, "INCOMPLETE");
  assert.equal(report.assessment.coverage, "UNKNOWN");
  assertCountsReconcile(report.assessment);
});

test("outcome capture: invalid findings do not erase valid siblings", async (t) => {
  // The existing report pipeline warns on stderr about the dropped sibling;
  // keep the test output clean without changing that behaviour.
  t.mock.method(console, "error", () => {});
  const good = { severity: "info", code: "test/good", title: "A valid finding" };
  const bad = { severity: "catastrophic", title: "A malformed finding" };
  const report = await collect({
    checks: [fakeCheck("mixed", { async run() { return [good, bad]; } })],
  });

  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "INVALID_RESULT");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["INVALID_FINDING"]);
  assert.equal(outcome.findingsCount, 1, "the valid sibling survives");
  assert.equal(outcome.invalidFindingCount, 1, "the invalid sibling is counted");
  assert.equal(outcome.findings[0].code, "test/good");
  assert.equal(outcome.findings[0].check, "mixed", "outcome findings keep check identity");
  assert.equal(outcome.findings[0].provenance, "UNVERIFIED");
  assert.equal(report.findings.length, 1, "the report still carries the valid finding");
  assert.equal(report.findings[0].code, "test/good");
  assert.equal(report.checkErrors.length, 1, "exactly one checkErrors entry for the invalid check");
  assert.equal(report.checkErrors[0].reasonCode, "INVALID_FINDING");
  assert.match(report.checkErrors[0].error, /malformed finding/);
});

test("outcome capture: a thrown check is ERROR and keeps the checkErrors shape", async () => {
  const report = await collect({
    checks: [fakeCheck("boom", { async run() { throw new Error("kaboom"); } })],
  });
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "ERROR");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["CHECK_THREW"]);
  assert.deepEqual(outcome.findings, []);
  assert.deepEqual(report.checkErrors, [{ check: "boom", error: "kaboom", reasonCode: "CHECK_THREW" }],
    "checkErrors carries the message and the stable reason code");
  assert.equal(report.assessment.counts.error, 1);
  assertCountsReconcile(report.assessment);
});

test("outcome capture: a thrown falsy value is still ERROR", async () => {
  const report = await collect({
    checks: [fakeCheck("throw-null", { async run() { throw null; } })],
  });
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "ERROR", "throw null is a throw, not an invalid return");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["CHECK_THREW"]);
  assert.deepEqual(report.checkErrors, [{ check: "throw-null", error: "null", reasonCode: "CHECK_THREW" }]);
});

test("outcome capture: a lookalike timeout message is still ERROR", async () => {
  const report = await collect({
    checks: [fakeCheck("mimic", {
      // Same text withDeadline-style deadlines use. It must NOT be trusted:
      // only the runner's own deadline tag may produce TIMEOUT.
      async run() { throw new Error("check mimic timed out after 45s"); },
    })],
  });
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "ERROR", "timeout must not be inferred from message text");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["CHECK_THREW"]);
  assert.equal(report.assessment.counts.timeout, 0);
});

test("outcome capture: a confirmed deadline expiry is TIMEOUT", async (t) => {
  // The real cap is 45s; fake only the timer so the deadline can be observed
  // deterministically without making the suite wait.
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const pending = collect({
    checks: [fakeCheck("slow", { run: () => new Promise(() => {}) })],
  });
  t.mock.timers.tick(45000);
  const report = await pending;

  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "TIMEOUT");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["CHECK_DEADLINE"]);
  assert.deepEqual(outcome.findings, []);
  assert.equal(report.checkErrors.length, 1, "a timeout stays visible in checkErrors");
  assert.match(report.checkErrors[0].error, /timed out after 45s/);
  assert.equal(report.assessment.counts.timeout, 1);
  assert.equal(report.assessment.counts.completed, 0);
  assertCountsReconcile(report.assessment);
});

test("outcome capture: an invalid return type is INVALID_RESULT, not a throw", async () => {
  const report = await collect({
    checks: [fakeCheck("bad-return", { async run() { return "not-an-array"; } })],
  });
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "INVALID_RESULT");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["INVALID_RETURN_TYPE"]);
  assert.deepEqual(outcome.findings, []);
  assert.equal(report.findings.length, 0);
  assert.equal(report.checkErrors.length, 1);
  assert.match(report.checkErrors[0].error, /invalid result/i);
  assert.equal(report.checkErrors[0].check, "bad-return");
  assert.equal(report.assessment.counts.invalidResult, 1);
  assertCountsReconcile(report.assessment);
});

test("outcome capture: exactly one outcome per selected check, no duplicates", async () => {
  const checks = [
    fakeCheck("empty"),
    fakeCheck("boom", { async run() { throw new Error("kaboom"); } }),
    fakeCheck("bad-return", { async run() { return 42; } }),
    fakeCheck("with-findings", {
      async run() {
        return [{ severity: "medium", code: "test/fault", title: "Fault" }];
      },
    }),
  ];
  const report = await collect({ checks });
  const ids = report.checkOutcomes.map((o) => o.check);
  assert.deepEqual(ids, checks.map((c) => c.id), "outcomes follow selection order");
  assert.equal(new Set(ids).size, ids.length, "no check may have two terminal outcomes");
  assert.equal(report.checkOutcomes.length, report.assessment.counts.selected);

  assert.deepEqual(report.checkOutcomes.map((o) => o.state),
    ["UNKNOWN", "ERROR", "INVALID_RESULT", "UNKNOWN"]);
  const c = report.assessment.counts;
  assert.equal(c.attempted, 4);
  assert.equal(c.completed, 0, "legacy arrays claim no completeness");
  assert.equal(c.unknown, 2);
  assert.equal(c.error, 1);
  assert.equal(c.invalidResult, 1);
  assertCountsReconcile(report.assessment);
});

test("catalog accounting: a FULL run selects the complete catalog before applicability", async () => {
  let laptopRuns = 0;
  const checks = [
    fakeCheck("desktop-a", { appliesTo: ["desktop"] }),
    fakeCheck("desktop-b", { appliesTo: ["desktop"] }),
    fakeCheck("laptop-only", {
      appliesTo: ["laptop"],
      async run() { laptopRuns += 1; return []; },
    }),
  ];
  const report = await collect({ checks });
  const c = report.assessment.counts;

  assert.equal(report.assessment.scopeKind, "FULL");
  assert.equal(c.catalogued, 3, "the complete registered catalog is counted");
  assert.equal(c.selected, 3, "selection happens before applicability");
  assert.equal(c.applicable, 2);
  assert.equal(c.notApplicable, 1);
  assert.equal(c.unrequested, 0);
  assert.equal(c.explicitlyExcluded, 0);
  assert.equal(laptopRuns, 0, "a selected but inapplicable check must not execute");
  assert.deepEqual(report.checkOutcomes.map((o) => [o.check, o.state]), [
    ["desktop-a", "UNKNOWN"],
    ["desktop-b", "UNKNOWN"],
    ["laptop-only", "NOT_APPLICABLE"],
  ]);
  assert.deepEqual(report.checkOutcomes[2].reasons.map((r) => r.code), ["NOT_APPLICABLE_PROFILE"]);
  assertCountsReconcile(report.assessment);
});

test("catalog accounting: a SUBSET run still counts the complete registered catalog", async () => {
  const runs = { laptop: 0, server: 0 };
  const checks = [
    fakeCheck("desktop-a", { appliesTo: ["desktop"] }),
    fakeCheck("desktop-b", { appliesTo: ["desktop"] }),
    fakeCheck("laptop-only", {
      appliesTo: ["laptop"],
      async run() { runs.laptop += 1; return []; },
    }),
    fakeCheck("server-only", {
      appliesTo: ["server"],
      async run() { runs.server += 1; return []; },
    }),
  ];
  const report = await collect({ checks, checkIds: ["laptop-only"] });
  const c = report.assessment.counts;

  assert.equal(report.assessment.scopeKind, "SUBSET");
  assert.equal(c.catalogued, 4, "the complete catalog is the denominator, not the profile subset");
  assert.equal(c.selected, 1);
  assert.equal(c.unrequested, 3);
  assert.equal(c.explicitlyExcluded, 0);
  assert.equal(c.notApplicable, 1);
  assert.equal(c.applicable, 0);
  assert.equal(report.assessment.coverage, "EMPTY");

  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.check, "laptop-only");
  assert.equal(outcome.state, "NOT_APPLICABLE");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["NOT_APPLICABLE_PROFILE"]);
  assert.deepEqual(runs, { laptop: 0, server: 0 }, "unrequested and inapplicable checks never execute");
  assert.equal(report.checksRun, 0);
  assertCountsReconcile(report.assessment);
});

test("catalog accounting: --exclude-check is SUBSET and the excluded check never executes", async () => {
  let laptopRuns = 0;
  const checks = [
    fakeCheck("desktop-a", { appliesTo: ["desktop"] }),
    fakeCheck("desktop-b", { appliesTo: ["desktop"] }),
    fakeCheck("laptop-only", {
      appliesTo: ["laptop"],
      async run() { laptopRuns += 1; return []; },
    }),
    fakeCheck("server-only", { appliesTo: ["server"] }),
  ];
  const report = await collect({ checks, excludeCheckIds: ["laptop-only"] });
  const c = report.assessment.counts;

  assert.equal(report.assessment.scopeKind, "SUBSET");
  assert.equal(c.catalogued, 4);
  assert.equal(c.selected, 3, "the complete catalog minus the explicit exclusion");
  assert.equal(c.explicitlyExcluded, 1);
  assert.equal(c.unrequested, 0);
  assert.equal(laptopRuns, 0, "an explicitly excluded check never executes");
  assert.deepEqual(report.checkOutcomes.map((o) => [o.check, o.state]), [
    ["desktop-a", "UNKNOWN"],
    ["desktop-b", "UNKNOWN"],
    ["server-only", "NOT_APPLICABLE"],
  ]);
  assert.equal(report.checkOutcomes.some((o) => o.check === "laptop-only"), false,
    "an explicitly excluded check has no outcome");
  assertCountsReconcile(report.assessment);
});

test("catalog accounting: an explicit exclusion overrides a request", async () => {
  let laptopRuns = 0;
  const checks = [
    fakeCheck("desktop-a", { appliesTo: ["desktop"] }),
    fakeCheck("laptop-only", {
      appliesTo: ["laptop"],
      async run() { laptopRuns += 1; return []; },
    }),
    fakeCheck("server-only", { appliesTo: ["server"] }),
  ];
  const report = await collect({
    checks,
    checkIds: ["laptop-only"],
    excludeCheckIds: ["laptop-only"],
  });
  const c = report.assessment.counts;

  assert.equal(report.assessment.scopeKind, "SUBSET");
  assert.equal(c.catalogued, 3);
  assert.equal(c.selected, 0, "the exclusion removes the requested check");
  assert.equal(c.explicitlyExcluded, 1);
  assert.equal(c.unrequested, 2);
  assert.equal(c.applicable, 0);
  assert.equal(report.assessment.coverage, "EMPTY");
  assert.deepEqual(report.checkOutcomes, []);
  assert.equal(laptopRuns, 0);
  assertCountsReconcile(report.assessment);
});

test("canonical findings: validated, deduplicated, non-ignored findings survive story aggregation", async () => {
  const checks = [
    fakeCheck("services", {
      async run() {
        return [{ severity: "medium", code: "services/failed", title: "Services failed" }];
      },
    }),
    fakeCheck("timers", {
      async run() {
        return [{ severity: "medium", code: "timers/broken", title: "Timers broken" }];
      },
    }),
    fakeCheck("disk", {
      async run() {
        return [
          { severity: "medium", code: "disk/full", title: "Disk is full" },
          { severity: "info", code: "disk/ignored", title: "Ignored disk notice" },
        ];
      },
    }),
  ];
  const report = await collect({ checks, ignorePatterns: ["Ignored disk notice"] });

  assert.deepEqual(report.canonicalFindings.map((f) => f.code),
    ["services/failed", "timers/broken", "disk/full"]);
  assert.equal(report.canonicalFindings.some((f) => f.code === "disk/ignored"), false,
    "ignored findings are not canonical");
  assert.equal(report.canonicalFindings.some((f) => f.story !== undefined), false,
    "canonical findings are withheld before story aggregation");

  assert.ok(report.findings.some((f) => f.code === "story/services"),
    "the display set folds the two services findings into one story");
  assert.equal(report.findings.some((f) => f.code === "services/failed"), false);
  assert.equal(report.findings.some((f) => f.code === "timers/broken"), false);
  assert.ok(report.findings.some((f) => f.code === "disk/full"),
    "unrelated findings stay in the display set");
});

test("assessment scope: an atomic skip is NOT_APPLICABLE, documented and not run", async () => {
  let runs = 0;
  const atomicSystem = { ...SYSTEM, immutable: true };
  const report = await collect({
    system: atomicSystem,
    checks: [fakeCheck("atomic-only", {
      skipOnAtomic: true,
      atomicReason: "Meaningless on an immutable system.",
      async run() { runs += 1; return []; },
    })],
  });

  assert.equal(runs, 0, "an atomic-inapplicable check must not run");
  assert.equal(report.checksRun, 0);
  assert.equal(report.checksAtomicSkipped, 1);
  assert.equal(report.skippedChecks.length, 1);
  assert.equal(report.skippedChecks[0].id, "atomic-only");
  assert.equal(report.skippedChecks[0].reason, "Meaningless on an immutable system.");

  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "NOT_APPLICABLE");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["NOT_APPLICABLE_ATOMIC"]);
  assert.equal(report.assessment.counts.notApplicable, 1);
  assert.equal(report.assessment.coverage, "EMPTY");
  assertCountsReconcile(report.assessment);
});

test("outcome capture: assessment and outcomes are exposed on the internal report", async () => {
  const report = await collect({ checks: [fakeCheck("empty")] });
  assert.ok(report.assessment && typeof report.assessment === "object");
  assert.ok(Array.isArray(report.checkOutcomes));
  assert.ok(Array.isArray(report.canonicalFindings));
  assert.equal(report.assessment.scopeKind, "FULL");
  assert.equal(report.assessment.counts.selected, report.checkOutcomes.length);
});
