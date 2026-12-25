// SPDX-License-Identifier: GPL-3.0-or-later
import { test } from "node:test";
import assert from "node:assert/strict";
import { reportSchema } from "../src/schema.js";

test("reportSchema: is a draft-07 schema with the core report shape", () => {
  assert.equal(reportSchema.$schema, "http://json-schema.org/draft-07/schema#");
  assert.equal(reportSchema.type, "object");
  for (const key of ["schemaVersion", "tool", "version", "generatedAt", "findings"]) {
    assert.ok(reportSchema.required.includes(key), `required should include ${key}`);
  }
  assert.equal(reportSchema.properties.schemaVersion.const, 2);
  assert.equal(reportSchema.properties.tool.const, "linvisor");
});

test("reportSchema: finding definition requires check/code/severity/title", () => {
  const finding = reportSchema.definitions.finding;
  for (const key of ["id", "check", "code", "severity", "title"]) {
    assert.ok(finding.required.includes(key), `finding should require ${key}`);
  }
  assert.deepEqual(finding.properties.severity.enum, ["high", "medium", "info"]);
});

test("reportSchema: a real report validates against its own schema", () => {
  // Structural check with the minimal validator: every required key present.
  const report = {
    schemaVersion: 2,
    tool: "linvisor",
    version: "0.1.0",
    generatedAt: "2026-08-18T00:00:00.000Z",
    durationMs: 42,
    score: 85,
    newCount: 1,
    fixedCount: 0,
    counts: { high: 1, medium: 0, info: 2 },
    diffSinceLast: { added: [{ severity: "high", title: "x" }], fixed: [] },
    system: { kind: "laptop" },
    findings: [
      { id: 1, check: "memory", code: "memory/x", dedupeKey: null, severity: "high", title: "x", detail: null, evidence: "e", fix: "f", confidence: "high", isNew: true },
    ],
  };
  for (const key of reportSchema.required) {
    assert.ok(key in report, `report should carry ${key}`);
  }
  assert.equal(reportSchema.properties.findings.items.$ref, "#/definitions/finding");
  assert.equal(reportSchema.properties.system.properties.kind.enum.includes("server"), true);
});

test("reportSchema: documents every optional top-level field the payload carries", () => {
  // Phase 5: the machine channel's contract covers the whole payload.
  for (const key of [
    "nextAction", "cleanStreak", "scoreDelta", "previousScore",
    "lastRunAt", "unchanged", "scoreBreakdown", "durations",
    "diffSinceLast", "historyDisabled", "changeMessage", "skippedChecks",
    "checksAtomicSkipped", "ignoredCount", "scoreStatus", "scoreReasons",
    "assessment", "checkOutcomes", "identity", "catalogVersion", "checkDurations",
    "telemetry",
  ]) {
    assert.ok(key in reportSchema.properties, `schema should document ${key}`);
  }
});

test("reportSchema v2: score can be withheld and the assessment is documented", () => {
  assert.equal(reportSchema.properties.schemaVersion.const, 2);
  assert.ok(reportSchema.properties.score.type.includes("null"), "score must allow null");
  assert.ok(reportSchema.properties.scoreStatus.enum.includes("UNAVAILABLE"));
  assert.ok(reportSchema.properties.assessment.required.includes("counts"));
  assert.ok(reportSchema.properties.checkOutcomes.items.properties.state.enum.includes("UNKNOWN"));
  assert.ok(reportSchema.definitions.finding.properties.provenance.enum.includes("UNVERIFIED"));
  assert.ok(reportSchema.properties.checkErrors.items.properties.reasonCode);
  assert.equal(reportSchema.properties.catalogVersion.type, "string");
  assert.match(reportSchema.properties.catalogVersion.pattern, /0-9a-f/);
});

test("reportSchema: nullable fields allow null where the runtime emits null", () => {
  // pickNextFinding returns null on fixless machines; scoreDelta/previousScore/
  // lastRunAt are null without history. A schema that forbids null would
  // reject honest payloads.
  for (const key of ["nextAction", "scoreDelta", "previousScore", "lastRunAt"]) {
    const t = reportSchema.properties[key].type;
    assert.ok(Array.isArray(t) && t.includes("null"), `${key} must allow null`);
  }
  assert.equal(reportSchema.properties.scoreBreakdown.items.required.includes("penalty"), true);
});

test("reportSchema: telemetry is an optional, versioned additive contract", () => {
  assert.equal("telemetry" in reportSchema.properties, true);
  assert.equal(reportSchema.required.includes("telemetry"), false);
  assert.equal(reportSchema.properties.schemaVersion.const, 2);
  assert.equal(reportSchema.definitions.telemetry.properties.version.const, 1);
  assert.ok(reportSchema.definitions.telemetry.properties.sample);
  assert.ok(reportSchema.definitions.telemetry.properties.performance);
  assert.ok(reportSchema.definitions.telemetry.properties.network);
  assert.deepEqual(reportSchema.definitions.telemetryStatus.enum, [
    "available", "partial", "unavailable", "unsupported", "permission-denied", "stale",
  ]);
});

test("reportSchema: checkDurations documents the dashboard per-check timing entries", () => {
  const prop = reportSchema.properties.checkDurations;
  assert.equal(prop.type, "array");
  assert.equal(prop.items.type, "object");
  assert.ok(prop.items.required.includes("check"));
  assert.ok(prop.items.required.includes("ms"));
  assert.equal(prop.items.properties.ms.minimum, 0);
});
