// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * B2.4 consumer safety — deterministic, no host probes.
 *
 * Pins the public contract that every consumer relies on:
 *   - per-finding provenance (VERIFIED only for audited envelopes);
 *   - no numeric/clean claims from an incomplete assessment;
 *   - history only compares authoritative COMPLETE FULL runs;
 *   - reports/plain/markdown agree on withheld scores.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { spawnSync } from "node:child_process";

import { collectReport } from "../src/cli.js";
import { renderPlain, renderReport } from "../src/report.js";
import { renderMarkdown } from "../src/markdown.js";
import { dedupe } from "../src/dedupe.js";
import {
  saveRun,
  loadHistory,
  isComparableRun,
  comparableRuns,
  previousScore,
  diffSinceLast,
  cleanStreak,
  latestEvidenceRun,
  scoreComparableRuns,
  SCORING_VERSION,
} from "../src/history.js";
import { loadThresholds } from "../src/thresholds.js";

const SYSTEM = { osRelease: { id: "fedora" }, immutable: false, kind: "desktop" };
const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

function audited(id, result) {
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
      return result;
    },
  };
}

function legacy(id, result) {
  return {
    id,
    title: id,
    category: "test",
    appliesTo: ["desktop", "laptop", "server"],
    async run() {
      return result;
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

const MEDIUM = (code, title) => ({ severity: "medium", code, title });
const HIGH = (code, title) => ({ severity: "high", code, title });
const envelope = (findings) => ({
  state: "FINDINGS",
  findings,
  evidence: { requiredComplete: true },
});

test("provenance: legacy arrays are UNVERIFIED, audited envelopes are VERIFIED", async () => {
  const report = await collect({
    checks: [
      audited("audited", envelope([MEDIUM("audited/fault", "Audited fault")])),
      legacy("legacy", [MEDIUM("legacy/fault", "Legacy fault")]),
    ],
  });
  const byCheck = new Map(report.findings.map((f) => [f.check, f]));
  assert.equal(byCheck.get("audited").provenance, "VERIFIED");
  assert.equal(byCheck.get("legacy").provenance, "UNVERIFIED");
});

test("provenance: story folding preserves the weakest member", async () => {
  const report = await collect({
    checks: [
      audited("services", envelope([MEDIUM("services/failed", "Services failed")])),
      legacy("timers", [MEDIUM("timers/broken", "Timers broken")]),
    ],
  });
  const story = report.findings.find((f) => f.code === "story/services");
  assert.ok(story, "the two medium findings fold into one story");
  assert.equal(story.provenance, "UNVERIFIED", "folding must not launder unverified evidence");
  const provenances = new Set((story.children || []).map((c) => c.provenance));
  assert.deepEqual([...provenances].sort(), ["UNVERIFIED", "VERIFIED"]);
});

test("provenance: dedupe is conservative across a shared root cause", () => {
  const out = dedupe([
    { severity: "high", dedupeKey: "root", code: "a/high", title: "High", provenance: "VERIFIED" },
    { severity: "medium", dedupeKey: "root", code: "b/medium", title: "Medium", provenance: "UNVERIFIED" },
  ]);
  assert.equal(out.length, 1);
  assert.equal(out[0].severity, "high");
  assert.equal(out[0].provenance, "UNVERIFIED");
});

test("consumers: plain output never prints a numeric score or a clean verdict for an incomplete run", () => {
  const out = renderPlain([], {
    system: null,
    score: null,
    scoreStatus: "UNAVAILABLE",
    scoreReasons: ["CHECK_ERROR", "NO_COMPLETED_EVIDENCE", "NO_SCORING_EVIDENCE"],
    assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "UNKNOWN" },
    scoreBreakdown: [],
    newCount: 0,
    fixedCount: 0,
    checkErrors: [],
    checksRun: 1,
    checksSkipped: 0,
  });
  assert.match(out, /# assessment: incomplete \(FULL, UNKNOWN\)/);
  assert.match(out, /# score: unavailable \(CHECK_ERROR, NO_COMPLETED_EVIDENCE, NO_SCORING_EVIDENCE\)/);
  assert.doesNotMatch(out, /# score: \d+\/100/);
  assert.doesNotMatch(out, /Everything is clean/i);
});

test("consumers: text report says withheld, never clean, when assessment is incomplete", async () => {
  const out = await renderReport([], {
    system: { distro: "Fedora", kernel: "6.12", cores: 8, uptime: "1h" },
    score: null,
    scoreStatus: "WITHHELD",
    scoreReasons: ["LEGACY_UNKNOWN", "NO_COMPLETED_EVIDENCE"],
    assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "UNKNOWN" },
    scoreBreakdown: [],
    newCount: 0,
    fixedCount: 0,
    unchanged: 0,
    ignoredCount: 0,
    checkErrors: [],
    checksRun: 1,
    checksSkipped: 0,
    checksAtomicSkipped: 0,
    skippedChecks: [],
    historyDisabled: false,
    changeMessage: null,
    history: [],
    categoryByCheck: null,
    firstRun: false,
  });
  assert.match(out, /Assessment incomplete/);
  assert.match(out, /score withheld/);
  assert.doesNotMatch(out, /Everything is clean/);
  assert.doesNotMatch(out, /health \d+\/100/);
});

test("consumers: markdown keeps the same withheld semantics", () => {
  const out = renderMarkdown([], {
    system: null,
    version: "0.9.2",
    score: null,
    scoreStatus: "UNAVAILABLE",
    scoreReasons: ["LEGACY_UNKNOWN", "NO_COMPLETED_EVIDENCE"],
    assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "UNKNOWN" },
    scoreBreakdown: [],
    newCount: 0,
    fixedCount: 0,
    unchanged: 0,
    ignoredCount: 0,
    checkErrors: [],
    checksRun: 1,
    checksSkipped: 0,
    checksAtomicSkipped: 0,
    skippedChecks: [],
    historyDisabled: false,
  });
  assert.match(out, /\*\*Assessment:\*\* incomplete \(FULL, UNKNOWN\) · score unavailable/);
  assert.doesNotMatch(out, /Health score:/);
});

test("history: only authoritative COMPLETE FULL runs are comparable", () => {
  const base = { at: "2026-12-13T00:00:00Z", methodology: SCORING_VERSION, findings: [] };
  const complete = { ...base, score: 80, scoreStatus: "AUTHORITATIVE", assessment: { status: "COMPLETE", scopeKind: "FULL" } };
  const incomplete = { ...base, score: null, scoreStatus: "WITHHELD", assessment: { status: "INCOMPLETE", scopeKind: "FULL" } };
  const subset = { ...base, score: 90, scoreStatus: "AUTHORITATIVE", assessment: { status: "COMPLETE", scopeKind: "SUBSET" } };
  const legacy = { ...base, score: 70, methodology: SCORING_VERSION - 1 };

  assert.equal(isComparableRun(complete), true);
  assert.equal(isComparableRun(incomplete), false);
  assert.equal(isComparableRun(subset), false);
  assert.equal(isComparableRun(legacy), false);
  assert.deepEqual(comparableRuns([incomplete, subset, legacy, complete]), [complete]);
  assert.equal(previousScore([incomplete, complete]), 80);
});

test("history: incomplete runs never create fixed/new claims or clean streaks", () => {
  const a = { code: "a/one", severity: "info", title: "One" };
  const b = { code: "b/two", severity: "medium", title: "Two" };
  const complete = {
    at: "2026-12-12T00:00:00Z",
    score: 92,
    methodology: SCORING_VERSION,
    scoreStatus: "AUTHORITATIVE",
    assessment: { status: "COMPLETE", scopeKind: "FULL" },
    counts: { high: 0, medium: 0, info: 1 },
    findings: [a],
  };
  const incomplete = {
    at: "2026-12-13T00:00:00Z",
    score: null,
    methodology: SCORING_VERSION,
    scoreStatus: "WITHHELD",
    assessment: { status: "INCOMPLETE", scopeKind: "FULL" },
    counts: { high: 0, medium: 0, info: 1 },
    findings: [b],
  };

  const diff = diffSinceLast([a], [complete, incomplete]);
  assert.deepEqual(diff.added, [], "the incomplete run must not become the diff baseline");
  assert.deepEqual(diff.fixed, [], "findings from the incomplete run must not be reported fixed");
  assert.equal(cleanStreak([complete, incomplete]), 0, "a withheld run breaks a clean streak");
  assert.equal(cleanStreak([complete, complete]), 2);
});

test("history: a null-score v3 run is preserved on disk but never comparable", () => {
  const dir = mkdtempSync(join(tmpdir(), "ld-b24-history-"));
  const file = join(dir, "history.json");
  try {
    saveRun({
      at: "2026-12-13T00:00:00Z",
      score: null,
      scoreStatus: "UNAVAILABLE",
      assessment: { status: "INCOMPLETE", scopeKind: "FULL", coverage: "UNKNOWN" },
      counts: { high: 0, medium: 0, info: 0 },
      findings: [],
    }, file);
    const runs = loadHistory(file);
    assert.equal(runs.length, 1, "the honest null-score run is preserved");
    assert.equal(runs[0].score, null);
    assert.equal(comparableRuns(runs).length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("integration: public JSON, exits and history agree across complete and incomplete runs", () => {
  const dir = mkdtempSync(join(tmpdir(), "ld-b24-integration-"));
  try {
    const root = join(import.meta.dirname, "..");
    const checksUrl = pathToFileURL(join(root, "src/checks/index.js")).href;
    const cliUrl = pathToFileURL(join(root, "src/cli.js")).href;
    const harness = `
      const { checks } = await import(process.env.CHECKS_URL);
      const { main } = await import(process.env.CLI_URL);
      const pass = {
        id: "audited-pass", title: "Audited", category: "test",
        appliesTo: ["desktop", "laptop", "server"],
        contractVersion: 1, detectionVersion: 1, requiredSources: [], optionalSources: [],
        async run() { return { state: "PASS", evidence: { requiredComplete: true } }; },
      };
      const legacy = {
        id: "legacy", title: "Legacy", category: "test",
        appliesTo: ["desktop", "laptop", "server"],
        async run() { return [{ severity: "medium", code: "legacy/fault", title: "Legacy fault" }]; },
      };
      async function run(check) {
        checks.splice(0, checks.length, check);
        const logs = [];
        const orig = console.log;
        console.log = (...parts) => logs.push(parts.join(" "));
        let code;
        try { code = await main(["node", "doctor", "--json"]); }
        finally { console.log = orig; }
        const text = logs.join("\\n");
        const report = JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1));
        return {
          code,
          score: report.score,
          scoreStatus: report.scoreStatus,
          assessment: report.assessment && { status: report.assessment.status, scopeKind: report.assessment.scopeKind },
          scoreDelta: report.scoreDelta,
          previousScore: report.previousScore,
          cleanStreak: report.cleanStreak,
          newCount: report.newCount,
          fixedCount: report.fixedCount,
        };
      }
      const first = await run(pass);
      const second = await run(pass);
      const incomplete = await run(legacy);
      const after = await run(pass);
      console.log(JSON.stringify({ first, second, incomplete, after }));
    `;
    const res = spawnSync(process.execPath, ["--input-type=module", "-e", harness], {
      cwd: root,
      encoding: "utf8",
      timeout: 120000,
      env: {
        ...process.env,
        CHECKS_URL: checksUrl,
        CLI_URL: cliUrl,
        LINUX_DOCTOR_CONFIG: join(dir, "config.json"),
        LINUX_DOCTOR_HISTORY: join(dir, "history.json"),
        LINUX_DOCTOR_PLUGINS: join(dir, "plugins"),
        LINUX_DOCTOR_CACHE: join(dir, "cache"),
      },
    });
    assert.equal(res.status, 0, res.stderr);
    const out = JSON.parse(res.stdout);

    assert.deepEqual(out.first.assessment, { status: "COMPLETE", scopeKind: "FULL" });
    assert.equal(out.first.score, 100);
    assert.equal(out.first.scoreStatus, "AUTHORITATIVE");
    assert.equal(out.first.code, 0);
    assert.equal(out.first.cleanStreak, 1);

    assert.equal(out.second.scoreDelta, 0);
    assert.equal(out.second.previousScore, 100);
    assert.equal(out.second.cleanStreak, 2);
    assert.equal(out.second.code, 0);

    assert.equal(out.incomplete.score, null);
    assert.equal(out.incomplete.scoreStatus, "WITHHELD");
    assert.equal(out.incomplete.assessment.status, "INCOMPLETE");
    assert.equal(out.incomplete.scoreDelta, null);
    assert.equal(out.incomplete.previousScore, null);
    assert.equal(out.incomplete.cleanStreak, 0);
    assert.equal(out.incomplete.newCount, 0);
    assert.equal(out.incomplete.fixedCount, 0);
    assert.equal(out.incomplete.code, 1, "the canonical medium finding still exits 1");

    assert.equal(out.after.score, 100);
    assert.equal(out.after.scoreDelta, 0, "the incomplete run is not a comparable baseline");
    assert.equal(out.after.previousScore, 100);
    assert.equal(out.after.cleanStreak, 1, "an incomplete run breaks the clean streak");
    assert.equal(out.after.code, 0);

    const history = JSON.parse(readFileSync(join(dir, "history.json"), "utf8"));
    assert.equal(history.version, 3);
    assert.deepEqual(history.runs.map((r) => r.score), [100, 100, null, 100]);
    assert.deepEqual(history.runs.map((r) => r.assessment.status),
      ["COMPLETE", "COMPLETE", "INCOMPLETE", "COMPLETE"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("history: evidence diffs work for COMPLETE SUBSET with identical evidenceIdentity", () => {
  const a = { code: "a/one", severity: "info", title: "One" };
  const b = { code: "b/two", severity: "medium", title: "Two" };
  const subset = {
    at: "2026-12-12T00:00:00Z",
    score: null,
    scoreStatus: "WITHHELD",
    methodology: SCORING_VERSION,
    assessment: { status: "COMPLETE", scopeKind: "SUBSET" },
    identity: { available: true, evidenceIdentity: "evidence-A", scoreIdentity: null },
    counts: { high: 0, medium: 0, info: 1 },
    findings: [a],
  };

  const same = diffSinceLast([a, b], [subset], { evidenceIdentity: "evidence-A" });
  assert.deepEqual(same.added, [{ code: "b/two", severity: "medium", title: "Two" }]);
  assert.deepEqual(same.fixed, []);
  assert.equal(same.unchanged, 1);

  const other = diffSinceLast([a, b], [subset], { evidenceIdentity: "evidence-B" });
  assert.equal(other.firstRun, true, "different evidence identity is not a baseline");
  assert.deepEqual(other.added, []);

  const incomplete = {
    ...subset,
    assessment: { status: "INCOMPLETE", scopeKind: "SUBSET" },
  };
  const afterIncomplete = diffSinceLast([a], [incomplete], { evidenceIdentity: "evidence-A" });
  assert.equal(afterIncomplete.firstRun, true, "incomplete subsets are not evidence baselines");
  assert.equal(latestEvidenceRun([incomplete], "evidence-A"), null);
});

test("history: score deltas require identical scoreIdentity and AUTHORITATIVE runs", () => {
  const base = {
    methodology: SCORING_VERSION,
    scoreStatus: "AUTHORITATIVE",
    assessment: { status: "COMPLETE", scopeKind: "FULL" },
    counts: { high: 0, medium: 0, info: 0 },
    findings: [],
  };
  const a = { ...base, at: "2026-12-11T00:00:00Z", score: 90, identity: { available: true, evidenceIdentity: "e1", scoreIdentity: "score-A" } };
  const b = { ...base, at: "2026-12-12T00:00:00Z", score: 80, identity: { available: true, evidenceIdentity: "e1", scoreIdentity: "score-B" } };
  const withheld = {
    ...base,
    at: "2026-12-13T00:00:00Z",
    score: null,
    scoreStatus: "WITHHELD",
    identity: { available: true, evidenceIdentity: "e1", scoreIdentity: "score-A" },
  };

  assert.equal(previousScore([a, b], { scoreIdentity: "score-A" }), 90);
  assert.equal(previousScore([a, b], { scoreIdentity: "score-B" }), 80);
  assert.equal(previousScore([a, b], { scoreIdentity: "score-C" }), null);
  assert.equal(previousScore([a, withheld], { scoreIdentity: "score-A" }), 90,
    "a withheld run is skipped, not treated as a zero");
});

test("history: incomplete resets streaks, COMPLETE SUBSET and legacy runs are neutral", () => {
  const clean = (at) => ({
    at,
    score: 100,
    scoreStatus: "AUTHORITATIVE",
    methodology: SCORING_VERSION,
    assessment: { status: "COMPLETE", scopeKind: "FULL" },
    counts: { high: 0, medium: 0, info: 0 },
    findings: [],
  });
  const subset = {
    at: "2026-12-12T00:00:00Z",
    score: null,
    scoreStatus: "WITHHELD",
    methodology: SCORING_VERSION,
    assessment: { status: "COMPLETE", scopeKind: "SUBSET" },
    counts: { high: 0, medium: 0, info: 0 },
    findings: [],
  };
  const incomplete = {
    at: "2026-12-13T00:00:00Z",
    score: null,
    scoreStatus: "INCOMPLETE",
    methodology: SCORING_VERSION,
    assessment: { status: "INCOMPLETE", scopeKind: "FULL" },
    counts: { high: 0, medium: 0, info: 0 },
    findings: [],
  };
  const legacy = {
    at: "2026-12-10T00:00:00Z",
    score: 100,
    counts: { high: 0, medium: 0, info: 0 },
    findings: [],
  };

  assert.equal(cleanStreak([clean("2026-12-11T00:00:00Z"), subset, clean("2026-12-13T00:00:00Z")]), 2,
    "a COMPLETE SUBSET is neutral");
  assert.equal(cleanStreak([clean("2026-12-11T00:00:00Z"), legacy]), 1,
    "a legacy-unknown run is neutral");
  assert.equal(cleanStreak([clean("2026-12-11T00:00:00Z"), incomplete]), 0,
    "an incomplete run resets the streak");
  assert.equal(cleanStreak([clean("2026-12-11T00:00:00Z"), incomplete, clean("2026-12-13T00:00:00Z")]), 1,
    "the run after an incomplete starts a new streak");
});

test("integration: COMPLETE SUBSET diffs by evidence identity, score stays null, exit 0", () => {
  const dir = mkdtempSync(join(tmpdir(), "ld-b24-subset-"));
  try {
    const root = join(import.meta.dirname, "..");
    const checksUrl = pathToFileURL(join(root, "src/checks/index.js")).href;
    const cliUrl = pathToFileURL(join(root, "src/cli.js")).href;
    const harness = `
      const { checks } = await import(process.env.CHECKS_URL);
      const { main } = await import(process.env.CLI_URL);
      let phase = 0;
      const probe = {
        id: "probe", title: "Probe", category: "test",
        appliesTo: ["desktop", "laptop", "server"],
        contractVersion: 1, detectionVersion: 1, requiredSources: [], optionalSources: [],
        async run() {
          phase += 1;
          return {
            state: "FINDINGS",
            findings: [{
              severity: "info",
              code: phase === 1 ? "probe/first" : "probe/second",
              title: phase === 1 ? "First" : "Second",
            }],
            evidence: { requiredComplete: true },
          };
        },
      };
      checks.splice(0, checks.length, probe);
      async function run() {
        const logs = [];
        const orig = console.log;
        console.log = (...parts) => logs.push(parts.join(" "));
        let code;
        try { code = await main(["node", "doctor", "--check", "probe", "--json"]); }
        finally { console.log = orig; }
        const text = logs.join("\\n");
        const report = JSON.parse(text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1));
        return {
          code,
          score: report.score,
          scoreStatus: report.scoreStatus,
          assessment: report.assessment && { status: report.assessment.status, scopeKind: report.assessment.scopeKind },
          newCount: report.newCount,
          fixedCount: report.fixedCount,
          diff: report.diffSinceLast,
          cleanStreak: report.cleanStreak,
        };
      }
      const first = await run();
      const second = await run();
      console.log(JSON.stringify({ first, second }));
    `;
    const res = spawnSync(process.execPath, ["--input-type=module", "-e", harness], {
      cwd: root,
      encoding: "utf8",
      timeout: 120000,
      env: {
        ...process.env,
        CHECKS_URL: checksUrl,
        CLI_URL: cliUrl,
        LINUX_DOCTOR_CONFIG: join(dir, "config.json"),
        LINUX_DOCTOR_HISTORY: join(dir, "history.json"),
        LINUX_DOCTOR_PLUGINS: join(dir, "plugins"),
        LINUX_DOCTOR_CACHE: join(dir, "cache"),
      },
    });
    assert.equal(res.status, 0, res.stderr);
    const out = JSON.parse(res.stdout);

    for (const run of [out.first, out.second]) {
      assert.equal(run.score, null);
      assert.equal(run.scoreStatus, "WITHHELD");
      assert.deepEqual(run.assessment, { status: "COMPLETE", scopeKind: "SUBSET" });
      assert.equal(run.code, 0, "COMPLETE clean SUBSET exits 0");
      assert.equal(run.cleanStreak, 0, "COMPLETE SUBSET is neutral for streaks");
    }
    assert.equal(out.first.diff.firstRun, true);
    assert.equal(out.second.newCount, 1);
    assert.equal(out.second.fixedCount, 1);
    assert.deepEqual(out.second.diff.added.map((f) => f.code), ["probe/second"]);
    assert.deepEqual(out.second.diff.fixed.map((f) => f.code), ["probe/first"]);

    const history = JSON.parse(readFileSync(join(dir, "history.json"), "utf8"));
    assert.equal(history.version, 3);
    assert.equal(history.runs.length, 2);
    assert.deepEqual(history.runs.map((r) => [r.score, r.assessment.status, r.assessment.scopeKind]),
      [[null, "COMPLETE", "SUBSET"], [null, "COMPLETE", "SUBSET"]]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("history: dashboard trend uses one scoreIdentity only", () => {
  const base = {
    methodology: SCORING_VERSION,
    scoreStatus: "AUTHORITATIVE",
    assessment: { status: "COMPLETE", scopeKind: "FULL" },
    counts: { high: 0, medium: 0, info: 0 },
    findings: [],
  };
  const old = { ...base, at: "a", score: 80, identity: { available: true, scoreIdentity: "score-A" } };
  const fresh = { ...base, at: "b", score: 90, identity: { available: true, scoreIdentity: "score-B" } };
  assert.deepEqual(scoreComparableRuns([old, fresh]).map((r) => r.score), [90],
    "a new scoreIdentity starts a new series");
});

test("exit precedence: a malformed sibling cannot hide a valid HIGH finding", async (t) => {
  t.mock.method(console, "error", () => {});
  const report = await collect({
    checks: [legacy("mixed", [
      HIGH("mixed/high", "A real high-severity fault"),
      { severity: "catastrophic", title: "Malformed sibling" },
    ])],
  });

  assert.equal(report.checkOutcomes[0].state, "INVALID_RESULT");
  assert.equal(report.checkOutcomes[0].reasons[0].code, "INVALID_FINDING");
  assert.equal(report.checkErrors.length, 1, "exactly one checkErrors entry for the invalid check");
  assert.equal(report.checkErrors[0].reasonCode, "INVALID_FINDING");
  assert.deepEqual(report.findings.map((f) => [f.code, f.provenance]),
    [["mixed/high", "UNVERIFIED"]]);
  assert.equal(report.verdict.exitCode, 1, "a structurally valid HIGH finding still exits 1");
  assert.equal(report.verdict.score, null);
});
