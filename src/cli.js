// SPDX-License-Identifier: GPL-3.0-or-later
import { readFileSync, writeFileSync } from "node:fs";
import { atomicWrite } from "./fsx.js";
import { run, runPool, lines, setDebug } from "./utils.js";
import { envValue } from "./env.js";
import { classifyOutcome, buildAssessment, checkFingerprint } from "./assessment.js";
import { resolveEvidenceIdentity, catalogFingerprint } from "./identity.js";
import { buildDiagnosticVerdict } from "./verdict.js";
import { normalizeFindings, invalidFindings } from "./findings.js";
import { checks as CHECKS } from "./checks/index.js";
import { systemInfo } from "./checks/system.js";
import { isPro, proInfo, featureAuthorization, isFeatureAuthorized, PRO_ENTITLEMENTS } from "./license.js";
import { loadProModule } from "./pro.js";
import { shouldAlert, sendAlertIfAuthorized } from "./alert.js";
import { pingHeartbeatIfAuthorized } from "./heartbeat.js";
import { runAuthorizedDaemon } from "./daemon.js";
import { renderReport, renderJson, renderPlain, renderTodo, SEV_ORDER, countBySeverity, pickNextFinding, jsonForInlineScript } from "./report.js";
import { urgencyOf } from "./severities.js";
import { renderMarkdown } from "./markdown.js";
import { renderClientReport } from "./client-report.js";
import { aiSummary } from "./llm.js";
import { pushReport, validatePushUrl, redactUrl } from "./fleet.js";
import { startWeb } from "./web.js";
import { score, scoreBreakdown, loadHistory, diffSinceLast, saveRun, previousScore, changeMessage, isHistoryDisabled, compatibleRuns, comparableRuns, scoreComparableRuns, latestEvidenceRun, cleanStreak, SCORING_VERSION } from "./history.js";
import { buildSupportBundle, writeSupportBundle, supportMessage, scrub, scrubFinding, scrubDeep, scrubReportForShare } from "./support.js";
import { createRecorder, recordPath } from "./record.js";
import { loadIgnore, loadIgnoreCodes, isIgnored, isCodeIgnored, addIgnore, addIgnoreCode, removeIgnore, removeIgnoreCode } from "./ignore.js";
import { loadConfig } from "./config.js";
import { loadThresholds, DEFAULT_THRESHOLDS, coerceThreshold } from "./thresholds.js";
import { detectDistro } from "./distro.js";
import { detectProfile } from "./profile.js";
import { dedupe } from "./dedupe.js";
import { applyStories, storyOf } from "./stories.js";
import { createLock } from "./lock.js";
import { parseArgs } from "./args.js";
import { reportSchema } from "./schema.js";
import { collectTelemetry, unavailableTelemetry } from "./telemetry.js";
import { loadPluginEntries } from "./plugins.js";
import { configFile } from "./config.js";
import { planFixes, formatPlan } from "./fix.js";
import { runInteractive } from "./interactive.js";
import { canNotify, sendNotification, shouldNotify, notificationFor } from "./notify.js";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

// How many checks may run at once. Checks spawn subprocesses internally, so
// an unbounded Promise.all over 26 checks would launch dozens of commands
// simultaneously; 4 keeps a full run fast without hammering the machine.
const RUN_CONCURRENCY = 4;

// Wall-clock cap for a single check. A check with many sequential commands
// (one per device/timer/pool) must not be able to stretch a run unboundedly;
// on expiry it is recorded in checkErrors and the run continues.
const CHECK_DEADLINE_MS = 45000;

/**
 * B2.1: tag applied to the deadline rejection. utils.withDeadline() rejects
 * with a plain Error whose only timeout signal is its message; inferring a
 * state from error text is not allowed, and tagging the error there is outside
 * this slice's file scope. The check deadline therefore stays here with the
 * same cap and the same message, and the rejection carries this tag so the
 * pipeline can distinguish "the deadline fired" from "the check threw" without
 * parsing anything.
 */
const CHECK_DEADLINE = Symbol("check deadline");

/** Run one check under the wall-clock cap, tagging a real deadline expiry. */
async function runWithinCheckDeadline(c, ctx) {
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(() => c.run(ctx)),
      new Promise((_, reject) => {
        timer = setTimeout(() => {
          const err = new Error(`check ${c.id} timed out after ${Math.round(CHECK_DEADLINE_MS / 1000)}s`);
          err[CHECK_DEADLINE] = true;
          reject(err);
        }, CHECK_DEADLINE_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Split one check's findings into structurally valid and invalid ones.
 * Identity is normalized exactly like the report pipeline (check id, then
 * explicit code / dedupeKey / slug) before shape validation, so an invalid
 * sibling is counted and dropped without erasing the valid ones.
 */
function splitValidFindings(c, findings, provenance) {
  const valid = [];
  let invalidFindingCount = 0;
  for (const raw of findings) {
    const normalized = normalizeFindings([{ ...raw, check: c.id }])[0];
    if (invalidFindings([normalized]).length > 0) invalidFindingCount += 1;
    else valid.push({ ...normalized, provenance });
  }
  return { valid, invalidFindingCount };
}

/** Attach the producing check and the evidence provenance to a finding. */
function mapCheckFindings(c, findings, provenance) {
  return (findings ?? []).map((f) => ({ ...f, check: c.id, provenance }));
}

/**
 * B2.1 per-check outcome capture, tightened by B2.3-R1.
 *
 * A legacy array carries findings but no completeness claim, so it classifies
 * as UNKNOWN even when empty. An explicit PASS/FINDINGS envelope is a
 * completeness claim and is audited before it can reach buildAssessment():
 *
 *   - the producing check must carry full contract metadata
 *     (contractVersion/detectionVersion), because an unaudited claim cannot
 *     become authoritative;
 *   - `evidence.requiredComplete` (the core's actual field) must be exactly
 *     true; a missing/false claim is PARTIAL, not COMPLETE;
 *   - findings must be an array, structurally valid, and consistent with the
 *     declared state (PASS has none, FINDINGS has at least one);
 *   - malformed individual findings are INVALID_FINDING/INVALID_RESULT; their
 *     valid siblings survive as UNVERIFIED.
 *
 * Unsupported claims use existing outcome vocabulary: INVALID_RESULT for a
 * contract violation or malformed finding, PARTIAL/PARTIAL_EVIDENCE only for
 * incomplete evidence. No score reason is invented here.
 */
function captureOutcome(c, result) {
  if (Array.isArray(result)) {
    // A legacy array makes no completeness claim: its findings are UNVERIFIED
    // even when the producing check has contract metadata. Malformed siblings
    // are a result-level INVALID_FINDING, while valid siblings survive.
    const { valid, invalidFindingCount } = splitValidFindings(c, result, "UNVERIFIED");
    const mapped = mapCheckFindings(c, result, "UNVERIFIED");
    if (invalidFindingCount > 0) {
      return {
        outcome: classifiedOutcome(c, "INVALID_RESULT", "INVALID_FINDING",
          valid, invalidFindingCount),
        findings: mapped,
        invalidResult: true,
        invalidMessage: `returned ${invalidFindingCount} malformed finding(s)`,
      };
    }
    const outcome = classifyOutcome({ check: c, result });
    return {
      outcome: { ...outcome, findings: valid, findingsCount: valid.length, invalidFindingCount: 0 },
      // The array still flows through the existing normalize/validate/ignore/
      // dedupe/story pipeline, which owns the report's finding shape.
      findings: mapped,
      invalidResult: false,
    };
  }

  if (result === null || typeof result !== "object") {
    return {
      outcome: classifyOutcome({ check: c, result: null }),
      findings: [],
      invalidResult: true,
    };
  }

  let outcome = null;
  try {
    outcome = classifyOutcome({ check: c, result });
  } catch {
    // A malformed envelope (unknown reason code, bad findings array) is an
    // invalid return value, not a thrown check.
    outcome = null;
  }
  if (!outcome || outcome.state === "INVALID_RESULT") {
    const declared = result.findings;
    const shapeValid = declared === undefined || Array.isArray(declared);
    const split = shapeValid ? splitValidFindings(c, declared ?? [], "UNVERIFIED") : { valid: [], invalidFindingCount: 0 };
    const mapped = shapeValid ? mapCheckFindings(c, declared, "UNVERIFIED") : [];
    return invalidEnvelope(c, "INVALID_RETURN_TYPE", split.valid, mapped,
      "returned an invalid outcome envelope", split.invalidFindingCount);
  }
  return captureEnvelope(c, result, outcome);
}

/** Build a non-authoritative outcome with an existing core reason code. */
function classifiedOutcome(c, state, reasonCode, findings, invalidFindingCount, requiredComplete) {
  return classifyOutcome({
    check: c,
    result: {
      state,
      reasons: reasonCode ? [{ code: reasonCode }] : [],
      findings,
      invalidFindingCount,
      ...(requiredComplete === undefined ? {} : { evidence: { requiredComplete } }),
    },
  });
}

function invalidEnvelope(c, reasonCode, valid, mapped, message, invalidFindingCount = 0) {
  return {
    outcome: classifiedOutcome(c, "INVALID_RESULT", reasonCode,
      valid.map((f) => ({ ...f, provenance: "UNVERIFIED" })), invalidFindingCount),
    findings: mapped.map((f) => ({ ...f, provenance: "UNVERIFIED" })),
    invalidResult: true,
    invalidMessage: message,
  };
}

/**
 * Audit an explicit envelope that declares PASS or FINDINGS. Non-completion
 * states are trusted as data (they cannot make an assessment COMPLETE) and
 * their valid findings are preserved.
 */
function captureEnvelope(c, result, outcome) {
  const claimsComplete = outcome.state === "PASS" || outcome.state === "FINDINGS";
  const declared = result.findings;
  const shapeValid = declared === undefined || Array.isArray(declared);
  const split = shapeValid
    ? splitValidFindings(c, declared ?? [], claimsComplete ? "VERIFIED" : "UNVERIFIED")
    : { valid: [], invalidFindingCount: 0 };
  const mapped = shapeValid
    ? mapCheckFindings(c, declared, claimsComplete ? "VERIFIED" : "UNVERIFIED")
    : [];

  if (!claimsComplete) {
    return {
      outcome: { ...outcome, findings: split.valid, findingsCount: split.valid.length, invalidFindingCount: split.invalidFindingCount },
      findings: mapped,
      invalidResult: false,
    };
  }

  // 1. Applicable metadata: the same contract identity uses.
  let metadataError = null;
  try {
    checkFingerprint(c);
  } catch (err) {
    metadataError = err.message;
  }
  if (metadataError) {
    return invalidEnvelope(c, "INVALID_RETURN_TYPE", split.valid, mapped,
      `${outcome.state} envelope without audited check metadata: ${metadataError}`,
      split.invalidFindingCount);
  }
  // 2. Finding shape and provenance (check identity is forced above).
  if (!shapeValid) {
    return invalidEnvelope(c, "INVALID_FINDING", split.valid, mapped,
      `${outcome.state} envelope with non-array findings`, split.invalidFindingCount);
  }
  // 3. Malformed siblings are an invalid result, not partial evidence.
  // PARTIAL is reserved for incomplete evidence (requiredComplete !== true).
  if (split.invalidFindingCount > 0) {
    return invalidEnvelope(c, "INVALID_FINDING", split.valid, mapped,
      `${outcome.state} envelope contained ${split.invalidFindingCount} malformed finding(s)`,
      split.invalidFindingCount);
  }
  // 4. State/findings consistency.
  if (outcome.state === "PASS" && split.valid.length > 0) {
    return invalidEnvelope(c, "INVALID_FINDING", split.valid, mapped,
      "PASS envelope declared findings");
  }
  if (outcome.state === "FINDINGS" && split.valid.length === 0) {
    return invalidEnvelope(c, "INVALID_FINDING", split.valid, mapped,
      "FINDINGS envelope contained no valid finding", split.invalidFindingCount);
  }
  // 5. Required evidence completeness is the only PARTIAL source: findings
  // themselves are structurally valid here, the evidence claim is not.
  if (result.evidence?.requiredComplete !== true) {
    return {
      outcome: classifiedOutcome(c, "PARTIAL", "PARTIAL_EVIDENCE",
        split.valid.map((f) => ({ ...f, provenance: "UNVERIFIED" })), 0, false),
      findings: mapped.map((f) => ({ ...f, provenance: "UNVERIFIED" })),
      invalidResult: false,
    };
  }
  return {
    outcome: { ...outcome, findings: split.valid, findingsCount: split.valid.length, invalidFindingCount: 0, evidenceComplete: true },
    findings: mapped,
    invalidResult: false,
  };
}

/** Human-readable shape of an invalid check result, for checkErrors. */
function describeResult(result) {
  if (result === null) return "null";
  if (Array.isArray(result)) return "array";
  return typeof result;
}

/** Public checkErrors are a message, never a raw error object or a stack. */
function sanitizeErrorMessage(message) {
  return String(message ?? "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 500);
}

/** Group checks by category, preserving first-appearance order. */
function groupByCategory(checks) {
  const groups = new Map();
  for (const c of checks) {
    if (!groups.has(c.category)) groups.set(c.category, []);
    groups.get(c.category).push(c);
  }
  return groups;
}

/** "category\n  id — title" blocks, used by --help and --list. */
function formatChecks(checks) {
  const lines = [];
  for (const [cat, list] of groupByCategory(checks)) {
    lines.push(`${cat}`);
    for (const c of list) lines.push(`  ${c.id} — ${c.title}${c.premium ? "  (Pro)" : ""}`);
  }
  return lines.join("\n");
}

/** Like formatChecks, but marks checks that do not apply to this machine. */
function formatChecksForSystem(checks, profile) {
  const lines = [];
  for (const [cat, list] of groupByCategory(checks)) {
    lines.push(`${cat}`);
    for (const c of list) {
      const applies = c.appliesTo.includes(profile.kind);
      lines.push(`  ${c.id} — ${c.title}${c.premium ? "  (Pro)" : ""}${applies ? "" : `  (n/a on ${profile.kind})`}`);
    }
  }
  return lines.join("\n");
}

/** --self-test: explain the environment — distro, profile, tools, and which
 * checks will actually run (and why others will not). Read-only, no run. */
async function runSelfTest(checks) {
  await loadProModule();
  const [system, profile] = await Promise.all([systemInfo(), detectProfile()]);
  const out = [];
  out.push("# linvisor --self-test");
  out.push("");
  out.push(`Distro: ${system.distro} (family: ${system.family}${system.imageBased ? ", image-based: yes" : ""})`);
  out.push(`Profile: ${profile.kind}`);
  out.push(`Pro: ${proInfo().active ? "active" : "not active (premium checks and features disabled)"}`);
  out.push(`Kernel: ${system.kernel} · ${system.cores} core(s) · up ${system.uptime}`);

  const toolsRes = await run(
    "for t in systemctl journalctl coredumpctl loginctl timedatectl lspci lsblk smartctl free nproc glxinfo pactl ip nft podman docker dnf apt pacman zypper rpm-ostree snap sshd borg restic; do command -v \"$t\" 2>/dev/null; done"
  );
  const present = lines(toolsRes.stdout).map((p) => p.split("/").pop()).filter(Boolean);
  out.push(`Tools present: ${present.length > 0 ? present.join(", ") : "(none found)"}`);
  out.push("");

  const willRun = [];
  const skipped = [];
  for (const c of checks) {
    (c.appliesTo.includes(profile.kind) ? willRun : skipped).push(c);
  }
  out.push(`Checks: ${willRun.length} will run here, ${skipped.length} will not.`);
  out.push("");
  if (skipped.length > 0) {
    out.push("Checks that will NOT run on this machine:");
    for (const c of skipped) out.push(`  ${c.id} — ${c.title} (applies to ${c.appliesTo.join("/")})`);
    out.push("");
  }
  out.push(`Checks that will run:\n  ${willRun.map((c) => c.id).join(", ")}`);
  return out.join("\n");
}

/**
 * Starter config with the shipped thresholds — written by --init-config
 * (and the --init wizard). Values come from DEFAULT_THRESHOLDS
 * (src/thresholds.js) so the example can never drift from the defaults;
 * unset keys keep the defaults at load.
 */
export function starterConfig() {
  return JSON.stringify({
    // LinVisor Pro license key (optional): read by the installed Pro
    // add-on. Setting LINVISOR_LICENSE overrides this file.
    licenseKey: "",
    // Hide findings whose title contains this text (case-insensitive substring match).
    ignore: [],
    // Hide findings by stable code (exact match, e.g. "services/failed").
    ignoreCodes: [],
    // Severity thresholds — override defaults. Remove lines to keep defaults.
    thresholds: { ...DEFAULT_THRESHOLDS },
  }, null, 2) + "\n";
}

/**
 * The shared option fields for every renderJson call site (--json, --html and
 * the dashboard's /api/report) so the three payloads can never drift apart.
 * Site-specific extras (durationMs, durations) merge on top.
 */
export function jsonOptions(r, extra = {}) {
  return {
    generatedAt: r.generatedAt,
    // Numeric only when the internal verdict is authoritative; otherwise null.
    score: r.score,
    scoreStatus: r.scoreStatus,
    scoreReasons: r.scoreReasons,
    assessment: r.assessment,
    checkOutcomes: r.checkOutcomes,
    identity: r.identity,
    catalogVersion: r.catalogVersion,
    // Per-finding penalties — the score's arithmetic, auditable in every channel.
    scoreBreakdown: r.scoreBreakdown,
    scoreDelta: r.scoreDelta,
    previousScore: r.previousScore,
    newCount: r.newCount,
    fixedCount: r.fixedCount,
    unchanged: r.unchanged,
    lastRunAt: r.lastRunAt,
    diffSinceLast: r.diffSinceLast,
    counts: r.counts,
    checkErrors: r.checkErrors,
    ignoredCount: r.ignoredCount,
    checksRun: r.checksRun,
    checksSkipped: r.checksSkipped,
    checksAtomicSkipped: r.checksAtomicSkipped,
    skippedChecks: r.skippedChecks,
    historyDisabled: r.historyDisabled,
    changeMessage: r.changeMessage,
    cleanStreak: r.cleanStreak,
    // The ▶ START HERE pick, as data — the dashboard renders this instead of
    // recomputing it, so banner and report can never disagree.
    nextAction: pickNextFinding(r.findings, r.categoryByCheck ?? null),
    ...(r.telemetry && typeof r.telemetry === "object" ? { telemetry: r.telemetry } : {}),
    ...extra,
  };
}

/**
 * The run pipeline, shared by a normal run and --compare so the two can never
 * drift apart: same context, same concurrency, same normalization, same
 * ignore and dedupe rules. `skipStaleIgnoreWarning` silences the "pattern
 * matched nothing" check for --compare (whose stderr is reserved for the diff).
 */
/**
 * Run the checks and build the report. Exported (and injectable) so a recorded
 * machine fixture can replay through the real pipeline — applicability, atomic
 * skips, ignore rules, dedupe — instead of a reimplementation that would drift.
 * `run`, `system` and `profile` default to the real probes.
 */
export async function collectReport({ checkIds = [], excludeCheckIds = [], checks, ignorePatterns, ignoreCodes, thresholds, skipStaleIgnoreWarning = false, run: runFn = run, system: injectedSystem, profile: injectedProfile, includeTelemetry = false, telemetry: injectedTelemetry, telemetryOptions }) {
  const [system, profile] =
    injectedSystem && injectedProfile ? [injectedSystem, injectedProfile] : await Promise.all([systemInfo(), detectProfile()]);
  const cctx = { run: runFn, osRelease: system.osRelease, dist: detectDistro(system.osRelease), thresholds, profile };
  const catalog = checks ?? CHECKS;
  // Deterministic catalog provenance: sorted (id, category) pairs. Independent
  // of the effective set, evidence identity and score identity.
  const catalogVersion = catalogFingerprint(catalog);
  // B2.1-R1: selection runs over the COMPLETE registered catalog, before
  // applicability. --check narrows the selection to the requested ids;
  // --exclude-check always wins over a request. Applicability is applied to
  // the resulting selection afterwards, so an inapplicable selected check
  // gets a terminal NOT_APPLICABLE outcome instead of disappearing from the
  // assessment accounting.
  const requestedIds = new Set(expandCheckTokens(checkIds, catalog));
  const excludedIds = new Set(expandCheckTokens(excludeCheckIds, catalog));
  const pool = requestedIds.size > 0 ? catalog.filter((c) => requestedIds.has(c.id)) : catalog;
  const selection = pool.filter((c) => !excludedIds.has(c.id));
  // Atomic/immutable systems (Bazzite, Silverblue, rpm-ostree, bootc): some
  // checks draw conclusions that are false positives there (e.g. comparing the
  // booted kernel against /boot). They declare `skipOnAtomic`, and we drop them
  // centrally here — recording a clear reason instead of silently emitting
  // nothing — so the skip is visible in the report and JSON. Computed before
  // the run pool so `selectedChecks` is the list actually executed.
  const atomic = !!system.immutable;
  // B2.1: every selected check gets exactly one terminal outcome, including
  // the ones that cannot run here. A selected check that is not applicable to
  // this machine kind is NOT_APPLICABLE_PROFILE; a check that applies but is
  // meaningless on an atomic system is NOT_APPLICABLE_ATOMIC. Neither is
  // executed and neither may masquerade as a pass with no findings.
  const applicable = selection.filter((c) => c.appliesTo.includes(profile.kind));
  const notApplicable = new Map();
  for (const c of selection) {
    if (!c.appliesTo.includes(profile.kind)) notApplicable.set(c.id, "NOT_APPLICABLE_PROFILE");
  }
  const { selected: selectedChecks, skipped: skippedChecks } = skippedOnAtomic(applicable, atomic);
  for (const s of skippedChecks) notApplicable.set(s.id, "NOT_APPLICABLE_ATOMIC");
  const outcomeByCheck = new Map();
  for (const [id, reason] of notApplicable) {
    outcomeByCheck.set(id, classifyOutcome({ check: { id }, result: { state: "NOT_APPLICABLE", reasons: [{ code: reason }] } }));
  }
  const checkDurations = [];
  const checkErrors = [];
  // Checks that ask the package manager share one lock: `updates`, `orphans`
  // and `packages` all take the same apt/dnf/zypper lock, and running them in
  // parallel made the loser see "locked" and report nothing (openSUSE, first
  // run). The deadline starts when the check actually runs, not while queued.
  const PKG_CHECKS = new Set(["packages", "updates", "orphans"]);
  const pkgLock = createLock();
  const results = await runPool(selectedChecks, RUN_CONCURRENCY, async (c) => {
    const t0 = Date.now();
    // A check that throws must never take down the whole report: it is
    // recorded in checkErrors and the run continues without it.
    try {
      const execute = () => runWithinCheckDeadline(c, cctx);
      const raw = await (PKG_CHECKS.has(c.id) ? pkgLock.run(execute) : execute());
      const captured = captureOutcome(c, raw);
      checkDurations.push({ check: c.id, ms: Date.now() - t0 });
      outcomeByCheck.set(c.id, captured.outcome);
      if (captured.invalidResult) {
        // An invalid return type used to surface as a thrown TypeError; report
        // it as data so a broken plugin is visible instead of silently absent.
        checkErrors.push({
          check: c.id,
          error: sanitizeErrorMessage(
            captured.invalidMessage
            ?? `returned an invalid result (expected an array of findings, got ${describeResult(raw)})`),
          reasonCode: captured.outcome.reasons[0]?.code ?? "INVALID_RETURN_TYPE",
        });
      }
      return captured.findings;
    } catch (err) {
      const timedOut = err?.[CHECK_DEADLINE] === true;
      // A thrown falsy value (throw null / 0 / "") is still a throw: wrap it so
      // the core's `if (error)` branch cannot misread it as a bad return value.
      const thrown = timedOut ? undefined : (err || new Error(String(err)));
      outcomeByCheck.set(c.id, classifyOutcome({ check: c, error: thrown, timedOut }));
      // Every failed attempt stays visible in checkErrors, timeouts included —
      // the outcome state is what distinguishes ERROR from TIMEOUT.
      checkErrors.push({
        check: c.id,
        error: sanitizeErrorMessage(err && err.message ? err.message : String(err)),
        reasonCode: timedOut ? "CHECK_DEADLINE" : "CHECK_THREW",
      });
      checkDurations.push({ check: c.id, ms: Date.now() - t0 });
      return [];
    }
  });
  // Normalize identities FIRST (explicit code wins, then dedupeKey, then a
  // slug), so --ignore-code and history see the same stable key the report
  // uses. Ignore comes next (user intent wins), then dedupe collapses findings
  // that report the same root cause (e.g. software rendering is detected by
  // both the gpu and wayland checks) so one problem never counts twice.
  const normalized = normalizeFindings(results.flat());
  // A malformed finding (broken plugin, future bug) must never reach the
  // report: warn on stderr and drop it, the same way a throwing check is
  // recorded in checkErrors instead of aborting the run.
  const malformed = invalidFindings(normalized);
  for (const m of malformed) {
    console.error(`linvisor: finding from "${m.check}" is malformed (${m.errors.join(", ")}) — dropped`);
  }
  const all = normalized.filter((_, i) => !malformed.some((m) => m.index === i));
  const kept = all.filter((f) => !isIgnored(f.title, ignorePatterns) && !isCodeIgnored(f.code, ignoreCodes));
  const identified = dedupe(kept).map((f, i) => ({ id: i + 1, ...f }));
  // Correlation runs last and only on a full run: `--check <id>` asks for one
  // check's facts, while a full run gets one story per problem. See stories.js.
  const findings = (checkIds.length === 0 ? applyStories(identified) : identified)
    // Urgency is derived, but it is part of the report a consumer reads: the
    // terminal has always shown it, the JSON did not (issue #42). Attaching it
    // here gives --json, --html and the dashboard the same answer.
    .map((f) => ({ ...f, urgency: urgencyOf(f), story: storyOf(f.code) }));
  // B2.1-R1 assessment lifecycle. `catalogued` is the complete registered
  // catalog, not a profile-filtered one: selection happens first, applicability
  // second. A FULL run therefore selects the whole catalog (inapplicable checks
  // get NOT_APPLICABLE), SUBSET runs count what the user did not request, and
  // an explicit exclusion overrides a request. These fields stay on the
  // internal report object; no renderer emits them yet, so every existing
  // output channel keeps its current shape.
  const selectedIds = selection.map((c) => c.id);
  const outcomes = selectedIds.map((id) => outcomeByCheck.get(id));
  // Reconcile checkErrors with the outcomes: a check that declares ERROR,
  // TIMEOUT or INVALID_RESULT in an envelope must still be visible in the
  // public list, and checkErrors.length must equal those outcome counts.
  for (const outcome of outcomes) {
    if (!["ERROR", "TIMEOUT", "INVALID_RESULT"].includes(outcome.state)) continue;
    if (checkErrors.some((e) => e.check === outcome.check)) continue;
    checkErrors.push({
      check: outcome.check,
      error: sanitizeErrorMessage(`check declared ${outcome.state}${outcome.reasons[0]?.code ? ` (${outcome.reasons[0].code})` : ""}`),
      reasonCode: outcome.reasons[0]?.code ?? "CHECK_THREW",
    });
  }
  const explicitlyExcluded = catalog.filter((c) => excludedIds.has(c.id)).length;
  const scopeKind = checkIds.length || excludeCheckIds.length ? "SUBSET" : "FULL";
  const assessment = buildAssessment({
    catalogued: catalog.length,
    selectedIds,
    outcomes,
    unrequested: catalog.length - selectedIds.length - explicitlyExcluded,
    explicitlyExcluded,
    scopeKind,
  });
  // B2.2 evidence identity. Computed from the effective applicable set only
  // (selectedChecks: profile-applicable, atomic policy applied) — never from
  // the catalog, so an unrelated check cannot move evidence or score identity.
  // Version resolution is fatal when a registry key is absent; missing legacy
  // check metadata yields an unavailable identity instead of a crash or a
  // fabricated fingerprint. Internal for now: no renderer emits it.
  const identity = resolveEvidenceIdentity({
    profileId: profile.kind,
    systemClass: atomic ? "atomic" : "mutable",
    scopeKind,
    checks: selectedChecks,
  });
  // B2.3 single internal verdict. Exit precedence uses the CANONICAL pre-story
  // findings; scoring/breakdown keep the approved displayed-findings semantics
  // (stories retain worst severity, so the authoritative score matches what the
  // public channels compute). Score arithmetic stays in history.js; score
  // authorization stays in the Assessment Core.
  const verdict = buildDiagnosticVerdict({
    assessment,
    identity,
    outcomes,
    canonicalFindings: identified,
    score: score(findings),
    scoreBreakdown: scoreBreakdown(findings),
  });
  // Tell the user when an ignore pattern is stale — a silent no-op means
  // the pattern will rot unnoticed as finding titles change. Skipped in web
  // mode: the dashboard re-runs checks constantly and would spam the log.
  if (!skipStaleIgnoreWarning) {
    for (const p of new Set(ignorePatterns)) {
      if (!all.some((f) => isIgnored(f.title, [p]))) {
        console.error(`linvisor: ignore pattern "${p}" matched nothing — finding titles may have changed`);
      }
    }
  }
  // selectedChecks (computed above) is what actually runs; `applicable` is the
  // selection after the profile gate, kept only for the legacy checksSkipped
  // count (which must not change in the public report).
  const checksRun = selectedChecks.length;
  const checksSkipped = checkIds.length || excludeCheckIds.length ? 0 : catalog.length - applicable.length;
  const checksAtomicSkipped = skippedChecks.length;
  // Structured telemetry is an optional, additive observation layer — it is
  // collected after the checks, never contributes findings/outcomes/score, and
  // its failure degrades to an explicit unavailable telemetry object. It is
  // opt-in for callers of collectReport (the CLI enables it for user reports);
  // check-only replays/tests keep the exact legacy probe seam by default.
  let telemetry;
  let telemetryIncluded = false;
  if (injectedTelemetry !== undefined) {
    telemetry = injectedTelemetry;
    telemetryIncluded = true;
  } else if (includeTelemetry) {
    try {
      telemetry = await collectTelemetry({ run: runFn, ...(telemetryOptions || {}) });
    } catch (err) {
      telemetry = unavailableTelemetry("COLLECTOR_ERROR");
    }
    telemetryIncluded = true;
  }
  return {
    generatedAt: new Date().toISOString(),
    system: { ...system, kind: profile.kind },
    findings,
    // B2.1-R1 internal surface: the validated, deduplicated, non-ignored set
    // BEFORE story aggregation. Downstream score/exit integration must use
    // this set, never the story-folded display findings above.
    canonicalFindings: identified,
    checkDurations,
    checkErrors,
    ignoredCount: all.length - kept.length,
    checksRun,
    checksSkipped,
    checksAtomicSkipped,
    skippedChecks,
    // B2.1 internal surface: one terminal outcome per selected check, plus the
    // reconciliation the next slices consume. Renderers cherry-pick their
    // fields, so adding these here does not change --json/--html/--md/plain,
    // the dashboard payload, history, or the JSON schema.
    checkOutcomes: outcomes,
    assessment,
    // B2.2: profile/applicability versions plus the effective-set identity
    // (or an explicit unavailable record). Catalog provenance stays in
    // assessment.counts and is not an identity input.
    identity,
    // B2.3: authoritative score (or fail-closed null), exact frozen reasons,
    // and the canonical-findings exit code. Internal until history/public
    // consumers can consume a withheld score coherently.
    verdict,
    // Deterministic catalog provenance: independent of evidence/score identity.
    catalogVersion,
    ...(telemetryIncluded ? { telemetry } : {}),
  };
}

/**
 * --compare: show what changed between a previous report and the current run.
 * The previous report is the JSON file passed as the argument; the current
 * report is what a fresh run produces. Differences are grouped by severity.
 * Runs the same pipeline as a normal run (plugins, ignore patterns, dedupe)
 * so the diff compares apples to apples.
 */
async function runCompare(previous, checks, ignorePatterns, ignoreCodes, thresholds) {
  const report = await collectReport({
    checkIds: [],
    checks,
    ignorePatterns,
    ignoreCodes,
    thresholds,
    skipStaleIgnoreWarning: true,
    telemetry: null,
  });
  const current = report.findings;

  const prevCodes = new Set((previous.findings || []).map((f) => f.code));
  const curCodes = new Set(current.map((f) => f.code));
  const added = current.filter((f) => !prevCodes.has(f.code));
  const fixed = (previous.findings || []).filter((f) => !curCodes.has(f.code));

  if (added.length === 0 && fixed.length === 0) {
    console.log("No changes since the previous report.");
    return 0;
  }

  const out = [];
  if (added.length > 0) {
    out.push(`🔴 ${added.length} new finding(s):`);
    for (const f of added) out.push(`   [${f.severity}] ${f.title}`);
  }
  if (fixed.length > 0) {
    out.push(`🟢 ${fixed.length} fixed finding(s):`);
    for (const f of fixed) out.push(`   [${f.severity}] ${f.title}`);
  }
  console.log(out.join("\n"));
  return added.some((f) => f.severity === "high" || f.severity === "medium") ? 1 : 0;
}

/**
 * Which checks run. An explicit --check list always wins (user intent); a
 * full run skips checks whose appliesTo does not include the machine kind
 * (e.g. the battery check on a desktop). `checks` defaults to the built-in
 * registry; callers with plugins pass the merged list.
 */
/**
 * Expand `--check` / `--exclude-check` tokens: an exact check id wins, then a
 * category name (`software`, `security`, …) expands to every check in it, case
 * insensitively. Unknown tokens are left alone so the caller's validation can
 * report them instead of silently running nothing.
 */
export function expandCheckTokens(tokens, checks = CHECKS) {
  const ids = new Set(checks.map((c) => c.id));
  const byCategory = new Map();
  for (const c of checks) {
    const key = String(c.category || "").toLowerCase();
    if (!key) continue;
    if (!byCategory.has(key)) byCategory.set(key, []);
    byCategory.get(key).push(c.id);
  }
  const out = [];
  for (const token of tokens) {
    if (ids.has(token)) {
      out.push(token);
      continue;
    }
    const category = byCategory.get(String(token).toLowerCase());
    if (category) out.push(...category);
    else out.push(token);
  }
  return out;
}

/** True when a token names a check id or a category, for argument validation. */
export function isKnownCheckToken(token, checks = CHECKS) {
  const t = String(token);
  return checks.some((c) => c.id === t) || checks.some((c) => String(c.category || "").toLowerCase() === t.toLowerCase());
}

export function applicableChecks(checkIds, kind, checks = CHECKS, excludeIds = []) {
  // --exclude-check narrows the pool before --check selects from it, so the two
  // compose predictably: `--check fs,disk --exclude-check disk` runs fs.
  const wanted = expandCheckTokens(checkIds, checks);
  const excluded = new Set(expandCheckTokens(excludeIds, checks));
  const pool = excluded.size ? checks.filter((c) => !excluded.has(c.id)) : checks;
  const base = wanted.length ? pool.filter((c) => wanted.includes(c.id)) : pool;
  return wanted.length ? base : base.filter((c) => c.appliesTo.includes(kind));
}

/**
 * Split a check list into what runs and what is intentionally skipped because
 * this is an immutable/atomic system. Pure and exported so it can be tested
 * without running subprocesses. `skipOnAtomic` checks declare they are
 * meaningless on ostree/bootc (e.g. reboot's kernel comparison against /boot);
 * each skipped check carries its `atomicReason` so the skip is transparent in
 * the report and JSON rather than silently yielding zero findings.
 */
export function skippedOnAtomic(checks, atomic) {
  if (!atomic) return { selected: checks, skipped: [] };
  const skipped = [];
  const selected = checks.filter((c) => {
    if (c.skipOnAtomic) {
      skipped.push({ id: c.id, title: c.title, reason: c.atomicReason || "Not applicable on an immutable/atomic system." });
      return false;
    }
    return true;
  });
  return { selected, skipped };
}

/** "⏱ Check durations" section for --profile (text output). */
function formatDurations(durations) {
  const sorted = [...durations].sort((a, b) => b.ms - a.ms);
  const lines = ["", "⏱ Check durations:"];
  for (const d of sorted) lines.push(`  ${d.check.padEnd(16)} ${d.ms}ms`);
  return lines.join("\n");
}

/** "# duration: <id> <ms>ms" rows for --profile --plain. */
function formatPlainDurations(durations) {
  return [...durations].sort((a, b) => b.ms - a.ms).map((d) => `# duration: ${d.check} ${d.ms}ms`).join("\n");
}

export const HELP = `🩺 LinVisor — plain-English health checks for your Linux system.

USAGE
  linvisor [options]
  linux-doctor [options]   (legacy alias, same binary)

OPTIONS
  --check <id>   run only the given check(s), comma-separated or repeated
  --exclude-check <id>  skip the given check(s); composes with --check
  --list         list the checks without running them
  --plugins      list loaded user plugins and the file each came from
  --check-list   list checks as JSON (id, title, category, appliesTo)
  --history-json print run history as JSON (used by the desktop app)
  --digest       summarize the stored runs: score trend, recurring findings, what appeared or stopped
  --thresholds-json  print current thresholds + defaults as JSON
  --thresholds-set <j> merge known thresholds from a JSON payload into the config
  --json         print findings as JSON (machine-readable)
  --plain        print plain, tab-separated text (no colors/emoji; grep-friendly)
  --summary      one-liner: score + severity counts (for cron/scripts)
   --todo         numbered, copy-pasteable list of what to run, in order
   --fix          dry run: show the safe-fix commands for the findings found
   --fix --yes    execute the [apply] safe-fix commands ([manual] never runs)
   --interactive  browse findings in the terminal (arrows, details, copy)
   --notify       desktop notification (notify-send) when new issues appear
  --self-test    explain the environment: distro, profile, which checks run
  --web          open the visual dashboard in your browser (recommended)
  --ai           add an AI summary in plain English (needs LLM_API_KEY)
  --ai-local     same, but use a local Ollama model (no cloud, fully private)
  --html <path>  save a standalone HTML report (open in any browser)
  --client-report <path>  save a client-safe HTML audit report
  --client <name>  client label for --client-report (e.g. "Acme Corp")
  --engagement <id>  engagement/reference ID for --client-report
  --report-notice <text>  optional banner for --client-report (e.g. CONFIDENTIAL)
  --md <path>    save a share-ready Markdown report (IPs and home paths redacted)
  --compare <f>  diff a previous JSON report against the current run
  --push <url>   post the report to a fleet server (FLEET_API_KEY optional)
  --severity <s> show only findings at this severity (high, medium, info)
   --ignore <txt> hide findings whose title contains <txt>
   --ignore-code <c> hide findings by stable code (e.g. services/failed)
   --ignore-add <v>  persistently ignore a code or title fragment (saved to config)
   --ignore-remove <v> remove a previously ignored code or title fragment
   --ignore-list  show configured ignore patterns and exit
   --ignore-list-json  same, as JSON (used by the desktop app)
  --init         guided first-run setup (config, daily timer, notification test)
  --init-config  create a starter config file at ~/.config/linvisor/config.json
  --schema       print the JSON Schema for --json output (v1)
  --profile      append per-check durations to the report
  --support      write a privacy-safe support bundle (JSON) for issues/forums
  --no-history   do not read or write run history (no new/fixed tracking)
  --history-clear clear stored run history
  --install-timer    install the user systemd timer (daily run + --notify, no sudo)
  --uninstall-timer  remove and disable the user timer installed by --install-timer
  --license      show the LinVisor Pro add-on status and exit
  --alert <url>  POST an alert webhook when the machine degrades [Pro]
  --heartbeat <url> ping a dead-man's switch after every run [Pro]
  --allow-private-endpoint  let --push/--alert/--heartbeat/--ai target private/LAN addresses
  --debug        trace every command and its result to stderr (or LINVISOR_DEBUG=1)
  --daemon       run continuously, re-checking every --interval seconds [Pro]
  --interval <s> seconds between --daemon runs (default 3600) [Pro]
  --help         show this help
  --version      show the version

PRO ADD-ON
  LinVisor Pro (premium checks, alerting, scheduled agent, advanced AI)
  ships as a separate proprietary package — it is intentionally NOT part of
  this repository. Free users never see it listed; buyers install it over
  this edition. Tiers & distribution: COMMERCIAL-LICENSE.md.

CHECKS (grouped by category)
${formatChecks(CHECKS)}

LinVisor is read-only by default. The only commands it ever runs itself
come from the built-in safe-fix catalog (src/fix.js) and only with --fix --yes.
`;

export async function main(argv) {
  const args = parseArgs(argv);

  if (args.error) {
    console.error(`linvisor: ${args.error}`);
    return 2;
  }
  setDebug(args.debug);
  if (args.help) {
    console.log(HELP);
    return 0;
  }
  if (args.version) {
    console.log(`${pkg.name} ${pkg.version}`);
    return 0;
  }
  if (args.severity && !SEV_ORDER.includes(args.severity)) {
    console.error(`linvisor: --severity must be one of: high, medium, info (got "${args.severity}")`);
    return 2;
  }
  // --web prints a terminal-only pairing code. Non-interactive runs (pipes,
  // cron, redirected stdout) must fail closed rather than starting an
  // unpaired or code-leaking server.
  if (args.web && (!process.stdin.isTTY || !process.stdout.isTTY)) {
    console.error("linvisor: --web needs an interactive terminal so it can show the pairing code securely. Run it directly in a terminal, or use --json / the desktop app.");
    return 2;
  }

  // Plugins are user-provided checks from ~/.config/linvisor/checks/ (or
  // $LINVISOR_PLUGINS). A broken or colliding plugin is skipped with a
  // warning — it must never take down a run. Loaded before the --compare and
  // run branches so both use the same merged check list.
  const config = loadConfig();
  // Pro checks are merged in only when a valid license key is configured —
  // in the free edition they do not exist: not run, not listed, not known to
  // --check. The key can live in LINVISOR_LICENSE or config.licenseKey.
  // Load the optional Pro add-on first — isPro() reflects what it reports.
  const proState = await loadProModule();
  if (proState.error) {
    console.error(`linvisor: Pro add-on rejected: ${proState.error} — continuing with the Free edition`);
  }
  const pro = isPro();
  const proChecks = pro ? proState.checks : [];
  const builtinIds = new Set(CHECKS.map((c) => c.id));
  const proIds = new Set(proChecks.map((c) => c.id));
  const pluginEntries = await loadPluginEntries();
  const activePlugins = []; // { check, file } — what --plugins reports
  const activePluginIds = new Set();
  for (const entry of pluginEntries) {
    if (!entry.check) {
      console.error(entry.warning);
      continue;
    }
    if (builtinIds.has(entry.check.id)) {
      console.error(`linvisor: plugin "${entry.check.id}" collides with a built-in check — skipping`);
      continue;
    }
    if (proIds.has(entry.check.id)) {
      console.error(`linvisor: plugin "${entry.check.id}" collides with a Pro check — skipping`);
      continue;
    }
    if (activePluginIds.has(entry.check.id)) {
      console.error(`linvisor: plugin "${entry.check.id}" collides with an earlier plugin check — skipping`);
      continue;
    }
    activePluginIds.add(entry.check.id);
    activePlugins.push({ check: entry.check, file: entry.file });
  }
  const plugins = activePlugins.map((p) => p.check);
  const checks = [...CHECKS, ...proChecks, ...plugins];

  // --license: report the Pro add-on status and exit.
  if (args.license) {
    const info = proInfo();
    console.log(info.active ? `LinVisor Pro active (sub: ${info.sub ?? "?"})` : `LinVisor Pro: ${info.reason}`);
    return info.active ? 0 : 1;
  }

  // --ignore <text> adds a pattern for this run only; the config file
  // (~/.config/linvisor/config.json) holds the persistent list.
  const ignorePatterns = [...loadIgnore(), ...args.ignore];
  const ignoreCodes = [...loadIgnoreCodes(), ...args.ignoreCodes];
  const thresholds = loadThresholds(config);

  // Pro-only flags require BOTH an active license and the matching verified
  // entitlement (tier alone never grants access). Enforcement is repeated at
  // the execution boundaries below; the same CLI error/exit semantics are kept.
  const requiredProEntitlements = [];
  if (args.alertUrl) requiredProEntitlements.push(PRO_ENTITLEMENTS.AUTOMATED_ALERTS);
  if (args.heartbeatUrl) requiredProEntitlements.push(PRO_ENTITLEMENTS.HEARTBEAT);
  if (args.daemon) requiredProEntitlements.push(PRO_ENTITLEMENTS.DAEMON_EXECUTION);
  if (args.interval !== null) requiredProEntitlements.push(PRO_ENTITLEMENTS.INTERVAL_MONITORING);
  if (requiredProEntitlements.length > 0 && !isFeatureAuthorized(requiredProEntitlements)) {
    console.error("linvisor: --alert, --daemon, --heartbeat and --interval are LinVisor Pro features — install the Pro add-on to use them (see README #tiers)");
    return 2;
  }
  if (args.interval !== null && (!Number.isInteger(Number(args.interval)) || Number(args.interval) < 1)) {
    console.error(`linvisor: --interval must be a positive number of seconds (got "${args.interval}")`);
    return 2;
  }
  // A mistyped fleet URL should fail fast with a clear message, not with a
  // generic fetch error after a full check run (or mid-daemon-cycle).
  // The apiKey is passed so the guard can refuse plaintext HTTP to a
  // non-loopback host — a Bearer token must never leave the machine in the
  // clear. pushReport/sendAlert re-check the same rule at send time.
  if ((args.pushUrl || args.alertUrl || args.heartbeatUrl)) {
    const apiKey = process.env.FLEET_API_KEY;
    for (const [flag, url] of [["--push", args.pushUrl], ["--alert", args.alertUrl], ["--heartbeat", args.heartbeatUrl]]) {
      if (!url) continue;
      const err = validatePushUrl(url, { apiKey });
      if (err) {
        console.error(`linvisor: ${flag}: ${err.replace(/^--push /, "")}`);
        return 2;
      }
    }
  }

  // --install-timer / --uninstall-timer: manage the user systemd timer and
  // exit — management commands never run checks (same contract as
  // --init-config and --history-clear).
  if (args.installTimer || args.uninstallTimer) {
    if (args.installTimer && args.uninstallTimer) {
      console.error("linvisor: choose either --install-timer or --uninstall-timer, not both");
      return 2;
    }
    const units = await import("./units.js");
    const res = args.installTimer ? units.installTimer() : units.uninstallTimer();
    if (res.ok) {
      console.log(res.message);
      return 0;
    }
    console.error(`linvisor: ${res.error}`);
    return 2;
  }

  // --init: guided first-run setup, then exit (never runs checks).
  if (args.init) {
    const { runWizard } = await import("./wizard.js");
    return runWizard();
  }

  // --init-config: create a starter config file and exit.
  if (args.initConfig) {
    const file = configFile();
    try {
      if (!atomicWrite(file, starterConfig())) throw new Error("could not write " + file);
      console.log(`Config written to ${file}`);
    } catch (err) {
      console.error(`linvisor: could not write config: ${err.message}`);
      return 2;
    }
    return 0;
  }

  /** Shared renderer for the persistent ignore lists — one vocabulary everywhere. */
function printIgnoreLists(titles, codes) {
  if (titles.length === 0 && codes.length === 0) {
    console.log("No ignore patterns configured.");
    return;
  }
  if (titles.length > 0) {
    console.log("Title patterns:");
    for (const p of titles) console.log(`  - ${p}`);
  }
  if (codes.length > 0) {
    console.log("Code patterns:");
    for (const c of codes) console.log(`  - ${c}`);
  }
}

// --ignore-add / --ignore-remove: manage the persistent ignore list from
  // the CLI (the dashboard's Ignore button writes the same config keys).
  // A value shaped like a stable code ("check/reason") targets ignoreCodes
  // (exact match); anything else is a title fragment (substring match).
  if (args.ignoreAdd !== null || args.ignoreRemove !== null) {
    const looksLikeCode = (v) => /^[a-z0-9-]+\/[a-z0-9-]+$/.test(v);
    let ok = true;
    for (const [mode, value] of [["add", args.ignoreAdd], ["remove", args.ignoreRemove]]) {
      if (value === null || value === undefined) continue;
      const isCode = looksLikeCode(value);
      const res = mode === "add"
        ? (isCode ? addIgnoreCode(value) : addIgnore(value))
        : (isCode ? removeIgnoreCode(value) : removeIgnore(value));
      const kind = isCode ? "code" : "title pattern";
      if (res) {
        console.log(`${mode === "add" ? "✓ Added" : "✓ Removed"} ${kind}: ${value}`);
      } else {
        ok = false;
        console.error(mode === "add"
          ? `linvisor: could not add ${kind} "${value}" (config file not writable?)`
          : `linvisor: ${kind} "${value}" was not in the ignore list`);
      }
    }
    const titles = loadIgnore();
    const codes = loadIgnoreCodes();
    if (titles.length === 0 && codes.length === 0) {
      console.log("Ignore list is now empty.");
    } else {
      printIgnoreLists(titles, codes);
    }
    return ok ? 0 : 2;
  }

  // --compare: diff two JSON report files and exit.
  if (args.comparePath) {
    try {
      const other = JSON.parse(readFileSync(args.comparePath, "utf8"));
      return await runCompare(other, checks, ignorePatterns, ignoreCodes, thresholds);
    } catch (err) {
      console.error(`linvisor: could not read compare file: ${err.message}`);
      return 2;
    }
  }

  if (args.schema) {
    console.log(JSON.stringify(reportSchema, null, 2));
    return 0;
  }

  // --ignore-list: show configured ignore patterns and exit.
  if (args.ignoreList) {
    printIgnoreLists(loadIgnore(), loadIgnoreCodes());
    return 0;
  }

  // --ignore-list-json: the same data, machine-readable. The desktop shell's
  // dashboard reads it for its ignored-findings section (--ignore-list is text).
  if (args.ignoreListJson) {
    console.log(JSON.stringify({ patterns: loadIgnore(), codes: loadIgnoreCodes(), path: configFile() }));
    return 0;
  }

  // --check-list: print check metadata as JSON and exit.
  if (args.checkList) {
    const profile = await detectProfile();
    const list = checks.map((c) => ({
      id: c.id,
      title: c.title,
      category: c.category,
      appliesTo: c.appliesTo,
      appliesHere: c.appliesTo.includes(profile.kind),
      skipOnAtomic: !!c.skipOnAtomic,
      atomicReason: c.skipOnAtomic ? (c.atomicReason || "") : "",
      premium: !!c.premium,
    }));
    console.log(JSON.stringify(list, null, 2));
    return 0;
  }

  // Machine-facing endpoints for the desktop shell (src-tauri serves them on
  // loopback). Hidden from --help: users reach these through the app UI.
  if (args.digest) {
    const { buildDigest, renderDigest } = await import("./digest.js");
    const allRuns = loadHistory();
    const usable = scoreComparableRuns(allRuns);
    const d = buildDigest(usable);
    const incompatibleRuns = allRuns.length - usable.length;
    if (args.json) {
      console.log(JSON.stringify({ ...d, incompatibleRuns }, null, 2));
    } else if (d.runs === 0 && allRuns.length > 0) {
      // Keep the old runs, but do not call them "no history": the file has
      // them, their scores just came from a different definition of a finding.
      console.log(`No comparable runs recorded. ${incompatibleRuns} run(s) are preserved but not used (legacy methodology or incomplete assessment). Run linvisor once to start a new baseline.`);
    } else {
      console.log(renderDigest(d));
    }
    return 0;
  }

  if (args.historyJson) {
    const runs = loadHistory();
    // Raw runs stay available; the dashboard uses the comparable subset so a
    // scoring-methodology change is not drawn as progress.
    console.log(JSON.stringify({ runs, scoringVersion: SCORING_VERSION, compatibleRuns: compatibleRuns(runs), comparableRuns: scoreComparableRuns(runs) }));
    return 0;
  }

  if (args.historyClear) {
    const { clearHistory } = await import("./history.js");
    const ok = clearHistory();
    console.log(ok ? "History cleared." : "No history to clear.");
    return 0;
  }

  if (args.thresholdsJson) {
    console.log(JSON.stringify({ thresholds: loadThresholds(loadConfig()), defaults: DEFAULT_THRESHOLDS }));
    return 0;
  }

  if (args.thresholdsSet != null) {
    try {
      const parsed = JSON.parse(args.thresholdsSet || "{}");
      const incoming = parsed.thresholds || parsed;
      const cfg = loadConfig();
      // Merge over the saved values, then keep only known keys (same policy
      // as the web dashboard's POST /api/thresholds).
      const merged = { ...(cfg.thresholds || {}), ...incoming };
      const clean = {};
      for (const k of Object.keys(DEFAULT_THRESHOLDS)) if (k in merged) {
        const v = coerceThreshold(merged[k]);
        if (v !== null) clean[k] = v;
      }
      const next = { ...cfg, thresholds: clean };
      const file = configFile();
      if (!atomicWrite(file, JSON.stringify(next, null, 2) + "\n")) throw new Error("could not write " + file);
      console.log(JSON.stringify({ ok: true, thresholds: clean }));
      return 0;
    } catch (err) {
      console.log(JSON.stringify({ ok: false, error: err.message }));
      return 2;
    }
  }

  // --plugins: the provenance view --list cannot give. One line per active
  // user plugin, `id — /absolute/file.js — (user plugin)`, sorted by id (then
  // path) so the output is stable for scripts and diffing. The comparator is
  // code-unit order, not localeCompare: the sort must not change with the
  // user's locale. Broken and colliding plugins never reach this list; they
  // were reported on stderr while loading. No colour and no header: an empty
  // directory is just "none".
  if (args.plugins) {
    const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
    const rows = [...activePlugins].sort((a, b) =>
      cmp(a.check.id, b.check.id) || cmp(a.file, b.file));
    if (rows.length === 0) {
      console.log("none");
      return 0;
    }
    for (const { check, file } of rows) console.log(`${check.id} — ${file} — (user plugin)`);
    return 0;
  }

  if (args.list) {
    const profile = await detectProfile();
    console.log(formatChecksForSystem(checks, profile));
    return 0;
  }

  if (args.selfTest) {
    console.log(await runSelfTest(checks));
    return 0;
  }

  const unknown = [...args.checkIds, ...(args.excludeCheckIds ?? [])].find((id) => !isKnownCheckToken(id, checks));
  if (unknown) {
    console.error(`Unknown check "${unknown}". Run with --help to list checks.`);
    return 2;
  }

  // LINVISOR_RECORD=<path>: capture every command output so this run can be
  // replayed later as a regression fixture. A contribution tool (CONTRIBUTING.md),
  // not part of the normal surface; it changes nothing a check sees.
  const recorder = recordPath() ? createRecorder(run) : null;

  const collect = async () => {
    const report = await collectReport({
      checkIds: args.checkIds,
      excludeCheckIds: args.excludeCheckIds,
      checks,
      ignorePatterns,
      ignoreCodes,
      thresholds,
      run: recorder ? recorder.run : run,
      // Telemetry is a separate, additive observation layer; the CLI reports
      // include it, while check-only replays can opt out.
      includeTelemetry: true,
      // Web mode skips the stale-ignore warning: the dashboard re-runs checks
      // constantly and would otherwise spam the log.
      skipStaleIgnoreWarning: args.web || args.daemon,
    });
    if (recorder) {
      const target = recorder.write(recordPath(), { report });
      if (target) {
        console.error(
          `linvisor: recorded ${recorder.commandCount} command(s) to ${target} — review and justify it before committing`,
        );
      } else {
        console.error("linvisor: could not write the recorded fixture (check the path's directory).");
      }
    }
    return report;
  };

  // Attach health score, severity counts, and "new since last check" flags.
  // In web mode we do NOT save a history entry (the dashboard may re-run the
  // checks many times; only CLI/desktop runs move the history forward).
  // Defined before the --daemon branch: the agent loop calls it every cycle.
  const attachHistory = (data, { save = true } = {}) => {
    const historyOff = isHistoryDisabled({ cliFlag: args.noHistory });
    const counts = Object.fromEntries(countBySeverity(data.findings).map(({ severity, count }) => [severity, count]));
    const verdict = data.verdict ?? {};
    const assessment = data.assessment ?? null;
    const authoritative = verdict.authoritative === true;
    const sc = authoritative ? verdict.score : null;
    const scoreBreakdownValue = authoritative ? verdict.scoreBreakdown : [];
    const scoreStatus = verdict.scoreStatus ?? "UNAVAILABLE";
    const scoreReasons = verdict.scoreReasons ?? [];
    const subset = assessment?.scopeKind === "SUBSET";
    const complete = assessment?.status === "COMPLETE";
    const evidenceIdentity = data.identity?.available === true ? data.identity.evidenceIdentity : null;
    const scoreIdentity = data.identity?.available === true ? data.identity.scoreIdentity : null;
    const base = {
      ...data,
      score: sc,
      scoreStatus,
      scoreReasons,
      scoreBreakdown: scoreBreakdownValue,
      counts,
    };

    // History off (--no-history / LINVISOR_NO_HISTORY): no read, no write,
    // no comparison.
    if (historyOff) {
      return {
        ...base,
        scoreDelta: null,
        previousScore: null,
        newCount: 0,
        fixedCount: 0,
        unchanged: 0,
        diffSinceLast: { added: [], fixed: [], unchanged: 0, firstRun: false },
        historyDisabled: true,
        changeMessage: null,
        historyRuns: [],
        cleanStreak: 0,
        categoryByCheck,
        findings: data.findings.map((f) => ({ ...f, isNew: false })),
      };
    }

    const runs = loadHistory();
    // Evidence comparison and score comparison are deliberately separate:
    // findings compare only against a COMPLETE run with the same evidence
    // identity; score deltas only against an AUTHORITATIVE run with the same
    // score identity.
    const prevEvidence = complete && evidenceIdentity ? latestEvidenceRun(runs, evidenceIdentity) : null;
    const prevSc = authoritative ? previousScore(runs, { scoreIdentity }) : null;
    const scoreDelta = authoritative && typeof sc === "number" && typeof prevSc === "number" ? sc - prevSc : null;
    const diff = complete && evidenceIdentity
      ? diffSinceLast(data.findings, runs, { evidenceIdentity })
      : { added: [], fixed: [], unchanged: 0, firstRun: false };

    // LINVISOR_NO_SAVE is set by the desktop shell: its dashboard polls
    // /report every 20s, and every poll recording a history entry would churn
    // the new/fixed story. Polls still READ history (the diff stays honest),
    // they just never advance it — same as the --web dashboard.
    if (save && !envValue("NO_SAVE")) {
      saveRun({
        at: new Date().toISOString(),
        score: sc,
        scoreStatus,
        scoreReasons,
        assessment,
        catalogVersion: data.catalogVersion ?? null,
        identity: data.identity ? {
          available: data.identity.available,
          profileId: data.identity.profileId,
          profileVersion: data.identity.profileVersion,
          systemClass: data.identity.systemClass,
          applicabilityPolicyVersion: data.identity.applicabilityPolicyVersion,
          scopeKind: data.identity.scopeKind,
          setFingerprint: data.identity.setFingerprint ?? null,
          evidenceIdentity: data.identity.evidenceIdentity ?? null,
          scoreIdentity: data.identity.scoreIdentity ?? null,
          selectedSetHash: data.identity.selectedSetHash ?? null,
        } : null,
        counts,
        findings: data.findings.map((f) => ({
          code: f.code,
          severity: f.severity,
          title: f.title,
          provenance: f.provenance ?? "UNVERIFIED",
        })),
      });
    }
    // Match by stable code, not title — volatile titles ("3 services failed"
    // vs "2 services failed") must not churn the new/fixed markers.
    const addedKeys = new Set(diff.added.map((f) => f.code));
    const curClean = counts.high === 0 && counts.medium === 0;
    return {
      ...base,
      scoreDelta,
      previousScore: authoritative ? prevSc : null,
      counts,
      newCount: diff.added.length,
      fixedCount: diff.fixed.length,
      unchanged: diff.unchanged,
      lastRunAt: prevEvidence?.at ?? null,
      diffSinceLast: diff,
      historyDisabled: false,
      changeMessage: complete
        ? changeMessage({ newCount: diff.added.length, fixedCount: diff.fixed.length })
        : null,
      historyRuns: runs,
      // Incomplete resets; COMPLETE SUBSET is neutral (no +1); only an
      // authoritative clean FULL run extends the streak.
      cleanStreak: authoritative && curClean
        ? cleanStreak(runs) + 1
        : (complete && subset ? cleanStreak(runs) : 0),
      categoryByCheck,
      findings: data.findings.map((f) => ({ ...f, isNew: complete && addedKeys.has(f.code) })),
    };
  };

  // check id → category, for clustering and tagging findings in the report.
  const categoryByCheck = new Map(checks.map((c) => [c.id, c.category]));

  // --daemon: the scheduled agent. Re-runs the full report every --interval
  // seconds, pushing to the fleet server and/or alerting the webhook when
  // configured. Run it under systemd (see packaging/README.md) and it becomes
  // the "scheduled reporting" half of Pro.
  // --support: write a single, privacy-safe JSON bundle for forums / issues /
  // support, then exit. Read-only — it collects a normal run (without moving
  // history forward) and packages it with a short history tail.
  if (args.support) {
    const report = attachHistory(await collect(), { save: false });
    const bundle = buildSupportBundle({
      system: report.system,
      findings: report.findings,
      score: report.score,
      scoreStatus: report.scoreStatus,
      scoreReasons: report.scoreReasons,
      assessment: report.assessment,
      newCount: report.newCount,
      fixedCount: report.fixedCount,
      diffSinceLast: report.diffSinceLast,
      counts: report.counts,
      checksRun: report.checksRun,
      checksSkipped: report.checksSkipped,
      checksAtomicSkipped: report.checksAtomicSkipped,
      checkErrors: report.checkErrors,
      history: loadHistory(),
    });
    const path = writeSupportBundle(bundle);
    if (!path) {
      console.error("linvisor: could not write the support bundle (check write permissions for the current directory).");
      return 2;
    }
    console.log(supportMessage(path));
    return 0;
  }

  if (args.daemon) {
    const intervalMs = Number(args.interval ?? 3600) * 1000;
    process.on("SIGINT", () => process.exit(0));
    process.on("SIGTERM", () => process.exit(0));
    console.log(`linvisor agent: checking every ${intervalMs / 1000}s${args.pushUrl ? `, pushing to ${redactUrl(args.pushUrl)}` : ""}${args.alertUrl ? `, alerting ${redactUrl(args.alertUrl)}` : ""}${args.heartbeatUrl ? `, heartbeat ${redactUrl(args.heartbeatUrl)}` : ""}`);
    const daemonAuthorization = () => featureAuthorization(
      args.interval !== null
        ? [PRO_ENTITLEMENTS.DAEMON_EXECUTION, PRO_ENTITLEMENTS.INTERVAL_MONITORING]
        : [PRO_ENTITLEMENTS.DAEMON_EXECUTION]
    );
    const stopped = await runAuthorizedDaemon({
      intervalMs,
      authorize: daemonAuthorization,
      cycle: async () => {
        const t0 = Date.now();
        try {
          const report = attachHistory(await collect());
          // Expiry/revocation during a long cycle stops before any post-run
          // premium side effects (push is left to the guarded daemon path).
          const afterCollect = daemonAuthorization();
          if (!afterCollect.allowed) return { stop: true, authorization: afterCollect };
          console.log(`${new Date().toISOString()} score=${report.score} high=${report.counts.high} medium=${report.counts.medium} info=${report.counts.info} new=${report.newCount} (${Date.now() - t0}ms)`);
          if (args.notify && canNotify() && shouldNotify(report)) {
            sendNotification(notificationFor(report));
          }
          if (args.pushUrl) {
            try {
            await pushReport(args.pushUrl, {
              system: report.system,
              findings: report.findings.map(scrubFinding),
              score: report.score,
              scoreStatus: report.scoreStatus,
              scoreReasons: report.scoreReasons,
              assessment: report.assessment,
              newCount: report.newCount,
              fixedCount: report.fixedCount,
              diffSinceLast: report.diffSinceLast,
              skippedChecks: report.skippedChecks,
              checksAtomicSkipped: report.checksAtomicSkipped,
              changeMessage: report.changeMessage,
            }, { apiKey: process.env.FLEET_API_KEY, allowPrivate: args.allowPrivateEndpoint });
            } catch (err) {
              console.error(`linvisor: could not send report: ${err.message}`);
            }
          }
          if (args.alertUrl && shouldAlert(report)) {
            try {
              const res = await sendAlertIfAuthorized(args.alertUrl, report, { apiKey: process.env.FLEET_API_KEY, allowPrivate: args.allowPrivateEndpoint });
              if (res.skipped) console.error(`linvisor: --alert skipped: ${res.reason}`);
              else console.log(`Alert sent to ${redactUrl(args.alertUrl)}`);
            } catch (err) {
              console.error(`linvisor: could not send alert: ${err.message}`);
            }
          }
          if (args.heartbeatUrl) {
            try {
              const res = await pingHeartbeatIfAuthorized(args.heartbeatUrl, { allowPrivate: args.allowPrivateEndpoint });
              if (res.skipped) console.error(`linvisor: --heartbeat skipped: ${res.reason}`);
            } catch (err) {
              console.error(`linvisor: could not ping heartbeat: ${err.message}`);
            }
          }
        } catch (err) {
          console.error(`linvisor: agent cycle failed: ${err && err.message ? err.message : err}`);
        }
      },
    });
    console.error(`linvisor: daemon stopped: ${stopped.reason}`);
    return 2;
  }

  if (args.web) {
    const server = await startWeb({
      // `save` is passed by an explicit Re-run from the dashboard; background
      // polls call without it and must not advance machine history.
      collect: async (save = false) => attachHistory(await collect(), { save: !!save }),
      history: loadHistory,
      checkList: async () => {
        const profile = await detectProfile();
        return checks.map((c) => ({
          id: c.id,
          title: c.title,
          category: c.category,
          appliesTo: c.appliesTo,
          appliesHere: c.appliesTo.includes(profile.kind),
          skipOnAtomic: !!c.skipOnAtomic,
          atomicReason: c.skipOnAtomic ? (c.atomicReason || "") : "",
          premium: !!c.premium,
        }));
      },
      // The dashboard endpoint serves the same versioned payload as --json,
      // so scripts that read /api/report get schemaVersion/tool/version too.
      // Include durations for the technical dashboard (compact + per-card ms).
      render: (data) => renderJson(data.findings, data.system, jsonOptions(data, {
        durations: Object.fromEntries((data.checkDurations || []).map(d => [d.check, d.ms])),
        checkDurations: data.checkDurations,
      })),
    });
    await new Promise((resolve) => {
      const stop = () => { server.close(); resolve(0); };
      process.on("SIGINT", stop);
      process.on("SIGTERM", stop);
    });
    return 0;
  }

  const t0 = Date.now();
  const report = attachHistory(await collect());
  const durationMs = Date.now() - t0;
  const { findings, system, score: sc, newCount } = report;

  // --notify: best-effort desktop notification when NEW medium/high findings
  // appeared (same degradation rule as webhooks, but local). Never fatal.
  if (args.notify && canNotify() && shouldNotify(report)) {
    sendNotification(notificationFor(report));
  }

  // --fix: build the safe-fix plan from this run's findings. Without --yes it
  // is a pure dry run (print + exit); with --yes the [apply] commands execute
  // one by one, each echoed before it runs. [manual] commands are never run.
  if (args.fix) {
    // Automatic remediation is only allowed for VERIFIED evidence. Legacy
    // arrays and partial/invalid envelopes are UNVERIFIED until checks migrate.
    const verifiedFindings = findings.filter((f) => f.provenance === "VERIFIED");
    if (verifiedFindings.length === 0) {
      console.log("No verified fixes available — findings from legacy checks are UNVERIFIED.");
      return 0;
    }
    const plan = planFixes(verifiedFindings, { system });
    if (!args.yes) {
      console.log(formatPlan(plan, { dryRun: true }));
      return 0;
    }
    console.log(formatPlan(plan, { dryRun: false }));
    let failed = 0;
    for (const entry of plan) {
      for (const c of entry.commands) {
        if (c.tier !== "apply") continue;
        console.log(`\n$ ${c.cmd}`);
        const res = await run(c.cmd, { timeoutMs: 300000 });
        const tail = res.stdout.trim().split("\n").filter(Boolean).slice(-3);
        if (tail.length) console.log(tail.map((l) => `  ${l}`).join("\n"));
        if (!res.ok) {
          failed += 1;
          console.error(`  ✗ command failed (exit ${res.code}${res.timedOut ? ", timed out" : ""})${res.stderr.trim() ? `: ${res.stderr.trim().split("\n")[0]}` : ""}`);
        }
      }
    }
    if (plan.length === 0) return 0;
    console.log(failed > 0 ? `\nDone with ${failed} failure(s). Re-run linvisor to see the effect.` : "\nDone. Re-run linvisor to see the effect.");
    return failed > 0 ? 1 : 0;
  }

  // --interactive: browse the findings in a terminal UI. Falls back to the
  // printed report when there is no TTY (pipes, CI).
  if (args.interactive) {
    try {
      await runInteractive(findings, {
        plan: planFixes(findings.filter((f) => f.provenance === "VERIFIED"), { system }),
      });
      return report.verdict.exitCode;
    } catch (err) {
      console.error(`linvisor: ${err.message} — printing the report instead.`);
    }
  }

  // --summary: one-liner for cron/scripts — score + counts, no findings.
  if (args.summary) {
    const { high, medium, info } = report.counts;
    const parts = [];
    if (report.scoreStatus === "AUTHORITATIVE" && typeof sc === "number") {
      parts.push(`health ${sc}/100`);
    } else {
      parts.push(`assessment=${String(report.assessment?.status ?? "UNKNOWN").toLowerCase()}`);
      parts.push(`score=${String(report.scoreStatus ?? "UNAVAILABLE").toLowerCase()}`);
    }
    if (typeof report.scoreDelta === "number") {
      parts.push(report.scoreDelta > 0 ? `delta=+${report.scoreDelta}` : `delta=${report.scoreDelta}`);
    }
    if (newCount > 0) parts.push(`new=${newCount}`);
    if (report.fixedCount > 0) parts.push(`fixed=${report.fixedCount}`);
    if (report.unchanged > 0) parts.push(`unchanged=${report.unchanged}`);
    if (high > 0) parts.push(`high=${high}`);
    if (medium > 0) parts.push(`medium=${medium}`);
    if (info > 0) parts.push(`info=${info}`);
    // A report from a partially-broken run must not look clean — a score with
    // failed checks is not a verdict on the whole system.
    if (report.checkErrors.length > 0) parts.push(`errors=${report.checkErrors.length}`);
    console.log(parts.join(" · "));
    return report.verdict.exitCode;
  }

  // --todo: just the fix steps, numbered, in priority order.
  if (args.todo) {
    console.log(renderTodo(findings));
    return report.verdict.exitCode;
  }

  // --severity filters what is DISPLAYED but does not affect scoring or
  // fleet push — the score and --push reflect the full picture.
  const displayFindings = args.severity
    ? findings.filter((f) => f.severity === args.severity)
    : findings;

  let summary = null;
  if (args.aiLocal) {
    // Point the existing OpenAI-compatible client at a local Ollama instance.
    // Ollama serves an OpenAI-compatible API at <host>/v1 and accepts any key,
    // so the same code path works fully offline — no data leaves the machine.
    process.env.LLM_BASE_URL = process.env.LLM_BASE_URL || "http://localhost:11434/v1";
    process.env.LLM_MODEL = process.env.LLM_MODEL || "llama3.2";
    process.env.LLM_API_KEY = process.env.LLM_API_KEY || "ollama";
  }
  if (args.ai || args.aiLocal) {
    summary = await aiSummary(findings, { premium: pro, allowPrivate: args.allowPrivateEndpoint });
  }

  if (args.pushUrl) {
    try {
      await pushReport(args.pushUrl, {
        system,
        findings: findings.map(scrubFinding),
        summary: summary ? scrub(summary) : summary,
        score: sc,
        scoreStatus: report.scoreStatus,
        scoreReasons: report.scoreReasons,
        assessment: report.assessment,
        newCount,
        fixedCount: report.fixedCount,
        diffSinceLast: report.diffSinceLast,
        skippedChecks: report.skippedChecks,
        checksAtomicSkipped: report.checksAtomicSkipped,
        changeMessage: report.changeMessage,
      }, { apiKey: process.env.FLEET_API_KEY, allowPrivate: args.allowPrivateEndpoint });
      console.log(`Report sent to ${redactUrl(args.pushUrl)}`);
    } catch (err) {
      console.error(`linvisor: could not send report to fleet server: ${err.message}`);
      return 2;
    }
  }

  // --alert: POST a webhook only when the machine actually degraded (a
  // high-severity finding, or a new medium/high since the last run). Best
  // effort — a failed webhook is a warning, never a changed exit code.
  if (args.alertUrl) {
    try {
      if (shouldAlert(report)) {
        // Re-evaluate the entitlement immediately before the network send:
        // the license may have expired while the checks were running.
        const res = await sendAlertIfAuthorized(args.alertUrl, report, { apiKey: process.env.FLEET_API_KEY, allowPrivate: args.allowPrivateEndpoint });
        if (res.skipped) console.error(`linvisor: --alert skipped: ${res.reason}`);
        else console.log(`Alert sent to ${args.alertUrl}`);
      }
    } catch (err) {
      console.error(`linvisor: could not send alert: ${err.message}`);
    }
  }

  // --heartbeat: ping the dead-man's switch after every completed run, so
  // silence itself becomes the alert. Best effort, like --alert.
  if (args.heartbeatUrl) {
    try {
      const res = await pingHeartbeatIfAuthorized(args.heartbeatUrl, { allowPrivate: args.allowPrivateEndpoint });
      if (res.skipped) console.error(`linvisor: --heartbeat skipped: ${res.reason}`);
    } catch (err) {
      console.error(`linvisor: could not ping heartbeat: ${err.message}`);
    }
  }

  // --client-report: standalone, client-safe HTML audit deliverable built
  // from the same report payload as --json/--html. Redaction happens inside
  // renderClientReport() (scrubReportForShare + machine-id pass); no raw JSON
  // is embedded, all fields are escaped, and the CLI never writes anything
  // else. Exit code still reflects the full diagnostic result.
  if (args.clientReportPath) {
    try {
      const payload = JSON.parse(renderJson(findings, system, jsonOptions(report, { durationMs })));
      const html = renderClientReport(payload, {
        client: args.client,
        engagement: args.engagement,
        notice: args.reportNotice,
        version: pkg.version,
      });
      writeFileSync(args.clientReportPath, html, "utf8");
      console.log(`Report saved to ${args.clientReportPath}`);
    } catch (err) {
      console.error(`linvisor: could not write client report: ${err.message}`);
      return 2;
    }
    return report.verdict.exitCode;
  }

  if (args.htmlPath) {
    try {
      // --html is a share-shaped artifact, so it gets the same privacy pass as
      // --md: scrubDeep() redacts IPs and home paths in every field of the
      // payload (including nextAction/diff/checkErrors), and the hostname is
      // never shipped. scrubDeep walks the whole object, so a field added
      // later is covered without anyone remembering to scrub it.
      const payload = scrubReportForShare(JSON.parse(renderJson(findings, system, jsonOptions(report, { durationMs }))));
      const jsonPayload = JSON.stringify(payload, null, 2);
      const dashboard = readFileSync(new URL("../src-gui/index.html", import.meta.url), "utf8");
      // Embed the payload as window.__DATA__ (the dashboard prefers it over
      // the network) instead of overriding window.fetch — no monkey-patching
      // of browser globals, and POST buttons fail honestly in a static file.
      // jsonForInlineScript(): a "</script>" in any finding field must not
      // close the tag (stored-XSS in a report users share).
      const html = `<script>\nwindow.__DATA__ = ${jsonForInlineScript(jsonPayload)};\n</script>\n${dashboard}`;
      writeFileSync(args.htmlPath, html, "utf8");
      console.log(`Report saved to ${args.htmlPath}`);
    } catch (err) {
      console.error(`linvisor: could not write HTML report: ${err.message}`);
      return 2;
    }
    return report.verdict.exitCode;
  }

  // --md: write the share-ready Markdown export and exit. Same contract as
  // --html: file written, path echoed, exit code still reflects the FULL
  // finding set so the flag stays cron/script-safe.
  if (args.mdPath) {
    try {
      const md = renderMarkdown(displayFindings, {
        system,
        version: pkg.version,
        score: sc,
        scoreStatus: report.scoreStatus,
        scoreReasons: report.scoreReasons,
        assessment: report.assessment,
        scoreBreakdown: report.scoreBreakdown,
        scoreDelta: report.scoreDelta,
        newCount,
        fixedCount: report.fixedCount,
        unchanged: report.unchanged,
        ignoredCount: report.ignoredCount,
        checkErrors: report.checkErrors,
        checksRun: report.checksRun,
        checksSkipped: report.checksSkipped,
        checksAtomicSkipped: report.checksAtomicSkipped,
        skippedChecks: report.skippedChecks,
        historyDisabled: report.historyDisabled,
      });
      writeFileSync(args.mdPath, md, "utf8");
      console.log(`Report saved to ${args.mdPath}`);
    } catch (err) {
      console.error(`linvisor: could not write Markdown report: ${err.message}`);
      return 2;
    }
    return report.verdict.exitCode;
  }

  if (args.json) {
    console.log(renderJson(displayFindings, system, jsonOptions(report, {
      durationMs,
      // The schema documents `durations` as a check→ms object (the dashboard
      // already serves it that way); emit the same shape here so the two
      // machine channels agree.
      ...(args.profile ? { durations: Object.fromEntries((report.checkDurations || []).map((d) => [d.check, d.ms])) } : {}),
    })));
    return report.verdict.exitCode;
  }

  if (args.plain) {
    let out = renderPlain(displayFindings, { system, score: sc, scoreStatus: report.scoreStatus, scoreReasons: report.scoreReasons, assessment: report.assessment, scoreIdentity: report.identity?.scoreIdentity ?? null, scoreBreakdown: report.scoreBreakdown, scoreDelta: report.scoreDelta, newCount, fixedCount: report.fixedCount, unchanged: report.unchanged, ignoredCount: report.ignoredCount, checkErrors: report.checkErrors, checksRun: report.checksRun, checksSkipped: report.checksSkipped, checksAtomicSkipped: report.checksAtomicSkipped, skippedChecks: report.skippedChecks, historyDisabled: report.historyDisabled, firstRun: report.diffSinceLast?.firstRun === true, history: report.historyRuns });
    if (args.profile) out += "\n" + formatPlainDurations(report.checkDurations);
    console.log(out);
    return report.verdict.exitCode;
  }

  let out = await renderReport(displayFindings, { aiSummary: summary, system, score: sc, scoreStatus: report.scoreStatus, scoreReasons: report.scoreReasons, assessment: report.assessment, scoreIdentity: report.identity?.scoreIdentity ?? null, scoreBreakdown: report.scoreBreakdown, scoreDelta: report.scoreDelta, newCount, fixedCount: report.fixedCount, unchanged: report.unchanged, ignoredCount: report.ignoredCount, checkErrors: report.checkErrors, checksRun: report.checksRun, checksSkipped: report.checksSkipped, checksAtomicSkipped: report.checksAtomicSkipped, skippedChecks: report.skippedChecks, historyDisabled: report.historyDisabled, firstRun: report.diffSinceLast?.firstRun === true, changeMessage: report.changeMessage, history: report.historyRuns, categoryByCheck });
  if (args.profile) out += "\n" + formatDurations(report.checkDurations);
  console.log(out);
  return report.verdict.exitCode;
}

// NOTE: exit code always reflects the FULL finding set (not the --severity
// filter), so `--severity info` on a system with a high finding still exits 1.