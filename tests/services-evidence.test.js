// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Services evidence-contract regressions.
 *
 * Isolated: collectReport runs only the services check against a deterministic
 * command map, with injected system/profile. No real host commands run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  services,
  SERVICES_EVIDENCE_COMMANDS as CMD,
  restartCountCommand,
} from "../src/checks/services.js";
import { checkFingerprint } from "../src/assessment.js";
import { collectReport } from "../src/cli.js";
import { planFixes } from "../src/fix.js";
import { loadThresholds } from "../src/thresholds.js";

const SYSTEM = { osRelease: { id: "fedora" }, immutable: false, kind: "desktop" };
const ALPINE = { osRelease: { id: "alpine" }, immutable: false, kind: "desktop" };
const VOID = { osRelease: { id: "void" }, immutable: false, kind: "desktop" };
const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

const NO_FAIL = (overrides = {}) => ({
  ok: false,
  code: 1,
  stdout: "",
  stderr: "",
  ...overrides,
});

function fixtureRun(map) {
  return async (cmd) => {
    if (!(cmd in map)) return NO_FAIL();
    const value = map[cmd];
    if (value && typeof value === "object") return value;
    return { ok: true, code: 0, stdout: String(value), stderr: "" };
  };
}

function collectServices(map, { checks = [services], system = SYSTEM } = {}) {
  return collectReport({
    checkIds: [],
    excludeCheckIds: [],
    checks,
    ignorePatterns: [],
    ignoreCodes: [],
    thresholds: loadThresholds({}),
    run: fixtureRun(map),
    system,
    profile: PROFILE,
    skipStaleIgnoreWarning: true,
  });
}

function baseMap(overrides = {}) {
  return {
    [CMD.systemFailed]: "",
    [CMD.userFailed]: "",
    [CMD.listUnits]: "",
    ...overrides,
  };
}

const LOOP_LINE = "myapp.service loaded active auto-restart myapp.service\n";
const FAILED_SYSTEM = "NetworkManager.service loaded failed failed Network Manager\n";
const FAILED_USER = "bitwarden.service loaded failed failed Bitwarden\n";

test("services metadata: versions, evidence sources and fingerprint identity", async () => {
  assert.equal(services.id, "services");
  assert.equal(services.title, "Failed services");
  assert.equal(services.category, "software");
  assert.equal(services.contractVersion, 1);
  assert.equal(services.detectionVersion, 1);
  assert.ok(services.appliesTo.includes("desktop"));
  assert.ok(services.appliesTo.includes("laptop"));
  assert.ok(services.appliesTo.includes("server"));
  assert.ok(services.requiredSources.includes("cmd:systemctl --failed --no-legend --plain"));
  assert.ok(services.requiredSources.includes("cmd:systemctl list-units --type=service --no-legend --plain"));
  assert.ok(services.requiredSources.some((s) => /NRestarts/.test(s)));
  assert.ok(services.requiredSources.some((s) => /systemctl --user --failed/.test(s) && /absent/.test(s)));
  assert.ok(services.optionalSources.some((s) => /rc-status --crashed/.test(s)));
  assert.ok(services.optionalSources.some((s) => /rc-status --all/.test(s)));
  assert.ok(services.optionalSources.some((s) => /ps -p 1/.test(s)));
  assert.match(checkFingerprint(services), /^[0-9a-f]{32}$/);

  assert.equal(CMD.systemFailed, "systemctl --failed --no-legend --plain");
  assert.equal(CMD.userFailed, "systemctl --user --failed --no-legend --plain");
  assert.equal(CMD.listUnits, "systemctl list-units --type=service --no-legend --plain");
  assert.equal(CMD.openrcCrashed, "rc-status --crashed");
  assert.equal(CMD.openrcAll, "rc-status --all");
  assert.equal(restartCountCommand("myapp.service"), "systemctl show 'myapp.service' -p NRestarts --value");

  const report = await collectServices(baseMap());
  assert.equal(report.identity.available, true);
  assert.equal(report.identity.profileId, "desktop");
  assert.match(report.catalogVersion, /^[0-9a-f]{32}$/);
});

test("services: complete clean system and user managers produce PASS", async () => {
  const report = await collectServices(baseMap());
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "PASS");
  assert.equal(outcome.evidenceComplete, true);
  assert.deepEqual(outcome.reasons, []);
  assert.deepEqual(outcome.findings, []);
  assert.equal(report.findings.length, 0);
  assert.equal(report.assessment.status, "COMPLETE");
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.score, 100);
  assert.equal(report.verdict.exitCode, 0);
});

test("services: complete system failures are FINDINGS with verified high severity", async () => {
  const report = await collectServices(baseMap({ [CMD.systemFailed]: FAILED_SYSTEM }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.equal(outcome.findings.length, 1);
  assert.equal(outcome.findings[0].code, "services/failed");
  assert.equal(outcome.findings[0].severity, "high");
  assert.equal(outcome.findings[0].provenance, "VERIFIED");
  assert.match(outcome.findings[0].detail, /NetworkManager\.service \(system\)/);
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.score, 85);
  assert.equal(report.verdict.exitCode, 1);
  assert.equal(planFixes(report.findings, { system: { family: "fedora" } }).length, 1);
});

test("services: user-only failures are medium, verified, and scoped to the observed manager", async () => {
  const report = await collectServices(baseMap({ [CMD.userFailed]: FAILED_USER }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.equal(outcome.findings[0].code, "services/failed");
  assert.equal(outcome.findings[0].severity, "medium");
  assert.equal(outcome.findings[0].provenance, "VERIFIED");
  assert.match(outcome.findings[0].detail, /bitwarden\.service \(user\)/);
  assert.match(outcome.findings[0].detail, /only the current user's systemd manager, not other users/);
  assert.match(outcome.findings[0].fix, /systemctl --user status bitwarden\.service/);
  assert.match(outcome.findings[0].fix, /systemctl --user reset-failed bitwarden\.service/);
  assert.equal(report.verdict.score, 92);
});

test("services: an absent user manager is conditionally not applicable and does not invalidate system evidence", async () => {
  const absent = {
    ok: false,
    code: 1,
    stdout: "",
    stderr: "Failed to connect to bus: No such file or directory\n",
  };
  const clean = await collectServices(baseMap({ [CMD.userFailed]: absent }));
  assert.equal(clean.checkOutcomes[0].state, "PASS");
  assert.equal(clean.checkOutcomes[0].evidenceComplete, true);
  assert.equal(clean.findings.length, 0);

  const withSystemFinding = await collectServices(baseMap({
    [CMD.systemFailed]: FAILED_SYSTEM,
    [CMD.userFailed]: absent,
  }));
  assert.equal(withSystemFinding.checkOutcomes[0].state, "FINDINGS");
  assert.equal(withSystemFinding.checkOutcomes[0].evidenceComplete, true);
  assert.equal(withSystemFinding.findings[0].code, "services/failed");
  assert.equal(withSystemFinding.findings[0].severity, "high");
  assert.equal(withSystemFinding.findings[0].provenance, "VERIFIED");
});

test("services: an existing but inaccessible user manager makes evidence partial", async () => {
  const inaccessible = {
    ok: false,
    code: 1,
    stdout: "",
    stderr: "Failed to connect to bus: Permission denied\n",
  };
  const report = await collectServices(baseMap({ [CMD.userFailed]: inaccessible }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "PARTIAL");
  assert.equal(outcome.evidenceComplete, false);
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"]);
  assert.equal(outcome.findings[0].code, "services/skipped");
  assert.equal(outcome.findings[0].provenance, "UNVERIFIED");
  assert.equal(report.verdict.authoritative, false);
  assert.equal(report.verdict.score, null);
  assert.equal(report.verdict.exitCode, 3);

  const withSystemFinding = await collectServices(baseMap({
    [CMD.systemFailed]: FAILED_SYSTEM,
    [CMD.userFailed]: inaccessible,
  }));
  assert.equal(withSystemFinding.checkOutcomes[0].state, "PARTIAL");
  assert.equal(withSystemFinding.findings[0].code, "services/failed");
  assert.equal(withSystemFinding.findings[0].provenance, "UNVERIFIED");
  assert.deepEqual(planFixes(withSystemFinding.findings, { system: { family: "fedora" } }), [],
    "unverified findings are excluded from remediation");
});

test("services: one failed scope preserves findings from the other scope as unverified", async () => {
  const systemDenied = await collectServices(baseMap({
    [CMD.systemFailed]: NO_FAIL({ code: 1, stderr: "Access denied\n" }),
    [CMD.userFailed]: FAILED_USER,
  }));
  assert.equal(systemDenied.checkOutcomes[0].state, "PARTIAL");
  assert.equal(systemDenied.findings[0].code, "services/failed");
  assert.equal(systemDenied.findings[0].severity, "medium");
  assert.equal(systemDenied.findings[0].provenance, "UNVERIFIED");

  const userTimeout = await collectServices(baseMap({
    [CMD.systemFailed]: FAILED_SYSTEM,
    [CMD.userFailed]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(userTimeout.checkOutcomes[0].state, "PARTIAL");
  assert.equal(userTimeout.findings[0].code, "services/failed");
  assert.equal(userTimeout.findings[0].severity, "high");
  assert.equal(userTimeout.findings[0].provenance, "UNVERIFIED");
});

test("services: both scopes unavailable are UNAVAILABLE, never clean", async () => {
  const denied = await collectServices(baseMap({
    [CMD.systemFailed]: NO_FAIL({ code: 1, stderr: "Permission denied\n" }),
    [CMD.userFailed]: NO_FAIL({ code: 1, stderr: "Failed to connect to bus: Access denied\n" }),
  }));
  assert.equal(denied.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(denied.checkOutcomes[0].reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.equal(denied.findings[0].code, "services/skipped");
  assert.equal(denied.findings[0].provenance, "UNVERIFIED");
  assert.equal(denied.verdict.score, null);
  assert.equal(denied.verdict.exitCode, 3);

  const timedOut = await collectServices(baseMap({
    [CMD.systemFailed]: NO_FAIL({ timedOut: true }),
    [CMD.userFailed]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(timedOut.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(timedOut.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);

  const systemUnavailableUserAbsent = await collectServices(baseMap({
    [CMD.systemFailed]: NO_FAIL({ code: 1, stderr: "Failed to connect to bus: No medium found\n" }),
    [CMD.userFailed]: NO_FAIL({ code: 1, stderr: "Failed to connect to bus: No such file or directory\n" }),
  }));
  assert.equal(systemUnavailableUserAbsent.checkOutcomes[0].state, "UNAVAILABLE");
  assert.equal(systemUnavailableUserAbsent.findings[0].code, "services/skipped");
});

test("services: restart loops preserve threshold semantics and require readable NRestarts", async () => {
  const counted = await collectServices(baseMap({
    [CMD.listUnits]: LOOP_LINE,
    [restartCountCommand("myapp.service")]: "5\n",
  }));
  assert.equal(counted.checkOutcomes[0].state, "FINDINGS");
  assert.equal(counted.checkOutcomes[0].evidenceComplete, true);
  assert.equal(counted.findings[0].code, "services/restart-loop");
  assert.equal(counted.findings[0].severity, "high");
  assert.equal(counted.findings[0].provenance, "VERIFIED");
  assert.match(counted.findings[0].evidence, /myapp\.service \(5 restarts\)/);

  const belowThreshold = await collectServices(baseMap({
    [CMD.listUnits]: LOOP_LINE,
    [restartCountCommand("myapp.service")]: "1\n",
  }));
  assert.equal(belowThreshold.checkOutcomes[0].state, "FINDINGS");
  assert.equal(belowThreshold.findings[0].code, "services/restart-loop");
  assert.equal(belowThreshold.findings[0].severity, "high");
  assert.doesNotMatch(belowThreshold.findings[0].evidence, /restarts\)/);

  const failedCount = await collectServices(baseMap({
    [CMD.listUnits]: LOOP_LINE,
    [restartCountCommand("myapp.service")]: NO_FAIL({ code: 1, stderr: "Permission denied\n" }),
  }));
  assert.equal(failedCount.checkOutcomes[0].state, "PARTIAL");
  assert.equal(failedCount.findings[0].code, "services/restart-loop");
  assert.equal(failedCount.findings[0].provenance, "UNVERIFIED");
  assert.match(failedCount.findings[0].evidence, /myapp\.service \(NRestarts unavailable\)/);
  assert.doesNotMatch(failedCount.findings[0].evidence, /\(0 restarts\)/);

  const malformedCount = await collectServices(baseMap({
    [CMD.listUnits]: LOOP_LINE,
    [restartCountCommand("myapp.service")]: "not-a-number\n",
  }));
  assert.equal(malformedCount.checkOutcomes[0].state, "PARTIAL");
  assert.equal(malformedCount.findings[0].provenance, "UNVERIFIED");
  assert.match(malformedCount.findings[0].evidence, /NRestarts unavailable/);
});

test("services: failed or malformed list-units never becomes PASS", async () => {
  const listDenied = await collectServices(baseMap({
    [CMD.listUnits]: NO_FAIL({ code: 1, stderr: "Permission denied\n" }),
  }));
  assert.equal(listDenied.checkOutcomes[0].state, "PARTIAL");
  assert.equal(listDenied.checkOutcomes[0].evidenceComplete, false);
  assert.equal(listDenied.findings[0].code, "services/skipped");
  assert.equal(listDenied.findings[0].provenance, "UNVERIFIED");

  const listMalformed = await collectServices(baseMap({
    [CMD.listUnits]: "not a unit line\n",
  }));
  assert.equal(listMalformed.checkOutcomes[0].state, "PARTIAL");
  assert.equal(listMalformed.findings[0].code, "services/skipped");

  const withSystemFinding = await collectServices(baseMap({
    [CMD.systemFailed]: FAILED_SYSTEM,
    [CMD.listUnits]: "not a unit line\n",
  }));
  assert.equal(withSystemFinding.checkOutcomes[0].state, "PARTIAL");
  assert.equal(withSystemFinding.findings[0].code, "services/failed");
  assert.equal(withSystemFinding.findings[0].provenance, "UNVERIFIED");
});

test("services: malformed and timed-out failed probes are not clean results", async () => {
  const malformed = await collectServices(baseMap({
    [CMD.systemFailed]: "garbage without unit columns\n",
  }));
  assert.equal(malformed.checkOutcomes[0].state, "PARTIAL");
  assert.equal(malformed.findings[0].code, "services/skipped");
  assert.equal(malformed.findings[0].provenance, "UNVERIFIED");

  const mixed = await collectServices(baseMap({
    [CMD.systemFailed]: `${FAILED_SYSTEM}garbage line\n`,
  }));
  assert.equal(mixed.checkOutcomes[0].state, "PARTIAL");
  assert.equal(mixed.findings[0].code, "services/failed");
  assert.equal(mixed.findings[0].provenance, "UNVERIFIED");

  const timeout = await collectServices(baseMap({
    [CMD.systemFailed]: NO_FAIL({ timedOut: true }),
    [CMD.userFailed]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(timeout.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(timeout.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);
});

test("services: OpenRC crashed, clean and failed probes follow evidence outcomes", async () => {
  const crashed = await collectServices({
    [CMD.openrcCrashed]: "crond\n",
  }, { system: ALPINE });
  assert.equal(crashed.checkOutcomes[0].state, "FINDINGS");
  assert.equal(crashed.checkOutcomes[0].evidenceComplete, true);
  assert.equal(crashed.findings[0].code, "services/failed");
  assert.equal(crashed.findings[0].severity, "high");
  assert.equal(crashed.findings[0].provenance, "VERIFIED");
  assert.match(crashed.findings[0].evidence, /crond\topenrc/);
  assert.match(crashed.findings[0].fix, /rc-service crond status/);

  const clean = await collectServices({
    [CMD.openrcCrashed]: "",
  }, { system: ALPINE });
  assert.equal(clean.checkOutcomes[0].state, "PASS");
  assert.equal(clean.checkOutcomes[0].evidenceComplete, true);
  assert.deepEqual(clean.checkOutcomes[0].findings, []);

  const denied = await collectServices({
    [CMD.openrcCrashed]: NO_FAIL({ code: 1, stderr: "Permission denied\n" }),
  }, { system: ALPINE });
  assert.equal(denied.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(denied.checkOutcomes[0].reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.equal(denied.findings[0].code, "services/skipped");

  const timeout = await collectServices({
    [CMD.openrcCrashed]: NO_FAIL({ timedOut: true }),
  }, { system: ALPINE });
  assert.equal(timeout.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(timeout.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);

  const missing = await collectServices({
    [CMD.openrcCrashed]: NO_FAIL({ code: 127, missing: true }),
  }, { system: ALPINE });
  assert.equal(missing.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(missing.checkOutcomes[0].reasons.map((r) => r.code), ["MISSING_TOOL"]);

  const fallback = await collectServices({
    [CMD.openrcCrashed]: NO_FAIL({ code: 1, stderr: "rc-status: unrecognized option: crashed\n" }),
    [CMD.openrcAll]: " sshd [  crashed  ]\n",
  }, { system: ALPINE });
  assert.equal(fallback.checkOutcomes[0].state, "FINDINGS");
  assert.equal(fallback.findings[0].code, "services/failed");
  assert.equal(fallback.findings[0].provenance, "VERIFIED");
  assert.match(fallback.findings[0].evidence, /sshd\topenrc/);

  const fallbackClean = await collectServices({
    [CMD.openrcCrashed]: NO_FAIL({ code: 1, stderr: "rc-status: unrecognized option: crashed\n" }),
    [CMD.openrcAll]: " sshd [  started  ]\n",
  }, { system: ALPINE });
  assert.equal(fallbackClean.checkOutcomes[0].state, "PASS");
  assert.deepEqual(fallbackClean.findings, []);

  const fallbackFailed = await collectServices({
    [CMD.openrcCrashed]: NO_FAIL({ code: 1, stderr: "rc-status: unrecognized option: crashed\n" }),
    [CMD.openrcAll]: NO_FAIL({ code: 1, stderr: "Permission denied\n" }),
  }, { system: ALPINE });
  assert.equal(fallbackFailed.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(fallbackFailed.checkOutcomes[0].reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.equal(fallbackFailed.findings[0].code, "services/skipped");
});

test("services: unsupported init systems and missing systemctl are distinguished", async () => {
  const runit = await collectServices({}, { system: VOID });
  assert.equal(runit.checkOutcomes[0].state, "SKIPPED");
  assert.deepEqual(runit.checkOutcomes[0].reasons.map((r) => r.code), ["POLICY_SKIP"]);
  assert.equal(runit.findings[0].code, "services/skipped");
  assert.match(runit.findings[0].title, /Non-systemd/);
  assert.match(runit.findings[0].detail, /init: runit/);

  const missingNonSystemd = await collectServices({
    [CMD.systemFailed]: NO_FAIL({ code: 127, missing: true }),
    [CMD.userFailed]: NO_FAIL({ code: 127, missing: true }),
    [CMD.pid1]: "openrc\n",
  });
  assert.equal(missingNonSystemd.checkOutcomes[0].state, "SKIPPED");
  assert.deepEqual(missingNonSystemd.checkOutcomes[0].reasons.map((r) => r.code), ["POLICY_SKIP"]);
  assert.equal(missingNonSystemd.findings[0].code, "services/skipped");
  assert.match(missingNonSystemd.findings[0].title, /Non-systemd/);
  assert.match(missingNonSystemd.findings[0].detail, /openrc/);

  const missingOnSystemd = await collectServices({
    [CMD.systemFailed]: NO_FAIL({ code: 127, missing: true }),
    [CMD.userFailed]: NO_FAIL({ code: 127, missing: true }),
    [CMD.pid1]: "systemd\n",
  });
  assert.equal(missingOnSystemd.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(missingOnSystemd.checkOutcomes[0].reasons.map((r) => r.code), ["MISSING_TOOL"]);
  assert.equal(missingOnSystemd.findings[0].code, "services/skipped");
  assert.match(missingOnSystemd.findings[0].title, /unavailable/i);

  const missingInitUnknown = await collectServices({
    [CMD.systemFailed]: NO_FAIL({ code: 127, missing: true }),
    [CMD.userFailed]: NO_FAIL({ code: 127, missing: true }),
    [CMD.pid1]: NO_FAIL({ code: 1, stdout: "" }),
  });
  assert.equal(missingInitUnknown.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(missingInitUnknown.checkOutcomes[0].reasons.map((r) => r.code), ["MISSING_TOOL"]);
});

test("services: no fabricated clean assessment on an all-fail environment", async () => {
  const report = await collectServices({});
  assert.equal(report.checkOutcomes[0].state, "UNAVAILABLE");
  assert.equal(report.checkOutcomes[0].evidenceComplete, false);
  assert.equal(report.findings[0].code, "services/skipped");
  assert.equal(report.findings[0].provenance, "UNVERIFIED");
  assert.equal(report.verdict.authoritative, false);
  assert.equal(report.verdict.score, null);
});

test("services: malformed finding in a services envelope is INVALID_FINDING", async (t) => {
  t.mock.method(console, "error", () => {});
  const malformed = {
    ...services,
    id: "services-malformed",
    async run() {
      return {
        state: "FINDINGS",
        evidence: { requiredComplete: true },
        findings: [
          { severity: "info", code: "services/skipped", title: "Valid sibling" },
          { severity: "catastrophic", title: "Malformed finding" },
        ],
      };
    },
  };
  const report = await collectServices({}, { checks: [malformed] });
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "INVALID_RESULT");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["INVALID_FINDING"]);
  assert.equal(outcome.findingsCount, 1);
  assert.equal(outcome.invalidFindingCount, 1);
  assert.equal(report.findings[0].provenance, "UNVERIFIED");
  assert.equal(report.checkErrors.length, 1);
  assert.equal(report.checkErrors[0].reasonCode, "INVALID_FINDING");
});
