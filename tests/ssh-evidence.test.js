// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * SSH evidence-contract regressions.
 *
 * Isolated: collectReport runs only the SSH check against a deterministic
 * command map, with injected system/profile. No real host commands run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { ssh, SSH_EVIDENCE_COMMANDS as CMD } from "../src/checks/ssh.js";
import { checkFingerprint } from "../src/assessment.js";
import { collectReport } from "../src/cli.js";
import { planFixes } from "../src/fix.js";
import { loadThresholds } from "../src/thresholds.js";

const SYSTEM = { osRelease: { id: "fedora" }, immutable: false, kind: "desktop" };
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

function collectSsh(map, checks = [ssh]) {
  return collectReport({
    checkIds: [],
    excludeCheckIds: [],
    checks,
    ignorePatterns: [],
    ignoreCodes: [],
    thresholds: loadThresholds({}),
    run: fixtureRun(map),
    system: SYSTEM,
    profile: PROFILE,
    skipStaleIgnoreWarning: true,
  });
}

function serviceStates(overrides = {}) {
  const states = {
    "sshd.service": "inactive",
    "ssh.service": "inactive",
    "sshd.socket": "inactive",
    "ssh.socket": "inactive",
    ...overrides,
  };
  return Object.entries(states).map(([unit, state]) => `${unit}=${state}`).join("\n") + "\n";
}

const ACTIVE = serviceStates({ "sshd.service": "active" });
const INACTIVE = serviceStates();

const cleanResolved = "permitrootlogin prohibit-password\npasswordauthentication no\n";
const riskyDeclared = "PermitRootLogin yes\nPasswordAuthentication yes\n";
const riskyResolved = "permitrootlogin yes\npasswordauthentication yes\n";
const cleanDeclared = "PermitRootLogin no\nPasswordAuthentication no\n";

function baseMap(overrides = {}) {
  return {
    [CMD.service]: ACTIVE,
    [CMD.binary]: "/usr/sbin/sshd\n",
    [CMD.mainProbe]: "readable\n",
    [CMD.dropinProbe]: "absent\n",
    [CMD.mainRead]: cleanDeclared,
    [CMD.dropinsRead]: "",
    [CMD.resolved]: cleanResolved,
    ...overrides,
  };
}

test("ssh metadata: versions, exact evidence sources and fingerprint identity", async () => {
  assert.equal(ssh.id, "ssh");
  assert.equal(ssh.contractVersion, 1);
  assert.equal(ssh.detectionVersion, 2);
  assert.ok(Array.isArray(ssh.requiredSources));
  assert.ok(ssh.requiredSources.includes("file:/etc/ssh/sshd_config"));
  assert.ok(ssh.requiredSources.includes("cmd:sshd -T"));
  assert.ok(ssh.requiredSources.some((s) => /systemctl is-active.*sshd\.service.*ssh\.service.*sshd\.socket.*ssh\.socket/.test(s)));
  assert.ok(Array.isArray(ssh.optionalSources));
  assert.ok(ssh.optionalSources.some((s) => s.startsWith("dir:/etc/ssh/sshd_config.d")));
  assert.match(ssh.optionalSources.find((s) => s.startsWith("dir:/etc/ssh/sshd_config.d")), /optional.*absent/i);
  assert.ok(ssh.optionalSources.some((s) => /binary discovery.*\/usr\/sbin.*\/usr\/local\/sbin.*\/sbin/.test(s)));
  assert.ok(ssh.appliesTo.includes("desktop") && ssh.appliesTo.includes("server"));
  assert.match(checkFingerprint(ssh), /^[0-9a-f]{32}$/);

  // Runtime probes cover both unit naming schemes, socket activation and
  // sbin fallbacks for minimal PATH environments.
  assert.match(CMD.service, /sshd\.service/);
  assert.match(CMD.service, /ssh\.service/);
  assert.match(CMD.service, /sshd\.socket/);
  assert.match(CMD.service, /ssh\.socket/);
  assert.match(CMD.service, /\/usr\/bin\/systemctl/);
  assert.match(CMD.binary, /command -v sshd/);
  for (const fallback of ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"]) {
    assert.ok(CMD.binary.includes(fallback), `binary probe covers ${fallback}`);
    assert.ok(CMD.resolved.includes(fallback), `resolved probe covers ${fallback}`);
  }
  assert.match(CMD.resolved, /-T/);

  const report = await collectSsh(baseMap());
  assert.equal(report.identity.available, true);
  assert.equal(report.identity.profileId, "desktop");
  assert.match(report.catalogVersion, /^[0-9a-f]{32}$/);
});

test("ssh: complete clean on-disk evidence is verified and explicitly scoped", async () => {
  const report = await collectSsh(baseMap());

  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.deepEqual(outcome.reasons, []);
  assert.equal(outcome.findings.length, 1);
  assert.equal(outcome.findings[0].code, "ssh/ok");
  assert.equal(outcome.findings[0].severity, "info");
  assert.match(outcome.findings[0].detail, /resolved on-disk SSH configuration/);
  assert.match(outcome.findings[0].detail, /does not assert that a running SSH daemon loaded/i);

  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].provenance, "VERIFIED");
  assert.match(report.findings[0].evidence, /on-disk configuration only/);
  assert.match(report.findings[0].evidence, /running daemon's loaded configuration not queried/);
  assert.match(report.findings[0].evidence, /sshd\.service=active/);
  assert.equal(report.assessment.status, "COMPLETE");
  assert.equal(report.assessment.scopeKind, "FULL");
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.score, 100);
  assert.equal(report.verdict.exitCode, 0);
});

test("ssh: complete verified findings are scoped to on-disk configuration", async () => {
  const high = await collectSsh(baseMap({
    [CMD.mainRead]: riskyDeclared,
    [CMD.resolved]: riskyResolved,
  }));
  assert.equal(high.checkOutcomes[0].state, "FINDINGS");
  assert.equal(high.checkOutcomes[0].evidenceComplete, true);
  assert.equal(high.findings[0].code, "ssh/root-password");
  assert.equal(high.findings[0].severity, "high");
  assert.equal(high.findings[0].provenance, "VERIFIED");
  assert.match(high.findings[0].title, /^SSH configuration/);
  assert.match(high.findings[0].detail, /does not assert that a running SSH daemon loaded/i);
  assert.equal(high.verdict.authoritative, true);
  assert.equal(high.verdict.score, 85);
  assert.equal(high.verdict.exitCode, 1);
  assert.equal(planFixes(high.findings, { system: { family: "fedora" } }).length, 1);

  const medium = await collectSsh(baseMap({
    [CMD.mainRead]: "PermitRootLogin yes\nPasswordAuthentication no\n",
    [CMD.resolved]: "permitrootlogin yes\npasswordauthentication no\n",
  }));
  assert.equal(medium.findings[0].code, "ssh/root-login");
  assert.equal(medium.findings[0].severity, "medium");
  assert.equal(medium.findings[0].provenance, "VERIFIED");
  assert.equal(medium.verdict.authoritative, true);
  assert.equal(medium.verdict.score, 92);
  assert.equal(medium.verdict.exitCode, 1);
});

test("ssh: service naming and socket activation count as active runtime state", async () => {
  for (const [unit, label] of [
    ["ssh.service", "ssh.service=active"],
    ["sshd.socket", "sshd.socket=active"],
    ["ssh.socket", "ssh.socket=active"],
  ]) {
    const report = await collectSsh(baseMap({ [CMD.service]: serviceStates({ [unit]: "active" }) }));
    assert.equal(report.checkOutcomes[0].state, "FINDINGS", unit);
    assert.equal(report.checkOutcomes[0].evidenceComplete, true, unit);
    assert.ok(report.findings[0].evidence.includes(label), `${unit}: evidence records observed state`);
    assert.equal(report.verdict.authoritative, true, unit);
  }
});

test("ssh: resolved configuration overrides declared values without guessing", async () => {
  const safeResolved = await collectSsh(baseMap({
    [CMD.mainRead]: riskyDeclared,
    [CMD.resolved]: "permitrootlogin prohibit-password\npasswordauthentication yes\n",
  }));
  assert.equal(safeResolved.checkOutcomes[0].state, "FINDINGS");
  assert.equal(safeResolved.findings[0].code, "ssh/ok");
  assert.match(safeResolved.findings[0].evidence, /resolved on-disk via sshd -T/);

  const riskyAfterDeclaredSafe = await collectSsh(baseMap({
    [CMD.mainRead]: cleanDeclared,
    [CMD.resolved]: riskyResolved,
  }));
  assert.equal(riskyAfterDeclaredSafe.checkOutcomes[0].state, "FINDINGS");
  assert.equal(riskyAfterDeclaredSafe.findings[0].code, "ssh/root-password");
  assert.equal(riskyAfterDeclaredSafe.findings[0].provenance, "VERIFIED");
});

test("ssh: declared parsing uses OpenSSH first-obtained-value semantics", async () => {
  const report = await collectSsh(baseMap({
    [CMD.mainRead]: "PermitRootLogin yes\nPermitRootLogin prohibit-password\nPasswordAuthentication no\n",
    [CMD.resolved]: NO_FAIL(),
  }));
  assert.equal(report.checkOutcomes[0].state, "PARTIAL");
  assert.equal(report.findings[0].code, "ssh/root-login");
  assert.equal(report.findings[0].severity, "medium");
  assert.equal(report.findings[0].provenance, "UNVERIFIED");
  assert.match(report.findings[0].evidence, /declared config: PermitRootLogin=yes/);

  // First value unsupported: a later valid duplicate must not rescue it.
  const unsupportedFirst = await collectSsh(baseMap({
    [CMD.mainRead]: "PermitRootLogin maybe\nPermitRootLogin no\nPasswordAuthentication no\n",
    [CMD.resolved]: NO_FAIL(),
  }));
  assert.equal(unsupportedFirst.checkOutcomes[0].state, "PARTIAL");
  assert.equal(unsupportedFirst.findings[0].code, "ssh/skipped");
  assert.equal(unsupportedFirst.findings.some((f) => f.code === "ssh/ok"), false);
});

test("ssh: standard Include is followed in place and drop-ins are first-value-wins", async () => {
  const includeBeforeMain = await collectSsh(baseMap({
    [CMD.mainRead]: "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin prohibit-password\nPasswordAuthentication no\n",
    [CMD.dropinProbe]: "readable\n",
    [CMD.dropinsRead]: "__SSH_DROPIN__ /etc/ssh/sshd_config.d/00-root.conf\nPermitRootLogin yes\nPasswordAuthentication no\n",
    [CMD.resolved]: NO_FAIL(),
  }));
  assert.equal(includeBeforeMain.checkOutcomes[0].state, "PARTIAL");
  assert.equal(includeBeforeMain.findings[0].code, "ssh/root-login");
  assert.equal(includeBeforeMain.findings[0].severity, "medium");

  const mainBeforeInclude = await collectSsh(baseMap({
    [CMD.mainRead]: "PermitRootLogin no\nPasswordAuthentication no\nInclude /etc/ssh/sshd_config.d/*.conf\n",
    [CMD.dropinProbe]: "readable\n",
    [CMD.dropinsRead]: "__SSH_DROPIN__ /etc/ssh/sshd_config.d/00-root.conf\nPermitRootLogin yes\nPasswordAuthentication yes\n",
    [CMD.resolved]: NO_FAIL(),
  }));
  assert.equal(mainBeforeInclude.checkOutcomes[0].state, "PARTIAL");
  assert.equal(mainBeforeInclude.findings[0].code, "ssh/ok");
  assert.match(mainBeforeInclude.findings[0].detail, /PermitRootLogin=no/);

  // Drop-in files are processed in lexicographic path order, not output order.
  const lexical = await collectSsh(baseMap({
    [CMD.mainRead]: "Include sshd_config.d/*.conf\n",
    [CMD.dropinProbe]: "readable\n",
    [CMD.dropinsRead]: "__SSH_DROPIN__ /etc/ssh/sshd_config.d/10-second.conf\nPermitRootLogin no\nPasswordAuthentication yes\n__SSH_DROPIN__ /etc/ssh/sshd_config.d/00-first.conf\nPermitRootLogin yes\nPasswordAuthentication no\n",
    [CMD.resolved]: NO_FAIL(),
  }));
  assert.equal(lexical.checkOutcomes[0].state, "PARTIAL");
  assert.equal(lexical.findings[0].code, "ssh/root-login");
});

test("ssh: Match blocks and unsupported Include paths are incomplete, never global posture", async () => {
  const match = await collectSsh(baseMap({
    [CMD.mainRead]: "PermitRootLogin no\nPasswordAuthentication no\nMatch User deploy\n  PermitRootLogin yes\n",
    [CMD.resolved]: cleanResolved,
  }));
  assert.equal(match.checkOutcomes[0].state, "PARTIAL");
  assert.deepEqual(match.checkOutcomes[0].reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"]);
  assert.equal(match.findings[0].code, "ssh/skipped");
  assert.match(match.findings[0].title, /Match blocks/);
  assert.equal(match.findings.some((f) => f.code === "ssh/ok"), false);
  assert.equal(match.findings[0].provenance, "UNVERIFIED");
  assert.equal(match.verdict.authoritative, false);

  const include = await collectSsh(baseMap({
    [CMD.mainRead]: "Include /etc/ssh/extra/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n",
    [CMD.resolved]: cleanResolved,
  }));
  assert.equal(include.checkOutcomes[0].state, "PARTIAL");
  assert.equal(include.findings[0].code, "ssh/skipped");
  assert.match(include.findings[0].title, /unsupported Include/);
  assert.equal(include.findings.some((f) => f.code === "ssh/ok"), false);

  // Unsupported Include inside a drop-in is also incomplete.
  const nestedInclude = await collectSsh(baseMap({
    [CMD.mainRead]: "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\nPasswordAuthentication no\n",
    [CMD.dropinProbe]: "readable\n",
    [CMD.dropinsRead]: "__SSH_DROPIN__ /etc/ssh/sshd_config.d/50-extra.conf\nInclude /etc/ssh/extra.conf\n",
    [CMD.resolved]: cleanResolved,
  }));
  assert.equal(nestedInclude.checkOutcomes[0].state, "PARTIAL");
  assert.equal(nestedInclude.findings[0].code, "ssh/skipped");
});

test("ssh: absent optional drop-in directory is normal; unreadable required drop-in is unavailable", async () => {
  const includeLine = "Include /etc/ssh/sshd_config.d/*.conf\n";
  const absent = await collectSsh(baseMap({
    [CMD.mainRead]: includeLine + cleanDeclared,
    [CMD.dropinProbe]: "absent\n",
  }));
  assert.equal(absent.checkOutcomes[0].state, "FINDINGS");
  assert.equal(absent.checkOutcomes[0].evidenceComplete, true);
  assert.equal(absent.findings[0].code, "ssh/ok");

  const unreadableDir = await collectSsh(baseMap({
    [CMD.mainRead]: includeLine + cleanDeclared,
    [CMD.dropinProbe]: "unreadable\n",
  }));
  assert.equal(unreadableDir.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(unreadableDir.checkOutcomes[0].reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.equal(unreadableDir.findings[0].code, "ssh/skipped");
  assert.match(unreadableDir.findings[0].title, /drop-in/);
  assert.equal(unreadableDir.findings[0].provenance, "UNVERIFIED");
  assert.equal(unreadableDir.verdict.score, null);

  const unreadableFile = await collectSsh(baseMap({
    [CMD.mainRead]: includeLine + cleanDeclared,
    [CMD.dropinProbe]: "readable\n",
    [CMD.dropinsRead]: "__SSH_DROPIN_UNREADABLE__ /etc/ssh/sshd_config.d/50-locked.conf\n",
  }));
  assert.equal(unreadableFile.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(unreadableFile.checkOutcomes[0].reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.equal(unreadableFile.findings[0].code, "ssh/skipped");

  const timeout = await collectSsh(baseMap({
    [CMD.mainRead]: includeLine + cleanDeclared,
    [CMD.dropinProbe]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(timeout.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(timeout.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);

  const readFailed = await collectSsh(baseMap({
    [CMD.mainRead]: includeLine + cleanDeclared,
    [CMD.dropinProbe]: "readable\n",
    [CMD.dropinsRead]: NO_FAIL({ code: 2 }),
  }));
  assert.equal(readFailed.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(readFailed.checkOutcomes[0].reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);

  // Without the standard Include, an unreadable drop-in directory is not
  // required evidence and must not poison a complete clean evaluation.
  const unreferenced = await collectSsh(baseMap({
    [CMD.mainRead]: cleanDeclared,
    [CMD.dropinProbe]: "unreadable\n",
  }));
  assert.equal(unreferenced.checkOutcomes[0].state, "FINDINGS");
  assert.equal(unreferenced.checkOutcomes[0].evidenceComplete, true);
  assert.equal(unreferenced.findings[0].code, "ssh/ok");
});

test("ssh: partial evidence preserves supported findings without verification or remediation", async () => {
  const report = await collectSsh(baseMap({
    [CMD.mainRead]: riskyDeclared,
    [CMD.resolved]: NO_FAIL(),
  }));

  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "PARTIAL");
  assert.equal(outcome.evidenceComplete, false);
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"]);
  assert.equal(outcome.findings.length, 1);
  assert.equal(outcome.findings[0].code, "ssh/root-password");

  assert.equal(report.findings[0].provenance, "UNVERIFIED");
  assert.equal(report.findings[0].severity, "high");
  assert.equal(report.assessment.status, "INCOMPLETE");
  assert.equal(report.assessment.counts.partial, 1);
  assert.equal(report.verdict.authoritative, false);
  assert.equal(report.verdict.score, null);
  assert.equal(report.verdict.scoreStatus, "WITHHELD");
  assert.deepEqual(report.verdict.scoreReasons, ["PARTIAL_EVIDENCE", "NO_COMPLETED_EVIDENCE"]);
  assert.equal(report.verdict.exitCode, 1, "a valid HIGH finding still exits 1");
  assert.deepEqual(planFixes(report.findings, { system: { family: "fedora" } }), [],
    "unverified findings are not remediation-eligible");
});

test("ssh: unknown runtime state preserves a resolved finding but stays PARTIAL", async () => {
  const report = await collectSsh(baseMap({
    [CMD.service]: NO_FAIL({ code: 127, missing: true }),
  }));
  assert.equal(report.checkOutcomes[0].state, "PARTIAL");
  assert.equal(report.findings[0].code, "ssh/ok");
  assert.equal(report.findings[0].provenance, "UNVERIFIED");
  assert.match(report.findings[0].evidence, /runtime observed: service\/socket state unobserved/);
  assert.equal(report.verdict.score, null);
  assert.equal(report.verdict.exitCode, 3);

  const timedOut = await collectSsh(baseMap({
    [CMD.service]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(timedOut.checkOutcomes[0].state, "PARTIAL");
  assert.equal(timedOut.findings[0].provenance, "UNVERIFIED");
});

test("ssh: failed runtime probes are never positive absence", async () => {
  const missingTool = await collectSsh(baseMap({
    [CMD.service]: NO_FAIL({ code: 127, missing: true }),
    [CMD.binary]: NO_FAIL({ code: 1 }),
  }));
  assert.equal(missingTool.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(missingTool.checkOutcomes[0].reasons.map((r) => r.code), ["MISSING_TOOL"]);
  assert.equal(missingTool.findings[0].code, "ssh/skipped");
  assert.match(missingTool.findings[0].title, /runtime state/);

  const timedOut = await collectSsh(baseMap({
    [CMD.service]: NO_FAIL({ timedOut: true }),
    [CMD.binary]: NO_FAIL({ code: 1 }),
  }));
  assert.equal(timedOut.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(timedOut.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);

  const malformed = await collectSsh(baseMap({
    [CMD.service]: "sshd.service=inactive\n",
    [CMD.binary]: NO_FAIL({ code: 1 }),
  }));
  assert.equal(malformed.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(malformed.checkOutcomes[0].reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);

  // A failed binary probe also cannot prove absence, even with all units
  // observed inactive: the check must proceed conservatively.
  const inactiveButBinaryUnknown = await collectSsh(baseMap({
    [CMD.service]: INACTIVE,
    [CMD.binary]: NO_FAIL({ code: 1, missing: true }),
    [CMD.mainProbe]: "missing\n",
  }));
  assert.equal(inactiveButBinaryUnknown.checkOutcomes[0].state, "UNAVAILABLE");
  assert.notEqual(inactiveButBinaryUnknown.checkOutcomes[0].state, "SKIPPED");
});

test("ssh: positive absence is SKIPPED/POLICY_SKIP, not NOT_APPLICABLE", async () => {
  const report = await collectSsh(baseMap({
    [CMD.service]: INACTIVE,
    [CMD.binary]: NO_FAIL({ code: 1 }),
  }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "SKIPPED");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["POLICY_SKIP"]);
  assert.deepEqual(outcome.findings, []);
  assert.deepEqual(report.findings, []);
  assert.equal(report.assessment.counts.skipped, 1);
  assert.equal(report.assessment.counts.notApplicable, 0);
  assert.equal(report.assessment.coverage, "UNKNOWN");
  assert.equal(report.verdict.score, null);
  assert.equal(report.verdict.scoreStatus, "UNAVAILABLE");
  assert.deepEqual(report.verdict.scoreReasons, [
    "CHECK_SKIPPED",
    "NO_COMPLETED_EVIDENCE",
    "NO_SCORING_EVIDENCE",
  ]);
  assert.equal(report.verdict.exitCode, 3);

  // An all-fail probe is not positive absence either.
  const allFail = await collectSsh({});
  assert.equal(allFail.checkOutcomes[0].state, "UNAVAILABLE");
  assert.notEqual(allFail.checkOutcomes[0].state, "SKIPPED");
  assert.notEqual(allFail.checkOutcomes[0].state, "NOT_APPLICABLE");
});

test("ssh: unsupported values stay partial and do not overstate authentication exposure", async () => {
  const pwUnknown = await collectSsh(baseMap({
    [CMD.mainRead]: "PermitRootLogin yes\nPasswordAuthentication maybe\n",
    [CMD.resolved]: NO_FAIL(),
  }));
  assert.equal(pwUnknown.checkOutcomes[0].state, "PARTIAL");
  assert.equal(pwUnknown.findings[0].code, "ssh/root-login");
  assert.equal(pwUnknown.findings[0].severity, "medium");
  assert.match(pwUnknown.findings[0].detail, /PasswordAuthentication not determined/);
  assert.equal(pwUnknown.findings.some((f) => f.code === "ssh/root-password"), false);

  const rootUnknown = await collectSsh(baseMap({
    [CMD.mainRead]: "PermitRootLogin maybe\nPasswordAuthentication yes\n",
    [CMD.resolved]: NO_FAIL(),
  }));
  assert.equal(rootUnknown.checkOutcomes[0].state, "PARTIAL");
  assert.equal(rootUnknown.findings[0].code, "ssh/skipped");
  assert.equal(rootUnknown.findings.some((f) => f.code === "ssh/ok"), false);

  const rootSafePwUnknown = await collectSsh(baseMap({
    [CMD.mainRead]: "PermitRootLogin no\nPasswordAuthentication maybe\n",
    [CMD.resolved]: NO_FAIL(),
  }));
  assert.equal(rootSafePwUnknown.checkOutcomes[0].state, "PARTIAL");
  assert.equal(rootSafePwUnknown.findings[0].code, "ssh/ok");
  assert.match(rootSafePwUnknown.findings[0].detail, /PasswordAuthentication not determined/);
  assert.equal(rootSafePwUnknown.findings[0].provenance, "UNVERIFIED");
});

test("ssh: malformed or ambiguous sshd -T output is partial, not resolved truth", async () => {
  const conflicting = await collectSsh(baseMap({
    [CMD.mainRead]: cleanDeclared,
    [CMD.resolved]: "permitrootlogin yes\npermitrootlogin no\npasswordauthentication no\n",
  }));
  assert.equal(conflicting.checkOutcomes[0].state, "PARTIAL");
  assert.equal(conflicting.findings[0].code, "ssh/ok");
  assert.equal(conflicting.findings[0].provenance, "UNVERIFIED");
  assert.match(conflicting.findings[0].evidence, /sshd -T output unusable/);
  assert.match(conflicting.findings[0].detail, /declared on-disk SSH configuration/);

  const missingKey = await collectSsh(baseMap({
    [CMD.mainRead]: riskyDeclared,
    [CMD.resolved]: "permitrootlogin yes\n",
  }));
  assert.equal(missingKey.checkOutcomes[0].state, "PARTIAL");
  assert.equal(missingKey.findings[0].code, "ssh/root-password");
  assert.equal(missingKey.findings[0].severity, "high");
  assert.equal(missingKey.findings[0].provenance, "UNVERIFIED");
});

test("ssh: unavailable config sources are UNAVAILABLE with precise reasons", async () => {
  const denied = await collectSsh(baseMap({ [CMD.mainProbe]: "unreadable\n" }));
  assert.equal(denied.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(denied.checkOutcomes[0].reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.equal(denied.findings[0].code, "ssh/skipped");
  assert.equal(denied.findings[0].provenance, "UNVERIFIED");
  assert.equal(denied.assessment.status, "INCOMPLETE");
  assert.equal(denied.assessment.counts.unavailable, 1);
  assert.equal(denied.verdict.score, null);
  assert.equal(denied.verdict.scoreStatus, "WITHHELD");
  assert.deepEqual(denied.verdict.scoreReasons, ["CHECK_UNAVAILABLE", "NO_COMPLETED_EVIDENCE"]);
  assert.equal(denied.verdict.exitCode, 3);

  const missing = await collectSsh(baseMap({ [CMD.mainProbe]: "missing\n" }));
  assert.equal(missing.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(missing.checkOutcomes[0].reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);

  const probeTimeout = await collectSsh(baseMap({ [CMD.mainProbe]: NO_FAIL({ timedOut: true }) }));
  assert.deepEqual(probeTimeout.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);

  const probeMissing = await collectSsh(baseMap({ [CMD.mainProbe]: NO_FAIL({ code: 127, missing: true }) }));
  assert.deepEqual(probeMissing.checkOutcomes[0].reasons.map((r) => r.code), ["MISSING_TOOL"]);

  const readFailed = await collectSsh(baseMap({ [CMD.mainRead]: NO_FAIL() }));
  assert.equal(readFailed.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(readFailed.checkOutcomes[0].reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);

  const readMissing = await collectSsh(baseMap({ [CMD.mainRead]: NO_FAIL({ code: 127, missing: true }) }));
  assert.deepEqual(readMissing.checkOutcomes[0].reasons.map((r) => r.code), ["MISSING_TOOL"]);

  const readTimeout = await collectSsh(baseMap({ [CMD.mainRead]: NO_FAIL({ timedOut: true }) }));
  assert.deepEqual(readTimeout.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);
});

test("ssh: malformed finding in an SSH evidence envelope is INVALID_FINDING", async (t) => {
  t.mock.method(console, "error", () => {});
  const malformed = {
    ...ssh,
    id: "ssh-malformed",
    async run() {
      return {
        state: "FINDINGS",
        evidence: { requiredComplete: true },
        findings: [
          { severity: "info", code: "ssh/ok", title: "SSH server is configured reasonably" },
          { severity: "catastrophic", title: "Malformed finding" },
        ],
      };
    },
  };
  const report = await collectSsh({}, [malformed]);

  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "INVALID_RESULT");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["INVALID_FINDING"]);
  assert.equal(outcome.findingsCount, 1);
  assert.equal(outcome.invalidFindingCount, 1);
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].code, "ssh/ok");
  assert.equal(report.findings[0].provenance, "UNVERIFIED");
  assert.equal(report.checkErrors.length, 1);
  assert.equal(report.checkErrors[0].reasonCode, "INVALID_FINDING");
  assert.equal(report.assessment.status, "INCOMPLETE");
  assert.equal(report.verdict.score, null);
});
