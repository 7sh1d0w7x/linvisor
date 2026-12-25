// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Firewall and composite security evidence-contract regressions.
 *
 * Isolated: collectReport runs only the security check against a deterministic
 * command map, with injected system/profile. No real host commands run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { security, FIREWALL_EVIDENCE_COMMANDS as CMD } from "../src/checks/security.js";
import { checkFingerprint } from "../src/assessment.js";
import { collectReport } from "../src/cli.js";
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

function collectSecurity(map, checks = [security]) {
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

const SERVICES_INACTIVE = "firewalld.service=inactive\nufw.service=inactive\nnftables.service=inactive\n";
const SERVICES_FIREWALLD_ACTIVE = "firewalld.service=active\nufw.service=inactive\nnftables.service=inactive\n";
const AUTO_INACTIVE = "packagekit.service=inactive\ndnf-makecache.service=inactive\n";
const VALID_NFT_RULES = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\n";

function baseMap(overrides = {}) {
  return {
    [CMD.service]: SERVICES_INACTIVE,
    [CMD.firewalldBin]: NO_FAIL({ code: 1 }),
    [CMD.ufwBin]: NO_FAIL({ code: 1 }),
    [CMD.nftBin]: NO_FAIL({ code: 1 }),
    [CMD.unsupported]: "",
    [CMD.selinuxBin]: NO_FAIL({ code: 1 }),
    [CMD.apparmorProbe]: "absent\n",
    [CMD.autoUpdateService]: AUTO_INACTIVE,
    ...overrides,
  };
}

function nftInstalled(overrides = {}) {
  return baseMap({
    [CMD.nftBin]: "/usr/sbin/nft\n",
    [CMD.nftConfigProbe]: "absent\n",
    [CMD.nftRules]: VALID_NFT_RULES,
    ...overrides,
  });
}

function ufwInstalled(overrides = {}) {
  return baseMap({
    [CMD.ufwBin]: "/usr/sbin/ufw\n",
    [CMD.ufwConfigProbe]: "absent\n",
    [CMD.ufwStatus]: "Status: active\n",
    ...overrides,
  });
}

function firewalldInstalled(overrides = {}) {
  return baseMap({
    [CMD.firewalldBin]: "/usr/bin/firewall-cmd\n",
    [CMD.firewalldConfigProbe]: "absent\n",
    [CMD.firewalldState]: "running\n",
    ...overrides,
  });
}

test("security metadata: evidence layers, detector version and fingerprint identity", async () => {
  assert.equal(security.id, "security");
  assert.equal(security.title, "Basic security posture");
  assert.equal(security.category, "security");
  assert.equal(security.contractVersion, 1);
  assert.equal(security.detectionVersion, 2);
  assert.ok(security.appliesTo.includes("desktop"));
  assert.ok(security.appliesTo.includes("laptop"));
  assert.ok(security.appliesTo.includes("server"));
  assert.ok(security.requiredSources.some((s) => /systemctl is-active firewalld\.service,ufw\.service,nftables\.service/.test(s)));
  assert.ok(security.requiredSources.some((s) => /binary discovery/.test(s)));
  assert.ok(security.requiredSources.some((s) => /firewall-cmd --state/.test(s)));
  assert.ok(security.requiredSources.some((s) => /ufw status/.test(s)));
  assert.ok(security.requiredSources.some((s) => /nft list ruleset/.test(s)));
  assert.ok(security.requiredSources.some((s) => /unsupported backend discovery/.test(s)));
  assert.ok(security.requiredSources.some((s) => /getenforce/.test(s)));
  assert.ok(security.requiredSources.some((s) => s.includes("/sys/kernel/security/apparmor/profiles")));
  assert.ok(security.requiredSources.some((s) => /packagekit\.service,dnf-makecache\.service/.test(s)));
  assert.ok(security.optionalSources.some((s) => s.includes("/etc/firewalld/firewalld.conf")));
  assert.ok(security.optionalSources.some((s) => s.includes("/etc/ufw/ufw.conf")));
  assert.ok(security.optionalSources.some((s) => s.includes("/etc/nftables.conf")));
  assert.match(checkFingerprint(security), /^[0-9a-f]{32}$/);

  for (const [key, cmd] of Object.entries(CMD)) {
    assert.equal(typeof cmd, "string", `${key} command is a string`);
    assert.ok(cmd.length > 0);
  }
  assert.match(CMD.service, /firewalld\.service/);
  assert.match(CMD.service, /ufw\.service/);
  assert.match(CMD.service, /nftables\.service/);
  assert.match(CMD.service, /\/usr\/bin\/systemctl/);
  assert.match(CMD.unsupported, /iptables-save/);
  assert.match(CMD.unsupported, /ip6tables-save/);
  assert.match(CMD.unsupported, /awall/);
  assert.match(CMD.unsupported, /ip_tables_names/);
  assert.match(CMD.autoUpdateService, /packagekit\.service/);
  assert.match(CMD.autoUpdateService, /dnf-makecache\.service/);
  for (const fallback of ["/usr/bin/firewall-cmd", "/usr/sbin/firewall-cmd"]) {
    assert.ok(CMD.firewalldState.includes(fallback), `firewalld state covers ${fallback}`);
  }
  for (const fallback of ["/usr/sbin/ufw", "/usr/bin/ufw"]) {
    assert.ok(CMD.ufwStatus.includes(fallback), `ufw status covers ${fallback}`);
  }
  for (const fallback of ["/usr/sbin/nft", "/usr/bin/nft"]) {
    assert.ok(CMD.nftRules.includes(fallback), `nft rules covers ${fallback}`);
  }

  const report = await collectSecurity(baseMap());
  assert.equal(report.identity.available, true);
  assert.equal(report.identity.profileId, "desktop");
  assert.match(report.catalogVersion, /^[0-9a-f]{32}$/);
});

test("security: complete clean evidence with no installed firewall is no-firewall info", async () => {
  const report = await collectSecurity(baseMap());
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.deepEqual(outcome.reasons, []);
  assert.equal(outcome.findings.length, 1);
  assert.equal(outcome.findings[0].code, "security/no-firewall");
  assert.equal(outcome.findings[0].severity, "info");
  assert.match(outcome.findings[0].detail, /No active firewall filtering was observed/);
  assert.match(outcome.findings[0].detail, /Declared configuration alone does not prove active filtering/);
  assert.equal(outcome.findings[0].provenance, "VERIFIED");
  assert.match(outcome.findings[0].evidence, /installed: firewalld=absent, ufw=absent, nft=absent/);
  assert.match(outcome.findings[0].evidence, /services: firewalld\.service=inactive, ufw\.service=inactive, nftables\.service=inactive/);
  assert.match(outcome.findings[0].evidence, /manager activity:/);
  assert.match(outcome.findings[0].evidence, /active rules: nft=not installed/);
  assert.match(outcome.findings[0].evidence, /declared:/);
  assert.match(outcome.findings[0].evidence, /unsupported backends: none observed/);
  assert.match(outcome.findings[0].evidence, /composite evidence:/);
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.score, 100);
  assert.equal(report.verdict.exitCode, 0);
});

test("security: restrictive nft base-chain filtering counts even when all services are inactive", async () => {
  const report = await collectSecurity(nftInstalled());
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.equal(outcome.findings[0].code, "security/firewall");
  assert.equal(outcome.findings[0].severity, "info");
  assert.equal(outcome.findings[0].provenance, "VERIFIED");
  assert.match(outcome.findings[0].detail, /Restrictive nftables filtering was observed/);
  assert.match(outcome.findings[0].detail, /restrictive base chain on hook input \(policy drop\)/);
  assert.match(outcome.findings[0].detail, /full policy effectiveness and traffic coverage are not evaluated/);
  assert.match(outcome.findings[0].evidence, /active rules: nft=restrictive base chain on hook input/);
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.exitCode, 0);
});

test("security: manager-only activity is partial and not verified filtering", async () => {
  for (const [label, map] of [
    ["firewalld CLI running", firewalldInstalled()],
    ["firewalld service active", firewalldInstalled({ [CMD.service]: SERVICES_FIREWALLD_ACTIVE })],
    ["ufw status active with inactive unit", ufwInstalled()],
  ]) {
    const report = await collectSecurity(map);
    const [outcome] = report.checkOutcomes;
    assert.equal(outcome.state, "PARTIAL", label);
    assert.equal(outcome.evidenceComplete, false, label);
    assert.deepEqual(outcome.reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"], label);
    assert.equal(outcome.findings[0].code, "security/firewall", label);
    assert.equal(outcome.findings[0].provenance, "UNVERIFIED", label);
    assert.match(outcome.findings[0].detail, /Firewall manager activity was observed/, label);
    assert.match(outcome.findings[0].detail, /no restrictive active input filtering base chain was verified/, label);
    assert.match(outcome.findings[0].detail, /not verified security/, label);
    assert.equal(report.verdict.authoritative, false, label);
    assert.equal(report.verdict.score, null, label);
    assert.equal(report.verdict.exitCode, 3, label);
  }
});

test("security: manager activity plus verified restrictive rules is complete", async () => {
  const report = await collectSecurity(firewalldInstalled({
    [CMD.service]: SERVICES_FIREWALLD_ACTIVE,
    [CMD.nftBin]: "/usr/sbin/nft\n",
    [CMD.nftConfigProbe]: "absent\n",
    [CMD.nftRules]: VALID_NFT_RULES,
    [CMD.firewalldConfigProbe]: "readable\n",
    [CMD.firewalldConfigRead]: "FirewallBackend=nftables\nDefaultZone=public\n",
  }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.equal(outcome.findings[0].code, "security/firewall");
  assert.equal(outcome.findings[0].provenance, "VERIFIED");
  assert.match(outcome.findings[0].detail, /restrictive base chain on hook input/);
  assert.match(outcome.findings[0].detail, /manager activity: firewall-cmd --state: running/);
  assert.match(outcome.findings[0].evidence, /firewalld\.service=active/);
  assert.match(outcome.findings[0].evidence, /firewalld\.conf \(FirewallBackend=nftables, DefaultZone=public\)/);
});

test("security: referenced drop chain counts, while unreferenced chains do not", async () => {
  const referenced = await collectSecurity(nftInstalled({
    [CMD.nftRules]: "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\tjump restrict\n\t}\n\tchain restrict {\n\t\tip saddr 10.0.0.0/8 drop\n\t}\n}\n",
  }));
  assert.equal(referenced.checkOutcomes[0].state, "FINDINGS");
  assert.equal(referenced.findings[0].code, "security/firewall");
  assert.equal(referenced.findings[0].provenance, "VERIFIED");
  assert.match(referenced.findings[0].detail, /restrictive base chain on hook input \(drop\/reject rule\)/);

  const unreferenced = await collectSecurity(nftInstalled({
    [CMD.nftRules]: "table inet filter {\n\tchain custom {\n\t\tip saddr 10.0.0.0/8 drop\n\t}\n}\n",
  }));
  assert.equal(unreferenced.checkOutcomes[0].state, "FINDINGS");
  assert.equal(unreferenced.findings[0].code, "security/no-firewall");
  assert.equal(unreferenced.findings[0].provenance, "VERIFIED");
  assert.match(unreferenced.findings[0].detail, /nftables rules are present/);
  assert.match(unreferenced.findings[0].detail, /do not establish active input filtering/);
  assert.equal(unreferenced.findings.some((f) => f.code === "security/firewall"), false);
});

test("security: permissive empty base chains and non-input hooks are not active input filtering", async () => {
  const permissiveInput = await collectSecurity(nftInstalled({
    [CMD.nftRules]: "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t}\n}\n",
  }));
  assert.equal(permissiveInput.checkOutcomes[0].state, "FINDINGS");
  assert.equal(permissiveInput.findings[0].code, "security/no-firewall");
  assert.equal(permissiveInput.findings[0].provenance, "VERIFIED");

  const outputOnly = await collectSecurity(nftInstalled({
    [CMD.nftRules]: "table inet filter {\n\tchain output {\n\t\ttype filter hook output priority 0; policy drop;\n\t}\n}\n",
  }));
  assert.equal(outputOnly.checkOutcomes[0].state, "FINDINGS");
  assert.equal(outputOnly.findings[0].code, "security/no-firewall");
  assert.match(outputOnly.findings[0].detail, /do not establish active input filtering/);

  const acceptEmptyJump = await collectSecurity(nftInstalled({
    [CMD.nftRules]: "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\tjump empty\n\t}\n\tchain empty {\n\t\tct state established accept\n\t}\n}\n",
  }));
  assert.equal(acceptEmptyJump.checkOutcomes[0].state, "FINDINGS");
  assert.equal(acceptEmptyJump.findings[0].code, "security/no-firewall");
});

test("security: declared configuration alone does not prove active filtering", async () => {
  const report = await collectSecurity(ufwInstalled({
    [CMD.ufwStatus]: "Status: inactive\n",
    [CMD.ufwConfigProbe]: "readable\n",
    [CMD.ufwConfigRead]: "# config\nENABLED=yes\n",
  }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.equal(outcome.findings[0].code, "security/no-firewall");
  assert.equal(outcome.findings[0].provenance, "VERIFIED");
  assert.match(outcome.findings[0].evidence, /ufw\.conf ENABLED=yes/);
  assert.match(outcome.findings[0].detail, /Declared configuration alone does not prove active filtering/);
});

test("security: an active nftables service with an empty readable ruleset is not filtering", async () => {
  const report = await collectSecurity(nftInstalled({
    [CMD.service]: "firewalld.service=inactive\nufw.service=inactive\nnftables.service=active\n",
    [CMD.nftRules]: "",
  }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.equal(outcome.findings[0].code, "security/no-firewall");
  assert.match(outcome.findings[0].evidence, /nftables\.service=active/);
  assert.match(outcome.findings[0].evidence, /active rules: nft=empty/);
});

test("security: permission failure reading nft rules is unavailable, not no-firewall", async () => {
  const report = await collectSecurity(nftInstalled({
    [CMD.nftRules]: NO_FAIL({ code: 1, stderr: "Error: Could not process rule: Operation not permitted" }),
  }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "UNAVAILABLE");
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.equal(outcome.findings[0].code, "security/firewall-unknown");
  assert.equal(outcome.findings[0].severity, "info");
  assert.equal(outcome.findings[0].fix, null);
  assert.equal(outcome.findings[0].provenance, "UNVERIFIED");
  assert.equal(report.findings.some((f) => f.code === "security/no-firewall"), false);
  assert.equal(report.verdict.score, null);
  assert.equal(report.verdict.scoreStatus, "WITHHELD");
  assert.equal(report.verdict.exitCode, 3);

  const ufwDenied = await collectSecurity(ufwInstalled({
    [CMD.ufwStatus]: NO_FAIL({ code: 1, stderr: "ERROR: You need to be root to run this script" }),
  }));
  assert.equal(ufwDenied.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(ufwDenied.checkOutcomes[0].reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.equal(ufwDenied.findings[0].code, "security/firewall-unknown");
});

test("security: partial evidence preserves supported active findings without verification", async () => {
  const unreadableConfig = await collectSecurity(nftInstalled({
    [CMD.nftConfigProbe]: "unreadable\n",
  }));
  const [outcome] = unreadableConfig.checkOutcomes;
  assert.equal(outcome.state, "PARTIAL");
  assert.equal(outcome.evidenceComplete, false);
  assert.deepEqual(outcome.reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"]);
  assert.equal(outcome.findings[0].code, "security/firewall");
  assert.equal(outcome.findings[0].provenance, "UNVERIFIED");
  assert.match(outcome.findings[0].detail, /not verified security/);
  assert.equal(unreadableConfig.verdict.authoritative, false);
  assert.equal(unreadableConfig.verdict.score, null);
  assert.equal(unreadableConfig.verdict.exitCode, 3);

  const crossedBackend = await collectSecurity(ufwInstalled({
    [CMD.ufwStatus]: "Status: active\n",
    [CMD.nftBin]: "/usr/sbin/nft\n",
    [CMD.nftConfigProbe]: "absent\n",
    [CMD.nftRules]: NO_FAIL({ code: 1, stderr: "Permission denied" }),
  }));
  assert.equal(crossedBackend.checkOutcomes[0].state, "PARTIAL");
  assert.equal(crossedBackend.findings[0].code, "security/firewall");
  assert.equal(crossedBackend.findings[0].provenance, "UNVERIFIED");

  const timeoutButActive = await collectSecurity(nftInstalled({
    [CMD.service]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(timeoutButActive.checkOutcomes[0].state, "PARTIAL");
  assert.equal(timeoutButActive.findings[0].code, "security/firewall");
  assert.equal(timeoutButActive.findings[0].provenance, "UNVERIFIED");
});

test("security: probe timeouts are unavailable and never interpreted as absence", async () => {
  const nftTimeout = await collectSecurity(nftInstalled({
    [CMD.nftRules]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(nftTimeout.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(nftTimeout.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);
  assert.equal(nftTimeout.findings[0].code, "security/firewall-unknown");
  assert.equal(nftTimeout.findings.some((f) => f.code === "security/no-firewall"), false);

  const serviceTimeout = await collectSecurity(baseMap({
    [CMD.service]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(serviceTimeout.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(serviceTimeout.checkOutcomes[0].reasons.map((r) => r.code), ["REQUIRED_SOURCE_TIMEOUT"]);
  assert.equal(serviceTimeout.findings[0].code, "security/firewall-unknown");
});

test("security: malformed backend and service output is unavailable, not verified", async () => {
  const cases = [
    ["ufw empty output", ufwInstalled({ [CMD.ufwStatus]: "" })],
    ["ufw malformed output", ufwInstalled({ [CMD.ufwStatus]: "something else\n" })],
    ["firewalld malformed output", firewalldInstalled({ [CMD.firewalldState]: "maybe\n" })],
    ["unsupported nft rules", nftInstalled({ [CMD.nftRules]: "{ this is not a ruleset }\n" })],
    ["nft table without chains", nftInstalled({ [CMD.nftRules]: "table inet filter {\n}\n" })],
    ["nft missing referenced chain", nftInstalled({ [CMD.nftRules]: "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\tjump missing\n\t}\n}\n" })],
    ["malformed service state", baseMap({ [CMD.service]: "firewalld.service=active\n" })],
  ];
  for (const [label, map] of cases) {
    const report = await collectSecurity(map);
    assert.equal(report.checkOutcomes[0].state, "UNAVAILABLE", label);
    assert.deepEqual(report.checkOutcomes[0].reasons.map((r) => r.code), ["SOURCE_UNREADABLE"], label);
    assert.equal(report.findings[0].code, "security/firewall-unknown", label);
    assert.equal(report.findings[0].provenance, "UNVERIFIED", label);
    assert.equal(report.findings.some((f) => f.code === "security/firewall" || f.code === "security/no-firewall"), false, label);
  }
});

test("security: unavailable tools and empty discovery output are not verified absence", async () => {
  const serviceMissing = await collectSecurity(baseMap({
    [CMD.service]: NO_FAIL({ code: 127, missing: true }),
  }));
  assert.equal(serviceMissing.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(serviceMissing.checkOutcomes[0].reasons.map((r) => r.code), ["MISSING_TOOL"]);
  assert.equal(serviceMissing.findings[0].code, "security/firewall-unknown");

  const nftEmptyDiscovery = await collectSecurity(baseMap({
    [CMD.nftBin]: "",
  }));
  assert.equal(nftEmptyDiscovery.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(nftEmptyDiscovery.checkOutcomes[0].reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);
  assert.equal(nftEmptyDiscovery.findings[0].code, "security/firewall-unknown");
});

test("security: unsupported backends prevent a global no-firewall conclusion", async () => {
  const iptablesTool = await collectSecurity(baseMap({
    [CMD.unsupported]: "bin:iptables-save=/usr/sbin/iptables-save\n",
  }));
  assert.equal(iptablesTool.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(iptablesTool.checkOutcomes[0].reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);
  assert.equal(iptablesTool.findings[0].code, "security/firewall-unknown");
  assert.match(iptablesTool.findings[0].evidence, /unsupported backends: iptables-save/);
  assert.equal(iptablesTool.findings.some((f) => f.code === "security/no-firewall"), false);

  const legacyTables = await collectSecurity(baseMap({
    [CMD.unsupported]: "tables:/proc/net/ip_tables_names\n",
  }));
  assert.equal(legacyTables.checkOutcomes[0].state, "UNAVAILABLE");
  assert.equal(legacyTables.findings[0].code, "security/firewall-unknown");
  assert.match(legacyTables.findings[0].evidence, /ip_tables_names has loaded tables/);

  const unreadableTables = await collectSecurity(baseMap({
    [CMD.unsupported]: "unreadable:/proc/net/ip6_tables_names\n",
  }));
  assert.equal(unreadableTables.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(unreadableTables.checkOutcomes[0].reasons.map((r) => r.code), ["PERMISSION_DENIED"]);

  const activePlusUnsupported = await collectSecurity(nftInstalled({
    [CMD.unsupported]: "bin:awall=/usr/sbin/awall\n",
  }));
  assert.equal(activePlusUnsupported.checkOutcomes[0].state, "PARTIAL");
  assert.equal(activePlusUnsupported.findings[0].code, "security/firewall");
  assert.equal(activePlusUnsupported.findings[0].provenance, "UNVERIFIED");
});

test("security: incomplete composite evidence blocks complete state and VERIFIED findings", async () => {
  const selinuxFailed = await collectSecurity(baseMap({
    [CMD.selinuxBin]: "/usr/sbin/getenforce\n",
    [CMD.selinuxState]: NO_FAIL({ code: 1, stderr: "Permission denied" }),
  }));
  assert.equal(selinuxFailed.checkOutcomes[0].state, "PARTIAL");
  assert.deepEqual(selinuxFailed.checkOutcomes[0].reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"]);
  assert.equal(selinuxFailed.findings[0].code, "security/no-firewall");
  assert.equal(selinuxFailed.findings[0].provenance, "UNVERIFIED");
  assert.equal(selinuxFailed.findings.some((f) => f.code === "security/selinux"), false);
  assert.equal(selinuxFailed.verdict.authoritative, false);
  assert.equal(selinuxFailed.verdict.score, null);

  const apparmorUnreadable = await collectSecurity(nftInstalled({
    [CMD.apparmorProbe]: "unreadable\n",
  }));
  assert.equal(apparmorUnreadable.checkOutcomes[0].state, "PARTIAL");
  assert.equal(apparmorUnreadable.findings[0].code, "security/firewall");
  assert.equal(apparmorUnreadable.findings[0].provenance, "UNVERIFIED");

  const apparmorMalformed = await collectSecurity(nftInstalled({
    [CMD.apparmorProbe]: "readable\n",
    [CMD.apparmorRead]: "not an apparmor profile\n",
  }));
  assert.equal(apparmorMalformed.checkOutcomes[0].state, "PARTIAL");
  assert.equal(apparmorMalformed.findings[0].code, "security/firewall");
  assert.equal(apparmorMalformed.findings[0].provenance, "UNVERIFIED");

  const autoUpdateTimeout = await collectSecurity(nftInstalled({
    [CMD.autoUpdateService]: NO_FAIL({ timedOut: true }),
  }));
  assert.equal(autoUpdateTimeout.checkOutcomes[0].state, "PARTIAL");
  assert.deepEqual(autoUpdateTimeout.checkOutcomes[0].reasons.map((r) => r.code), ["PARTIAL_EVIDENCE"]);
  assert.equal(autoUpdateTimeout.findings[0].code, "security/firewall");
  assert.equal(autoUpdateTimeout.findings[0].provenance, "UNVERIFIED");

  // A satisfied SELinux finding cannot be VERIFIED while AppArmor evidence is
  // incomplete in the same composite check.
  const mixed = await collectSecurity(nftInstalled({
    [CMD.selinuxBin]: "/usr/sbin/getenforce\n",
    [CMD.selinuxState]: "Enforcing\n",
    [CMD.apparmorProbe]: "unreadable\n",
  }));
  assert.equal(mixed.checkOutcomes[0].state, "PARTIAL");
  assert.ok(mixed.findings.some((f) => f.code === "security/selinux"));
  assert.ok(mixed.findings.every((f) => f.provenance === "UNVERIFIED"));
  assert.equal(mixed.verdict.authoritative, false);
});

test("security: conflicting active service and stopped backend is unknown, not active", async () => {
  const report = await collectSecurity(firewalldInstalled({
    [CMD.service]: SERVICES_FIREWALLD_ACTIVE,
    [CMD.firewalldState]: "not running\n",
  }));
  assert.equal(report.checkOutcomes[0].state, "UNAVAILABLE");
  assert.deepEqual(report.checkOutcomes[0].reasons.map((r) => r.code), ["SOURCE_UNREADABLE"]);
  assert.equal(report.findings[0].code, "security/firewall-unknown");
  assert.equal(report.findings.some((f) => f.code === "security/firewall"), false);
});

test("security: non-firewall posture findings are visible only with complete composite evidence", async () => {
  const report = await collectSecurity(nftInstalled({
    [CMD.selinuxBin]: "/usr/sbin/getenforce\n",
    [CMD.selinuxState]: "Enforcing\n",
    [CMD.apparmorProbe]: "readable\n",
    [CMD.apparmorRead]: "docker-default (enforce)\n",
    [CMD.autoUpdateService]: "packagekit.service=active\ndnf-makecache.service=inactive\n",
  }));
  const [outcome] = report.checkOutcomes;
  assert.equal(outcome.state, "FINDINGS");
  assert.equal(outcome.evidenceComplete, true);
  assert.deepEqual(outcome.findings.map((f) => f.code), [
    "security/firewall",
    "security/selinux",
    "security/apparmor",
    "security/auto-update",
  ]);
  assert.ok(outcome.findings.every((f) => f.provenance === "VERIFIED"));
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.score, 100);
});
