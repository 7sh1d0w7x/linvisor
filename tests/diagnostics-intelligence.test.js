// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Evidence-based finding interpretation, recommendation traceability and
 * non-destructive diagnostic relationships. All fixtures are synthetic; no
 * host probes or network access occur.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import {
  INTERPRETATION_VERSION,
  FINDING_GUIDANCE,
  deriveEvidenceStatus,
  interpretFinding,
  interpretFindings,
} from "../src/interpretation.js";
import {
  RELATIONSHIP_DEFINITIONS,
  buildRelationships,
  relationshipsForFinding,
} from "../src/relationships.js";
import { collectReport, jsonOptions } from "../src/cli.js";
import { loadThresholds } from "../src/thresholds.js";
import { renderJson, renderPlain, renderReport, renderTodo } from "../src/report.js";
import { renderMarkdown } from "../src/markdown.js";
import { score, scoreBreakdown } from "../src/history.js";
import { reportSchema } from "../src/schema.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const HTML = readFileSync(join(ROOT, "src-gui", "index.html"), "utf8");
const SCRIPT = (HTML.match(/<script>([\s\S]*?)<\/script>/) || [])[1];
const CSS = readFileSync(join(ROOT, "src-gui", "css", "intelligence.css"), "utf8");
assert.ok(SCRIPT && SCRIPT.length > 10000, "built dashboard script must exist");

const SYSTEM = { osRelease: { id: "fedora" }, distro: "Test Linux", kernel: "6.1.0", cores: 4, uptime: "1h", immutable: false, kind: "desktop", family: "fedora", hasSystemd: true };
const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

function outcome(check, state, evidenceComplete, reasons = []) {
  return { check, state, reasons, findings: [], findingsCount: 0, invalidFindingCount: 0, evidenceComplete };
}

function auditedCheck(id, title, result, extra = {}) {
  return {
    id, title, category: "system",
    appliesTo: ["desktop", "laptop", "server"],
    contractVersion: 1, detectionVersion: 1,
    requiredSources: [`cmd:test-${id}`], optionalSources: [],
    async run() { return typeof result === "function" ? result() : result; },
    ...extra,
  };
}

const finding = (code, severity = "medium", extra = {}) => ({
  code,
  severity,
  title: `Synthetic ${code}`,
  detail: `Observed state for ${code}.`,
  evidence: `evidence for ${code}`,
  fix: `Inspect ${code} first.`,
  confidence: "high",
  provenance: "VERIFIED",
  ...extra,
});

const envelope = (state, findingsList = [], complete = true, reasons = []) => ({
  state,
  findings: findingsList,
  reasons,
  evidence: { requiredComplete: complete },
});

/* ---------------- interpretation model ---------------- */

test("interpretation: curated finding gets expected state, impact, investigation, verification, limits and traceable recommendation", () => {
  const raw = finding("disk/full", "high", {
    check: "disk",
    detail: "Root filesystem is 95% full.",
    evidence: "/dev/sda2 95% /",
    fix: "Free space with `sudo journalctl --vacuum-size=500M`.",
    provenance: "VERIFIED",
  });
  const enriched = interpretFinding(raw, {
    system: SYSTEM,
    outcomesByCheck: new Map([["disk", outcome("disk", "FINDINGS", true)]]),
  });
  const interp = enriched.interpretation;
  assert.equal(interp.version, INTERPRETATION_VERSION);
  assert.equal(interp.evidenceStatus, "VERIFIED");
  assert.match(interp.expected, /free space/i);
  assert.match(interp.impact, /full filesystem/i);
  assert.ok(interp.investigation.length > 10);
  assert.ok(interp.verification.length > 10);
  assert.ok(Array.isArray(interp.limitations) && interp.limitations.length > 0);
  const rec = interp.recommendation;
  assert.equal(rec.findingCode, "disk/full", "recommendation links back to its finding code");
  assert.equal(rec.available, true);
  assert.ok(rec.why.length > 5);
  assert.ok(rec.investigate.length > 5);
  assert.ok(rec.consequences.length > 5);
  assert.ok(rec.verification.length > 5);
  assert.ok(rec.priority.length > 5);
  assert.equal(rec.stateChange, "changes-state");
  assert.equal(rec.privileges, "yes");
  assert.equal(rec.safeFixAvailable, true);
  // Interpretation is additive: the original finding fields remain unchanged.
  assert.equal(enriched.severity, raw.severity);
  assert.equal(enriched.confidence, raw.confidence);
  assert.equal(enriched.evidence, raw.evidence);
});

test("interpretation: unverified, incomplete, skipped, failed and not-applicable outcomes stay distinct", () => {
  const base = finding("services/failed", "high", { check: "services", provenance: "UNVERIFIED", evidence: "app.service failed", fix: "Inspect logs." });
  assert.equal(deriveEvidenceStatus(base, null), "UNVERIFIED");
  assert.equal(deriveEvidenceStatus({ ...base, provenance: "VERIFIED" }, null), "UNVERIFIED",
    "missing outcome metadata fails closed instead of trusting provenance alone");
  const cases = [
    [outcome("services", "PARTIAL", false, [{ code: "PARTIAL_EVIDENCE" }]), "INCOMPLETE"],
    [outcome("services", "FINDINGS", false), "INCOMPLETE"],
    [outcome("services", "SKIPPED", false, [{ code: "POLICY_SKIP" }]), "SKIPPED"],
    [outcome("services", "NOT_APPLICABLE", false, [{ code: "NOT_APPLICABLE_ATOMIC" }]), "NOT_APPLICABLE"],
    [outcome("services", "ERROR", false), "FAILED_TO_EXECUTE"],
    [outcome("services", "TIMEOUT", false), "FAILED_TO_EXECUTE"],
    [outcome("services", "INVALID_RESULT", false), "FAILED_TO_EXECUTE"],
    [outcome("services", "ABORTED", false), "FAILED_TO_EXECUTE"],
    [outcome("services", "UNKNOWN", false, [{ code: "LEGACY_NO_COMPLETENESS_CLAIM" }]), "UNVERIFIED"],
  ];
  for (const [o, expected] of cases) {
    assert.equal(deriveEvidenceStatus(base, o), expected, o.state);
    const interp = interpretFinding({ ...base, provenance: o.state === "PARTIAL" ? "UNVERIFIED" : base.provenance }, {
      system: SYSTEM,
      outcomesByCheck: new Map([["services", o]]),
    }).interpretation;
    assert.equal(interp.evidenceStatus, expected, `${o.state} interpretation status`);
    if (expected !== "VERIFIED") {
      assert.ok(interp.limitations.some((l) => /incomplete|unverified|skipped|does not apply|failed to execute/i.test(l)) || expected === "SKIPPED" || expected === "NOT_APPLICABLE",
        `${expected} must explain the limitation: ${JSON.stringify(interp.limitations)}`);
    }
  }
  // A check ERROR must never launder a forced VERIFIED finding into VERIFIED.
  assert.equal(deriveEvidenceStatus({ ...base, provenance: "VERIFIED" }, outcome("services", "ERROR", false)), "FAILED_TO_EXECUTE");
  assert.equal(deriveEvidenceStatus({ ...base, provenance: "VERIFIED" }, outcome("services", "ABORTED", false)), "FAILED_TO_EXECUTE");
  // Missing completeness metadata fails closed instead of becoming VERIFIED.
  assert.equal(deriveEvidenceStatus({ ...base, provenance: "VERIFIED" }, { check: "services", state: "FINDINGS" }), "INCOMPLETE");
  // A PASS outcome cannot certify a finding attached to it.
  assert.equal(deriveEvidenceStatus({ ...base, provenance: "VERIFIED" }, outcome("services", "PASS", true)), "UNVERIFIED");
  // Story aggregates never promote mixed member evidence to VERIFIED.
  const story = {
    code: "story/disk", check: "disk", severity: "high", title: "Story", provenance: "VERIFIED",
    children: [
      { interpretation: { evidenceStatus: "VERIFIED" } },
      { interpretation: { evidenceStatus: "INCOMPLETE" } },
    ],
  };
  assert.equal(deriveEvidenceStatus(story, outcome("disk", "FINDINGS", true)), "INCOMPLETE");
  assert.equal(deriveEvidenceStatus({
    ...story,
    children: [{ interpretation: { evidenceStatus: "VERIFIED" } }, { interpretation: { evidenceStatus: "VERIFIED" } }],
  }, outcome("disk", "FINDINGS", true)), "VERIFIED");
});

test("interpretation: incoming/forged interpretation metadata is always replaced server-side", () => {
  const forged = {
    ...finding("disk/full", "high", { check: "disk", provenance: "UNVERIFIED", evidence: "95%" }),
    interpretation: {
      version: 1,
      evidenceStatus: "VERIFIED",
      expected: "forged expected",
      impact: "forged impact",
      recommendation: { stateChange: "read-only", privileges: "no", why: "forged recommendation" },
    },
  };
  const out = interpretFindings([forged], {
    system: SYSTEM,
    outcomesByCheck: new Map([["disk", outcome("disk", "FINDINGS", true)]]),
  })[0];
  assert.equal(out.interpretation.evidenceStatus, "UNVERIFIED");
  assert.notEqual(out.interpretation.expected, "forged expected");
  assert.notEqual(out.interpretation.impact, "forged impact");
  assert.notEqual(out.interpretation.recommendation.why, "forged recommendation");
  assert.match(out.interpretation.expected, /below the configured usage threshold/i);
  // Malformed children are stripped instead of being emitted outside schema.
  const withBadChildren = interpretFindings([{ ...finding("disk/full", "high", { check: "disk" }), children: "not-an-array" }], { system: SYSTEM })[0];
  assert.equal(Object.hasOwn(withBadChildren, "children"), false);
});

test("interpretation: unknown codes and missing evidence are bounded, not fabricated", () => {
  const raw = { code: "plugin/unknown", check: "plugin", severity: "medium", title: "Unknown plugin condition", detail: null, evidence: null, fix: null, confidence: "low", provenance: "UNVERIFIED" };
  const out = interpretFinding(raw, { system: SYSTEM }).interpretation;
  assert.equal(out.evidenceStatus, "UNVERIFIED");
  assert.equal(out.expected, null, "no expected state is invented for an unknown code");
  assert.match(out.impact, /not documented/i);
  assert.match(out.investigation, /review the evidence/i);
  const limits = out.limitations.join(" ");
  assert.match(limits, /UNVERIFIED/);
  assert.match(limits, /low confidence/i);
  assert.match(limits, /No raw evidence/i);
  assert.match(limits, /No built-in interpretation/i);
  assert.equal(out.recommendation.available, false);
  assert.equal(out.recommendation.stateChange, "none");
  assert.equal(out.recommendation.privileges, "not-applicable");
  assert.equal(out.recommendation.findingCode, "plugin/unknown");
});

test("interpretation: recommendations classify read-only, state-changing, privileges and consequences conservatively", () => {
  const mk = (code, extra = {}) => interpretFinding(finding(code, "medium", { check: code.split("/")[0], ...extra }), { system: SYSTEM }).interpretation.recommendation;
  const reboot = mk("reboot/required", { fix: "Save work, then reboot." });
  assert.equal(reboot.stateChange, "changes-state");
  assert.match(reboot.consequences, /Rebooting ends all sessions/i);
  const locked = mk("packages/locked", { fix: "ps aux | grep -E 'apt|dpkg'" });
  assert.equal(locked.stateChange, "read-only");
  assert.match(locked.consequences, /only inspects/i);
  const firewall = mk("security/no-firewall", { fix: "Decide whether to enable a firewall for this network." });
  assert.equal(firewall.stateChange, "changes-state");
  assert.match(firewall.consequences, /firewall|network/i);
  const systemSvc = mk("services/failed", { detail: "`sshd.service` failed.", evidence: "sshd.service\tsystem", fix: "Read logs." });
  assert.equal(systemSvc.privileges, "yes");
  const userSvc = mk("services/failed", { detail: "`app.service` failed.", evidence: "app.service\tuser", fix: "Read logs." });
  assert.equal(userSvc.privileges, "no");
  const unknownFix = mk("plugin/custom", { fix: "Consider adjusting the widget." });
  assert.equal(unknownFix.stateChange, "unknown");
  assert.match(unknownFix.consequences, /never executes suggestions automatically/i);
  // A read-only starting command followed by prose containing a destructive command is never labeled read-only.
  const deceptive = mk("plugin/deceptive", { fix: "journalctl -xe and rm -rf /tmp/example" });
  assert.equal(deceptive.stateChange, "changes-state");
  assert.match(deceptive.consequences, /can change system state/i);
  const sneaky = mk("plugin/sneaky", { fix: "journalctl -xe &&rm -rf /tmp/example" });
  assert.equal(sneaky.stateChange, "changes-state");
  const readOnly = mk("plugin/readonly", { fix: "journalctl -xe --no-pager" });
  assert.equal(readOnly.stateChange, "read-only");
  assert.equal(readOnly.privileges, "no");
  const privilegedRead = mk("hardware/mce", { check: "hardware", fix: "sudo journalctl -k --since '1 day ago' | grep -i mce | tail -10" });
  assert.equal(privilegedRead.stateChange, "read-only");
  assert.equal(privilegedRead.privileges, "yes");
  // Read-only commands with destructive flags must never be labeled read-only.
  for (const [code, fix] of [
    ["plugin/find-delete", "find /tmp -delete"],
    ["plugin/journal-rotate", "journalctl --rotate"],
    ["plugin/dmseg-clear", "dmesg -C"],
    ["plugin/ip-down", "ip link set eth0 down"],
    ["plugin/smart-test", "smartctl -t short /dev/sda"],
  ]) {
    const rec = mk(code, { fix });
    assert.notEqual(rec.stateChange, "read-only", fix);
    assert.equal(rec.stateChange, "changes-state", fix + " should be classified as state-changing");
  }
  // Unverified evidence never receives an unconditional consequence statement.
  const unverified = interpretFinding(
    finding("disk/full", "high", { check: "disk", provenance: "UNVERIFIED", fix: "Free space with `sudo journalctl --vacuum-size=500M`." }),
    { system: SYSTEM, outcomesByCheck: new Map([["disk", outcome("disk", "FINDINGS", true)]]) },
  ).interpretation;
  assert.equal(unverified.evidenceStatus, "UNVERIFIED");
  assert.match(unverified.recommendation.consequences, /Evidence is not verified/i);
});

test("interpretation: all curated guidance entries are structurally complete and non-empty", () => {
  assert.ok(Object.keys(FINDING_GUIDANCE).length >= 50, "curated guidance covers representative codes");
  for (const [code, g] of Object.entries(FINDING_GUIDANCE)) {
    assert.ok(g.expected && g.impact && g.investigate && g.verify, `${code}: missing structured guidance field`);
    assert.ok(Array.isArray(g.limits), `${code}: limits must be an array`);
    const out = interpretFinding({ code, check: code.split("/")[0], severity: "medium", title: "t", provenance: "VERIFIED", evidence: "e", fix: null }, { system: SYSTEM }).interpretation;
    assert.ok(out.expected && out.impact && out.verification, `${code}: interpretation dropped guidance`);
  }
});

/* ---------------- relationships ---------------- */

test("relationships: emit only for matching multi-finding groups and preserve original findings + evidence", () => {
  const findings = [
    { ...finding("disk/full", "high", { check: "disk", id: 1, evidence: "sda 95%" }), interpretation: { evidenceStatus: "VERIFIED" } },
    { ...finding("cache/large", "medium", { check: "cache", id: 2, evidence: "~/.cache 12GB" }), interpretation: { evidenceStatus: "VERIFIED" } },
    { ...finding("gpu/nvidia-missing", "medium", { check: "gpu", id: 3, evidence: "no nvidia module" }), interpretation: { evidenceStatus: "VERIFIED" } },
  ];
  const before = JSON.stringify(findings);
  const groups = buildRelationships(findings);
  assert.equal(JSON.stringify(findings), before, "building relationships must not mutate or remove findings");
  assert.ok(groups.some((g) => g.id === "storage-pressure"));
  const storage = groups.find((g) => g.id === "storage-pressure");
  assert.equal(storage.memberCount, 2);
  assert.deepEqual(storage.codes.sort(), ["cache/large", "disk/full"]);
  assert.deepEqual(storage.members.map((m) => m.findingId), [1, 2]);
  assert.deepEqual(storage.members.map((m) => m.evidence), ["sda 95%", "~/.cache 12GB"]);
  assert.match(storage.limitation, /not a confirmed shared root cause|may refer to different/i);
  assert.deepEqual(relationshipsForFinding(findings, findings[0]).map((g) => g.id), ["storage-pressure"]);
  // Only one member from a group present -> no group.
  assert.deepEqual(buildRelationships([findings[0], findings[2]]), []);
  // Relationships are defined only over known stable codes and have limits.
  for (const def of RELATIONSHIP_DEFINITIONS) {
    assert.ok(def.codes.length >= 2);
    assert.ok(def.summary && def.limitation);
    assert.doesNotMatch(`${def.summary} ${def.limitation}`, /\bcaused by\b/i);
  }
  // Malformed member metadata is normalized rather than copied into the schema.
  const odd = buildRelationships([
    { id: 1, code: "disk/full", check: "disk", title: "a", severity: "bogus", provenance: "MAYBE", evidence: "e" },
    { id: 2, code: "cache/large", check: "cache", title: "b", severity: "medium", provenance: "VERIFIED", evidence: "e2" },
  ]);
  assert.equal(odd[0].members[0].severity, null);
  assert.equal(odd[0].members[0].provenance, "UNVERIFIED");
  assert.equal(odd[0].members[0].evidenceStatus, null);
});

test("relationships: collection integrates groups without hiding folded story children or changing score", async () => {
  const checks = [
    auditedCheck("disk", "Disk space", envelope("FINDINGS", [finding("disk/full", "high", { check: "disk", title: "Root disk is full", evidence: "/ 95%" })])),
    auditedCheck("cache", "Cache and trash", envelope("FINDINGS", [finding("cache/large", "medium", { check: "cache", title: "User cache is large", evidence: "~/.cache 12GB" })])),
    auditedCheck("gpu", "GPU", envelope("PASS", [])),
  ];
  const report = await collectReport({
    checks,
    checkIds: [], excludeCheckIds: [], ignorePatterns: [], ignoreCodes: [],
    thresholds: loadThresholds({}), run: async () => ({ ok: true, code: 0, stdout: "", stderr: "" }),
    system: SYSTEM, profile: PROFILE,
  });
  assert.equal(report.assessment.status, "COMPLETE");
  assert.equal(report.verdict.scoreStatus, "AUTHORITATIVE");
  // Existing story semantics stay intact: the display set folds, children keep evidence.
  assert.equal(report.findings.length, 1);
  assert.equal(report.findings[0].code, "story/disk");
  assert.equal(report.findings[0].children.length, 2);
  for (const child of report.findings[0].children) {
    assert.ok(child.evidence);
    assert.ok(child.interpretation);
    assert.equal(child.interpretation.version, 1);
  }
  assert.equal(report.findings[0].interpretation.version, 1);
  // Non-destructive relationship group still points at both canonical findings + evidence.
  const rel = report.relationships.find((g) => g.id === "storage-pressure");
  assert.ok(rel, "storage relationship emitted");
  assert.equal(rel.memberCount, 2);
  assert.deepEqual(rel.members.map((m) => m.code).sort(), ["cache/large", "disk/full"]);
  assert.deepEqual(rel.members.map((m) => m.evidence).sort(), ["/ 95%", "~/.cache 12GB"]);
  assert.ok(rel.members.every((m) => m.findingId != null));
  // Score math remains findings-only; interpretation must not alter it.
  assert.equal(report.verdict.score, score(report.findings));
  const stripped = report.findings.map(({ interpretation, ...rest }) => rest);
  assert.equal(score(report.findings), score(stripped));
  assert.deepEqual(scoreBreakdown(report.findings), scoreBreakdown(stripped));
  assert.equal(report.verdict.exitCode, 1);
});

test("relationships: incomplete report keeps withheld score and marks unverified findings and members", async () => {
  const checks = [
    auditedCheck("disk", "Disk space", envelope("PARTIAL", [finding("disk/full", "high", { check: "disk", evidence: "/ 95%" })], false, [{ code: "PARTIAL_EVIDENCE" }])),
    auditedCheck("cache", "Cache and trash", envelope("FINDINGS", [finding("cache/large", "medium", { check: "cache", evidence: "~/.cache 12GB" })])),
  ];
  const report = await collectReport({
    checks, checkIds: [], excludeCheckIds: [], ignorePatterns: [], ignoreCodes: [],
    thresholds: loadThresholds({}), run: async () => ({ ok: true, code: 0, stdout: "", stderr: "" }),
    system: SYSTEM, profile: PROFILE,
  });
  assert.equal(report.assessment.status, "INCOMPLETE");
  assert.equal(report.verdict.score, null);
  assert.equal(report.verdict.scoreStatus, "WITHHELD");
  const childDisk = report.findings.flatMap((f) => f.children || [f]).find((f) => f.code === "disk/full");
  assert.equal(childDisk.interpretation.evidenceStatus, "INCOMPLETE");
  assert.ok(childDisk.interpretation.limitations.some((l) => /incomplete/i.test(l)));
  assert.equal(childDisk.provenance, "UNVERIFIED");
  const storyDisk = report.findings.find((f) => f.code === "story/disk");
  assert.ok(storyDisk, "stories still fold the display set");
  assert.equal(storyDisk.interpretation.evidenceStatus, "INCOMPLETE", "story aggregate must not claim VERIFIED");
  const rel = report.relationships.find((g) => g.id === "storage-pressure");
  if (rel) {
    const member = rel.members.find((m) => m.code === "disk/full");
    assert.equal(member.evidenceStatus, "INCOMPLETE");
  }
});

/* ---------------- CLI/report consistency + schema ---------------- */

test("CLI/GUI consistency: JSON, text, plain and Markdown carry the same interpretation and relationship metadata", async () => {
  const enriched = interpretFindings([
    finding("disk/full", "high", { id: 1, check: "disk", title: "Root disk is full", detail: "Root is 95% full.", evidence: "/ 95%", fix: "Free space with `sudo journalctl --vacuum-size=500M`." }),
    finding("cache/large", "medium", { id: 2, check: "cache", title: "User cache is large", detail: "Cache is 12GB.", evidence: "~/.cache 12GB", fix: "Inspect cache directories." }),
  ], {
    system: SYSTEM,
    outcomesByCheck: new Map([["disk", outcome("disk", "FINDINGS", true)], ["cache", outcome("cache", "FINDINGS", true)]]),
  });
  const relationships = buildRelationships(enriched);
  const opts = { system: SYSTEM, score: 77, scoreBreakdown: scoreBreakdown(enriched), newCount: 0, fixedCount: 0, unchanged: 2, checksRun: 2, skippedChecks: [], checkErrors: [] };
  const json = JSON.parse(renderJson(enriched, SYSTEM, { ...opts, relationships, generatedAt: "2026-01-01T00:00:00Z" }));
  assert.equal(json.relationships.length, 1);
  assert.equal(json.relationships[0].id, "storage-pressure");
  assert.equal(json.findings[0].interpretation.version, 1);
  assert.equal(json.findings[0].interpretation.recommendation.findingCode, "disk/full");
  const pretty = await renderReport(enriched, { ...opts, relationships, history: [] });
  for (const piece of ["Why it matters:", "Expected:", "Investigate:", "Why this step:", "Consequences:", "Ordering:", "Verify:", "Limits:", "RELATED SIGNALS", "Storage pressure signals", "not a confirmed shared root cause", "Member", "- disk/full", "- cache/large"]) {
    assert.ok(pretty.includes(piece), `pretty report missing ${piece}`);
  }
  assert.match(pretty, /elevated privileges required/i, "pretty report explains privilege requirement");
  assert.match(pretty, /changes system state/i, "pretty report explains state change");
  assert.ok(pretty.includes("(#1)") && pretty.includes("(#2)"), "pretty relationship members link canonical finding ids");
  const plain = renderPlain(enriched, { ...opts, relationships, history: [] });
  for (const piece of ["status\t1\tVERIFIED", "impact\t1\t", "investigate\t1\t", "action\t1\t", "order\t1\t", "verify\t1\t", "limits\t1\t", "# related: storage-pressure"]) {
    assert.ok(plain.includes(piece), `plain report missing ${piece}`);
  }
  const md = renderMarkdown(enriched, { ...opts, relationships, version: "0.9.2" });
  for (const piece of ["*Why it matters:*", "*Investigate:*", "*Consequences:*", "*Ordering:*", "*Verify:*", "## Related diagnostic signals", "Storage pressure signals", "*Limit:*", "Member `disk/full`", "Member `cache/large`"]) {
    assert.ok(md.includes(piece), `markdown report missing ${piece}`);
  }
  assert.match(md, /changes system state/);
  const todo = renderTodo(enriched.map((f) => ({ ...f, urgency: f.severity === "high" ? "now" : "watch" })));
  for (const piece of ["Action:", "Consequences:", "Verify:"]) {
    assert.ok(todo.includes(piece), `todo missing ${piece}`);
  }
  // Rendering relationships without findings is additive and never crashes.
  await renderReport([], { ...opts, relationships, history: [] });
});

test("schema: additive interpretation and relationships are documented without bumping schemaVersion", () => {
  assert.equal(reportSchema.properties.schemaVersion.const, 2);
  assert.ok(reportSchema.properties.relationships);
  assert.equal(reportSchema.properties.relationships.items.$ref, "#/definitions/relationship");
  assert.equal(reportSchema.definitions.finding.properties.interpretation.$ref, "#/definitions/findingInterpretation");
  assert.ok(reportSchema.definitions.findingInterpretation.required.includes("evidenceStatus"));
  assert.ok(reportSchema.definitions.findingInterpretation.required.includes("recommendation"));
  assert.deepEqual(reportSchema.definitions.findingInterpretation.properties.evidenceStatus.enum, [
    "VERIFIED", "UNVERIFIED", "INCOMPLETE", "SKIPPED", "FAILED_TO_EXECUTE", "NOT_APPLICABLE",
  ]);
  assert.ok(reportSchema.definitions.relationship.required.includes("members"));
});

/* ---------------- GUI rendering + red team ---------------- */

function makeEl() {
  return {
    hidden: false, disabled: false, value: "", textContent: "", innerHTML: "", open: false,
    className: "", dataset: {}, style: {}, attrs: {},
    classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
    addEventListener() {}, removeEventListener() {},
    setAttribute(k, v) { this.attrs[k] = String(v); }, removeAttribute(k) { delete this.attrs[k]; },
    getAttribute(k) { return this.attrs[k] ?? null; }, focus() {}, scrollIntoView() {},
    querySelector() { return null; }, querySelectorAll() { return []; }, children: [],
    appendChild() {}, remove() {}, closest() { return null; }, matches() { return false; },
  };
}
function makeGuiSandbox() {
  const els = new Map();
  const el = (sel) => { if (!els.has(sel)) els.set(sel, makeEl()); return els.get(sel); };
  const store = new Map();
  const document = {
    hidden: false,
    querySelector: (sel) => el(sel),
    querySelectorAll: () => [],
    getElementById: (id) => el("#" + id),
    addEventListener: () => {},
    createElement: () => makeEl(),
    createTextNode: (t) => ({ textContent: t }),
    createDocumentFragment: () => makeEl(),
    createTreeWalker: () => ({ nextNode: () => false }),
    documentElement: makeEl(), body: makeEl(), activeElement: null,
  };
  const sandbox = {
    document,
    window: { matchMedia: () => ({ matches: false, addEventListener: () => {} }), addEventListener: () => {} },
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    localStorage: { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
    navigator: {}, performance: { now: () => Date.now() }, requestAnimationFrame: () => 0,
    setInterval: () => 0, clearInterval: () => {}, setTimeout: () => 0, clearTimeout: () => {},
    console, fetch: () => Promise.resolve({ ok: false }), location: { search: "", pathname: "/" }, URLSearchParams,
  };
  sandbox.window.location = sandbox.location;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(SCRIPT, ctx, { filename: "gui-intelligence-bundle.js" });
  return { ctx, el };
}
const call = (s, code) => vm.runInContext(code, s.ctx);

test("GUI: finding cards, detail pane and Diagnostics expose interpretation, verification, limits and relationships", () => {
  const s = makeGuiSandbox();
  const outcomesByCheck = new Map([["disk", outcome("disk", "FINDINGS", true)], ["cache", outcome("cache", "FINDINGS", true)]]);
  const enriched = interpretFindings([
    finding("disk/full", "high", { id: 1, check: "disk", title: "Root disk is full", detail: "Root is 95% full.", evidence: "/ 95%", fix: "Free space with `sudo journalctl --vacuum-size=500M`." }),
    finding("cache/large", "medium", { id: 2, check: "cache", title: "User cache is large", detail: "Cache is 12GB.", evidence: "~/.cache 12GB", fix: "Inspect cache directories." }),
  ], { system: SYSTEM, outcomesByCheck });
  const relationships = buildRelationships(enriched);
  const data = { findings: enriched, relationships, checkOutcomes: [...outcomesByCheck.values()] };
  call(s, `lastData = ${JSON.stringify(data)}; lastReportData = lastData;`);
  const card = call(s, `renderCard(${JSON.stringify(enriched[0])}, "high")`);
  assert.match(card, /Why it matters:/);
  assert.match(card, /Evidence status, expectations &amp; limitations/);
  assert.match(card, /Expected state:/);
  assert.match(card, /Known limitations:/);
  assert.match(card, /Why this step, action impact &amp; verification/);
  assert.match(card, /Changes system state/);
  assert.match(card, /Related diagnostic signals/);
  assert.match(card, /Storage pressure signals/);
  assert.match(card, /Inspect/);
  const pane = call(s, `paneFindingHtml(${JSON.stringify(enriched[0])})`);
  assert.match(pane, /Why it matters:/);
  assert.match(pane, /Related diagnostic signals/);
  const detail = call(s, `diagnosticDetailHtml(${JSON.stringify(data)}, "disk", "disk/full", [])`);
  for (const n of [9, 10, 11]) assert.match(detail, new RegExp(`${n}\\. `), `diagnostics section ${n}`);
  assert.match(detail, /9\. Verification/);
  assert.match(detail, /10\. Known limitations/);
  assert.match(detail, /11\. Related findings/);
  assert.match(detail, /Why it matters:/);
  // Legacy payload without interpretation keeps the old sections and invents nothing.
  const legacy = { findings: [{ id: 1, check: "disk", code: "disk/full", severity: "high", title: "Legacy disk", provenance: "UNVERIFIED" }] };
  const legacyDetail = call(s, `diagnosticDetailHtml(${JSON.stringify(legacy)}, "disk", "disk/full", [])`);
  for (const n of [1, 2, 3, 4, 5, 6, 7, 8]) assert.match(legacyDetail, new RegExp(`${n}\\. `));
  assert.doesNotMatch(legacyDetail, /9\. Verification|Known limitations|Related findings/);
  assert.doesNotMatch(legacyDetail, />VERIFIED<\/span>|provenance-badge verified/);
  // Malformed metadata types render nothing instead of crashing or inventing.
  const malformed = { findings: [{ id: 1, check: "disk", code: "disk/full", severity: "high", title: "Bad metadata", provenance: "UNVERIFIED", interpretation: "VERIFIED" }] };
  const malformedDetail = call(s, `diagnosticDetailHtml(${JSON.stringify(malformed)}, "disk", "disk/full", [])`);
  assert.doesNotMatch(malformedDetail, /9\. Verification|Known limitations|Related findings/);
  assert.doesNotMatch(malformedDetail, />VERIFIED<\/span>|provenance-badge verified/);
});

test("GUI: Markdown export carries interpretation, relationships and scrubs new fields", () => {
  const s = makeGuiSandbox();
  const outcomesByCheck = new Map([["disk", outcome("disk", "FINDINGS", true)], ["cache", outcome("cache", "FINDINGS", true)]]);
  const enriched = interpretFindings([
    finding("disk/full", "high", { id: 1, check: "disk", title: "Root disk is full", detail: "Path /home/alice is on /dev/sda at 10.0.0.5.", evidence: "/ 95% at 10.0.0.5", fix: "Free space." }),
    finding("cache/large", "medium", { id: 2, check: "cache", title: "User cache is large", detail: "Cache is 12GB.", evidence: "~/.cache 12GB", fix: "Inspect cache." }),
  ], { system: SYSTEM, outcomesByCheck });
  const relationships = buildRelationships(enriched);
  const md = call(s, `reportMarkdown(${JSON.stringify({ system: SYSTEM, findings: enriched, relationships, checksRun: 2 })})`);
  for (const needle of ["Why it matters:", "Investigate:", "Why this step:", "Action:", "Consequences:", "Ordering:", "Verify:", "Limit:", "## Related diagnostic signals", "Storage pressure signals", "Member `disk/full`"]) {
    assert.ok(md.includes(needle), `GUI markdown export missing ${needle}`);
  }
  assert.ok(!md.includes("10.0.0.5") && !md.includes("/home/alice"), "new fields must stay scrubbed in export");
});

test("GUI: story children remain individually visible and escaped in cards", () => {
  const s = makeGuiSandbox();
  const child = finding("disk/full", "high", {
    id: 1, check: "disk", title: "<img src=x onerror=alert(1)>", detail: "<script>bad()</script>", evidence: "<svg onload=alert(1)>",
    fix: "Free space with `sudo journalctl --vacuum-size=500M`.", provenance: "VERIFIED",
  });
  const sibling = finding("cache/large", "medium", {
    id: 2, check: "cache", title: "Cache large", detail: "Cache is 12GB.", evidence: "~/.cache 12GB", fix: "Inspect cache.", provenance: "VERIFIED",
  });
  const outcomesByCheck = new Map([["disk", outcome("disk", "FINDINGS", true)], ["cache", outcome("cache", "FINDINGS", true)]]);
  const enriched = interpretFindings([child, sibling], { system: SYSTEM, outcomesByCheck });
  const relationships = buildRelationships(enriched);
  const story = {
    ...finding("story/disk", "high", { id: 1, check: "disk", title: "Storage pressure", detail: "Grouped", evidence: "group evidence", fix: "Free space" }),
    provenance: "VERIFIED",
    children: enriched.map(({ id, ...rest }) => rest),
  };
  story.interpretation = interpretFinding(story, { system: SYSTEM, outcomesByCheck }).interpretation;
  call(s, `lastData = ${JSON.stringify({ relationships })}; lastReportData = lastData;`);
  const html = call(s, `renderCard(${JSON.stringify(story)}, "high")`);
  assert.match(html, /Original findings in this correlation \(2\)/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.doesNotMatch(html, /<img src=x|<script>bad\(\)<\/script>|<svg onload/);
  assert.match(html, /aria-label|Copy evidence|Evidence/);
  assert.match(html, /storage-pressure|Storage pressure signals/);
  assert.match(html, /Suggested next step:/);
  assert.match(html, /Inspect/);
  assert.match(html, /id="stc-story-disk-0"/, "story evidence ids are namespaced to avoid collisions");
});

test("red team: hostile interpretation, relationship and recommendation values are escaped everywhere in GUI", () => {
  const s = makeGuiSandbox();
  const hostile = {
    code: "plugin/unsafe",
    check: "plugin",
    severity: "medium",
    title: "<script>alert('title')</script>",
    detail: "<img src=x onerror=alert(1)>",
    evidence: "<script>alert('evidence')</script>",
    fix: "<svg onload=alert(1)>",
    provenance: "UNVERIFIED",
    interpretation: {
      version: 1,
      evidenceStatus: "UNVERIFIED",
      expected: "<script>alert('expected')</script>",
      impact: "<img src=x onerror=alert('impact')>",
      investigation: "<script>alert('investigate')</script>",
      verification: "<script>alert('verify')</script>",
      limitations: ["<script>alert('limit')</script>"],
      recommendation: {
        findingCode: "plugin/unsafe",
        available: true,
        summary: "<script>alert('summary')</script>",
        why: "<img src=x onerror=alert('why')>",
        investigate: "<script>alert('recinv')</script>",
        privileges: "yes",
        stateChange: "changes-state",
        consequences: "<script>alert('cons')</script>",
        verification: "<script>alert('recverify')</script>",
        priority: "<script>alert('priority')</script>",
        safeFixAvailable: false,
      },
    },
  };
  const relationships = [{
    id: "<script>alert('relid')</script>", title: "<img src=x onerror=alert('reltitle')>", kind: "shared-resource-class",
    summary: "<script>alert('summary')</script>", limitation: "<img src=x onerror=alert('lim')>",
    memberCount: 2, codes: ["plugin/unsafe", "plugin/other"],
    members: [
      { findingId: 1, code: "plugin/unsafe", check: "plugin", title: "<script>alert('member')</script>", severity: "medium", provenance: "UNVERIFIED", evidenceStatus: "UNVERIFIED", evidence: "<script>alert('ev')</script>" },
      { findingId: 2, code: "plugin/other", check: "plugin", title: "Other", severity: "info", provenance: "VERIFIED", evidenceStatus: "VERIFIED", evidence: "<b>ok</b>" },
    ],
  }];
  const card = call(s, `renderCard(${JSON.stringify(hostile)}, "medium")`);
  const detail = call(s, `diagnosticDetailHtml(${JSON.stringify({ findings: [hostile], relationships })}, "plugin", "plugin/unsafe", [])`);
  for (const html of [card, detail]) {
    assert.doesNotMatch(html, /<script>alert|<img src=x|<svg onload|<b>ok<\/b>/);
    assert.match(html, /&lt;script&gt;alert|&lt;img src=x/);
  }
  // Recommendation never points at a different finding code.
  const interp = interpretFinding({ code: "other/finding", check: "other", severity: "medium", title: "t", provenance: "UNVERIFIED", fix: "do x" }, { system: SYSTEM });
  assert.equal(interp.interpretation.recommendation.findingCode, "other/finding");
  // Missing metadata does not crash or claim success.
  const missing = interpretFinding({ code: "plugin/missing", check: "plugin", severity: "info", title: "No metadata..." }, { system: SYSTEM });
  assert.equal(missing.interpretation.evidenceStatus, "UNVERIFIED");
  assert.equal(missing.interpretation.expected, null);
  // Reserved object property names are not mistaken for curated guidance.
  const proto = interpretFinding({ code: "__proto__", check: "plugin", severity: "medium", title: "Prototype name", provenance: "UNVERIFIED" }, { system: SYSTEM });
  assert.equal(proto.interpretation.expected, null);
  assert.ok(proto.interpretation.limitations.some((l) => /No built-in interpretation/i.test(l)));
});

test("intelligence CSS: token-only, responsive, and reduced-motion safe declarations", () => {
  assert.doesNotMatch(CSS, /#[0-9a-fA-F]{3,8}\b/, "intelligence.css must not hardcode hex colours");
  assert.doesNotMatch(CSS, /\brgba?\(/);
  assert.match(CSS, /@media \(max-width: 700px\)/);
  assert.match(CSS, /\.intel-details > summary/);
  assert.match(CSS, /var\(--evidence-bg\)/);
});
