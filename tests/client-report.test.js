// SPDX-License-Identifier: GPL-3.0-or-later
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { renderClientReport } from "../src/client-report.js";
import { parseArgs } from "../src/args.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const BIN = join(ROOT, "bin", "doctor.js");
const SAMPLE = join(ROOT, "docs", "examples", "client-audit-report-sample.html");

const outcome = (check, state, over = {}) => ({
  check,
  state,
  reasons: [],
  findings: [],
  findingsCount: 0,
  invalidFindingCount: 0,
  evidenceComplete: state === "PASS" || state === "FINDINGS",
  ...over,
});

const finding = (over = {}) => ({
  id: 1,
  check: "disk",
  code: "disk/root-full",
  severity: "high",
  title: "Root filesystem is nearly full",
  detail: "Root is at 93% capacity.",
  evidence: "df -h /\n/dev/nvme0n1p2 464G 431G 33G 93% /",
  fix: "Review large files and logs under /var/log.",
  confidence: "high",
  provenance: "VERIFIED",
  ...over,
});

function basePayload(over = {}) {
  return {
    schemaVersion: 2,
    tool: "linvisor",
    version: "0.9.2",
    generatedAt: "2026-12-18T10:00:00.000Z",
    system: {
      distro: "Example Linux 44",
      kernel: "6.12.0-example",
      arch: "x86_64",
      cores: "8",
      uptime: "3h 20m",
      kind: "desktop",
      hostname: "workstation-7",
      memTotalBytes: 16 * 1024 ** 3,
      desktop: "Example Desktop",
      sessionType: "wayland",
      imageBased: false,
      immutable: false,
    },
    findings: [
      finding(),
      finding({
        id: 2,
        check: "services",
        code: "services/failed",
        severity: "medium",
        title: "A user service failed to start",
        detail: "The unit is failed but its status was only partly readable.",
        evidence: "systemctl --user --failed\n● example-backup.service loaded failed",
        fix: "Inspect the failed unit's logs and configuration, then restart it.",
        confidence: "low",
        provenance: "UNVERIFIED",
      }),
    ],
    assessment: {
      status: "INCOMPLETE",
      scopeKind: "FULL",
      coverage: "PARTIAL",
      counts: {
        selected: 4,
        applicable: 3,
        completed: 2,
        pass: 1,
        withFindings: 1,
        partial: 1,
        unavailable: 0,
        notApplicable: 1,
        skipped: 0,
        error: 0,
        timeout: 0,
        invalidResult: 0,
        unknown: 0,
        aborted: 0,
      },
    },
    checkOutcomes: [
      outcome("disk", "FINDINGS"),
      outcome("services", "PARTIAL", { reasons: [{ code: "PARTIAL_EVIDENCE" }], evidenceComplete: false }),
      outcome("firewall", "PASS"),
      outcome("backup", "NOT_APPLICABLE", { reasons: [{ code: "NOT_APPLICABLE_PROFILE" }], evidenceComplete: false }),
    ],
    identity: { available: true, profileId: "desktop", systemClass: "mutable" },
    score: null,
    scoreStatus: "WITHHELD",
    scoreReasons: ["PARTIAL_EVIDENCE"],
    checkErrors: [],
    ignoredCount: 0,
    checksRun: 3,
    checksSkipped: 0,
    ...over,
  };
}

test("renderClientReport: complete client deliverable structure and honest wording", () => {
  const html = renderClientReport(basePayload(), {
    client: "Acme & Co <Test>",
    engagement: "ENG-2027-001",
    notice: "CONFIDENTIAL",
    redaction: { hostname: "workstation-7", username: "alice" },
  });
  assert.match(html, /^<!DOCTYPE html>/);
  assert.match(html, /<title>Linux System Audit Report — Acme &amp; Co &lt;Test&gt; — ENG-2027-001<\/title>/);
  assert.match(html, /<h1>Linux System Audit Report<\/h1>/);
  assert.match(html, /<dt>Client<\/dt><dd>Acme &amp; Co &lt;Test&gt;<\/dd>/);
  assert.match(html, /<dt>Engagement<\/dt><dd>ENG-2027-001<\/dd>/);
  assert.match(html, /<dt>Audit date<\/dt><dd><time datetime="2026-12-18T10:00:00\.000Z">2026-12-18 10:00 UTC<\/time><\/dd>/);
  assert.match(html, /<dt>Audit scope<\/dt><dd>Full assessment · profile: desktop · system class: mutable · 4 checks selected<\/dd>/);
  assert.match(html, /class="notice">CONFIDENTIAL<\/p>/);

  for (const heading of [
    "1. Executive summary",
    "2. System overview",
    "3. Verified findings",
    "4. Unverified findings",
    "5. Prioritized recommendations",
    "6. Coverage, incomplete and unavailable checks",
    "7. Suggested next actions",
    "8. Limitations and unavailable information",
  ]) {
    assert.match(html, new RegExp(`<h2>${heading.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}</h2>`));
  }

  assert.match(html, /<strong>2<\/strong> findings in this run: <strong>1<\/strong> high, <strong>1<\/strong> medium and <strong>0<\/strong> informational/);
  assert.match(html, /<strong>1<\/strong> finding is <strong>VERIFIED<\/strong>.*<strong>1<\/strong> remains <strong>UNVERIFIED<\/strong>/);
  assert.match(html, /Assessment status: <strong>INCOMPLETE<\/strong> · scope: <strong>FULL<\/strong> · coverage: <strong>PARTIAL<\/strong> · health score <strong>Withheld<\/strong>/);
  assert.doesNotMatch(html, /\b\d+\/100\b/, "withheld score must not be rendered as a number");
  assert.match(html, /Low confidence:<\/strong> this finding may be a false positive/);
  assert.match(html, /Supporting technical evidence/);
  assert.match(html, /Suggested remediation \(not applied\):/);
  assert.match(html, /nothing here has been applied or verified by the audit/);
  assert.match(html, /Source finding is UNVERIFIED — validate it before acting on this suggestion/);
  assert.match(html, /only part of the evidence was available \(PARTIAL_EVIDENCE\)/);
  assert.match(html, /does not apply to this device type \(NOT_APPLICABLE_PROFILE\)/);
  assert.match(html, /not a penetration test, vulnerability assessment, compliance certification or guarantee/);
  assert.match(html, /this report does not verify that remediation was applied/);
  assert.match(html, /Section 6/);
  assert.match(html, /Review the limitations in Section 8/);
  assert.match(html, /not a security guarantee/);
  assert.doesNotMatch(html, /window\.__DATA__|schemaVersion/, "client report embeds no raw report JSON");
});

test("renderClientReport: section numbering and references stay correct without unverified findings", () => {
  const payload = basePayload({
    findings: [finding()],
    checkOutcomes: [outcome("disk", "FINDINGS"), outcome("firewall", "PASS"), outcome("updates", "PASS")],
    assessment: {
      status: "COMPLETE",
      scopeKind: "FULL",
      coverage: "FULL",
      counts: { selected: 3, applicable: 3, completed: 3, pass: 2, withFindings: 1, partial: 0, unavailable: 0, notApplicable: 0, skipped: 0, error: 0, timeout: 0, invalidResult: 0, unknown: 0, aborted: 0 },
    },
    score: 85,
    scoreStatus: "AUTHORITATIVE",
    scoreReasons: [],
  });
  const html = renderClientReport(payload, { client: "Acme", engagement: "ENG-1", redaction: { hostname: "workstation-7", username: "alice" } });
  assert.match(html, /<h2>4\. Prioritized recommendations<\/h2>/);
  assert.match(html, /<h2>5\. Coverage, incomplete and unavailable checks<\/h2>/);
  assert.match(html, /<h2>6\. Suggested next actions<\/h2>/);
  assert.match(html, /<h2>7\. Limitations and unavailable information<\/h2>/);
  assert.doesNotMatch(html, /Unverified findings/);
  assert.match(html, /Review the limitations in Section 7/);
  assert.match(html, /85\/100/);
  assert.match(html, /a diagnostic score, not a security rating or guarantee/);
  assert.match(html, /No incomplete, unavailable or failed check outcomes were reported/);
});

test("renderClientReport: fail-closed on inconsistent or incomplete evidence, never treating it as clean", () => {
  const cleanButPartial = renderClientReport(basePayload({
    findings: [],
    checkOutcomes: [outcome("disk", "PASS", { evidenceComplete: false })],
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 1, applicable: 1, completed: 1, pass: 1 } },
    score: 100,
    scoreStatus: "AUTHORITATIVE",
    scoreReasons: [],
  }), { redaction: { hostname: "workstation-7", username: "alice" } });
  assert.doesNotMatch(cleanButPartial, /\b100\/100\b/);
  assert.match(cleanButPartial, /Assessment status: <strong>INCOMPLETE<\/strong> · scope: <strong>FULL<\/strong> · coverage: <strong>PARTIAL<\/strong> · health score <strong>Withheld<\/strong>/);
  assert.match(cleanButPartial, /not a clean verdict and must not be read as proof that the system is healthy or secure/);
  assert.match(cleanButPartial, /Incomplete evidence/);
  assert.doesNotMatch(cleanButPartial, /<td>Passed<\/td>/, "a PASS without complete evidence must not read as Passed");

  const skippedOnly = renderClientReport(basePayload({
    findings: [],
    checkOutcomes: [outcome("backup", "SKIPPED", { reasons: [{ code: "POLICY_SKIP" }], evidenceComplete: false })],
    assessment: { status: "COMPLETE", scopeKind: "FULL", coverage: "FULL", counts: { selected: 1, applicable: 1, completed: 1 } },
    score: 100,
    scoreStatus: "AUTHORITATIVE",
    scoreReasons: [],
  }), { redaction: { hostname: "workstation-7", username: "alice" } });
  assert.doesNotMatch(skippedOnly, /\b100\/100\b/);
  assert.match(skippedOnly, /Assessment status: <strong>INCOMPLETE<\/strong> · scope: <strong>FULL<\/strong> · coverage: <strong>PARTIAL<\/strong>/);
  assert.match(skippedOnly, /<td>Skipped<\/td>/);

  const missingAssessment = renderClientReport({ findings: [], system: {}, generatedAt: "2026-12-18T10:00:00.000Z" });
  assert.match(missingAssessment, /Assessment status: <strong>UNKNOWN<\/strong> · scope: <strong>UNKNOWN<\/strong> · coverage: <strong>UNKNOWN<\/strong> · health score <strong>Unavailable<\/strong>/);
  assert.match(missingAssessment, /not a clean verdict/);
});

test("renderClientReport: redacts client metadata, host/user names, paths, identifiers and secrets but keeps evidence useful", () => {
  const machineId = "0123456789abcdef0123456789abcdef";
  const payload = basePayload({
    system: {
      ...basePayload().system,
      hostname: "workstation-7",
      distro: "Example Linux 44",
    },
    findings: [finding({
      title: "workstation-7 root filesystem at 93% for alice",
      detail: `alice@workstation-7 reported machine-id ${machineId}`,
      evidence: [
        "$ df -h /",
        "Filesystem 464G 431G 33G 93% /",
        "Host workstation-7 account alice home /var/home/alice/.config/app",
        "Remote 203.0.113.42 and 2001:db8::1 from aa-bb-cc-dd-ee-ff",
        "Disk UUID 123e4567-e89b-12d3-a456-426614174000 serial=SYNTHETIC-SERIAL-123",
        "GITHUB_TOKEN=SYNTHETIC_GITHUB_TOKEN",
        "Authorization: Bearer SYNTHETIC_BEARER_TOKEN_1234567890",
        "Fetch https://user:SYNTHETIC_PASSWORD_123@example.invalid/path",
      ].join("\n"),
      fix: "Edit /home/alice/.config/app on workstation-7; never print alice's token.",
    })],
    telemetry: {
      version: 1,
      network: {
        interfaces: { items: [{ name: "enp0s31f6", addresses: { ipv4: ["203.0.113.42"], ipv6: ["2001:db8::1"] } }] },
        routes: { defaultGateways: [{ gateway: "203.0.113.1", interface: "enp0s31f6" }] },
        dns: { servers: ["203.0.113.53"], searchDomains: ["corp.example"] },
        listening: { items: [{ bind: "203.0.113.42:8443" }], counts: { total: 1 } },
      },
    },
  });
  const html = renderClientReport(payload, {
    client: "Client /var/home/alice at 203.0.113.42",
    engagement: `ENG workstation-7 alice ${machineId}`,
    notice: "CONFIDENTIAL GITHUB_TOKEN=SYNTHETIC_GITHUB_TOKEN",
    redaction: { hostname: "workstation-7", username: "alice" },
  });
  const rawSecrets = [
    "workstation-7",
    "alice",
    "/var/home/alice",
    "/home/alice",
    "203.0.113.42",
    "2001:db8::1",
    "aa-bb-cc-dd-ee-ff",
    "123e4567-e89b-12d3-a456-426614174000",
    "SYNTHETIC-SERIAL-123",
    "SYNTHETIC_GITHUB_TOKEN",
    "SYNTHETIC_BEARER_TOKEN_1234567890",
    "SYNTHETIC_PASSWORD_123",
    machineId,
    "enp0s31f6",
    "corp.example",
  ];
  for (const secret of rawSecrets) {
    assert.equal(html.includes(secret), false, `client report leaked ${secret}`);
  }
  assert.match(html, /&lt;hostname-redacted&gt;/);
  assert.match(html, /&lt;host-redacted&gt;/);
  assert.match(html, /&lt;user-redacted&gt;/);
  assert.match(html, /&lt;ip-redacted&gt;/);
  assert.match(html, /&lt;machine-id-redacted&gt;/);
  assert.match(html, /&lt;secret-redacted&gt;/);
  assert.match(html, /&lt;credentials-redacted&gt;/);
  assert.match(html, /&lt;mac-redacted&gt;/);
  assert.match(html, /&lt;uuid-redacted&gt;/);
  assert.match(html, /&lt;serial-redacted&gt;/);
  // Technical usefulness survives redaction.
  assert.match(html, /Root filesystem at 93%|root filesystem at 93%/i);
  assert.match(html, /df -h \//);
  assert.match(html, /464G 431G 33G 93% \//);
  assert.match(html, /GITHUB_TOKEN=&lt;secret-redacted&gt;/);
  // The input payload is not mutated.
  assert.equal(payload.system.hostname, "workstation-7");
  assert.match(payload.findings[0].evidence, /203\.0\.113\.42/);
});

test("renderClientReport: infers bare usernames from home paths even without explicit username", () => {
  const payload = basePayload({
    findings: [finding({
      title: "bob cannot reach service",
      detail: "bob owns /home/bob/.config/app",
      evidence: "ls -l /var/home/bob/app /Users/bob/app",
      fix: "Ask bob to restart /home/bob/app",
    })],
  });
  const html = renderClientReport(payload, { redaction: { hostname: "workstation-7" } });
  assert.equal(html.includes("bob"), false, "bare account inferred from a home path must be redacted too");
  assert.match(html, /&lt;user-redacted&gt;/);
});

test("renderClientReport: escapes every interpolated field in the HTML source", () => {
  const nasty = '<img src=x onerror=alert(1)></script><script>alert(2)</script><iframe src="https://evil.invalid">';
  const payload = basePayload({
    system: {
      ...basePayload().system,
      distro: nasty,
      kernel: nasty,
      cpuModel: nasty,
      hostname: nasty,
    },
    findings: [finding({
      title: nasty,
      code: nasty,
      check: nasty,
      detail: nasty,
      evidence: nasty,
      fix: nasty,
      confidence: "low",
    })],
    checkOutcomes: [outcome("disk", "FINDINGS"), outcome(nasty, "UNAVAILABLE", { reasons: [{ code: "MISSING_TOOL" }] })],
    checkErrors: [{ check: nasty, error: nasty, reasonCode: nasty }],
    scoreReasons: [nasty],
  });
  const html = renderClientReport(payload, {
    client: nasty,
    engagement: nasty,
    notice: nasty,
    redaction: { hostname: "workstation-7", username: "alice" },
  });
  assert.doesNotMatch(html, /<script/);
  assert.doesNotMatch(html, /<img/);
  assert.doesNotMatch(html, /<iframe/);
  assert.match(html, /&lt;script&gt;/);
  assert.match(html, /&lt;img src=x onerror=alert\(1\)&gt;/);
  assert.match(html, /&lt;iframe src=&quot;https:\/\/evil\.invalid&quot;&gt;/);
});

test("parseArgs: client report flags require and capture values", () => {
  const out = parseArgs([
    "node", "bin/linvisor.js",
    "--client-report", "audit.html",
    "--client", "Acme Corp",
    "--engagement", "AUD-2027-001",
    "--report-notice", "CONFIDENTIAL",
  ]);
  assert.equal(out.clientReportPath, "audit.html");
  assert.equal(out.client, "Acme Corp");
  assert.equal(out.engagement, "AUD-2027-001");
  assert.equal(out.reportNotice, "CONFIDENTIAL");
  assert.equal(out.error, null);
  const eq = parseArgs(["node", "bin/linvisor.js", "--client-report=audit.html", "--client=Acme"]);
  assert.equal(eq.clientReportPath, "audit.html");
  assert.equal(eq.client, "Acme");
  for (const flag of ["--client-report", "--client", "--engagement", "--report-notice"]) {
    assert.ok(parseArgs(["node", "bin/linvisor.js", flag]).error.includes(`${flag} requires a value`));
  }
});

test("CLI --client-report writes a standalone client-safe HTML file", () => {
  const dir = mkdtempSync(join(tmpdir(), "ld-client-report-"));
  const file = join(dir, "audit.html");
  try {
    const res = spawnSync(process.execPath, [
      BIN, "--check", "memory",
      "--client-report", file,
      "--client", "Synthetic Client",
      "--engagement", "ENG-CLI-001",
      "--report-notice", "SYNTHETIC CLI TEST — illustrative data only",
      "--no-history",
    ], {
      encoding: "utf8",
      timeout: 120000,
      env: { ...process.env, LINUX_DOCTOR_HISTORY: join(dir, "history.json") },
    });
    assert.ok([0, 1, 3].includes(res.status), `exit ${res.status}: ${res.stderr}`);
    assert.match(res.stdout, /Report saved to /);
    const html = readFileSync(file, "utf8");
    assert.match(html, /^<!DOCTYPE html>/);
    assert.match(html, /<h1>Linux System Audit Report<\/h1>/);
    assert.match(html, /<dt>Client<\/dt><dd>Synthetic Client<\/dd>/);
    assert.match(html, /<dt>Engagement<\/dt><dd>ENG-CLI-001<\/dd>/);
    assert.match(html, /SYNTHETIC CLI TEST — illustrative data only/);
    assert.match(html, /1\. Executive summary/);
    assert.match(html, /2\. System overview/);
    assert.match(html, /Limitations and unavailable information/);
    assert.match(html, /<th scope="row">Hostname<\/th><td>&lt;hostname-redacted&gt;<\/td>/);
    assert.doesNotMatch(html, /window\.__DATA__|schemaVersion/, "no embedded report payload");
    assert.doesNotMatch(html, /<script/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("sample client audit report is present, clearly synthetic, complete and redacted", () => {
  const html = readFileSync(SAMPLE, "utf8");
  assert.match(html, /SYNTHETIC SAMPLE — Illustrative data only\. Not a real system, client or audit\./);
  assert.match(html, /<h1>Sample Linux System Audit Report<\/h1>/);
  assert.match(html, /Example Client Ltd\. \(synthetic\)/);
  assert.match(html, /AUD-2027-001 \(synthetic sample\)/);
  assert.match(html, /<h2>1\. Executive summary<\/h2>/);
  assert.match(html, /<h2>2\. System overview<\/h2>/);
  assert.match(html, /<h2>3\. Verified findings<\/h2>/);
  assert.match(html, /<h2>4\. Unverified findings<\/h2>/);
  assert.match(html, /<h2>5\. Prioritized recommendations<\/h2>/);
  assert.match(html, /<h2>6\. Coverage, incomplete and unavailable checks<\/h2>/);
  assert.match(html, /<h2>7\. Suggested next actions<\/h2>/);
  assert.match(html, /<h2>8\. Limitations and unavailable information<\/h2>/);
  assert.match(html, /Assessment status: <strong>INCOMPLETE<\/strong> · scope: <strong>FULL<\/strong> · coverage: <strong>PARTIAL<\/strong> · health score <strong>Withheld<\/strong>/);
  assert.match(html, /&lt;hostname-redacted&gt;/);
  assert.match(html, /&lt;host-redacted&gt;/);
  assert.match(html, /&lt;user-redacted&gt;/);
  assert.match(html, /&lt;ip-redacted&gt;/);
  assert.match(html, /&lt;secret-redacted&gt;/);
  assert.doesNotMatch(html, /<script/i);
  for (const raw of [
    "workstation-7",
    "jdoe",
    "203.0.113.42",
    "SYNTHETIC_SAMPLE_TOKEN_DO_NOT_USE",
    "SYNTHETIC_GITHUB_TOKEN",
  ]) {
    assert.equal(html.includes(raw), false, `sample leaked synthetic fixture value ${raw}`);
  }
});
