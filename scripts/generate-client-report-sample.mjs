#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Deterministically generate the clearly-synthetic client audit report sample
 * at docs/examples/client-audit-report-sample.html.
 *
 * The fixture runs through the real collectReport() pipeline (assessment,
 * outcomes, provenance, score gating) with injected synthetic checks and
 * system metadata, then through the same renderClientReport() used by
 * `linvisor --client-report`. No host probes and no real client data.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { collectReport, jsonOptions } from "../src/cli.js";
import { renderJson } from "../src/report.js";
import { renderClientReport } from "../src/client-report.js";
import { loadThresholds } from "../src/thresholds.js";

const FIXED_DATE = "2026-12-18T10:00:00.000Z";

const SYSTEM = {
  osRelease: {
    NAME: "Example Linux",
    ID: "example",
    VERSION_ID: "44",
    PRETTY_NAME: "Example Linux 44 (synthetic)",
  },
  distro: "Example Linux 44",
  family: "example",
  imageBased: false,
  immutable: false,
  atomicVariant: null,
  kernel: "6.12.0-example",
  uptime: "3h 20m",
  cores: "8",
  arch: "x86_64",
  hostname: "workstation-7",
  cpuModel: "Example 8-Core Processor",
  memTotalBytes: 16 * 1024 ** 3,
  desktop: "Example Desktop",
  sessionType: "wayland",
  hasSystemd: true,
  atomic: { immutable: false, imageBased: false, bootc: false, variant: null, pkg: "dnf" },
};

const PROFILE = { kind: "desktop", hasBattery: false, hasSession: true };

const check = (id, title, category, run) => ({
  id,
  title,
  category,
  appliesTo: ["desktop", "laptop", "server"],
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [],
  optionalSources: [],
  run,
});

const CHECKS = [
  check("disk", "Disk space", "system", async () => ({
    state: "FINDINGS",
    evidence: { requiredComplete: true },
    findings: [{
      severity: "high",
      code: "disk/root-full",
      title: "Root filesystem is nearly full",
      detail: "The root filesystem is at 93% of capacity, above the configured 90% warning threshold.",
      evidence: [
        "$ df -h /",
        "Filesystem      Size  Used Avail Use% Mounted on",
        "/dev/nvme0n1p2  464G  431G   33G  93% /",
        "Snapshot host=workstation-7 user=jdoe endpoint=203.0.113.42:8443",
        "Config path /home/jdoe/.config/example-app.conf",
        "GITHUB_TOKEN=SYNTHETIC_SAMPLE_TOKEN_DO_NOT_USE",
      ].join("\n"),
      fix: "Review large files and logs under /var/log, remove data that is no longer needed, and re-run the audit before the filesystem fills completely.",
      confidence: "high",
    }],
  })),
  check("updates", "Pending updates", "updates", async () => ({
    state: "FINDINGS",
    evidence: { requiredComplete: true },
    findings: [{
      severity: "medium",
      code: "updates/pending",
      title: "Security updates are pending",
      detail: "The package manager reports 12 pending updates, including security errata for the example kernel and TLS library.",
      evidence: "Pending updates: 12\nSecurity updates: 4",
      fix: "Schedule a maintenance window to apply the pending updates, then reboot if a kernel update is included.",
      confidence: "high",
    }],
  })),
  check("services", "Failed services", "system", async () => ({
    state: "PARTIAL",
    reasons: [{ code: "PARTIAL_EVIDENCE" }],
    evidence: { requiredComplete: false },
    findings: [{
      severity: "medium",
      code: "services/failed",
      title: "A user service failed to start",
      detail: "The example backup agent is in the failed state, but its full unit status could not be read during this run.",
      evidence: "systemctl --user --failed\n● example-backup.service loaded failed failed Example Backup Agent",
      fix: "Inspect the failed unit's logs and configuration, correct the cause, then restart it and verify it stays active.",
      confidence: "medium",
    }],
  })),
  check("firewall", "Firewall status", "security", async () => ({
    state: "PASS",
    evidence: { requiredComplete: true },
  })),
  check("journal", "Journal usage", "system", async () => ({
    state: "FINDINGS",
    evidence: { requiredComplete: true },
    findings: [{
      severity: "info",
      code: "journal/usage",
      title: "Journal is using a moderate share of its budget",
      detail: "The persistent journal is using about 0.4 GiB of a configured 4 GiB limit.",
      evidence: "journalctl --disk-usage\nArchived and active journals take up 401.2M in the file system.",
      fix: "No immediate action is required; recheck journal usage after enabling verbose logging.",
      confidence: "high",
    }],
  })),
  check("backup", "Backup schedule", "data", async () => ({
    state: "NOT_APPLICABLE",
    reasons: [{ code: "NOT_APPLICABLE_PROFILE" }],
  })),
  check("smart", "Disk SMART health", "hardware", async () => ({
    state: "UNAVAILABLE",
    reasons: [{ code: "MISSING_TOOL" }],
  })),
];

const report = await collectReport({
  checkIds: [],
  excludeCheckIds: [],
  checks: CHECKS,
  ignorePatterns: [],
  ignoreCodes: [],
  thresholds: loadThresholds({}),
  skipStaleIgnoreWarning: true,
  run: async () => ({ ok: true, code: 0, stdout: "", stderr: "" }),
  system: SYSTEM,
  profile: PROFILE,
  includeTelemetry: false,
});

const shaped = {
  ...report,
  generatedAt: FIXED_DATE,
  score: report.verdict.score,
  scoreStatus: report.verdict.scoreStatus,
  scoreReasons: report.verdict.scoreReasons,
  scoreBreakdown: report.verdict.scoreBreakdown,
  historyDisabled: true,
  ignoredCount: 0,
  checkErrors: report.checkErrors,
  checksRun: report.checksRun,
  checksSkipped: report.checksSkipped,
  checksAtomicSkipped: report.checksAtomicSkipped,
  skippedChecks: report.skippedChecks,
};

const payload = JSON.parse(renderJson(report.findings, report.system, jsonOptions(shaped, {})));

const html = renderClientReport(payload, {
  client: "Example Client Ltd. (synthetic)",
  engagement: "AUD-2027-001 (synthetic sample)",
  notice: "SYNTHETIC SAMPLE — Illustrative data only. Not a real system, client or audit. Generated by LinVisor to demonstrate the client report layout.",
  redaction: { hostname: "workstation-7", username: "jdoe" },
  sample: true,
});

const out = process.argv[2] || join(import.meta.dirname, "..", "docs", "examples", "client-audit-report-sample.html");
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, html, "utf8");
console.log(`Wrote ${out} (${html.length} bytes)`);
