#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Public community boundary guard CLI.
 *
 * Usage:
 *   node scripts/check-public-boundary.mjs --staged
 *   node scripts/check-public-boundary.mjs --repository [--npm] [--tauri]
 *   node scripts/check-public-boundary.mjs --self-test
 *
 * Optional:
 *   --root <dir>   inspect another checkout/package fixture (defaults to this repo)
 *
 * Exit codes: 0 clean · 1 confirmed boundary violation(s) · 2 scanner/config error
 */
import { statSync } from "node:fs";
import { resolve } from "node:path";

import {
  DEFAULT_ROOT,
  EXIT_CLEAN,
  EXIT_ERROR,
  EXIT_VIOLATION,
  POLICY_VERSION,
  combineResults,
  formatFindings,
  formatSummary,
  runNpmScan,
  runRepositoryScan,
  runSelfTest,
  runStagedScan,
  runTauriScan,
} from "./public-boundary-lib.mjs";

const HELP = `LinVisor public boundary guard (policy v${POLICY_VERSION})

Usage:
  node scripts/check-public-boundary.mjs --staged
  node scripts/check-public-boundary.mjs --repository [--npm] [--tauri]
  node scripts/check-public-boundary.mjs --self-test

Modes:
  --staged      Audit every file in the staged Git index (reads index blobs,
                not working-tree copies)
  --repository  Audit the current tracked repository tree
  --npm         Run npm pack --dry-run --json and audit packaged files
  --tauri       Audit Tauri resources, frontendDist, desktop assets and
                build/packaging inputs
  --self-test   Run built-in synthetic positive/negative policy checks

Options:
  --root <dir>  Repository/package root to inspect (default: this checkout)
  -h, --help    Show this help

Exit codes: 0 clean · 1 confirmed violation(s) · 2 scanner/config error
`;

function usageError(message) {
  console.error(`public-boundary: ${message}`);
  console.error("Run with --help for usage.");
  process.exit(EXIT_ERROR);
}

function parseArgs(argv) {
  const opts = {
    modes: new Set(),
    root: DEFAULT_ROOT,
    help: false,
    selfTest: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else if (arg === "--repository") {
      opts.modes.add("repository");
    } else if (arg === "--staged") {
      opts.modes.add("staged");
    } else if (arg === "--npm") {
      opts.modes.add("npm");
    } else if (arg === "--tauri") {
      opts.modes.add("tauri");
    } else if (arg === "--self-test") {
      opts.selfTest = true;
    } else if (arg === "--root") {
      const value = argv[i + 1];
      if (!value || value.startsWith("--")) usageError("--root requires a directory");
      opts.root = value;
      i += 1;
    } else if (arg.startsWith("--root=")) {
      const value = arg.slice("--root=".length);
      if (!value) usageError("--root requires a directory");
      opts.root = value;
    } else if (arg.startsWith("-")) {
      usageError(`unknown option ${arg}`);
    } else {
      usageError(`unexpected argument ${arg}`);
    }
  }
  opts.root = resolve(opts.root);
  return opts;
}

const opts = parseArgs(process.argv.slice(2));

if (opts.help) {
  process.stdout.write(HELP);
  process.exit(EXIT_CLEAN);
}

if (opts.selfTest) {
  if (opts.modes.size > 0) usageError("--self-test cannot be combined with scan modes");
  const tested = runSelfTest();
  if (!tested.ok) {
    for (const c of tested.failed) {
      console.error(`self-test FAIL [${c.name}]: ${c.findings.map((f) => `${f.rule} ${f.path}`).join(", ") || "expected no findings"}`);
    }
    process.exit(EXIT_ERROR);
  }
  console.log(`public-boundary: self-test ok (${tested.cases.length} policy cases)`);
  process.exit(EXIT_CLEAN);
}

if (opts.modes.size === 0) {
  usageError("choose at least one mode: --staged, --repository, --npm, --tauri or --self-test");
}

let rootStat;
try {
  rootStat = statSync(opts.root);
} catch (err) {
  console.error(`ERROR [ROOT_UNREADABLE] ${opts.root}: ${err.message}`);
  process.exit(EXIT_ERROR);
}
if (!rootStat.isDirectory()) {
  console.error(`ERROR [ROOT_UNREADABLE] root is not a directory: ${opts.root}`);
  process.exit(EXIT_ERROR);
}

const modeOrder = ["repository", "staged", "npm", "tauri"];
const results = [];
for (const mode of modeOrder) {
  if (!opts.modes.has(mode)) continue;
  if (mode === "repository") results.push(runRepositoryScan({ root: opts.root }));
  else if (mode === "staged") results.push(runStagedScan({ root: opts.root }));
  else if (mode === "npm") results.push(runNpmScan({ root: opts.root }));
  else if (mode === "tauri") results.push(runTauriScan({ root: opts.root }));
}

const combined = combineResults(results);
for (const line of formatFindings(combined)) {
  if (line.startsWith("ERROR ")) console.error(line);
  else console.log(line);
}
for (const line of formatSummary(combined)) console.log(line);

if (combined.exitCode === EXIT_ERROR) process.exit(EXIT_ERROR);
if (combined.exitCode === EXIT_VIOLATION) process.exit(EXIT_VIOLATION);
process.exit(EXIT_CLEAN);
