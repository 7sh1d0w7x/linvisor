#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Validate distribution artifact contents against generated licensing
 * materials.
 *
 * Usage:
 *   node scripts/check-distribution-artifacts.mjs npm <tarball>
 *   node scripts/check-distribution-artifacts.mjs deb <file.deb>
 *   node scripts/check-distribution-artifacts.mjs rpm <file.rpm>
 *   node scripts/check-distribution-artifacts.mjs appimage <AppImage|AppDir>
 *   node scripts/check-distribution-artifacts.mjs source [--git-ref <ref>] [dir]
 *
 * Desktop artifact checks accept:
 *   --fresh-binary <path>  freshly compiled linvisor-app from the build tree
 *   --fresh-node <path>    freshly fetched src-tauri/runtime/node
 */
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ComplianceError } from "./license-notices-lib.mjs";
import { validateArtifact } from "./distribution-artifacts-lib.mjs";

const rootDefault = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const [kind, ...rest] = process.argv.slice(2);
if (!kind || !["npm", "deb", "rpm", "appimage", "source"].includes(kind)) {
  console.error("usage: check-distribution-artifacts.mjs (npm|deb|rpm|appimage|source) ... [--git-ref <ref>] [--fresh-binary <path>] [--fresh-node <path>] [path]");
  process.exit(2);
}
let gitRef = null;
let freshBinary = null;
let freshNode = null;
let target = null;
let root = rootDefault;
for (let i = 0; i < rest.length; i += 1) {
  if (rest[i] === "--git-ref") {
    gitRef = rest[++i];
    if (!gitRef) {
      console.error("--git-ref requires a value");
      process.exit(2);
    }
  } else if (rest[i] === "--root") {
    root = resolve(rest[++i] || "");
  } else if (rest[i] === "--fresh-binary" || rest[i] === "--fresh-node") {
    const value = rest[++i];
    if (!value) {
      console.error(`${rest[i - 1]} requires a value`);
      process.exit(2);
    }
    if (rest[i - 1] === "--fresh-binary") freshBinary = value;
    else freshNode = value;
  } else if (!target) {
    target = rest[i];
  } else {
    console.error(`unexpected argument: ${rest[i]}`);
    process.exit(2);
  }
}
if (kind === "source") {
  if (target) root = resolve(target);
  if (!existsSync(root)) {
    console.error(`source root does not exist: ${root}`);
    process.exit(2);
  }
} else if (!target) {
  console.error(`${kind} requires an artifact path`);
  process.exit(2);
}

try {
  const result = validateArtifact(kind, target, { root, gitRef, freshBinary, freshNode });
  console.log(`distribution-artifacts: ${kind} OK (${result.stats.entries} entries; generated licensing materials verified${freshBinary ? "; fresh binary and runtime provenance verified" : ""})`);
} catch (err) {
  if (err instanceof ComplianceError) {
    console.error(`distribution-artifacts: ${err.message}`);
    for (const detail of err.details.slice(0, 80)) console.error(`  - ${detail}`);
    if (err.details.length > 80) console.error(`  - ... ${err.details.length - 80} more`);
  } else {
    console.error(`distribution-artifacts: ${err?.stack || err}`);
  }
  process.exit(1);
}
