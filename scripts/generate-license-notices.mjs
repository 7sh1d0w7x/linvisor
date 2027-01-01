#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Generate and validate LinVisor's distribution licensing materials.
 *
 * Usage:
 *   node scripts/generate-license-notices.mjs --check
 *   node scripts/generate-license-notices.mjs --write
 *   node scripts/generate-license-notices.mjs --refresh-inventory
 *
 * Options:
 *   --root <dir>   Repository root (default: parent of this script)
 *
 * `--check` is deterministic and offline: it validates the committed inventory
 * against lockfiles and recomputes the generated outputs byte-for-byte.
 * `--refresh-inventory` is a maintainer tool requiring local Cargo metadata
 * and the Cargo registry cache; it refreshes licensing/inventory.json and
 * licensing/license-texts.json, then writes the generated outputs.
 */
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  COPYRIGHT_PATH,
  ComplianceError,
  INVENTORY_PATH,
  LICENSE_TEXTS_PATH,
  NOTICES_PATH,
  checkGeneratedOutputs,
  refreshInventory,
  writeGeneratedOutputs,
} from "./license-notices-lib.mjs";

const DEFAULT_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const byteLength = (text) => Buffer.byteLength(text, "utf8");

function usage(message) {
  if (message) console.error(`generate-license-notices: ${message}`);
  console.error("usage: generate-license-notices.mjs (--check | --write | --refresh-inventory) [--root <dir>]");
  process.exit(2);
}

let mode = null;
let root = DEFAULT_ROOT;
const argv = process.argv.slice(2);
for (let i = 0; i < argv.length; i += 1) {
  const arg = argv[i];
  if (arg === "--check" || arg === "--write" || arg === "--refresh-inventory") {
    if (mode) usage("choose exactly one mode");
    mode = arg.slice(2);
  } else if (arg === "--root") {
    const value = argv[++i];
    if (!value || value.startsWith("--")) usage("--root requires a directory");
    root = resolve(value);
  } else if (arg.startsWith("--root=")) {
    root = resolve(arg.slice("--root=".length));
  } else {
    usage(`unknown option ${arg}`);
  }
}
if (!mode) usage("choose a mode");

try {
  if (mode === "check") {
    const { inventory, outputs } = checkGeneratedOutputs(root);
    const dist = inventory.components.filter((c) =>
      ["bundled-runtime", "embedded-asset", "compiled-into-desktop"].includes(c.distribution),
    );
    console.log(
      `license-notices: inventory valid (${inventory.components.length} components, ${dist.length} distributed, ` +
      `${inventory.runtimeSystemDependencies.length} runtime system dependencies); generated outputs are current ` +
      `(${NOTICES_PATH} ${byteLength(outputs.notices)} bytes, ${COPYRIGHT_PATH} ${byteLength(outputs.copyright)} bytes)`,
    );
  } else if (mode === "write") {
    const { inventory, outputs } = writeGeneratedOutputs(root);
    console.log(
      `license-notices: wrote ${NOTICES_PATH} (${byteLength(outputs.notices)} bytes) and ${COPYRIGHT_PATH} ` +
      `(${byteLength(outputs.copyright)} bytes) from ${INVENTORY_PATH} (${inventory.components.length} components)`,
    );
  } else {
    const { inventory, licenseTexts, outputs } = refreshInventory(root);
    console.log(
      `license-notices: refreshed ${INVENTORY_PATH} (${inventory.components.length} components), ` +
      `${LICENSE_TEXTS_PATH} (${Object.keys(licenseTexts.texts).length} unique license texts), ` +
      `${NOTICES_PATH} (${byteLength(outputs.notices)} bytes) and ${COPYRIGHT_PATH} (${byteLength(outputs.copyright)} bytes)`,
    );
  }
} catch (err) {
  if (err instanceof ComplianceError) {
    console.error(`license-notices: ${err.message}`);
    for (const detail of err.details.slice(0, 80)) console.error(`  - ${detail}`);
    if (err.details.length > 80) console.error(`  - ... ${err.details.length - 80} more`);
  } else {
    console.error(`license-notices: ${err?.stack || err}`);
  }
  process.exit(1);
}
