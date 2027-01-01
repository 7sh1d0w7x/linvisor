// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Distribution licensing inventory and notice generation.
 *
 * The single authoritative inventory is `licensing/inventory.json`; the
 * deduplicated third-party license texts it references are stored in
 * `licensing/license-texts.json`. Generated outputs are:
 *   - THIRD-PARTY-NOTICES.md
 *   - licensing/linvisor.copyright
 *
 * `--refresh-inventory` rebuilds the inventory and license text store from
 * Cargo.lock, package-lock.json, the local Cargo registry (or vendored
 * upstream license files under licensing/upstream for crates that omit one),
 * and the repository's own asset files. Normal builds only validate and
 * render from the committed inventory, so no network or Cargo registry is
 * needed at release time.
 */
import { createHash } from "node:crypto";
import {
  existsSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join, relative, resolve, basename } from "node:path";
import { spawnSync } from "node:child_process";

export const INVENTORY_PATH = "licensing/inventory.json";
export const LICENSE_TEXTS_PATH = "licensing/license-texts.json";
export const NOTICES_PATH = "THIRD-PARTY-NOTICES.md";
export const COPYRIGHT_PATH = "licensing/linvisor.copyright";
export const DISTRIBUTION_DOC_PATH = "docs/distribution-compliance.md";

export const DISTRIBUTED_STATUSES = new Set([
  "bundled-runtime",
  "embedded-asset",
  "compiled-into-desktop",
]);

export const DISTRIBUTION_STATUSES = new Set([
  ...DISTRIBUTED_STATUSES,
  "build-only",
  "not-in-linux-distribution",
]);

const ARTIFACTS = new Set(["npm", "source", "deb", "rpm", "appimage"]);

// SPDX identifiers used by the current dependency closure. Unknown identifiers
// fail closed: review the license, then extend this list deliberately.
const ALLOWED_LICENSES = new Set([
  "0BSD",
  "Apache-2.0",
  "BSD-3-Clause",
  "CC0-1.0",
  "CDLA-Permissive-2.0",
  "GPL-3.0-or-later",
  "ISC",
  "LGPL-2.1-or-later",
  "MIT",
  "MIT-0",
  "MPL-2.0",
  "OFL-1.1",
  "Unicode-3.0",
  "Unlicense",
  "Zlib",
]);

const ALLOWED_EXCEPTIONS = new Set(["LLVM-exception"]);

const LICENSE_FILE_RE = /^(licen[cs]e|copying|notice)([-._].*)?$/i;

export class ComplianceError extends Error {
  constructor(message, details = []) {
    super(message);
    this.name = "ComplianceError";
    this.details = details;
  }
}

export const sha256Hex = (data) =>
  createHash("sha256").update(data).digest("hex");

export const toPosix = (value) => String(value).replaceAll("\\", "/");

export function readText(root, rel) {
  return readFileSync(join(root, rel), "utf8");
}

export function safeRelative(root, rel) {
  if (typeof rel !== "string" || rel.trim() === "") return false;
  if (rel.startsWith("/") || /^[A-Za-z]:[\\/]/.test(rel)) return false;
  const normalized = toPosix(rel);
  if (normalized.split("/").includes("..")) return false;
  const abs = resolve(root, rel);
  const rootAbs = resolve(root);
  return abs === rootAbs || abs.startsWith(`${rootAbs}/`);
}

export function readJson(root, rel) {
  let text;
  try {
    text = readText(root, rel);
  } catch (err) {
    throw new ComplianceError(`Missing or unreadable ${rel}: ${err.message}`);
  }
  try {
    return JSON.parse(text);
  } catch (err) {
    throw new ComplianceError(`Malformed JSON in ${rel}: ${err.message}`);
  }
}

function canonicalJson(value) {
  return JSON.stringify(value, null, 2) + "\n";
}

function compare(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function validateSpdxExpression(expression) {
  if (typeof expression !== "string" || expression.trim() === "") {
    return "license must be a non-empty SPDX expression";
  }
  const tokens = [];
  let i = 0;
  const s = expression;
  while (i < s.length) {
    if (/\s/.test(s[i])) {
      i += 1;
      continue;
    }
    if (s[i] === "(" || s[i] === ")" || s[i] === "/") {
      tokens.push(s[i]);
      i += 1;
      continue;
    }
    const rest = s.slice(i);
    const m = /^(AND|OR|WITH)\b/.exec(rest);
    if (m) {
      tokens.push(m[1]);
      i += m[0].length;
      continue;
    }
    const id = /^[A-Za-z0-9][A-Za-z0-9.-]*/.exec(rest);
    if (!id) return `unexpected token at "${rest.slice(0, 20)}"`;
    tokens.push(id[0]);
    i += id[0].length;
  }
  let pos = 0;
  const peek = () => tokens[pos];
  const take = () => tokens[pos++];

  function parseOr() {
    let err = parseAnd();
    if (err) return err;
    while (peek() === "OR" || peek() === "/") {
      take();
      err = parseAnd();
      if (err) return err;
    }
    return null;
  }
  function parseAnd() {
    let err = parsePrimary();
    if (err) return err;
    while (peek() === "AND") {
      take();
      err = parsePrimary();
      if (err) return err;
    }
    return null;
  }
  function parsePrimary() {
    if (peek() === "(") {
      take();
      const err = parseOr();
      if (err) return err;
      if (take() !== ")") return "missing closing parenthesis";
      return null;
    }
    const id = take();
    if (!id || id === ")" || id === "AND" || id === "OR" || id === "WITH" || id === "/") {
      return "expected SPDX license identifier";
    }
    if (!ALLOWED_LICENSES.has(id)) return `unknown or unapproved SPDX license identifier: ${id}`;
    if (peek() === "WITH") {
      take();
      const exception = take();
      if (!exception || !ALLOWED_EXCEPTIONS.has(exception)) {
        return `unknown or unapproved SPDX license exception: ${exception ?? "(missing)"}`;
      }
    }
    return null;
  }

  const err = parseOr();
  if (err) return err;
  if (pos !== tokens.length) return `unexpected trailing token: ${tokens[pos]}`;
  return null;
}

function normalizeLicenseKey(expression) {
  return expression.replace(/\s*\/\s*/g, " OR ");
}

export function parseCargoLock(root) {
  const text = readText(root, "src-tauri/Cargo.lock");
  const entries = new Map();
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const fields = {};
    for (const line of block.split("\n")) {
      const m = /^(name|version|source|checksum)\s*=\s*"([^"]*)"/.exec(line.trim());
      if (m) fields[m[1]] = m[2];
    }
    if (!fields.name || !fields.version) continue;
    entries.set(`${fields.name}@${fields.version}`, fields);
  }
  return entries;
}

export function parsePackageLock(root) {
  const lock = readJson(root, "package-lock.json");
  if (!lock.packages || typeof lock.packages !== "object") {
    throw new ComplianceError("package-lock.json has no packages map");
  }
  const entries = new Map();
  for (const [path, value] of Object.entries(lock.packages)) {
    if (path === "") continue;
    const key = value.name || path.replace(/^.*node_modules\//, "");
    entries.set(`${key}@${value.version}`, { ...value, path, name: key });
  }
  return entries;
}

export function readNodeRuntimeVersion(root) {
  const script = readText(root, "scripts/fetch-node-runtime.mjs");
  const m = /const NODE_VERSION\s*=\s*"([^"]+)"/.exec(script);
  if (!m) throw new ComplianceError("scripts/fetch-node-runtime.mjs has no NODE_VERSION constant");
  return m[1];
}

function readPackageJson(root) {
  const pkg = readJson(root, "package.json");
  if (typeof pkg.license !== "string" || !pkg.license) {
    throw new ComplianceError("package.json has no license field");
  }
  if (typeof pkg.name !== "string" || typeof pkg.version !== "string") {
    throw new ComplianceError("package.json has no name/version");
  }
  return pkg;
}

function validateLicenseStore(licenseTexts, errors) {
  if (!licenseTexts || typeof licenseTexts !== "object" || Array.isArray(licenseTexts)) {
    errors.push("licensing/license-texts.json must be an object");
    return;
  }
  if (licenseTexts.schemaVersion !== 1) errors.push("license-texts.json schemaVersion must be 1");
  const texts = licenseTexts.texts;
  if (!texts || typeof texts !== "object" || Array.isArray(texts)) {
    errors.push("license-texts.json texts must be an object");
    return;
  }
  for (const [id, entry] of Object.entries(texts)) {
    if (!/^[0-9a-f]{64}$/.test(id)) {
      errors.push(`license-texts.json has invalid SHA-256 key ${id}`);
      continue;
    }
    if (!entry || typeof entry !== "object") {
      errors.push(`license-texts.json entry ${id} is not an object`);
      continue;
    }
    if (typeof entry.text !== "string" || entry.text.trim() === "") {
      errors.push(`license-texts.json entry ${id} has empty text`);
      continue;
    }
    const actual = sha256Hex(Buffer.from(entry.text, "utf8"));
    if (actual !== id) errors.push(`license-texts.json entry ${id} text hashes to ${actual}`);
    if (!Array.isArray(entry.sources) || entry.sources.length === 0 ||
        !entry.sources.every((s) => typeof s === "string" && s.trim() !== "")) {
      errors.push(`license-texts.json entry ${id} needs non-empty sources`);
    }
  }
}

function validateProject(root, inventory, pkg, errors) {
  const p = inventory.project;
  if (!p || typeof p !== "object") {
    errors.push("inventory.project is missing");
    return;
  }
  for (const key of ["name", "license", "licenseFile", "source", "copyright"]) {
    if (typeof p[key] !== "string" || p[key].trim() === "") {
      errors.push(`inventory.project.${key} is required`);
    }
  }
  if (p.license && validateSpdxExpression(p.license)) {
    errors.push(`inventory.project.license is invalid: ${validateSpdxExpression(p.license)}`);
  }
  if (p.license && pkg.license && p.license !== pkg.license) {
    errors.push(`project license ${p.license} does not match package.json license ${pkg.license}`);
  }
  if (p.licenseFile) {
    if (!safeRelative(root, p.licenseFile) || !existsSync(join(root, p.licenseFile))) {
      errors.push(`project license file is missing: ${p.licenseFile}`);
    } else {
      const text = readFileSync(join(root, p.licenseFile), "utf8");
      if (!text.includes("GNU GENERAL PUBLIC LICENSE") || !text.includes("Version 3")) {
        errors.push(`project license file ${p.licenseFile} does not look like GPLv3 text`);
      }
    }
  }
}

function validateComponent(root, inventory, licenseTexts, component, seenIds, errors) {
  const c = component;
  if (!c || typeof c !== "object" || Array.isArray(c)) {
    errors.push("component entry must be an object");
    return;
  }
  const id = typeof c.id === "string" && c.id ? c.id : "(missing id)";
  if (seenIds.has(id)) errors.push(`duplicate component id: ${id}`);
  seenIds.add(id);
  if (typeof c.id !== "string" || !c.id) errors.push("component id is required");
  if (!["runtime", "font", "cargo-crate", "npm-package"].includes(c.type)) {
    errors.push(`${id}: unsupported component type ${c.type}`);
  }
  if (typeof c.name !== "string" || !c.name) errors.push(`${id}: name is required`);
  if (typeof c.version !== "string" || !c.version) errors.push(`${id}: version is required`);
  if (!DISTRIBUTION_STATUSES.has(c.distribution)) {
    errors.push(`${id}: invalid distribution status ${c.distribution}`);
  }
  if (typeof c.direct !== "boolean") errors.push(`${id}: direct must be boolean`);
  const exprError = validateSpdxExpression(c.license);
  if (exprError) errors.push(`${id}: ${exprError}`);

  const appliesTo = Array.isArray(c.appliesTo) ? c.appliesTo : [];
  if (!Array.isArray(c.appliesTo)) errors.push(`${id}: appliesTo must be an array`);
  for (const a of appliesTo) {
    if (!ARTIFACTS.has(a)) errors.push(`${id}: unknown artifact ${a}`);
  }
  const distributed = DISTRIBUTED_STATUSES.has(c.distribution);
  if (distributed && appliesTo.length === 0) errors.push(`${id}: distributed component needs appliesTo`);
  if (!distributed && appliesTo.length > 0) errors.push(`${id}: non-distributed component must have empty appliesTo`);

  const ids = Array.isArray(c.licenseTextIds) ? c.licenseTextIds : [];
  if (!Array.isArray(c.licenseTextIds)) errors.push(`${id}: licenseTextIds must be an array`);
  for (const textId of ids) {
    if (typeof textId !== "string" || !licenseTexts?.texts?.[textId]) {
      errors.push(`${id}: missing license text ${textId}`);
    }
  }
  const files = Array.isArray(c.licenseFiles) ? c.licenseFiles : [];
  if (!Array.isArray(c.licenseFiles)) errors.push(`${id}: licenseFiles must be an array`);
  for (const ref of files) {
    if (!ref || typeof ref !== "object" || typeof ref.path !== "string" || typeof ref.sha256 !== "string") {
      errors.push(`${id}: malformed licenseFiles entry`);
      continue;
    }
    if (!safeRelative(root, ref.path)) {
      errors.push(`${id}: license file path escapes repository: ${ref.path}`);
      continue;
    }
    const abs = join(root, ref.path);
    if (!existsSync(abs)) {
      errors.push(`${id}: missing license file ${ref.path}`);
      continue;
    }
    const actual = sha256Hex(readFileSync(abs));
    if (actual !== ref.sha256) errors.push(`${id}: license file hash mismatch for ${ref.path}`);
  }
  if (distributed) {
    if (ids.length === 0 && files.length === 0) errors.push(`${id}: distributed component has no license text`);
    if (typeof c.attribution !== "string" || c.attribution.trim() === "") {
      errors.push(`${id}: distributed component is missing attribution/copyright notice`);
    }
    if (typeof c.attributionRequirements !== "string" || c.attributionRequirements.trim() === "") {
      errors.push(`${id}: distributed component is missing attribution requirements`);
    }
  }
  if (c.unresolvedConcerns !== undefined && !Array.isArray(c.unresolvedConcerns)) {
    errors.push(`${id}: unresolvedConcerns must be an array`);
  }
  if (Array.isArray(c.unresolvedConcerns) && c.unresolvedConcerns.some((x) => typeof x !== "string")) {
    errors.push(`${id}: unresolvedConcerns entries must be strings`);
  }
  if (c.type === "cargo-crate") {
    if (!/^[0-9a-f]{64}$/.test(c.checksum || "")) errors.push(`${id}: cargo checksum is missing/invalid`);
    if (typeof c.repository !== "string" || c.repository === "") {
      // Not every crate declares one; this is recorded as an unresolved note instead.
    }
  }
  if (distributed && !c.appliesTo?.length) errors.push(`${id}: missing artifact scope`);
}

function validateSystemDependencies(inventory, errors) {
  if (!Array.isArray(inventory.runtimeSystemDependencies)) {
    errors.push("runtimeSystemDependencies must be an array");
    return;
  }
  const ids = new Set();
  for (const dep of inventory.runtimeSystemDependencies) {
    if (!dep || typeof dep !== "object") {
      errors.push("runtimeSystemDependencies entry must be an object");
      continue;
    }
    if (typeof dep.id !== "string" || !dep.id) errors.push("runtime system dependency needs id");
    else if (ids.has(dep.id)) errors.push(`duplicate runtime system dependency id ${dep.id}`);
    else ids.add(dep.id);
    for (const key of ["name", "version", "license", "relationship", "source", "notes"]) {
      if (typeof dep[key] !== "string" || dep[key].trim() === "") {
        errors.push(`${dep.id || "runtime dependency"}: ${key} is required`);
      }
    }
  }
}

export function validateInventoryData({ root, inventory, licenseTexts }) {
  const errors = [];
  if (!inventory || typeof inventory !== "object" || Array.isArray(inventory)) {
    return ["inventory must be an object"];
  }
  if (inventory.schemaVersion !== 1) errors.push("inventory.schemaVersion must be 1");
  let pkg;
  try {
    pkg = readPackageJson(root);
  } catch (err) {
    errors.push(err.message);
    return errors;
  }
  validateProject(root, inventory, pkg, errors);
  validateLicenseStore(licenseTexts, errors);
  if (!Array.isArray(inventory.components) || inventory.components.length === 0) {
    errors.push("inventory.components must be a non-empty array");
    return errors;
  }
  const seenIds = new Set();
  for (const c of inventory.components) {
    validateComponent(root, inventory, licenseTexts, c, seenIds, errors);
  }
  validateSystemDependencies(inventory, errors);
  if (!Array.isArray(inventory.unresolvedConcerns) ||
      !inventory.unresolvedConcerns.every((x) => typeof x === "string")) {
    errors.push("inventory.unresolvedConcerns must be an array of strings");
  }
  if (!Array.isArray(inventory.projectAssets) || !inventory.projectAssets.every((x) => x && Array.isArray(x.paths))) {
    errors.push("inventory.projectAssets must be an array with paths arrays");
  }

  // Validate against lockfiles.
  let cargoLock;
  try {
    cargoLock = parseCargoLock(root);
  } catch (err) {
    errors.push(err.message);
  }
  if (cargoLock) {
    const lockThirdParty = new Map([...cargoLock].filter(([k]) => !k.startsWith("linvisor@")));
    const crates = inventory.components.filter((c) => c.type === "cargo-crate");
    const map = new Map(crates.map((c) => [`${c.name}@${c.version}`, c]));
    for (const [key, lock] of lockThirdParty) {
      const c = map.get(key);
      if (!c) {
        errors.push(`Cargo.lock package missing from inventory: ${key}`);
        continue;
      }
      if (c.checksum !== lock.checksum) {
        errors.push(`checksum mismatch for ${key}: inventory ${c.checksum} vs Cargo.lock ${lock.checksum}`);
      }
    }
    for (const key of map.keys()) {
      if (!lockThirdParty.has(key)) errors.push(`inventory crate not present in Cargo.lock: ${key}`);
    }
    if (lockThirdParty.size !== crates.length) {
      errors.push(`Cargo.lock has ${lockThirdParty.size} third-party crates; inventory has ${crates.length}`);
    }
  }

  let npmLock;
  try {
    npmLock = parsePackageLock(root);
  } catch (err) {
    errors.push(err.message);
  }
  if (npmLock) {
    const npmComponents = new Map(
      inventory.components.filter((c) => c.type === "npm-package").map((c) => [`${c.name}@${c.version}`, c]),
    );
    for (const [key, lock] of npmLock) {
      const c = npmComponents.get(key);
      if (!c) {
        errors.push(`package-lock entry missing from inventory: ${key}`);
        continue;
      }
      if (c.license !== lock.license) {
        errors.push(`license mismatch for npm ${key}: inventory ${c.license} vs package-lock ${lock.license}`);
      }
    }
    for (const key of npmComponents.keys()) {
      if (!npmLock.has(key)) errors.push(`inventory npm package not present in package-lock: ${key}`);
    }
  }

  // Node runtime component must match the pinned downloader version and ship license text.
  let nodeVersion;
  try {
    nodeVersion = readNodeRuntimeVersion(root);
  } catch (err) {
    errors.push(err.message);
  }
  const node = inventory.components.find((c) => c.type === "runtime" && c.name === "Node.js");
  if (!node) errors.push("inventory has no Node.js runtime component");
  else {
    if (nodeVersion && node.version !== nodeVersion) {
      errors.push(`Node.js component version ${node.version} does not match fetch-node-runtime.mjs ${nodeVersion}`);
    }
    if (node.distribution !== "bundled-runtime") errors.push("Node.js component must be bundled-runtime");
    if (!(node.licenseFiles || []).some((f) => f.path.endsWith("node-v22.23.2/LICENSE") || /node.*LICENSE/i.test(f.path))) {
      errors.push("Node.js component must reference the vendored upstream Node LICENSE file");
    }
  }
  for (const fontName of ["Inter", "JetBrains Mono"]) {
    const font = inventory.components.find((c) => c.type === "font" && c.name === fontName);
    if (!font) errors.push(`inventory has no font component: ${fontName}`);
    else if (font.license !== "OFL-1.1") errors.push(`${fontName} must be OFL-1.1`);
  }
  return errors;
}

export function loadInventory(root) {
  const inventory = readJson(root, INVENTORY_PATH);
  const licenseTexts = readJson(root, LICENSE_TEXTS_PATH);
  return { inventory, licenseTexts };
}

export function validateRepoInventory(root) {
  const { inventory, licenseTexts } = loadInventory(root);
  const errors = validateInventoryData({ root, inventory, licenseTexts });
  if (errors.length) {
    throw new ComplianceError("Distribution license inventory validation failed", errors);
  }
  return { inventory, licenseTexts };
}

function componentLicenseTexts(root, component, licenseTexts) {
  const pool = new Map();
  for (const id of component.licenseTextIds || []) {
    const entry = licenseTexts.texts[id];
    if (!entry) continue;
    if (!pool.has(id)) pool.set(id, { text: entry.text, sources: [...entry.sources] });
  }
  for (const ref of component.licenseFiles || []) {
    const text = readFileSync(join(root, ref.path), "utf8");
    const sha = sha256Hex(Buffer.from(text, "utf8"));
    if (!pool.has(sha)) pool.set(sha, { text, sources: [`repo:${ref.path}`] });
  }
  return pool;
}

function escapeCell(text) {
  return String(text ?? "")
    .replace(/\r?\n/g, " ")
    .replace(/\|/g, "\\|")
    .trim();
}

function linkLicenseRefs(component, anchorMap) {
  const ids = [];
  for (const id of component.licenseTextIds || []) ids.push(id);
  for (const ref of component.licenseFiles || []) {
    // licenseFiles content hash is the anchor key if the text was already added;
    // derive defensively in case a caller passes a fixture.
    ids.push(ref.sha256 || "");
  }
  const refs = [...new Set(ids.filter(Boolean))];
  if (refs.length === 0) return "none";
  return refs
    .map((id) => {
      const short = anchorMap.get(id) || id.slice(0, 16);
      return `[${id.slice(0, 12)}](#license-${short})`;
    })
    .join(", ");
}

function appendTable(title, intro, columns, rows) {
  const out = [];
  out.push(`### ${title}\n`);
  if (intro) out.push(`${intro}\n`);
  out.push(`| ${columns.join(" | ")} |`);
  out.push(`| ${columns.map(() => "---").join(" | ")} |`);
  for (const row of rows) out.push(`| ${row.map(escapeCell).join(" | ")} |`);
  out.push("");
  return out.join("\n");
}

function indentedDebian(text) {
  const body = text.replace(/\r\n/g, "\n").replace(/\n+$/, "");
  return body
    .split("\n")
    .map((line) => (line === "" ? " ." : ` ${line}`))
    .join("\n");
}

function maxBacktickRun(text) {
  let max = 0;
  for (const m of text.matchAll(/`+/g)) max = Math.max(max, m[0].length);
  return max;
}

function markdownTable(columns, rows) {
  const lines = [
    `| ${columns.join(" | ")} |`,
    `| ${columns.map(() => "---").join(" | ")} |`,
  ];
  for (const row of rows) lines.push(`| ${row.map(escapeCell).join(" | ")} |`);
  return lines.join("\n");
}

export function renderThirdPartyNotices(root, inventory, licenseTexts) {
  const pkg = readPackageJson(root);
  const project = inventory.project;
  const components = inventory.components;
  const distributed = components.filter((c) => DISTRIBUTED_STATUSES.has(c.distribution));
  const runtimeFonts = distributed
    .filter((c) => c.type === "runtime" || c.type === "font")
    .sort((a, b) => compare(a.name.toLowerCase(), b.name.toLowerCase()) || compare(a.version, b.version));
  const compiled = components
    .filter((c) => c.distribution === "compiled-into-desktop")
    .sort((a, b) => compare(a.name.toLowerCase(), b.name.toLowerCase()) || compare(a.version, b.version));
  const buildOnly = components
    .filter((c) => c.distribution === "build-only")
    .sort((a, b) => compare(a.type, b.type) || compare(a.name, b.name) || compare(a.version, b.version));
  const lockOnly = components
    .filter((c) => c.distribution === "not-in-linux-distribution")
    .sort((a, b) => compare(a.name.toLowerCase(), b.name.toLowerCase()) || compare(a.version, b.version));

  const textPool = new Map();
  for (const c of distributed) {
    for (const [id, entry] of componentLicenseTexts(root, c, licenseTexts)) {
      if (!textPool.has(id)) textPool.set(id, { text: entry.text, sources: new Set(entry.sources), components: [] });
      for (const s of entry.sources) textPool.get(id).sources.add(s);
      textPool.get(id).components.push(`${c.name} ${c.version}`);
    }
  }
  const anchorMap = new Map();
  const shortCounts = new Map();
  for (const id of [...textPool.keys()].sort(compare)) {
    const short = id.slice(0, 16);
    if (shortCounts.has(short)) shortCounts.set(short, shortCounts.get(short) + 1);
    else shortCounts.set(short, 1);
    anchorMap.set(id, short);
  }
  for (const [short, count] of shortCounts) {
    if (count > 1) throw new ComplianceError(`license text hash prefix collision: ${short}`);
  }

  const out = [];
  const para = (text) => {
    out.push(text);
    out.push("");
  };
  para("<!-- Generated by scripts/generate-license-notices.mjs from licensing/inventory.json and licensing/license-texts.json. Do not edit by hand. -->");
  para("# LinVisor third-party notices");
  para(`LinVisor ${pkg.version} — ${project.license}. ${project.copyright}.`);
  para("This file is a generated technical inventory of the components included in LinVisor distribution artifacts and the license texts that accompany them. It is not a legal opinion or a legal compliance certification. The project's own license is in [LICENSE](LICENSE).");

  para("## Distribution artifact matrix");
  para(markdownTable(
    ["Artifact", "Expected licensing materials", "Bundled runtime / compiled components"],
    [
      [
        "npm tarball",
        "`LICENSE`, `THIRD-PARTY-NOTICES.md`, `docs/distribution-compliance.md`; embedded OFL notices in `src-gui/index.html`",
        "No Node runtime or compiled Rust binary is included; embedded fonts apply",
      ],
      [
        "Source archive / repository",
        "`LICENSE`, `THIRD-PARTY-NOTICES.md`, `licensing/inventory.json`, `licensing/license-texts.json`, `licensing/linvisor.copyright`, build scripts, lockfiles, font license texts",
        "Source only",
      ],
      [
        "Debian `.deb`",
        "`/usr/share/doc/linvisor/copyright`, `/usr/share/doc/linvisor/THIRD-PARTY-NOTICES.md`, `/usr/share/doc/linvisor/LICENSE`, `/usr/share/doc/linvisor/distribution-compliance.md`",
        "Node.js runtime, embedded fonts, compiled Rust/Tauri binary; native libraries from system packages",
      ],
      [
        "RPM `.rpm`",
        "same documentation paths as `.deb`",
        "Node.js runtime, embedded fonts, compiled Rust/Tauri binary; native libraries from system packages",
      ],
      [
        "AppImage",
        "same documentation paths inside the AppDir",
        "Node.js runtime, embedded fonts, compiled Rust/Tauri binary, and native libraries copied from the Fedora build environment",
      ],
    ],
  ));

  para("## Bundled runtime and embedded assets");
  para("These components are redistributed in the listed artifacts. Components not listed for an artifact are not included in that artifact.");
  para(markdownTable(
    ["Component", "Version", "License", "Applies to", "Attribution", "License text"],
    runtimeFonts.map((c) => [
      c.name,
      c.version,
      c.license,
      (c.appliesTo || []).join(", "),
      c.attribution,
      linkLicenseRefs(c, anchorMap),
    ]),
  ));

  para("## Compiled Rust/Tauri dependencies (desktop bundles)");
  para("These crates are compiled into the desktop application binary. Direct dependencies are declared in `src-tauri/Cargo.toml`; the rest are transitive dependencies resolved in `src-tauri/Cargo.lock`. License identifiers are the declared Cargo metadata; full license texts and copyright/attribution notices are included below and in `licensing/inventory.json`.");
  para(`Components: **${compiled.length}** compiled crates (${compiled.filter((c) => c.direct).length} direct, ${compiled.filter((c) => !c.direct).length} transitive).`);
  para(markdownTable(
    ["Component", "Version", "License", "Relationship", "Attribution / copyright", "License text"],
    compiled.map((c) => [
      c.name,
      c.version,
      c.license,
      c.direct ? "direct" : "transitive",
      c.attribution,
      linkLicenseRefs(c, anchorMap),
    ]),
  ));

  para("## Build-only dependencies (not redistributed)");
  para("Build tools and proc-macro/build-dependency crates are executed during the build but are not included in the distributed binary. They are recorded here to distinguish the full lockfile/build graph from shipped components.");
  para(markdownTable(
    ["Component", "Version", "License", "Type", "Notes"],
    buildOnly.map((c) => [
      c.name,
      c.version,
      c.license,
      c.type,
      (c.unresolvedConcerns || []).join("; ") || c.licenseTextSource || "not distributed",
    ]),
  ));

  para("## Lockfile-only platform dependencies (not redistributed on Linux)");
  para("These packages appear in `src-tauri/Cargo.lock` for non-Linux target graphs and are not compiled into Linux artifacts. They are recorded so the inventory accounts for the complete lockfile without treating every lockfile entry as distributed.");
  para(markdownTable(
    ["Component", "Version", "License", "Notes"],
    lockOnly.map((c) => [
      c.name,
      c.version,
      c.license,
      (c.unresolvedConcerns || []).join("; ") || "not distributed on Linux",
    ]),
  ));

  para("## Runtime system dependencies");
  para("The desktop packages depend on native libraries supplied by the target distribution (and, for the AppImage, libraries copied from the Fedora build environment). Exact package versions are controlled by the target distribution/build image rather than pinned in this repository. See `docs/distribution-compliance.md` for known limitations and legal-review items.");
  para(markdownTable(
    ["Component", "Version", "License (see package metadata)", "Relationship", "Source", "Notes"],
    inventory.runtimeSystemDependencies.map((d) => [
      d.name,
      d.version,
      d.license,
      d.relationship,
      d.source,
      d.notes,
    ]),
  ));

  para("## Project assets");
  para("The following assets are project-authored or project-controlled assets, not third-party dependencies. The GPL covers the code repository but does not grant rights to the LinVisor name or logo (see `docs/trademark.md`).");
  para(markdownTable(
    ["Asset group", "Paths", "Notes"],
    inventory.projectAssets.map((a) => [a.name, a.paths.join(", "), a.notes]),
  ));

  para("## Unresolved licensing concerns and limitations");
  const concerns = [];
  for (const c of inventory.unresolvedConcerns) concerns.push(c);
  for (const c of components) {
    for (const item of c.unresolvedConcerns || []) concerns.push(`${c.name} ${c.version}: ${item}`);
  }
  for (const item of [...new Set(concerns)].sort(compare)) {
    out.push(`- ${item}`);
  }
  out.push("");

  para("## Appendix: Full license texts");
  para("Each distinct license text is reproduced once below. Component tables link to the text entries that apply to them. The root [LICENSE](LICENSE) contains the full GNU GPL v3 text for LinVisor itself and is installed alongside this file in desktop packages.");
  for (const [id, entry] of [...textPool.entries()].sort((a, b) => compare(a[0], b[0]))) {
    const short = anchorMap.get(id);
    const fence = "`".repeat(Math.max(3, maxBacktickRun(entry.text) + 1));
    out.push(`<a id="license-${short}"></a>`);
    out.push("");
    out.push(`### License text ${id}`);
    out.push("");
    out.push(`SHA-256: \`${id}\``);
    out.push("");
    out.push(`Used by: ${[...new Set(entry.components)].sort(compare).join(", ")}`);
    out.push("");
    out.push("Source evidence: `licensing/license-texts.json` and `licensing/upstream/README.md` (where applicable).");
    out.push("");
    out.push(`${fence}text`);
    out.push(entry.text.replace(/\n$/, ""));
    out.push(fence);
    out.push("");
  }
  return out.join("\n").replace(/\s+$/, "\n");
}

export function renderDebianCopyright(root, inventory) {
  const pkg = readPackageJson(root);
  const project = inventory.project;
  const gpl = readText(root, project.licenseFile || "LICENSE");
  const compiled = inventory.components
    .filter((c) => c.distribution === "compiled-into-desktop")
    .sort((a, b) => compare(a.name.toLowerCase(), b.name.toLowerCase()) || compare(a.version, b.version));
  const node = inventory.components.find((c) => c.type === "runtime" && c.name === "Node.js");
  const out = [];
  out.push("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/");
  out.push("Upstream-Name: LinVisor");
  out.push("Upstream-Contact: 7sh1d0w7x (https://github.com/7sh1d0w7x)");
  out.push(`Source: ${project.source}`);
  out.push(`Comment: Generated by scripts/generate-license-notices.mjs from licensing/inventory.json for LinVisor ${pkg.version}.`);
  out.push(" This is technical licensing metadata, not a legal opinion or compliance certification.");
  out.push(" Corresponding source for the GPL-licensed application is available from Source above for the matching version; build scripts,");
  out.push(" dependency lockfiles and license materials are part of that source tree.");
  out.push("");
  out.push("Files: *");
  out.push(`Copyright: ${project.copyright.replace(/^Copyright\s*(?:\(c\)\s*)?/i, "")}`);
  out.push(`License: ${project.license}`);
  out.push(indentedDebian(gpl));
  out.push("");
  out.push("Files: runtime/node");
  out.push("Copyright: Node.js contributors and bundled third-party component authors");
  out.push("License: MIT and other licenses (see installed THIRD-PARTY-NOTICES.md)");
  out.push(`Comment: ${node?.name || "Node.js"} ${node?.version || ""} is bundled in desktop packages.`);
  out.push(" The complete upstream Node.js LICENSE, including bundled third-party component notices, is installed at");
  out.push(" /usr/share/doc/linvisor/THIRD-PARTY-NOTICES.md.");
  out.push("");
  out.push("Files: src-gui/fonts/* src-gui/index.html");
  out.push("Copyright: 2016 The Inter Project Authors; 2020 The JetBrains Mono Project Authors");
  out.push("License: OFL-1.1");
  out.push("Comment: Subsetted Inter and JetBrains Mono font software is embedded in src-gui/index.html; the SIL OFL 1.1");
  out.push(" texts are embedded in that document and reproduced in /usr/share/doc/linvisor/THIRD-PARTY-NOTICES.md.");
  out.push("");
  out.push("Files: src-tauri/** usr/bin/linvisor-app");
  out.push("Copyright: 2026 7sh1d0w7x; and the third-party Rust crate copyright holders listed below");
  out.push(`License: ${project.license}`);
  out.push("Comment: The compiled desktop binary includes third-party Rust crates listed in /usr/share/doc/linvisor/THIRD-PARTY-NOTICES.md.");
  out.push(` Component attributions (${compiled.length} compiled crates; full license texts and source evidence are in THIRD-PARTY-NOTICES.md):`);
  out.push(" .");
  for (const c of compiled) {
    out.push(` ${c.name} ${c.version} — ${c.license} — ${c.attribution}`);
  }
  out.push(" .");
  out.push(" Full third-party license texts are installed at /usr/share/doc/linvisor/THIRD-PARTY-NOTICES.md.");
  out.push(" The root project license text is installed at /usr/share/doc/linvisor/LICENSE.");
  out.push("");
  return out.join("\n").replace(/\s+$/, "\n");
}

export function computeOutputs(root, inventory, licenseTexts) {
  return {
    notices: renderThirdPartyNotices(root, inventory, licenseTexts),
    copyright: renderDebianCopyright(root, inventory),
  };
}

// ---------------------------------------------------------------------------
// Inventory refresh (maintainer tool; uses local Cargo metadata/registry)
// ---------------------------------------------------------------------------

function runCargo(root, args) {
  const res = spawnSync("cargo", args, {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 128 * 1024 * 1024,
  });
  if (res.error) throw new ComplianceError(`cargo unavailable: ${res.error.message}`);
  if (res.status !== 0) {
    throw new ComplianceError(`cargo ${args.join(" ")} failed`, [String(res.stderr || res.stdout).trim()]);
  }
  return res.stdout;
}

function normalizeTreeLine(line) {
  return line
    .trim()
    .replace(/\s+\(\*\)$/, "")
    .replace(/\s+\(proc-macro\)$/, "");
}

function extractCopyrightLines(texts) {
  const out = [];
  for (const text of texts) {
    for (const line of text.replace(/\r\n/g, "\n").split("\n")) {
      const t = line.trim();
      if (!t || t.length > 220) continue;
      if (!/^(?:copyright\b|©)/i.test(t)) continue;
      if (!/\b(?:19|20)\d{2}\b/.test(t)) continue;
      if (/\[(?:yyyy|name\s+of\s+copyright\s+owner)\]/i.test(t)) continue;
      if (!out.includes(t)) out.push(t);
    }
  }
  return out;
}

function isLicenseFileName(name) {
  return LICENSE_FILE_RE.test(name) && !name.startsWith(".");
}

function filesInDir(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((name) => isLicenseFileName(name) && statSync(join(dir, name)).isFile())
    .sort(compare);
}

export function refreshInventory(root) {
  const pkg = readPackageJson(root);
  if (!existsSync(join(root, "LICENSE"))) {
    throw new ComplianceError("root LICENSE is missing");
  }
  const cargoLock = parseCargoLock(root);
  const npmLock = parsePackageLock(root);
  const meta = JSON.parse(runCargo(root, [
    "metadata",
    "--manifest-path",
    "src-tauri/Cargo.toml",
    "--format-version",
    "1",
    "--offline",
  ]));
  const treeRaw = runCargo(root, [
    "tree",
    "--manifest-path",
    "src-tauri/Cargo.toml",
    "--offline",
    "--target",
    "x86_64-unknown-linux-gnu",
    "--prefix",
    "none",
    "--format",
    "{p}",
  ]);
  const linuxKeys = new Set();
  for (const line of treeRaw.split("\n")) {
    const norm = normalizeTreeLine(line);
    if (!norm || norm.startsWith("linvisor ")) continue;
    linuxKeys.add(norm);
  }
  const rootPkg = meta.packages.find((p) => p.name === "linvisor");
  if (!rootPkg) throw new ComplianceError("cargo metadata has no linvisor root package");
  const nodeById = new Map(meta.resolve.nodes.map((n) => [n.id, n]));
  const pkgById = new Map(meta.packages.map((p) => [p.id, p]));
  const keyOf = (p) => `${p.name} v${p.version}`;
  const procIds = new Set(meta.packages
    .filter((p) => (p.targets || []).some((t) => (t.kind || []).includes("proc-macro")))
    .map((p) => p.id));
  const rootNode = nodeById.get(rootPkg.id);
  const edges = (pkgId, kinds) => {
    const node = nodeById.get(pkgId);
    if (!node) return [];
    return node.deps
      .filter((d) => (d.dep_kinds || []).some((k) => kinds.has(k.kind)))
      .map((d) => d.pkg);
  };
  const reach = (starts, kinds, stopAtProc) => {
    const seen = new Set();
    const stack = [...starts];
    while (stack.length) {
      const cur = stack.pop();
      if (seen.has(cur)) continue;
      if (procIds.has(cur)) {
        seen.add(cur);
        if (stopAtProc) continue;
        for (const next of edges(cur, kinds)) if (!seen.has(next)) stack.push(next);
        continue;
      }
      const p = pkgById.get(cur);
      if (!p) continue;
      if (cur !== rootPkg.id && !linuxKeys.has(keyOf(p))) continue;
      seen.add(cur);
      for (const next of edges(cur, kinds)) if (!seen.has(next)) stack.push(next);
    }
    return seen;
  };
  const runtimeIds = reach([rootPkg.id], new Set([null]), true);
  for (const id of procIds) runtimeIds.delete(id);
  runtimeIds.delete(rootPkg.id);
  const directNames = new Set(
    rootNode.deps
      .filter((d) => (d.dep_kinds || []).some((k) => k.kind === null || k.kind === "build"))
      .map((d) => pkgById.get(d.pkg)?.name)
      .filter(Boolean),
  );

  const texts = {};
  const addText = (text, source) => {
    const buf = Buffer.from(text, "utf8");
    const sha = sha256Hex(buf);
    if (!texts[sha]) texts[sha] = { text, sources: [] };
    if (!texts[sha].sources.includes(source)) texts[sha].sources.push(source);
    return sha;
  };

  const components = [];
  const unresolved = [
    "Third-party native system libraries bundled in the AppImage are copied from the Fedora build container; exact package versions and complete native notice/source obligations require build-environment and legal review.",
    "MPL-2.0 is a file-level copyleft license; the compiled crates carrying MPL-2.0 require legal review of source/notice obligations for the distributed binary.",
    "This generated inventory records declared package metadata and included license files; it is technical evidence, not a legal compliance certification.",
  ];

  // Curated top-level runtime and font components.
  const nodeVersion = readNodeRuntimeVersion(root);
  const nodeLicensePath = `licensing/upstream/node-${nodeVersion}/LICENSE`;
  if (!existsSync(join(root, nodeLicensePath))) {
    throw new ComplianceError(`Missing vendored Node license file: ${nodeLicensePath}`);
  }
  const nodeLicenseSha = sha256Hex(readFileSync(join(root, nodeLicensePath)));
  const fontDefs = [
    {
      id: "font-inter",
      name: "Inter",
      woff: "src-gui/fonts/inter-latin.woff",
      licensePath: "src-gui/fonts/OFL-Inter.txt",
      attribution: "Copyright (c) 2016 The Inter Project Authors",
    },
    {
      id: "font-jetbrains-mono",
      name: "JetBrains Mono",
      woff: "src-gui/fonts/jetbrains-mono-latin.woff",
      licensePath: "src-gui/fonts/OFL-JetBrainsMono.txt",
      attribution: "Copyright (c) 2020 The JetBrains Mono Project Authors",
    },
  ];
  components.push({
    id: "node-runtime",
    type: "runtime",
    name: "Node.js",
    version: nodeVersion,
    license: "MIT",
    distribution: "bundled-runtime",
    direct: true,
    appliesTo: ["deb", "rpm", "appimage"],
    attribution: "Copyright Node.js contributors; bundled third-party components retain their notices in the upstream LICENSE text",
    attributionRequirements: "Retain the complete upstream Node.js LICENSE and third-party component notices with the bundled runtime.",
    licenseTextIds: [],
    licenseFiles: [{ path: nodeLicensePath, sha256: nodeLicenseSha }],
    source: `https://github.com/nodejs/node/tree/${nodeVersion}`,
    unresolvedConcerns: [
      "The upstream Node.js LICENSE includes MIT and additional third-party component licenses; confirm notice/source obligations for the bundled runtime binary.",
    ],
  });
  for (const font of fontDefs) {
    if (!existsSync(join(root, font.woff))) throw new ComplianceError(`Missing font asset ${font.woff}`);
    if (!existsSync(join(root, font.licensePath))) {
      throw new ComplianceError(`Missing font license text ${font.licensePath}`);
    }
    const sha = sha256Hex(readFileSync(join(root, font.licensePath)));
    const woffSha = sha256Hex(readFileSync(join(root, font.woff)));
    components.push({
      id: font.id,
      type: "font",
      name: font.name,
      version: `subsetted WOFF (sha256:${woffSha.slice(0, 12)}; upstream version not recorded)`,
      license: "OFL-1.1",
      distribution: "embedded-asset",
      direct: true,
      appliesTo: ["npm", "source", "deb", "rpm", "appimage"],
      attribution: font.attribution,
      attributionRequirements: "Retain the SIL OFL 1.1 copyright notice and license text with the embedded font software; see THIRD-PARTY-NOTICES.md.",
      licenseTextIds: [],
      licenseFiles: [{ path: font.licensePath, sha256: sha }],
      sourceFiles: [font.woff],
      source: "https://openfontlicense.org/",
      unresolvedConcerns: [
        "The bundled font binaries do not record an upstream version; attribution relies on the bundled SIL OFL 1.1 text.",
      ],
    });
  }

  // npm build-only packages.
  for (const [key, lock] of [...npmLock.entries()].sort((a, b) => compare(a[0], b[0]))) {
    if (!lock.license) throw new ComplianceError(`npm package ${key} has no license metadata`);
    components.push({
      id: `npm:${key}`,
      type: "npm-package",
      name: lock.name,
      version: lock.version,
      license: lock.license,
      distribution: "build-only",
      direct: lock.path === "node_modules/@tauri-apps/cli",
      appliesTo: [],
      attribution: "npm package metadata (not redistributed by LinVisor)",
      attributionRequirements: "Not redistributed; if redistributed, include package copyright/license notices from the npm package.",
      licenseTextIds: [],
      licenseFiles: [],
      licenseTextSource: "package-lock.json / npm registry metadata; build-only, not distributed",
      source: lock.resolved || "npm registry",
      unresolvedConcerns: [],
    });
  }

  // Cargo crates (all lockfile entries, distinctly marked).
  for (const p of [...meta.packages].filter((p) => p.name !== "linvisor").sort(
    (a, b) => compare(a.name, b.name) || compare(a.version, b.version),
  )) {
    const key = `${p.name}@${p.version}`;
    const lock = cargoLock.get(key);
    if (!lock) throw new ComplianceError(`Cargo.lock entry missing for ${key}`);
    if (!p.license) throw new ComplianceError(`${key} has no license metadata`);
    const isRuntime = runtimeIds.has(p.id);
    const isLinux = linuxKeys.has(keyOf(p));
    const distribution = isRuntime
      ? "compiled-into-desktop"
      : isLinux
        ? "build-only"
        : "not-in-linux-distribution";
    const crateDir = p.manifest_path ? resolve(p.manifest_path, "..") : null;
    const localFiles = crateDir ? filesInDir(crateDir) : [];
    const component = {
      id: `cargo:${key}`,
      type: "cargo-crate",
      name: p.name,
      version: p.version,
      license: p.license,
      distribution,
      direct: directNames.has(p.name),
      appliesTo: distribution === "compiled-into-desktop" ? ["deb", "rpm", "appimage"] : [],
      attribution: "",
      attributionRequirements: "",
      licenseTextIds: [],
      licenseFiles: [],
      checksum: lock.checksum || "",
      repository: p.repository || p.homepage || "",
      authors: Array.isArray(p.authors) ? p.authors : [],
      source: p.source || "crates.io",
      unresolvedConcerns: [],
    };
    if (distribution === "compiled-into-desktop") {
      const localLicensePaths = localFiles.map((f) => join(crateDir, f));
      const upstreamDir = join(root, "licensing", "upstream", `${p.name}-${p.version}`);
      const upstreamFiles = filesInDir(upstreamDir);
      const useUpstream = localLicensePaths.length === 0 ? upstreamFiles.map((f) => join(upstreamDir, f)) : [];
      const filePaths = localLicensePaths.length ? localLicensePaths : useUpstream;
      if (filePaths.length === 0) {
        throw new ComplianceError(`No license file found for distributed crate ${key} (local or licensing/upstream)`);
      }
      const textContents = [];
      for (const abs of filePaths) {
        const raw = readFileSync(abs);
        const text = raw.toString("utf8");
        if (!Buffer.from(text, "utf8").equals(raw)) {
          throw new ComplianceError(`License file is not valid UTF-8: ${relative(root, abs)}`);
        }
        textContents.push(text);
        const source = abs.startsWith(upstreamDir)
          ? `upstream:${toPosix(relative(root, abs))}`
          : `cargo-registry:${p.name}@${p.version}/${basename(abs)}`;
        const sha = addText(text, source);
        if (!component.licenseTextIds.includes(sha)) component.licenseTextIds.push(sha);
      }
      component.licenseTextIds.sort(compare);
      component.attributionRequirements = "Retain the listed copyright/attribution notice and full license text(s) for this component in distribution notices.";
      if (Array.isArray(p.authors) && p.authors.length) {
        component.attribution = p.authors.join("; ");
      } else {
        const lines = extractCopyrightLines(textContents);
        if (lines.length) {
          component.attribution = lines.join("; ");
        } else {
          const repo = p.repository || p.homepage;
          component.attribution = repo
            ? `Copyright holder not stated in crate metadata or included license text; see upstream repository ${repo}`
            : `Copyright holder not stated in crate metadata or included license text; see crates.io package ${p.name}@${p.version}`;
          component.unresolvedConcerns.push(
            "Crate metadata and included license text do not state a copyright holder; attribution uses the upstream package/repository reference and requires review.",
          );
        }
      }
      if (localLicensePaths.length === 0) {
        component.unresolvedConcerns.push(
          "The published crate archive did not include a license file; license text was vendored from the upstream source recorded in licensing/upstream/README.md.",
        );
      }
      if (normalizeLicenseKey(p.license).includes("MPL-2.0")) {
        component.unresolvedConcerns.push(
          "MPL-2.0 is a file-level copyleft license; confirm source/notice obligations for the distributed binary.",
        );
      }
    } else {
      component.attribution = Array.isArray(p.authors) && p.authors.length
        ? p.authors.join("; ")
        : "License declared in crate metadata; not redistributed on Linux";
      component.attributionRequirements = "Not redistributed on Linux; if redistributed, include copyright and license notices from the crate package.";
      component.licenseTextIds = [];
      component.licenseTextSource = "Cargo package metadata; not redistributed in Linux artifacts";
      if (localFiles.length === 0) {
        component.unresolvedConcerns.push(
          "No standalone license file was present in the published crate archive; not redistributed in Linux artifacts.",
        );
      }
    }
    components.push(component);
  }

  const inventory = {
    schemaVersion: 1,
    generatedBy: "scripts/generate-license-notices.mjs --refresh-inventory",
    project: {
      name: "LinVisor",
      license: pkg.license,
      licenseFile: "LICENSE",
      source: "https://github.com/7sh1d0w7x/linvisor",
      copyright: "Copyright (c) 2026 7sh1d0w7x",
    },
    components,
    runtimeSystemDependencies: [
      {
        id: "system:webkit2gtk",
        name: "WebKitGTK 4.1",
        version: "distribution / AppImage build-image package (not pinned here)",
        license: "LGPL-2.1-or-later and other upstream licenses (see distribution package metadata)",
        relationship: "runtime-system-library",
        distribution: "system-package",
        appliesTo: ["deb", "rpm"],
        source: "https://webkitgtk.org/",
        notes: "Deb/rpm declare a distribution dependency; AppImage bundles libraries copied from its Fedora build environment. Exact versions and complete native notice/source obligations require build-environment/legal review.",
      },
      {
        id: "system:gtk3",
        name: "GTK 3",
        version: "distribution / AppImage build-image package (not pinned here)",
        license: "LGPL-2.1-or-later (see distribution package metadata)",
        relationship: "runtime-system-library",
        distribution: "system-package",
        appliesTo: ["deb", "rpm"],
        source: "https://www.gtk.org/",
        notes: "Deb/rpm declare a distribution dependency; AppImage bundles libraries copied from its Fedora build environment.",
      },
      {
        id: "system:ayatana-appindicator",
        name: "Ayatana AppIndicator 3",
        version: "distribution package (not pinned here)",
        license: "LGPL-2.1 / LGPL-3.0 (see distribution package metadata)",
        relationship: "runtime-system-library",
        distribution: "system-package",
        appliesTo: ["deb"],
        source: "https://github.com/AyatanaIndicators/libayatana-appindicator",
        notes: "Declared dependency of the Ubuntu-built .deb; not bundled in .deb; AppImage uses Fedora build-environment libraries instead.",
      },
      {
        id: "system:libappindicator",
        name: "libappindicator-gtk3 (AppImage build environment)",
        version: "Fedora build-image package (not pinned here)",
        license: "LGPL-2.1 / LGPL-3.0 (see distribution package metadata)",
        relationship: "runtime-system-library",
        distribution: "appimage-bundled-by-build",
        appliesTo: ["appimage"],
        source: "https://github.com/ubuntu/libappindicator",
        notes: "Copied into the AppImage by Tauri/linuxdeploy from the Fedora build environment; exact version varies by build image.",
      },
      {
        id: "system:node-host",
        name: "Node.js (host runtime for CLI/npm users)",
        version: ">=20 supplied by the user (not bundled in npm tarball)",
        license: "MIT (Node.js); see user's Node distribution for bundled third-party notices",
        relationship: "external-runtime-prerequisite",
        distribution: "external-prerequisite",
        appliesTo: ["npm", "source"],
        source: "https://nodejs.org/",
        notes: "Not redistributed by LinVisor in the npm tarball/source archive; desktop packages bundle their own pinned runtime/node.",
      },
      {
        id: "system:glibc",
        name: "GNU C Library / base system runtime",
        version: "target distribution (not pinned here)",
        license: "LGPL-2.1-or-later and other upstream licenses (see distribution metadata)",
        relationship: "runtime-system-library",
        distribution: "system-package",
        appliesTo: ["deb", "rpm", "appimage"],
        source: "https://www.gnu.org/software/libc/",
        notes: "Provided by the target OS; AppImage also links/copies selected host libraries from its build environment.",
      },
    ],
    projectAssets: [
      {
        name: "Brand and icon artwork",
        paths: ["src-tauri/icons/**", "packaging/icons/**", "src-gui/brand/**", "docs/branding/**"],
        notes: "Project-controlled artwork; the GPL does not grant trademark/name rights. See docs/trademark.md. Reference provenance/trademark clearance is outside this technical inventory.",
      },
      {
        name: "Documentation screenshots and images",
        paths: ["docs/screenshots/**", "docs/banner*.png"],
        notes: "Project documentation assets; no third-party license entries were identified for these paths in this inventory.",
      },
    ],
    unresolvedConcerns: unresolved,
  };

  const licenseTexts = {
    schemaVersion: 1,
    texts: Object.fromEntries(Object.entries(texts).sort((a, b) => compare(a[0], b[0])).map(([id, entry]) => [
      id,
      { text: entry.text, sources: [...entry.sources].sort(compare) },
    ])),
  };

  const errors = validateInventoryData({ root, inventory, licenseTexts });
  if (errors.length) throw new ComplianceError("Refreshed inventory failed validation", errors);
  const outputs = computeOutputs(root, inventory, licenseTexts);
  writeFileSync(join(root, INVENTORY_PATH), canonicalJson(inventory));
  writeFileSync(join(root, LICENSE_TEXTS_PATH), canonicalJson(licenseTexts));
  writeFileSync(join(root, NOTICES_PATH), outputs.notices);
  writeFileSync(join(root, COPYRIGHT_PATH), outputs.copyright);
  return { inventory, licenseTexts, outputs };
}

export function checkGeneratedOutputs(root) {
  const { inventory, licenseTexts } = validateRepoInventory(root);
  const outputs = computeOutputs(root, inventory, licenseTexts);
  const errors = [];
  for (const [rel, expected] of [[NOTICES_PATH, outputs.notices], [COPYRIGHT_PATH, outputs.copyright]]) {
    if (!existsSync(join(root, rel))) {
      errors.push(`Missing generated file ${rel}; run scripts/generate-license-notices.mjs --write`);
      continue;
    }
    const actual = readText(root, rel);
    if (actual !== expected) {
      errors.push(`${rel} is out of date; run scripts/generate-license-notices.mjs --write`);
    }
  }
  if (errors.length) throw new ComplianceError("Generated licensing materials are out of date", errors);
  return { inventory, licenseTexts, outputs };
}

export function writeGeneratedOutputs(root) {
  const { inventory, licenseTexts } = validateRepoInventory(root);
  const outputs = computeOutputs(root, inventory, licenseTexts);
  writeFileSync(join(root, NOTICES_PATH), outputs.notices);
  writeFileSync(join(root, COPYRIGHT_PATH), outputs.copyright);
  return { inventory, licenseTexts, outputs };
}
