// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Distribution artifact content validation.
 *
 * Parses npm tarballs, Debian ar/tar archives, RPM cpio payloads and AppImage
 * contents (or extracted AppDir trees), and validates that each artifact
 * contains the generated licensing materials and expected Community files.
 * All checks fail closed; a test pass is technical validation, not a legal
 * compliance certification.
 */
import {
  existsSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { gunzipSync } from "node:zlib";

import {
  ComplianceError,
  DISTRIBUTION_DOC_PATH,
  checkGeneratedOutputs,
  readJson,
  readText,
  safeRelative,
  sha256Hex,
  toPosix,
} from "./license-notices-lib.mjs";

export const DESKTOP_DOC_DIR = "usr/share/doc/linvisor";
export const DESKTOP_DOCS = {
  copyright: `${DESKTOP_DOC_DIR}/copyright`,
  notices: `${DESKTOP_DOC_DIR}/THIRD-PARTY-NOTICES.md`,
  license: `${DESKTOP_DOC_DIR}/LICENSE`,
  compliance: `${DESKTOP_DOC_DIR}/distribution-compliance.md`,
};

export function normalizeEntryPath(value) {
  let p = toPosix(value);
  p = p.replace(/^\.\//, "");
  while (p.startsWith("/")) p = p.slice(1);
  const parts = [];
  for (const part of p.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (parts.length) parts.pop();
      continue;
    }
    parts.push(part);
  }
  return parts.join("/");
}

const PRIVATE_NAME_PART = ["client", "report"].join("-");
const PRIVATE_CHECKS_PATH = ["src", "checks", "pro"].join("/");
const PRIVATE_BOARD_PREFIX = ["pro", "board", "private"].join("_");

export function forbiddenArtifactPath(rel) {
  const norm = normalizeEntryPath(rel);
  if (!norm) return null;
  const segments = norm.split("/");
  const lower = norm.toLowerCase();
  const dirs = new Set(["internal", "business", "enterprise", "private", "launch", "pro"]);
  for (const seg of segments) {
    if (dirs.has(seg.toLowerCase())) return `private-looking path segment "${seg}"`;
  }
  if (segments.some((s) => s.toLowerCase().startsWith(PRIVATE_BOARD_PREFIX))) return "private board filename";
  if (segments.some((s) => s.toLowerCase() === PRIVATE_NAME_PART || s.toLowerCase() === `${PRIVATE_NAME_PART}.js`)) {
    return "private implementation filename";
  }
  if (lower.includes(`/${PRIVATE_CHECKS_PATH}/`)) return "private module directory";
  if (/\.private\./i.test(lower)) return "private artifact filename";
  return null;
}

function tarString(buf, start, length) {
  const slice = buf.subarray(start, start + length);
  const nul = slice.indexOf(0);
  return slice.subarray(0, nul === -1 ? slice.length : nul).toString("utf8");
}

function parseOctal(buf, start, length) {
  const s = tarString(buf, start, length).trim();
  if (!s) return 0;
  return Number.parseInt(s, 8);
}

function parsePax(data) {
  const out = {};
  const text = data.toString("utf8");
  let offset = 0;
  while (offset < text.length) {
    const sp = text.indexOf(" ", offset);
    if (sp === -1) break;
    const len = Number.parseInt(text.slice(offset, sp), 10);
    if (!Number.isFinite(len) || len <= 0) break;
    const record = text.slice(offset, offset + len).replace(/\n$/, "");
    const space = record.indexOf(" ");
    const eq = record.indexOf("=");
    if (space !== -1 && eq > space) out[record.slice(space + 1, eq)] = record.slice(eq + 1);
    offset += len;
  }
  return out;
}

/**
 * Parse a tar (optionally gzip-compressed) buffer into a Map<path, Buffer>.
 */
export function parseTarBuffer(input) {
  let buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) buf = gunzipSync(buf);
  const files = new Map();
  let offset = 0;
  let globalPax = {};
  let nextName = null;
  while (offset + 512 <= buf.length) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    const size = parseOctal(header, 124, 12);
    const type = String.fromCharCode(header[156] || 0x30);
    const magic = tarString(header, 257, 8);
    const name = tarString(header, 0, 100);
    const prefix = magic.startsWith("ustar") ? tarString(header, 345, 155) : "";
    const dataStart = offset + 512;
    const data = buf.subarray(dataStart, dataStart + size);
    offset = dataStart + Math.ceil(size / 512) * 512;

    if (type === "x") {
      globalPax = { ...globalPax, ...parsePax(data) };
      continue;
    }
    if (type === "g") {
      globalPax = { ...globalPax, ...parsePax(data) };
      continue;
    }
    if (type === "L") {
      nextName = data.toString("utf8").replace(/\0.*$/, "").replace(/\n$/, "");
      continue;
    }
    if (type === "K") continue;
    let path = nextName || (prefix ? `${prefix}/${name}` : name);
    nextName = null;
    if (globalPax.path) path = globalPax.path;
    globalPax = {};
    if (type === "5") continue;
    if (type !== "0" && type !== "\0" && type !== "7") continue;
    files.set(normalizeEntryPath(path), Buffer.from(data));
  }
  return files;
}

export function readTarGzEntries(buffer) {
  return parseTarBuffer(buffer);
}

export function parseArBuffer(input) {
  const buf = Buffer.isBuffer(input) ? input : Buffer.from(input);
  if (buf.subarray(0, 8).toString("ascii") !== "!<arch>\n") {
    throw new ComplianceError("Not an ar archive (bad deb magic)");
  }
  const entries = new Map();
  let offset = 8;
  while (offset + 60 <= buf.length) {
    const header = buf.subarray(offset, offset + 60);
    const name = header.subarray(0, 16).toString("ascii").trim().replace(/\/$/, "");
    const size = Number.parseInt(header.subarray(48, 58).toString("ascii").trim(), 10);
    if (!name || !Number.isFinite(size)) break;
    const start = offset + 60;
    entries.set(name, Buffer.from(buf.subarray(start, start + size)));
    offset = start + size + (size % 2);
  }
  return entries;
}

export function parseDebBuffer(buffer) {
  const ar = parseArBuffer(buffer);
  if (!ar.has("debian-binary")) throw new ComplianceError("Debian package is missing debian-binary");
  const findTar = (prefix) => {
    for (const name of ["control.tar.gz", "control.tar", "data.tar.gz", "data.tar"]) {
      if (name.startsWith(prefix) && ar.has(name)) return { name, tar: parseTarBuffer(ar.get(name)) };
    }
    throw new ComplianceError(`Debian package has no supported ${prefix} tar member`);
  };
  const control = findTar("control.tar");
  const data = findTar("data.tar");
  return { entries: data.tar, control: control.tar };
}

export function parseNpmTarballBuffer(buffer) {
  const raw = parseTarBuffer(buffer);
  const files = new Map();
  for (const [rel, data] of raw) {
    const p = rel.startsWith("package/") ? rel.slice("package/".length) : rel;
    files.set(p, data);
  }
  return files;
}

export function parseCpioNewc(buffer) {
  const buf = Buffer.isBuffer(buffer) ? buffer : Buffer.from(buffer);
  const files = new Map();
  let offset = 0;
  while (offset + 110 <= buf.length) {
    const magic = buf.subarray(offset, offset + 6).toString("ascii");
    if (magic !== "070701" && magic !== "070702") {
      throw new ComplianceError(`Unsupported cpio magic at ${offset}: ${magic}`);
    }
    const field = (i) => Number.parseInt(buf.subarray(offset + 6 + i * 8, offset + 6 + (i + 1) * 8).toString("ascii"), 16);
    const fileSize = field(6);
    const nameSize = field(11);
    const nameStart = offset + 110;
    const name = buf.subarray(nameStart, nameStart + nameSize - 1).toString("utf8");
    const dataStart = offset + Math.ceil((110 + nameSize) / 4) * 4;
    const data = buf.subarray(dataStart, dataStart + fileSize);
    offset = dataStart + Math.ceil(fileSize / 4) * 4;
    if (name === "TRAILER!!!") break;
    if (name) files.set(normalizeEntryPath(name), Buffer.from(data));
  }
  return files;
}

export function readRpmEntries(rpmPath) {
  const res = spawnSync("rpm2cpio", [rpmPath], {
    encoding: "buffer",
    maxBuffer: 512 * 1024 * 1024,
  });
  if (res.error) throw new ComplianceError(`rpm2cpio unavailable: ${res.error.message}`);
  if (res.status !== 0) {
    throw new ComplianceError(`rpm2cpio failed for ${rpmPath}`, [String(res.stderr || "").trim()]);
  }
  return parseCpioNewc(res.stdout);
}

const SKIP_REPO_DIRS = new Set([
  ".git",
  "node_modules",
  ".obsidian",
  ".demo-app-frames",
  "src-tauri/target",
  "src-tauri/runtime",
]);

export function walkFiles(root) {
  const files = new Map();
  const visit = (dir, prefix = "") => {
    for (const name of readdirSync(dir).sort()) {
      const abs = join(dir, name);
      const rel = prefix ? `${prefix}/${name}` : name;
      const st = lstatSync(abs);
      if (st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (SKIP_REPO_DIRS.has(rel)) continue;
        visit(abs, rel);
      } else if (st.isFile()) files.set(normalizeEntryPath(rel), readFileSync(abs));
    }
  };
  visit(root);
  return files;
}

export function readAppImageEntries(appimagePath) {
  const abs = resolve(appimagePath);
  if (!existsSync(abs)) throw new ComplianceError(`AppImage path does not exist: ${appimagePath}`);
  if (statSync(abs).isDirectory()) return walkFiles(abs);
  const tmp = mkdtempSync(join(tmpdir(), "linvisor-appimage-check-"));
  try {
    const res = spawnSync(abs, ["--appimage-extract"], {
      cwd: tmp,
      encoding: "utf8",
      timeout: 180000,
      maxBuffer: 128 * 1024 * 1024,
    });
    if (res.error) throw new ComplianceError(`Could not execute AppImage: ${res.error.message}`);
    if (res.status !== 0) {
      throw new ComplianceError("AppImage --appimage-extract failed", [String(res.stderr || res.stdout || "").trim()]);
    }
    const extracted = join(tmp, "squashfs-root");
    if (!existsSync(extracted)) throw new ComplianceError("AppImage extraction produced no squashfs-root");
    return walkFiles(extracted);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
}

export function readSourceEntries(root, { gitRef = null } = {}) {
  if (gitRef) {
    const res = spawnSync("git", ["archive", "--format=tar", gitRef], {
      cwd: root,
      encoding: "buffer",
      maxBuffer: 256 * 1024 * 1024,
    });
    if (res.error) throw new ComplianceError(`git archive failed: ${res.error.message}`);
    if (res.status !== 0) {
      throw new ComplianceError(`git archive ${gitRef} failed`, [String(res.stderr || "").trim()]);
    }
    return parseTarBuffer(res.stdout);
  }
  return walkFiles(root);
}

export function expectedArtifactFiles(root) {
  const { inventory, licenseTexts, outputs } = checkGeneratedOutputs(root);
  const license = readFileSync(join(root, inventory.project.licenseFile || "LICENSE"));
  const complianceDoc = readFileSync(join(root, DISTRIBUTION_DOC_PATH));
  const generated = new Map([
    ["THIRD-PARTY-NOTICES.md", Buffer.from(outputs.notices, "utf8")],
    ["licensing/linvisor.copyright", Buffer.from(outputs.copyright, "utf8")],
    ["LICENSE", license],
    [DISTRIBUTION_DOC_PATH, complianceDoc],
  ]);
  return { inventory, licenseTexts, outputs, generated };
}

function checkUnique(entries, label, errors) {
  for (const rel of entries.keys()) {
    const reason = forbiddenArtifactPath(rel);
    if (reason) errors.push(`${label}: unexpected private path ${rel} (${reason})`);
  }
}

function checkExact(entries, label, rel, expected, errors) {
  const got = entries.get(rel);
  if (!got) {
    errors.push(`${label}: missing required licensing file ${rel}`);
    return;
  }
  if (!got.equals(expected)) {
    errors.push(`${label}: ${rel} does not match the generated licensing output`);
  }
}

function findEntry(entries, predicate) {
  for (const [rel, buf] of entries) if (predicate(rel, buf)) return { rel, buf };
  return null;
}

function readElfU64(buffer, offset) {
  if (offset + 8 > buffer.length) return null;
  const value = buffer.readBigUInt64LE(offset);
  return value <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(value) : null;
}

/**
 * Parse the GNU build-id note from an ELF64 little-endian binary.
 *
 * Tauri rewrites the 3-byte bundle-type marker ("UNK" for the freshly built
 * target binary, "DEB"/"RPM" in the desktop packages) and AppImage deployment
 * adds RUNPATH with patchelf. Those transformations change file hashes, but
 * the ELF GNU build-id remains the identity of the compiled executable.
 */
export function parseElfIdentity(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 64) return { error: "file is smaller than an ELF64 header" };
  if (buffer[0] !== 0x7f || buffer[1] !== 0x45 || buffer[2] !== 0x4c || buffer[3] !== 0x46) {
    return { error: "missing ELF magic" };
  }
  if (buffer[4] !== 2) return { error: `unsupported ELF class ${buffer[4]} (expected ELF64)` };
  if (buffer[5] !== 1) return { error: `unsupported ELF endianness ${buffer[5]} (expected little-endian)` };
  const machine = buffer.readUInt16LE(18);
  const phoff = readElfU64(buffer, 32);
  const phentsize = buffer.readUInt16LE(54);
  const phnum = buffer.readUInt16LE(56);
  if (phoff === null || phentsize < 56 || phnum === 0) return { error: "ELF has no valid program header table" };
  const buildIds = new Set();
  for (let i = 0; i < phnum; i += 1) {
    const base = phoff + i * phentsize;
    if (base + 56 > buffer.length) return { error: "truncated ELF program header" };
    if (buffer.readUInt32LE(base) !== 4) continue; // PT_NOTE
    const offset = readElfU64(buffer, base + 8);
    const size = readElfU64(buffer, base + 32);
    if (offset === null || size === null || offset + size > buffer.length) {
      return { error: "truncated PT_NOTE segment" };
    }
    let pos = offset;
    const end = offset + size;
    while (pos + 12 <= end) {
      const namesz = buffer.readUInt32LE(pos);
      const descsz = buffer.readUInt32LE(pos + 4);
      const type = buffer.readUInt32LE(pos + 8);
      const nameStart = pos + 12;
      const nameEnd = nameStart + namesz;
      const descStart = nameStart + ((namesz + 3) & ~3);
      const descEnd = descStart + descsz;
      if (descEnd > end) return { error: "truncated ELF note" };
      const name = buffer.subarray(nameStart, nameEnd).toString("latin1").replace(/\0+$/, "");
      if (type === 3 && name === "GNU" && descsz > 0) {
        buildIds.add(buffer.subarray(descStart, descEnd).toString("hex"));
      }
      pos = descStart + ((descsz + 3) & ~3);
    }
  }
  if (buildIds.size === 0) return { error: "ELF has no GNU build-id note" };
  if (buildIds.size > 1) return { error: "ELF has conflicting GNU build-id notes" };
  return { machine, buildId: [...buildIds][0] };
}

function validateFreshPayloads(kind, entries, fresh, label) {
  const errors = [];
  const binary = findEntry(entries, (rel) => rel === "linvisor-app" || rel.endsWith("/linvisor-app"));
  if (!binary) return errors; // core check already reports the missing binary
  const freshBinary = parseElfIdentity(fresh.binary);
  if (freshBinary.error) return [`${label}: fresh linvisor-app is not a valid ELF binary (${freshBinary.error})`];
  const packagedBinary = parseElfIdentity(binary.buf);
  if (packagedBinary.error) {
    errors.push(`${label}: packaged linvisor-app is not a valid ELF binary (${packagedBinary.error})`);
  } else {
    if (packagedBinary.machine !== freshBinary.machine) {
      errors.push(`${label}: packaged linvisor-app architecture does not match the fresh build`);
    }
    if (packagedBinary.buildId !== freshBinary.buildId) {
      errors.push(`${label}: packaged linvisor-app build-id ${packagedBinary.buildId} does not match fresh build ${freshBinary.buildId}`);
    }
  }
  if (kind === "deb" || kind === "rpm") {
    const marker = kind === "deb" ? "DEB" : "RPM";
    if (fresh.binary.length !== binary.buf.length) {
      errors.push(`${label}: packaged linvisor-app size differs from fresh build`);
    } else if (!fresh.binary.equals(binary.buf)) {
      const diff = [];
      for (let i = 0; i < fresh.binary.length; i += 1) {
        if (fresh.binary[i] !== binary.buf[i]) diff.push(i);
      }
      const markerOnly = diff.length === 3 &&
        diff[1] === diff[0] + 1 && diff[2] === diff[0] + 2 &&
        fresh.binary.subarray(diff[0], diff[0] + 3).toString("ascii") === "UNK" &&
        binary.buf.subarray(diff[0], diff[0] + 3).toString("ascii") === marker;
      if (!markerOnly) {
        errors.push(`${label}: packaged linvisor-app differs from fresh build beyond the Tauri ${marker} bundle-type marker`);
      }
    }
  }

  const node = findEntry(entries, (rel) => /(^|\/)runtime\/node$/.test(rel));
  if (!node) return errors; // core check already reports the missing runtime
  if (kind === "deb" || kind === "rpm") {
    if (!node.buf.equals(fresh.node)) {
      errors.push(`${label}: packaged runtime/node differs from the freshly fetched pinned Node runtime`);
    }
    return errors;
  }
  const freshNode = parseElfIdentity(fresh.node);
  const packagedNode = parseElfIdentity(node.buf);
  if (freshNode.error) errors.push(`${label}: fresh runtime/node is not a valid ELF binary (${freshNode.error})`);
  else if (packagedNode.error) errors.push(`${label}: packaged runtime/node is not a valid ELF binary (${packagedNode.error})`);
  else {
    if (packagedNode.machine !== freshNode.machine) {
      errors.push(`${label}: packaged runtime/node architecture does not match the fresh runtime`);
    }
    if (packagedNode.buildId !== freshNode.buildId) {
      errors.push(`${label}: packaged runtime/node build-id ${packagedNode.buildId} does not match fresh runtime ${freshNode.buildId}`);
    }
  }
  return errors;
}

function checkDesktopArtifact(kind, entries, exp, errors) {
  const label = kind;
  for (const rel of Object.values(DESKTOP_DOCS)) {
    const expected = rel === DESKTOP_DOCS.copyright
      ? exp.generated.get("licensing/linvisor.copyright")
      : rel === DESKTOP_DOCS.notices
        ? exp.generated.get("THIRD-PARTY-NOTICES.md")
        : rel === DESKTOP_DOCS.license
          ? exp.generated.get("LICENSE")
          : exp.generated.get(DISTRIBUTION_DOC_PATH);
    checkExact(entries, label, rel, expected, errors);
  }
  const runtime = findEntry(entries, (rel) => /(^|\/)runtime\/node$/.test(rel));
  if (!runtime) errors.push(`${label}: bundled runtime/node is missing (inventory says Node.js is bundled)`);
  const appBinary = findEntry(entries, (rel) => rel.endsWith("/linvisor-app") || rel === "linvisor-app");
  if (!appBinary) errors.push(`${label}: compiled linvisor-app binary is missing`);
  const index = findEntry(entries, (rel) => rel.endsWith("/src-gui/index.html"));
  if (!index) errors.push(`${label}: src-gui/index.html is missing`);
  else if (!index.buf.toString("utf8").includes("SIL Open Font License")) {
    errors.push(`${label}: embedded font OFL notice is missing from src-gui/index.html`);
  }
  const pkg = findEntry(entries, (rel) => rel.endsWith("/package.json"));
  if (!pkg) errors.push(`${label}: package.json is missing`);
  else {
    try {
      const parsed = JSON.parse(pkg.buf.toString("utf8"));
      if (parsed.license !== "GPL-3.0-or-later") errors.push(`${label}: packaged package.json license is not GPL-3.0-or-later`);
    } catch {
      errors.push(`${label}: packaged package.json is malformed`);
    }
  }
  if (!findEntry(entries, (rel) => rel.endsWith("/src/cli.js"))) errors.push(`${label}: Community src/cli.js is missing`);
  if (!findEntry(entries, (rel) => rel.endsWith("/bin/linvisor.js"))) errors.push(`${label}: Community bin/linvisor.js is missing`);
}

export function validateArtifactEntries(kind, entries, expected, { label = kind, fresh = null } = {}) {
  const errors = [];
  checkUnique(entries, label, errors);
  if (kind === "npm") {
    const files = new Map();
    for (const [rel, buf] of entries) {
      const p = rel.startsWith("package/") ? rel.slice("package/".length) : rel;
      files.set(p, buf);
    }
    checkUnique(files, "npm package", errors);
    for (const rel of ["package.json", "bin/linvisor.js", "src/cli.js", "src-gui/index.html", "THIRD-PARTY-NOTICES.md", "LICENSE", DISTRIBUTION_DOC_PATH]) {
      if (!files.has(rel)) errors.push(`npm package: missing required file ${rel}`);
    }
    if (files.has("THIRD-PARTY-NOTICES.md")) {
      checkExact(files, "npm package", "THIRD-PARTY-NOTICES.md", expected.generated.get("THIRD-PARTY-NOTICES.md"), errors);
    }
    if (files.has("LICENSE")) checkExact(files, "npm package", "LICENSE", expected.generated.get("LICENSE"), errors);
    if (files.has(DISTRIBUTION_DOC_PATH)) {
      checkExact(files, "npm package", DISTRIBUTION_DOC_PATH, expected.generated.get(DISTRIBUTION_DOC_PATH), errors);
    }
    const index = files.get("src-gui/index.html");
    if (index && !index.toString("utf8").includes("SIL Open Font License")) {
      errors.push("npm package: embedded font OFL notice is missing from src-gui/index.html");
    }
    const pkg = files.get("package.json");
    if (pkg) {
      try {
        const parsed = JSON.parse(pkg.toString("utf8"));
        if (parsed.license !== "GPL-3.0-or-later") errors.push("npm package: package.json license is not GPL-3.0-or-later");
        if (parsed.name !== "linvisor") errors.push("npm package: package.json name is not linvisor");
      } catch {
        errors.push("npm package: package.json is malformed");
      }
    }
    if (files.has("runtime/node")) errors.push("npm package: unexpected bundled Node runtime");
  } else if (kind === "deb" || kind === "rpm" || kind === "appimage") {
    checkDesktopArtifact(kind, entries, expected, errors);
  } else if (kind === "source") {
    const required = [
      "LICENSE",
      "THIRD-PARTY-NOTICES.md",
      "licensing/inventory.json",
      "licensing/license-texts.json",
      "licensing/linvisor.copyright",
      "licensing/upstream/README.md",
      DISTRIBUTION_DOC_PATH,
      "scripts/generate-license-notices.mjs",
      "scripts/license-notices-lib.mjs",
      "scripts/check-distribution-artifacts.mjs",
      "scripts/distribution-artifacts-lib.mjs",
      "scripts/build-gui.mjs",
      "scripts/fetch-node-runtime.mjs",
      "package.json",
      "package-lock.json",
      "src-tauri/Cargo.toml",
      "src-tauri/Cargo.lock",
      "src-tauri/tauri.conf.json",
      "src-gui/fonts/OFL-Inter.txt",
      "src-gui/fonts/OFL-JetBrainsMono.txt",
      "src-gui/fonts/inter-latin.woff",
      "src-gui/fonts/jetbrains-mono-latin.woff",
      "src-gui/index.html",
      ".github/workflows/release.yml",
    ];
    for (const rel of required) if (!entries.has(rel)) errors.push(`source archive: missing required source file ${rel}`);
    for (const [rel, buf] of expected.generated) {
      if (rel === "LICENSE" || rel === DISTRIBUTION_DOC_PATH || rel === "THIRD-PARTY-NOTICES.md" || rel === "licensing/linvisor.copyright") {
        checkExact(entries, "source archive", rel, buf, errors);
      }
    }
    for (const component of expected.inventory.components) {
      for (const ref of component.licenseFiles || []) {
        if (!entries.has(ref.path)) errors.push(`source archive: missing license file ${ref.path}`);
        else if (sha256Hex(entries.get(ref.path)) !== ref.sha256) {
          errors.push(`source archive: license file hash mismatch ${ref.path}`);
        }
      }
    }
  } else {
    errors.push(`unsupported artifact kind: ${kind}`);
  }
  if (fresh) {
    if (["deb", "rpm", "appimage"].includes(kind)) {
      errors.push(...validateFreshPayloads(kind, entries, fresh, label));
    } else {
      errors.push(`${label}: fresh provenance validation is only supported for deb, rpm and appimage artifacts`);
    }
  }
  return { ok: errors.length === 0, errors, stats: { entries: entries.size } };
}

export function validateArtifact(kind, target, { root, gitRef = null, freshBinary = null, freshNode = null } = {}) {
  const exp = expectedArtifactFiles(root);
  let fresh = null;
  if (freshBinary || freshNode) {
    if (!["deb", "rpm", "appimage"].includes(kind)) {
      throw new ComplianceError("--fresh-binary/--fresh-node are only supported for deb, rpm and appimage artifacts");
    }
    if (!freshBinary || !freshNode) {
      throw new ComplianceError("--fresh-binary and --fresh-node must be provided together");
    }
    const readFresh = (file, label) => {
      const abs = resolve(file);
      if (!existsSync(abs)) throw new ComplianceError(`fresh ${label} not found: ${file}`);
      return readFileSync(abs);
    };
    fresh = {
      binary: readFresh(freshBinary, "linvisor-app binary"),
      node: readFresh(freshNode, "Node runtime"),
    };
  }
  let entries;
  if (kind === "npm") {
    if (!existsSync(target)) throw new ComplianceError(`npm tarball not found: ${target}`);
    entries = parseNpmTarballBuffer(readFileSync(target));
  } else if (kind === "deb") {
    if (!existsSync(target)) throw new ComplianceError(`deb not found: ${target}`);
    entries = parseDebBuffer(readFileSync(target)).entries;
  } else if (kind === "rpm") {
    entries = readRpmEntries(resolve(target));
  } else if (kind === "appimage") {
    entries = readAppImageEntries(target);
  } else if (kind === "source") {
    entries = readSourceEntries(root, { gitRef });
  } else {
    throw new ComplianceError(`unsupported artifact kind: ${kind}`);
  }
  const result = validateArtifactEntries(kind, entries, exp, { fresh });
  if (!result.ok) throw new ComplianceError(`${kind} distribution licensing validation failed`, result.errors);
  return result;
}

export { readText, readJson, safeRelative, dirname };
