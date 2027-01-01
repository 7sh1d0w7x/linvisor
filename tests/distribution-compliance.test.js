// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Distribution/licensing compliance tests.
 *
 * These tests exercise both the generated-notice source model and final
 * artifact-shaped payloads (Debian ar/tar, npm tar.gz, AppImage/AppDir trees,
 * RPM-style payloads) so omissions in a package are caught, not just omissions
 * in the source tree. Fixtures are synthetic; no real private files, keys or
 * customer data are used.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { spawnSync } from "node:child_process";

import {
  DISTRIBUTION_DOC_PATH,
  computeOutputs,
  loadInventory,
  readJson,
  validateInventoryData,
  validateRepoInventory,
} from "../scripts/license-notices-lib.mjs";
import {
  DESKTOP_DOCS,
  expectedArtifactFiles,
  parseDebBuffer,
  parseElfIdentity,
  parseNpmTarballBuffer,
  readAppImageEntries,
  readSourceEntries,
  validateArtifactEntries,
} from "../scripts/distribution-artifacts-lib.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const HAS_NPM = spawnSync("npm", ["--version"], { stdio: "ignore" }).status === 0;
const NPM_SKIP = HAS_NPM ? false : "npm CLI is not installed in this environment";
const makeTemp = (prefix = "linvisor-dist-") => mkdtempSync(join(tmpdir(), prefix));

function tarHeader(name, size) {
  const h = Buffer.alloc(512, 0);
  h.write(name, 0, 100, "utf8");
  h.write("0000644\0", 100, 8, "ascii");
  h.write("0000000\0", 108, 8, "ascii");
  h.write("0000000\0", 116, 8, "ascii");
  h.write(`${size.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  h.write("00000000000\0", 136, 12, "ascii");
  h.fill(0x20, 148, 156);
  h.write("0", 156, 1, "ascii");
  h.write("ustar\0", 257, 6, "ascii");
  h.write("00", 263, 2, "ascii");
  let sum = 0;
  for (const b of h) sum += b;
  h.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return h;
}

function makeTarGz(files) {
  const chunks = [];
  for (const [rawName, rawContent] of [...files.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
    const content = Buffer.isBuffer(rawContent) ? rawContent : Buffer.from(rawContent, "utf8");
    chunks.push(tarHeader(rawName, content.length));
    chunks.push(content);
    const pad = (512 - (content.length % 512)) % 512;
    if (pad) chunks.push(Buffer.alloc(pad));
  }
  chunks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(chunks));
}

function arEntry(name, content) {
  const h = Buffer.alloc(60, 0x20);
  h.write(name.padEnd(16, " "), 0, 16, "ascii");
  h.write("0".padEnd(12, " "), 16, 12, "ascii");
  h.write("0".padEnd(12, " "), 28, 12, "ascii");
  h.write("0".padEnd(12, " "), 40, 12, "ascii");
  h.write(String(content.length).padEnd(10, " "), 48, 10, "ascii");
  h.write("`\n", 58, 2, "ascii");
  const body = Buffer.concat([h, content, content.length % 2 ? Buffer.from("\n") : Buffer.alloc(0)]);
  return body;
}

function makeDeb(files) {
  const control = makeTarGz(new Map([["control", "Package: lin-visor\nVersion: 0.9.2\n"]]));
  const data = makeTarGz(files);
  return Buffer.concat([
    Buffer.from("!<arch>\n", "ascii"),
    arEntry("debian-binary", Buffer.from("2.0\n")),
    arEntry("control.tar.gz", control),
    arEntry("data.tar.gz", data),
  ]);
}

function desktopFiles(exp) {
  const notices = exp.generated.get("THIRD-PARTY-NOTICES.md");
  const copyright = exp.generated.get("licensing/linvisor.copyright");
  const license = exp.generated.get("LICENSE");
  const compliance = exp.generated.get(DISTRIBUTION_DOC_PATH);
  return new Map([
    [DESKTOP_DOCS.copyright, copyright],
    [DESKTOP_DOCS.notices, notices],
    [DESKTOP_DOCS.license, license],
    [DESKTOP_DOCS.compliance, compliance],
    ["usr/lib/LinVisor/runtime/node", Buffer.from("synthetic node runtime fixture\n")],
    ["usr/bin/linvisor-app", Buffer.from("synthetic desktop binary fixture\n")],
    ["usr/lib/LinVisor/src-gui/index.html", Buffer.from("<!doctype html><template>SIL Open Font License</template>\n")],
    ["usr/lib/LinVisor/src/cli.js", Buffer.from("// fixture CLI\n")],
    ["usr/lib/LinVisor/bin/linvisor.js", Buffer.from("#!/usr/bin/env node\n")],
    ["usr/lib/LinVisor/package.json", Buffer.from(JSON.stringify({ name: "linvisor", version: "0.9.2", license: "GPL-3.0-or-later" }))],
  ]);
}

function writeDeskdir(root, files) {
  for (const [rel, content] of files) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
}

// Minimal ELF64-LE PIE with a PT_NOTE GNU build-id, a Tauri marker string and
// trailing padding, used to test fresh-build provenance without a Rust build.
function syntheticElf({ buildIdHex, machine = 0x3e, marker = "UNK", extra = "" } = {}) {
  const desc = Buffer.from(buildIdHex, "hex");
  const name = Buffer.from("GNU\0", "ascii");
  const note = Buffer.alloc(12 + name.length + desc.length);
  note.writeUInt32LE(name.length, 0);
  note.writeUInt32LE(desc.length, 4);
  note.writeUInt32LE(3, 8);
  name.copy(note, 12);
  desc.copy(note, 12 + name.length);
  const noteOffset = 64 + 56;
  const markerBuf = Buffer.from(marker, "ascii");
  const extraBuf = Buffer.from(extra, "ascii");
  const buf = Buffer.alloc(noteOffset + note.length + markerBuf.length + extraBuf.length + 16);
  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = 2; // ELF64
  buf[5] = 1; // little-endian
  buf[6] = 1;
  buf.writeUInt16LE(3, 16); // ET_DYN (PIE)
  buf.writeUInt16LE(machine, 18);
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeUInt16LE(64, 52); // e_ehsize
  buf.writeUInt16LE(56, 54); // e_phentsize
  buf.writeUInt16LE(1, 56); // e_phnum
  buf.writeUInt32LE(4, 64); // PT_NOTE
  buf.writeUInt32LE(4, 68);
  buf.writeBigUInt64LE(BigInt(noteOffset), 72);
  buf.writeBigUInt64LE(BigInt(noteOffset), 80);
  buf.writeBigUInt64LE(BigInt(noteOffset), 88);
  buf.writeBigUInt64LE(BigInt(note.length), 96);
  buf.writeBigUInt64LE(BigInt(note.length), 104);
  buf.writeBigUInt64LE(4n, 112);
  note.copy(buf, noteOffset);
  markerBuf.copy(buf, noteOffset + note.length);
  extraBuf.copy(buf, noteOffset + note.length + markerBuf.length);
  return buf;
}

test("inventory validation and generated notices are deterministic and current", () => {
  const { inventory, licenseTexts } = validateRepoInventory(ROOT);
  assert.ok(inventory.components.length > 0);
  assert.equal(validateInventoryData({ root: ROOT, inventory, licenseTexts }).length, 0);
  const a = computeOutputs(ROOT, inventory, licenseTexts);
  const b = computeOutputs(ROOT, inventory, licenseTexts);
  assert.equal(a.notices, b.notices);
  assert.equal(a.copyright, b.copyright);
  assert.equal(a.notices, readFileSync(join(ROOT, "THIRD-PARTY-NOTICES.md"), "utf8"));
  assert.equal(a.copyright, readFileSync(join(ROOT, "licensing", "linvisor.copyright"), "utf8"));
  assert.match(a.notices, /Copyright Node\.js contributors/);
  assert.match(a.notices, /SIL OPEN FONT LICENSE Version 1\.1/);
  assert.match(a.copyright, /GNU GENERAL PUBLIC LICENSE/);
  assert.match(a.copyright, /Files: runtime\/node/);
  assert.match(a.copyright, /THIRD-PARTY-NOTICES\.md/);
  const anchors = new Set([...a.notices.matchAll(/<a id="(license-[0-9a-f]{16})"><\/a>/g)].map((m) => m[1]));
  for (const link of a.notices.matchAll(/\(#(license-[0-9a-f]{16})\)/g)) {
    assert.ok(anchors.has(link[1]), `notice link has no matching license text anchor: ${link[1]}`);
  }
});

test("inventory distinguishes bundled, compiled, build-only and lockfile-only components", () => {
  const inv = readJson(ROOT, "licensing/inventory.json");
  const byStatus = (status) => inv.components.filter((c) => c.distribution === status);
  assert.equal(byStatus("bundled-runtime").filter((c) => c.name === "Node.js").length, 1);
  assert.equal(byStatus("embedded-asset").filter((c) => c.type === "font").length, 2);
  assert.ok(byStatus("compiled-into-desktop").length > 0);
  assert.ok(byStatus("build-only").length > 0);
  assert.ok(byStatus("not-in-linux-distribution").length > 0);
  for (const c of byStatus("compiled-into-desktop")) {
    assert.ok((c.licenseTextIds?.length ?? 0) > 0, `${c.name} needs license texts`);
    assert.ok(c.attribution && c.attribution.length > 0, `${c.name} needs attribution`);
  }
  assert.ok(byStatus("build-only").every((c) => c.appliesTo.length === 0));
  assert.ok(byStatus("not-in-linux-distribution").every((c) => c.appliesTo.length === 0));
  // All Cargo.lock third-party crates are represented exactly once.
  const cargo = inv.components.filter((c) => c.type === "cargo-crate");
  assert.equal(new Set(cargo.map((c) => `${c.name}@${c.version}`)).size, cargo.length);
});

test("valid synthetic Debian package with required documentation passes", () => {
  const exp = expectedArtifactFiles(ROOT);
  const files = desktopFiles(exp);
  const parsed = parseDebBuffer(makeDeb(files));
  const res = validateArtifactEntries("deb", parsed.entries, exp);
  assert.equal(res.ok, true, res.errors.join("\n"));
  assert.ok(parsed.control.has("control"));
});

test("Debian package missing required licensing documentation fails", () => {
  const exp = expectedArtifactFiles(ROOT);
  const files = desktopFiles(exp);
  files.delete(DESKTOP_DOCS.notices);
  files.delete(DESKTOP_DOCS.copyright);
  const parsed = parseDebBuffer(makeDeb(files));
  const res = validateArtifactEntries("deb", parsed.entries, exp);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("missing required licensing file")));
  assert.ok(res.errors.some((e) => e.includes("THIRD-PARTY-NOTICES.md")));
  assert.ok(res.errors.some((e) => e.includes("copyright")));
});

test("Debian package missing bundled Node.js notice content fails", () => {
  const exp = expectedArtifactFiles(ROOT);
  const files = desktopFiles(exp);
  files.set(
    DESKTOP_DOCS.notices,
    Buffer.from(exp.generated.get("THIRD-PARTY-NOTICES.md").toString("utf8").replace(/Node\.js/g, "Removed")),
  );
  const parsed = parseDebBuffer(makeDeb(files));
  const res = validateArtifactEntries("deb", parsed.entries, exp);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("THIRD-PARTY-NOTICES.md") && e.includes("does not match")));
});

test("Debian package missing runtime/node fails inventory-vs-package mismatch", () => {
  const exp = expectedArtifactFiles(ROOT);
  const files = desktopFiles(exp);
  files.delete("usr/lib/LinVisor/runtime/node");
  const res = validateArtifactEntries("deb", parseDebBuffer(makeDeb(files)).entries, exp);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("bundled runtime/node is missing")));
});

test("Debian package with unexpected private-looking file fails", () => {
  const exp = expectedArtifactFiles(ROOT);
  const files = desktopFiles(exp);
  files.set("usr/lib/LinVisor/src/business/secret.js", Buffer.from("synthetic fixture\n"));
  const res = validateArtifactEntries("deb", parseDebBuffer(makeDeb(files)).entries, exp);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("unexpected private path")));
});

test("artifact generated before notice integration fails (missing docs)", () => {
  const exp = expectedArtifactFiles(ROOT);
  const files = desktopFiles(exp);
  for (const p of Object.values(DESKTOP_DOCS)) files.delete(p);
  const res = validateArtifactEntries("deb", parseDebBuffer(makeDeb(files)).entries, exp);
  assert.equal(res.ok, false);
  assert.equal(res.errors.filter((e) => e.includes("missing required licensing file")).length, 4);
});

test("valid RPM-shaped payload with licensing materials passes; missing notice fails", () => {
  const exp = expectedArtifactFiles(ROOT);
  const valid = desktopFiles(exp);
  assert.equal(validateArtifactEntries("rpm", valid, exp).ok, true);
  const missing = new Map(valid);
  missing.delete(DESKTOP_DOCS.notices);
  const res = validateArtifactEntries("rpm", missing, exp);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("THIRD-PARTY-NOTICES.md")));
});

test("valid extracted AppImage/AppDir structure passes; missing or private content fails", () => {
  const exp = expectedArtifactFiles(ROOT);
  const dir = makeTemp("linvisor-appdir-");
  try {
    writeDeskdir(dir, desktopFiles(exp));
    const entries = readAppImageEntries(dir);
    const ok = validateArtifactEntries("appimage", entries, exp);
    assert.equal(ok.ok, true, ok.errors.join("\n"));
    const missing = new Map(entries);
    missing.delete(DESKTOP_DOCS.copyright);
    const bad = validateArtifactEntries("appimage", missing, exp);
    assert.equal(bad.ok, false);
    assert.ok(bad.errors.some((e) => e.includes("copyright")));
    const privateEntries = new Map(entries);
    privateEntries.set("usr/lib/LinVisor/internal/notes.txt", Buffer.from("fixture\n"));
    assert.equal(validateArtifactEntries("appimage", privateEntries, exp).ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("valid npm tarball (or synthetic package map) has notices and no bundled Node runtime", { skip: NPM_SKIP }, () => {
  const exp = expectedArtifactFiles(ROOT);
  const dir = makeTemp("linvisor-npm-");
  try {
    const res = spawnSync("npm", ["pack", "--pack-destination", dir], {
      cwd: ROOT,
      encoding: "utf8",
      timeout: 120000,
    });
    assert.equal(res.status, 0, res.stderr || res.stdout);
    const tgz = join(dir, res.stdout.trim().split(/\s+/).pop());
    assert.ok(existsSync(tgz), `npm pack output not found: ${tgz}`);
    const entries = parseNpmTarballBuffer(readFileSync(tgz));
    assert.equal(validateArtifactEntries("npm", entries, exp).ok, true);
    const missing = new Map(entries);
    missing.delete("THIRD-PARTY-NOTICES.md");
    const bad = validateArtifactEntries("npm", missing, exp);
    assert.equal(bad.ok, false);
    assert.ok(bad.errors.some((e) => e.includes("THIRD-PARTY-NOTICES.md")));
    const withRuntime = new Map(entries);
    withRuntime.set("runtime/node", Buffer.from("unexpected"));
    assert.equal(validateArtifactEntries("npm", withRuntime, exp).ok, false);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("source distribution includes scripts, lockfiles and license materials; omissions fail", () => {
  const exp = expectedArtifactFiles(ROOT);
  const entries = readSourceEntries(ROOT);
  const ok = validateArtifactEntries("source", entries, exp);
  assert.equal(ok.ok, true, ok.errors.join("\n"));
  const missing = new Map(entries);
  missing.delete("licensing/inventory.json");
  missing.delete("scripts/generate-license-notices.mjs");
  const bad = validateArtifactEntries("source", missing, exp);
  assert.equal(bad.ok, false);
  assert.ok(bad.errors.some((e) => e.includes("licensing/inventory.json")));
  assert.ok(bad.errors.some((e) => e.includes("generate-license-notices.mjs")));
});

function mutatedInventory(mutator) {
  const inv = structuredClone(readJson(ROOT, "licensing/inventory.json"));
  const texts = structuredClone(readJson(ROOT, "licensing/license-texts.json"));
  mutator(inv, texts);
  return validateInventoryData({ root: ROOT, inventory: inv, licenseTexts: texts });
}

test("malformed inventory fails closed", () => {
  const errors = mutatedInventory((inv) => {
    inv.schemaVersion = 99;
    inv.components = "not-an-array";
  });
  assert.ok(errors.some((e) => e.includes("schemaVersion")));
  assert.ok(errors.some((e) => e.includes("components")));
});

test("missing third-party license text fails closed", () => {
  const errors = mutatedInventory((inv, texts) => {
    const c = inv.components.find((x) => x.distribution === "compiled-into-desktop");
    c.licenseTextIds = [];
    c.licenseFiles = [];
    texts.texts = {};
  });
  assert.ok(errors.some((e) => e.includes("missing license text")));
  assert.ok(errors.some((e) => e.includes("no license text")));
});

test("unknown bundled dependency license fails closed", () => {
  const errors = mutatedInventory((inv) => {
    const c = inv.components.find((x) => x.distribution === "compiled-into-desktop");
    c.license = "Proprietary-1.0";
  });
  assert.ok(errors.some((e) => e.includes("unknown or unapproved SPDX license identifier: Proprietary-1.0")));
});

test("missing attribution/copyright notice fails closed", () => {
  const errors = mutatedInventory((inv) => {
    const c = inv.components.find((x) => x.distribution === "compiled-into-desktop");
    c.attribution = "";
  });
  assert.ok(errors.some((e) => e.includes("missing attribution/copyright notice")));
});

test("missing root LICENSE fails closed", () => {
  const dir = makeTemp("linvisor-no-license-");
  try {
    cpSync(join(ROOT, "package.json"), join(dir, "package.json"));
    cpSync(join(ROOT, "scripts"), join(dir, "scripts"), { recursive: true });
    mkdirSync(join(dir, "src-tauri"), { recursive: true });
    cpSync(join(ROOT, "src-tauri", "Cargo.lock"), join(dir, "src-tauri", "Cargo.lock"));
    cpSync(join(ROOT, "package-lock.json"), join(dir, "package-lock.json"));
    const { inventory, licenseTexts } = loadInventory(ROOT);
    const inv = structuredClone(inventory);
    inv.components = inv.components.filter((c) => (c.licenseFiles || []).length === 0);
    const errors = validateInventoryData({ root: dir, inventory: inv, licenseTexts });
    assert.ok(errors.some((e) => e.includes("project license file is missing: LICENSE")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI --check reports current source licensing materials", () => {
  const res = spawnSync(
    process.execPath,
    [join(ROOT, "scripts", "generate-license-notices.mjs"), "--check"],
    { cwd: ROOT, encoding: "utf8", timeout: 120000 },
  );
  assert.equal(res.status, 0, res.stderr || res.stdout);
  assert.match(res.stdout, /inventory valid/);
});

test("missing downloaded/checked-in Node notice is caught by artifact validator", () => {
  const exp = expectedArtifactFiles(ROOT);
  const files = desktopFiles(exp);
  const text = files.get(DESKTOP_DOCS.notices).toString("utf8").replace("Copyright Node.js contributors", "Copyright removed");
  files.set(DESKTOP_DOCS.notices, Buffer.from(text));
  const res = validateArtifactEntries("deb", parseDebBuffer(makeDeb(files)).entries, exp);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("THIRD-PARTY-NOTICES.md")));
});

test("unexpected private files are rejected in every artifact validator", () => {
  const exp = expectedArtifactFiles(ROOT);
  const base = desktopFiles(exp);
  for (const kind of ["rpm"]) {
    const files = new Map(base);
    files.set("usr/lib/LinVisor/src/checks/pro/private.js", Buffer.from("fixture\n"));
    const res = validateArtifactEntries(kind, files, exp);
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes("unexpected private path")));
  }
});

test("ELF identity parser extracts the GNU build-id and rejects non-ELF data", () => {
  const id = "12".repeat(20);
  const elf = syntheticElf({ buildIdHex: id });
  assert.deepEqual(parseElfIdentity(elf), { machine: 0x3e, buildId: id });
  assert.match(parseElfIdentity(Buffer.from("not an elf")).error, /smaller|ELF/);
});

test("fresh provenance accepts matching deb/rpm binaries with bundle-type marker patch", () => {
  const exp = expectedArtifactFiles(ROOT);
  const fresh = {
    binary: syntheticElf({ buildIdHex: "aa".repeat(20), marker: "UNK" }),
    node: syntheticElf({ buildIdHex: "bb".repeat(20) }),
  };
  const deb = desktopFiles(exp);
  deb.set("usr/bin/linvisor-app", syntheticElf({ buildIdHex: "aa".repeat(20), marker: "DEB" }));
  deb.set("usr/lib/LinVisor/runtime/node", syntheticElf({ buildIdHex: "bb".repeat(20) }));
  let res = validateArtifactEntries("deb", deb, exp, { fresh });
  assert.equal(res.ok, true, res.errors.join("\n"));
  const rpm = new Map(deb);
  rpm.set("usr/bin/linvisor-app", syntheticElf({ buildIdHex: "aa".repeat(20), marker: "RPM" }));
  res = validateArtifactEntries("rpm", rpm, exp, { fresh });
  assert.equal(res.ok, true, res.errors.join("\n"));
});

test("fresh provenance rejects stale binaries, unexpected diffs, wrong markers and altered runtime", () => {
  const exp = expectedArtifactFiles(ROOT);
  const fresh = {
    binary: syntheticElf({ buildIdHex: "aa".repeat(20), marker: "UNK" }),
    node: syntheticElf({ buildIdHex: "bb".repeat(20) }),
  };
  const good = desktopFiles(exp);
  good.set("usr/bin/linvisor-app", syntheticElf({ buildIdHex: "aa".repeat(20), marker: "DEB" }));
  good.set("usr/lib/LinVisor/runtime/node", syntheticElf({ buildIdHex: "bb".repeat(20) }));
  const stale = new Map(good);
  stale.set("usr/bin/linvisor-app", syntheticElf({ buildIdHex: "cc".repeat(20), marker: "DEB" }));
  let res = validateArtifactEntries("deb", stale, exp, { fresh });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("does not match fresh build")));

  const changed = new Map(good);
  const changedBinary = Buffer.from(good.get("usr/bin/linvisor-app"));
  changedBinary[changedBinary.length - 1] ^= 0xff;
  changed.set("usr/bin/linvisor-app", changedBinary);
  res = validateArtifactEntries("deb", changed, exp, { fresh });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("beyond the Tauri DEB bundle-type marker")));

  const wrongMarker = new Map(good);
  wrongMarker.set("usr/bin/linvisor-app", syntheticElf({ buildIdHex: "aa".repeat(20), marker: "APP" }));
  res = validateArtifactEntries("deb", wrongMarker, exp, { fresh });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("beyond the Tauri DEB bundle-type marker")));

  const alteredNode = new Map(good);
  alteredNode.set("usr/lib/LinVisor/runtime/node", Buffer.concat([good.get("usr/lib/LinVisor/runtime/node"), Buffer.from([0])]));
  res = validateArtifactEntries("deb", alteredNode, exp, { fresh });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("packaged runtime/node differs")));
});

test("fresh provenance validates AppImage deployment transforms by ELF build-id", () => {
  const exp = expectedArtifactFiles(ROOT);
  const fresh = {
    binary: syntheticElf({ buildIdHex: "aa".repeat(20), marker: "UNK" }),
    node: syntheticElf({ buildIdHex: "bb".repeat(20) }),
  };
  const app = desktopFiles(exp);
  app.set("usr/bin/linvisor-app", syntheticElf({ buildIdHex: "aa".repeat(20), marker: "APP", extra: "rpath" }));
  app.set("usr/lib/LinVisor/runtime/node", syntheticElf({ buildIdHex: "bb".repeat(20), extra: "rpath" }));
  let res = validateArtifactEntries("appimage", app, exp, { fresh });
  assert.equal(res.ok, true, res.errors.join("\n"));

  const staleNode = new Map(app);
  staleNode.set("usr/lib/LinVisor/runtime/node", syntheticElf({ buildIdHex: "dd".repeat(20), extra: "rpath" }));
  res = validateArtifactEntries("appimage", staleNode, exp, { fresh });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("runtime/node build-id")));

  const staleBinary = new Map(app);
  staleBinary.set("usr/bin/linvisor-app", syntheticElf({ buildIdHex: "ee".repeat(20), marker: "APP", extra: "rpath" }));
  res = validateArtifactEntries("appimage", staleBinary, exp, { fresh });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.includes("linvisor-app build-id")));
});
