// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Community public-boundary protection tests.
 *
 * All fixtures are synthetic and created in temporary directories (or in
 * ephemeral Git repositories). No real private implementation, key, pricing
 * document or customer data is present in this file or its fixtures.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";

import {
  combineResults,
  formatFindings,
  parseNpmPackJson,
  runNpmScan,
  runRepositoryScan,
  runSelfTest,
  runStagedScan,
  runTauriScan,
} from "../scripts/public-boundary-lib.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "scripts", "check-public-boundary.mjs");

const HAS_GIT = spawnSync("git", ["--version"], { stdio: "ignore" }).status === 0;
const HAS_NPM = spawnSync("npm", ["--version"], { stdio: "ignore" }).status === 0;
const GIT_SKIP = HAS_GIT ? false : "git CLI is not installed in this environment";
const NPM_SKIP = HAS_NPM ? false : "npm CLI is not installed in this environment";

const joinParts = (...parts) => parts.join("");
const makeTemp = (prefix = "ld-boundary-") => mkdtempSync(join(tmpdir(), prefix));
const write = (root, rel, content) => {
  const file = join(root, rel);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, content);
};
const makeExecutable = (file) => chmodSync(file, 0o755);

function git(dir, args, { allowFail = false } = {}) {
  const res = spawnSync("git", args, { cwd: dir, encoding: "utf8" });
  if (res.status !== 0 && !allowFail) {
    throw new Error(`git ${args.join(" ")} failed: ${res.stderr.trim()}`);
  }
  return res;
}

function initRepo(dir) {
  git(dir, ["init", "-q"]);
  git(dir, ["config", "user.email", "boundary-test@example.invalid"]);
  git(dir, ["config", "user.name", "Boundary Test"]);
}

function makeRepo(files = {}) {
  const dir = makeTemp("ld-boundary-repo-");
  initRepo(dir);
  for (const [rel, content] of Object.entries(files)) write(dir, rel, content);
  git(dir, ["add", "-A"]);
  git(dir, ["commit", "-q", "--allow-empty", "-m", "fixture baseline"]);
  return dir;
}

function runCli(args, options = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    timeout: 120000,
    ...options,
  });
}

function findingsFor(result, rule, pathPart) {
  return result.findings.filter((f) => f.rule === rule && (!pathPart || f.path.includes(pathPart)));
}

// Synthetic payload builders. They are joined at runtime so this public test
// file never contains literal private-looking artifact strings itself.
const payloadIssuer = () =>
  joinParts("export function issue", "License(key) { return ", "create", "Hmac('sha256', key); }\n");
const payloadCrypto = () =>
  joinParts("export const licensing = true; const key = ", "generate", "Key", "();\n");
const payloadConstants = () =>
  joinParts("export const ", "DEFAULT_", "SECRET = 'not-a-real-value';\n");
const payloadReport = () =>
  joinParts("export function generate", "Client", "Report() { return null; }\n");
const payloadReceiver = () =>
  joinParts("export function create", "Enterprise", "Receiver() { return null; }\n");
const payloadKey = () =>
  joinParts(
    "-----BEGIN ", "PRIVATE KEY-----\n",
    "SYNTHETIC-NOT-A-REAL-KEY-MATERIAL\n",
    "-----END ", "PRIVATE KEY-----\n",
  );
const payloadPricing = () =>
  joinParts("# Internal ", "pricing\n\n", "Pro: $99 per seat\n");
const payloadSecret = () =>
  joinParts("NPM_", "TOKEN=", "A".repeat(40), "\n");
function makeMinimalPackage(dir, {
  extraFiles = {},
  filesExtra = [],
  packageOverrides = {},
} = {}) {
  const pkg = {
    name: "linvisor-boundary-fixture",
    version: "0.0.0",
    type: "module",
    bin: { linvisor: "bin/linvisor.js" },
    files: [
      "bin",
      "src",
      "src-gui/index.html",
      "package.json",
      ...filesExtra,
    ],
    ...packageOverrides,
  };
  write(dir, "package.json", JSON.stringify(pkg, null, 2) + "\n");
  write(dir, "bin/linvisor.js", "#!/usr/bin/env node\nconsole.log('fixture');\n");
  write(dir, "src/cli.js", "export const fixture = true;\n");
  write(dir, "src/checks/index.js", "export const checks = [];\n");
  write(dir, "src/checks/disk.js", "export const disk = { id: 'disk' };\n");
  write(dir, "src-gui/index.html", "<!doctype html><title>LinVisor fixture</title>\n");
  for (const [rel, content] of Object.entries(extraFiles)) write(dir, rel, content);
}

function makeMinimalTauriRoot(files = {}) {
  const dir = makeTemp("ld-boundary-tauri-");
  const defaults = {
    "src-gui/index.html": "<!doctype html><title>LinVisor fixture</title>\n",
    "src/pro.js": "export const PRO_API_VERSION = 1;\n",
    "package.json": JSON.stringify({ name: "linvisor-tauri-fixture" }) + "\n",
  };
  for (const [rel, content] of Object.entries({ ...defaults, ...files })) {
    if (rel === "src-tauri/tauri.conf.json") continue;
    write(dir, rel, content);
  }
  const conf = files["src-tauri/tauri.conf.json"];
  if (conf === undefined) {
    write(dir, "src-tauri/tauri.conf.json", JSON.stringify({
      productName: "LinVisorFixture",
      version: "0.0.0",
      build: { frontendDist: "../src-gui" },
      bundle: {
        resources: {
          "../src/pro.js": "src/pro.js",
          "../package.json": "package.json",
        },
      },
    }, null, 2) + "\n");
  } else if (typeof conf === "string") {
    write(dir, "src-tauri/tauri.conf.json", conf);
  } else {
    write(dir, "src-tauri/tauri.conf.json", JSON.stringify(conf, null, 2) + "\n");
  }
  return dir;
}

// ---------------------------------------------------------------------------
// Positive policy cases
// ---------------------------------------------------------------------------

test("public-boundary policy self-test passes", () => {
  const tested = runSelfTest();
  assert.equal(tested.ok, true, tested.failed.map((f) => f.name).join(", "));
  assert.ok(tested.cases.length >= 10);
});

test("existing public Community files and public Pro/fleet/license APIs are allowed", { skip: GIT_SKIP }, () => {
  const dir = makeTemp("ld-boundary-public-");
  try {
    initRepo(dir);
    const publicFiles = [
      "src/pro.js",
      "src/license.js",
      "src/fleet.js",
      "src/cli.js",
      "src/support.js",
      "src/checks/index.js",
      "src/checks/disk.js",
      "src-gui/index.html",
      "README.md",
      "COMMERCIAL-LICENSE.md",
      "docs/integrations.md",
      "tests/open-core.test.js",
      "tests/verify-updater-signature.test.js",
      "scripts/verify-updater-signature.mjs",
    ];
    for (const rel of publicFiles) {
      const dst = join(dir, rel);
      mkdirSync(dirname(dst), { recursive: true });
      copyFileSync(join(ROOT, rel), dst);
    }
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-qm", "public files"]);
    const result = runRepositoryScan({ root: dir });
    assert.equal(result.ok, true, formatFindings(combineResults([result])).join("\n"));
    assert.equal(result.findings.length, 0);
    assert.ok(result.stats.trackedFiles >= publicFiles.length);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("empty files, spaces, Unicode, nested directories and internal symlinks are handled safely", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({
    "src/empty.js": "",
    "src/naïve space file.js": "export const ok = true;\n",
    "src/deep/nested/feature.js": "export const nested = true;\n",
    "docs/tiers.md": "# Editions\n\nPro, Business and Enterprise are described at a high level.\n",
  });
  try {
    symlinkSync("naïve space file.js", join(dir, "src", "unicode-link.js"));
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-qm", "symlink and unicode"]);
    const result = runRepositoryScan({ root: dir });
    assert.equal(result.ok, true, formatFindings(combineResults([result])).join("\n"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("current Community npm package and Tauri resources pass the positive boundary", { skip: NPM_SKIP }, () => {
  const npmResult = runNpmScan({ root: ROOT });
  assert.equal(npmResult.ok, true, formatFindings(combineResults([npmResult])).join("\n"));
  assert.ok(npmResult.stats.packedFiles > 0);

  const tauriResult = runTauriScan({ root: ROOT });
  assert.equal(tauriResult.ok, true, formatFindings(combineResults([tauriResult])).join("\n"));
  assert.ok(tauriResult.stats.inspectedFiles > 0);
});

test("synthetic Community npm package is accepted without a hardcoded file count", { skip: NPM_SKIP }, () => {
  const dir = makeTemp("ld-boundary-npm-ok-");
  try {
    makeMinimalPackage(dir, {
      extraFiles: { "src/community-extra.js": "export const extra = 1;\n" },
    });
    const result = runNpmScan({ root: dir });
    assert.equal(result.ok, true, formatFindings(combineResults([result])).join("\n"));
    assert.ok(result.stats.packedFiles >= 5);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Negative policy / Git boundary cases
// ---------------------------------------------------------------------------

test("negative: private implementation signatures are detected under generic filenames", { skip: GIT_SKIP }, () => {
  const dir = makeRepo();
  try {
    write(dir, "src/helpers.js", payloadIssuer());
    write(dir, "src/misc.txt", payloadReport());
    write(dir, "src/nested/receiver.png", payloadReceiver());
    write(dir, "src/constant.js", payloadConstants());
    write(dir, "src/crypto.js", payloadCrypto());
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-qm", "negative code fixture"]);
    const result = runRepositoryScan({ root: dir });
    assert.equal(result.ok, false);
    assert.ok(findingsFor(result, "private-license-code", "src/helpers.js").length > 0);
    assert.ok(findingsFor(result, "private-license-code", "src/constant.js").length > 0);
    assert.ok(findingsFor(result, "private-license-code", "src/crypto.js").length > 0);
    assert.ok(findingsFor(result, "private-report-code", "src/misc.txt").length > 0);
    assert.ok(findingsFor(result, "private-receiver-code", "src/nested/receiver.png").length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative: private directories, pricing documents, keys and credential files are detected", { skip: GIT_SKIP }, () => {
  const dir = makeRepo();
  try {
    write(dir, "src/business/private.mjs", "export const x = 1;\n");
    write(dir, "docs/pricing.md", payloadPricing());
    write(dir, "docs/notes.md", payloadPricing());
    write(dir, "assets/blob.txt", payloadKey());
    write(dir, "config/service.key", "placeholder\n");
    write(dir, "config/credentials.txt", payloadSecret());
    write(dir, "docs/plan.private.json", "{}\n");
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-qm", "negative path/doc fixture"]);
    const result = runRepositoryScan({ root: dir });
    assert.equal(result.ok, false);
    assert.ok(findingsFor(result, "private-path", "src/business/private.mjs").length > 0);
    assert.ok(findingsFor(result, "private-artifact-filename", "docs/pricing.md").length > 0);
    assert.ok(findingsFor(result, "private-document", "docs/notes.md").length > 0);
    assert.ok(findingsFor(result, "private-key-material", "assets/blob.txt").length > 0);
    assert.ok(findingsFor(result, "secret-artifact", "config/service.key").length > 0);
    assert.ok(findingsFor(result, "credential-material", "config/credentials.txt").length > 0);
    assert.ok(findingsFor(result, "private-artifact-filename", "docs/plan.private.json").length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative: symlink escaping the root and symlink to private path are detected", { skip: GIT_SKIP }, () => {
  const outer = makeTemp("ld-boundary-outer-");
  const dir = join(outer, "repo");
  mkdirSync(dir, { recursive: true });
  try {
    write(outer, "outside.txt", "export const outside = true;\n");
    initRepo(dir);
    write(dir, "src/target.js", "export const target = true;\n");
    symlinkSync("target.js", join(dir, "src", "internal-link.js"));
    symlinkSync("../../outside.txt", join(dir, "src", "escape-link.js"));
    mkdirSync(join(dir, "src", "business"), { recursive: true });
    write(dir, "src/business/secret.js", "export const x = 1;\n");
    symlinkSync("business/secret.js", join(dir, "src", "private-link.js"));
    git(dir, ["add", "-A"]);
    git(dir, ["commit", "-qm", "symlinks"]);
    const result = runRepositoryScan({ root: dir });
    assert.equal(result.ok, false);
    assert.ok(findingsFor(result, "symlink-outside-root", "src/escape-link.js").length > 0);
    assert.ok(findingsFor(result, "private-path", "src/private-link.js").length > 0);
    assert.ok(findingsFor(result, "private-path", "src/business/secret.js").length > 0);
    assert.equal(findingsFor(result, "symlink-outside-root", "src/internal-link.js").length, 0);
  } finally {
    rmSync(outer, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Git staged boundary
// ---------------------------------------------------------------------------

test("staged mode reads staged blobs, not working-tree contents", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({ "src/feature.js": "export const clean = true;\n" });
  try {
    // Stage private content, then replace the working-tree copy with clean text.
    write(dir, "src/feature.js", payloadReport());
    git(dir, ["add", "src/feature.js"]);
    write(dir, "src/feature.js", "export const clean = true;\n");
    const staged = runStagedScan({ root: dir });
    assert.equal(staged.ok, false);
    assert.ok(findingsFor(staged, "private-report-code", "src/feature.js").length > 0);

    // Reverse direction: stage clean content while the working tree has private text.
    write(dir, "src/feature.js", "export const clean = true;\n");
    git(dir, ["add", "src/feature.js"]);
    write(dir, "src/feature.js", payloadReport());
    const second = runStagedScan({ root: dir });
    assert.equal(second.ok, true, formatFindings(combineResults([second])).join("\n"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("staged mode detects a private implementation introduced through a rename", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({ "src/old-place.js": payloadIssuer() });
  try {
    git(dir, ["mv", "src/old-place.js", "src/renamed-place.js"]);
    const staged = runStagedScan({ root: dir });
    assert.equal(staged.ok, false);
    const hits = findingsFor(staged, "private-license-code", "src/renamed-place.js");
    assert.ok(hits.length > 0);
    assert.match(hits[0].detail ?? "", /staged rename from src\/old-place\.js/);
    assert.equal(findingsFor(staged, "private-license-code", "src/old-place.js").length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("staged mode catches renames involving spaces and Unicode paths", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({ "src/naïve old.js": payloadReceiver() });
  try {
    git(dir, ["mv", "src/naïve old.js", "src/new name.js"]);
    const staged = runStagedScan({ root: dir });
    assert.equal(staged.ok, false);
    assert.ok(findingsFor(staged, "private-receiver-code", "src/new name.js").length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("staged mode catches private content introduced after a public rename", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({ "src/old-name.js": "export const publicCode = true;\n" });
  try {
    git(dir, ["mv", "src/old-name.js", "src/new-name.js"]);
    write(dir, "src/new-name.js", payloadReport());
    git(dir, ["add", "src/new-name.js"]);
    const staged = runStagedScan({ root: dir });
    assert.equal(staged.ok, false);
    assert.ok(findingsFor(staged, "private-report-code", "src/new-name.js").length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// npm distribution boundary
// ---------------------------------------------------------------------------

test("negative npm package: private path, content, document and unexpected root are rejected", { skip: NPM_SKIP }, () => {
  const dir = makeTemp("ld-boundary-npm-bad-");
  try {
    makeMinimalPackage(dir, {
      filesExtra: ["notes.md", "tests", "top-level-extra.js"],
      extraFiles: {
        "src/helpers.js": payloadIssuer(),
        [join("src", "business", "inside.js")]: "export const x = 1;\n",
        "notes.md": payloadPricing(),
        "tests/extra.txt": "not part of the Community runtime\n",
        "top-level-extra.js": payloadReceiver(),
      },
    });
    const result = runNpmScan({ root: dir });
    assert.equal(result.ok, false);
    assert.ok(findingsFor(result, "private-license-code", "src/helpers.js").length > 0);
    assert.ok(findingsFor(result, "private-path", "src/business/inside.js").length > 0);
    assert.ok(findingsFor(result, "private-document", "notes.md").length > 0);
    assert.ok(findingsFor(result, "private-receiver-code", "top-level-extra.js").length > 0);
    assert.ok(findingsFor(result, "unexpected-package-entry", "tests/extra.txt").length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative npm package: missing Community CLI/GUI/diagnostics is rejected", { skip: NPM_SKIP }, () => {
  const dir = makeTemp("ld-boundary-npm-missing-");
  try {
    makeMinimalPackage(dir, {
      packageOverrides: {
        files: ["package.json", "src/cli.js"],
        bin: { linvisor: "bin/linvisor.js" },
      },
    });
    rmSync(join(dir, "bin"), { recursive: true, force: true });
    const result = runNpmScan({ root: dir });
    assert.equal(result.ok, false);
    assert.ok(findingsFor(result, "community-content-missing", "src-gui/index.html").length > 0);
    assert.ok(findingsFor(result, "community-content-missing", "bin/linvisor.js").length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("npm scanner fails closed on malformed package metadata and missing npm", { skip: NPM_SKIP }, () => {
  const dir = makeTemp("ld-boundary-npm-meta-");
  try {
    makeMinimalPackage(dir);
    write(dir, "package.json", "{ not json");
    const malformed = runNpmScan({ root: dir });
    assert.equal(malformed.ok, false);
    assert.ok(malformed.errors.some((e) => e.code === "PACKAGE_JSON_INVALID"));

    makeMinimalPackage(dir);
    const pkg = JSON.parse(readFileSync(join(dir, "package.json"), "utf8"));
    pkg.files = "not-an-array";
    write(dir, "package.json", JSON.stringify(pkg));
    const badFiles = runNpmScan({ root: dir });
    assert.equal(badFiles.ok, false);
    assert.ok(badFiles.errors.some((e) => e.code === "PACKAGE_FILES_INVALID"));

    makeMinimalPackage(dir);
    const missingNpm = runNpmScan({ root: dir, npmCommand: "linvisor-boundary-no-such-npm-command" });
    assert.equal(missingNpm.ok, false);
    assert.ok(missingNpm.errors.some((e) => e.code === "MISSING_DEPENDENCY"));

    assert.throws(() => parseNpmPackJson("not json"), /valid JSON/);
    assert.throws(() => parseNpmPackJson("{}"), /no package metadata|missing the packaged file list/);

    makeMinimalPackage(dir);
    const fake = join(dir, "fake-npm");
    write(dir, "fake-npm", "#!/bin/sh\necho 'not json'\n");
    makeExecutable(fake);
    const badOutput = runNpmScan({ root: dir, npmCommand: fake });
    assert.equal(badOutput.ok, false);
    assert.ok(badOutput.errors.some((e) => e.code === "NPM_PACK_UNREADABLE"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("parseNpmPackJson accepts both object-map and array npm pack JSON shapes", () => {
  const files = [{ path: "a.js" }, { path: "b/c.js" }];
  const asObject = parseNpmPackJson(JSON.stringify({ pkg: { files } }));
  const asArray = parseNpmPackJson(JSON.stringify([{ files }]));
  assert.deepEqual(asObject, ["a.js", "b/c.js"]);
  assert.deepEqual(asArray, asObject);
});

// ---------------------------------------------------------------------------
// Tauri boundary
// ---------------------------------------------------------------------------

test("Tauri positive: legitimate resources and public API modules pass", () => {
  const dir = makeMinimalTauriRoot({
    "src-tauri/tauri.conf.json": {
      productName: "LinVisorFixture",
      version: "0.0.0",
      build: { frontendDist: "../src-gui" },
      bundle: {
        resources: {
          "../src/pro.js": "src/pro.js",
          "../src/license.js": "src/license.js",
          "../src/fleet.js": "src/fleet.js",
          "../src-gui/index.html": "src-gui/index.html",
          "../package.json": "package.json",
          "runtime/node": "runtime/node",
        },
      },
    },
    "src/pro.js": "export const PRO_API_VERSION = 1;\n",
    "src/license.js": "export const PRO_ENTITLEMENTS = Object.freeze({});\n",
    "src/fleet.js": "export async function pushReport() { return {}; }\n",
    "scripts/fetch-node-runtime.mjs": "// producer for ../src-tauri/runtime/node\n",
  });
  try {
    const result = runTauriScan({ root: dir });
    assert.equal(result.ok, true, formatFindings(combineResults([result])).join("\n"));
    assert.equal(result.stats.generatedResources, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative Tauri: resource configuration cannot pull in private implementation or paths", () => {
  const dir = makeMinimalTauriRoot({
    "src-tauri/tauri.conf.json": {
      productName: "LinVisorFixture",
      version: "0.0.0",
      build: { frontendDist: "../src-gui" },
      bundle: {
        resources: {
          "../src/feature.js": "pro/feature.js",
          "../src/business/secret.js": "src/secret.js",
        },
      },
    },
    "src/feature.js": payloadReport(),
    "src/business/secret.js": "export const x = 1;\n",
  });
  try {
    const result = runTauriScan({ root: dir });
    assert.equal(result.ok, false);
    assert.ok(findingsFor(result, "private-report-code", "src/feature.js").length > 0);
    assert.ok(findingsFor(result, "private-path", "src/business/secret.js").length > 0);
    // Destination paths are audited too.
    assert.ok(findingsFor(result, "private-path", "pro/feature.js").length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("negative Tauri: frontendDist, dynamic build script references and escaping symlinks are caught", () => {
  const outer = makeTemp("ld-boundary-tauri-outer-");
  const dir = join(outer, "root");
  try {
    write(outer, "outside.js", "export const outside = true;\n");
    write(dir, "src-gui/index.html", "<!doctype html>\n");
    write(dir, "src-gui/business/leak.js", "export const x = 1;\n");
    write(dir, "src/feature.js", payloadReceiver());
    write(dir, "scripts/copy-resource.mjs", `copyFileSync("../business/private.js", "runtime/node");\n`);
    symlinkSync("../../outside.js", join(dir, "src-gui", "escape.js"));
    write(dir, "src-tauri/tauri.conf.json", JSON.stringify({
      productName: "LinVisorFixture",
      version: "0.0.0",
      build: { frontendDist: "../src-gui" },
      bundle: {
        resources: {
          "../src/feature.js": "src/feature.js",
          "../src-gui/escape.js": "escape.js",
        },
      },
    }));
    const result = runTauriScan({ root: dir });
    assert.equal(result.ok, false);
    assert.ok(findingsFor(result, "private-path", "src-gui/business/leak.js").length > 0);
    assert.ok(findingsFor(result, "private-receiver-code", "src/feature.js").length > 0);
    assert.ok(findingsFor(result, "forbidden-resource-reference", "scripts/copy-resource.mjs").length > 0);
    assert.ok(findingsFor(result, "symlink-outside-root", "src-gui/escape.js").length > 0);
  } finally {
    rmSync(outer, { recursive: true, force: true });
  }
});

test("Tauri scanner fails closed with explicit diagnostics on malformed or incomplete configuration", () => {
  const badJson = makeMinimalTauriRoot({ "src-tauri/tauri.conf.json": "{ broken" });
  const missingConfig = makeTemp("ld-boundary-tauri-none-");
  const badGlob = makeMinimalTauriRoot({
    "src-tauri/tauri.conf.json": {
      productName: "LinVisorFixture",
      version: "0.0.0",
      build: { frontendDist: "../src-gui" },
      bundle: { resources: { "../src/{a,b}.js": "src/" } },
    },
  });
  const emptyGlob = makeMinimalTauriRoot({
    "src-tauri/tauri.conf.json": {
      productName: "LinVisorFixture",
      version: "0.0.0",
      build: { frontendDist: "../src-gui" },
      bundle: { resources: { "../src/*.missing": "src/" } },
    },
  });
  const missingResource = makeMinimalTauriRoot({
    "src-tauri/tauri.conf.json": {
      productName: "LinVisorFixture",
      version: "0.0.0",
      build: { frontendDist: "../src-gui" },
      bundle: { resources: { "../src/does-not-exist.js": "src/does-not-exist.js" } },
    },
  });
  const rootGlob = makeMinimalTauriRoot({
    "src-tauri/tauri.conf.json": {
      productName: "LinVisorFixture",
      version: "0.0.0",
      build: { frontendDist: "../src-gui" },
      bundle: { resources: { "../**/*.js": "src/" } },
    },
  });
  try {
    const a = runTauriScan({ root: badJson });
    assert.equal(a.ok, false);
    assert.ok(a.errors.some((e) => e.code === "TAURI_CONFIG_INVALID"));
    const b = runTauriScan({ root: missingConfig });
    assert.equal(b.ok, false);
    assert.ok(b.errors.some((e) => e.code === "TAURI_CONFIG_MISSING"));
    const c = runTauriScan({ root: badGlob });
    assert.equal(c.ok, false);
    assert.ok(c.errors.some((e) => e.code === "UNSUPPORTED_PATTERN"));
    const d = runTauriScan({ root: emptyGlob });
    assert.equal(d.ok, false);
    assert.ok(d.errors.some((e) => e.code === "TAURI_RESOURCE_MATCH_EMPTY"));
    const e = runTauriScan({ root: missingResource });
    assert.equal(e.ok, false);
    assert.ok(e.errors.some((e) => e.code === "TAURI_RESOURCE_MISSING"));
    const f = runTauriScan({ root: rootGlob });
    assert.equal(f.ok, false);
    assert.ok(f.errors.some((e) => e.code === "TAURI_CONFIG_INVALID"));
  } finally {
    for (const dir of [badJson, missingConfig, badGlob, emptyGlob, missingResource, rootGlob]) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

// ---------------------------------------------------------------------------
// Red team cases, CLI determinism and fail-closed behavior
// ---------------------------------------------------------------------------

test("red team: private code in a legitimate Community directory, misleading extension and renamed file are caught", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({ "src/checks/benign.js": "export const benign = true;\n" });
  try {
    write(dir, "src/checks/looks-community.js", payloadCrypto());
    write(dir, "src/checks/asset.png", payloadReport());
    git(dir, ["add", "-A"]);
    const staged = runStagedScan({ root: dir });
    assert.equal(staged.ok, false);
    assert.ok(findingsFor(staged, "private-license-code", "src/checks/looks-community.js").length > 0);
    assert.ok(findingsFor(staged, "private-report-code", "src/checks/asset.png").length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("red team: classification file and environment overrides cannot disable policy", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({
    "src/feature.js": payloadIssuer(),
    "public-boundary-policy.json": JSON.stringify({ allow: ["src/feature.js"], disabled: true }),
  });
  try {
    const cli = runCli(["--repository", "--root", dir], {
      env: {
        ...process.env,
        LINVISOR_BOUNDARY_ALLOW: "*",
        PUBLIC_BOUNDARY_ALLOW: "*",
        PUBLIC_BOUNDARY_POLICY: join(dir, "public-boundary-policy.json"),
      },
    });
    assert.equal(cli.status, 1, cli.stderr);
    assert.match(cli.stdout, /VIOLATION \[repository\/private-license-code\] src\/feature\.js/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI exit codes and output are deterministic and fail closed", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({
    "src/a.js": "export const a = 1;\n",
    "src/z.js": payloadReport(),
    "src/m.js": payloadReceiver(),
  });
  const clean = makeRepo({ "src/a.js": "export const a = 1;\n" });
  try {
    const first = runCli(["--repository", "--root", dir]);
    const second = runCli(["--repository", "--root", dir]);
    assert.equal(first.status, 1);
    assert.equal(second.status, 1);
    assert.equal(first.stdout, second.stdout);
    assert.equal(first.stderr, second.stderr);
    const violationLines = first.stdout.split("\n").filter((l) => l.startsWith("VIOLATION "));
    assert.equal(violationLines.length, 2);
    assert.ok(violationLines[0].includes("src/m.js"));
    assert.ok(violationLines[1].includes("src/z.js"));

    const ok = runCli(["--repository", "--root", clean]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /public-boundary: repository clean/);

    const badTauri = makeMinimalTauriRoot({ "src-tauri/tauri.conf.json": "{ broken" });
    const err = runCli(["--tauri", "--root", badTauri]);
    assert.equal(err.status, 2);
    assert.match(err.stderr, /ERROR \[tauri\/TAURI_CONFIG_INVALID\]/);
    rmSync(badTauri, { recursive: true, force: true });

    const usage = runCli(["--not-a-mode"]);
    assert.equal(usage.status, 2);
    assert.match(usage.stderr, /unknown option/);

    const help = runCli(["--help"]);
    assert.equal(help.status, 0);
    assert.match(help.stdout, /--staged/);
    assert.match(help.stdout, /--self-test/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(clean, { recursive: true, force: true });
  }
});

test("red team: missing scanner dependencies and malformed config fail with exit 2, never success", { skip: GIT_SKIP }, () => {
  const dir = makeRepo({ "src/a.js": "export const a = 1;\n" });
  const emptyPath = makeTemp("ld-boundary-empty-path-");
  try {
    // Missing git: invoke CLI with an empty PATH so git cannot be resolved.
    const gitMissing = runCli(["--repository", "--root", dir], {
      env: { ...process.env, PATH: emptyPath },
    });
    assert.equal(gitMissing.status, 2, gitMissing.stdout + gitMissing.stderr);
    assert.match(gitMissing.stderr, /ERROR \[repository\/MISSING_DEPENDENCY\]/);

    const pkgDir = makeTemp("ld-boundary-npm-failclosed-");
    try {
      makeMinimalPackage(pkgDir);
      const npmMissing = runNpmScan({ root: pkgDir, npmCommand: "linvisor-boundary-missing-npm" });
      assert.equal(npmMissing.ok, false);
      assert.ok(npmMissing.errors.some((e) => e.code === "MISSING_DEPENDENCY"));

      write(pkgDir, "package.json", JSON.stringify({ name: "bad", version: "0.0.0", bin: { x: "bin/x.js" }, files: ["../outside"] }));
      const badFiles = runNpmScan({ root: pkgDir });
      assert.equal(badFiles.ok, false);
      assert.ok(badFiles.errors.some((e) => e.code === "PACKAGE_FILES_INVALID"));
    } finally {
      rmSync(pkgDir, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(emptyPath, { recursive: true, force: true });
  }
});
