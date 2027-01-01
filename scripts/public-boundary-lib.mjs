// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Community public-boundary policy and scanners.
 *
 * Four boundaries are checked:
 *   - repository / staged Git snapshot
 *   - npm package contents
 *   - Tauri desktop resources and build inputs
 *
 * The rules are deliberately structured rather than broad word matches:
 * legitimate public Pro API / licensing-interface / fleet-client code and
 * public documentation may mention those concepts. Only private paths,
 * high-confidence implementation signatures, credentials and private-document
 * shapes fail the boundary.
 *
 * No private source, pricing data, customer data or keys live in this file or
 * its tests. Tests build synthetic fixtures at runtime.
 */
import { spawnSync } from "node:child_process";
import {
  closeSync,
  existsSync,
  lstatSync,
  openSync,
  readFileSync,
  readdirSync,
  readSync,
  readlinkSync,
  realpathSync,
  statSync,
} from "node:fs";
import { basename, dirname, extname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const POLICY_VERSION = 1;

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_ROOT = resolve(SCRIPT_DIR, "..");

export const EXIT_CLEAN = 0;
export const EXIT_VIOLATION = 1;
export const EXIT_ERROR = 2;

class ScanError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "ScanError";
    this.code = code;
  }
}

/** Join regex fragments at runtime so the policy source itself stays clean. */
const rx = (parts, flags = "") => new RegExp(parts.join(""), flags);

const FORBIDDEN_DIR_SEGMENTS = new Set([
  "internal",
  "pro",
  "business",
  "enterprise",
  "launch",
  "private",
  "proprietary",
  "secrets",
  "commercial",
]);

const SECRET_EXTENSIONS = new Set([
  ".pem",
  ".key",
  ".p12",
  ".pfx",
  ".jks",
  ".keystore",
  ".ppk",
  ".kdbx",
  ".minisign",
  ".secret",
]);

const SECRET_BASENAMES = new Set([
  "id_rsa",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
  ".netrc",
]);

const BASENAME_RULES = [
  {
    rule: "private-artifact-filename",
    reason: "private artifact filename",
    re: /\.private\.[^/]+$/i,
  },
  {
    rule: "private-artifact-filename",
    reason: "confidential or private document filename",
    re: /^(?:internal|private|confidential|proprietary)[-_.].*$/i,
  },
  {
    rule: "private-artifact-filename",
    reason: "pricing/roadmap/strategy document filename",
    re: /^(?:pricing|price[-_]?book|roadmap|strategy|launch[-_]?plan|go[-_]?to[-_]?market|gtm)(?:[-_.].*)?\.(?:md|txt|csv|json|ya?ml|pdf|docx?|xlsx?)$/i,
  },
  {
    rule: "private-artifact-filename",
    reason: "commercial-only fixture/snapshot filename",
    re: /^(?:commercial|business|enterprise|pro)[-_](?:fixtures?|snapshots?|goldens?)(?:[-_.].*)?$/i,
  },
  {
    rule: "private-artifact-filename",
    reason: "private commercial deliverable filename",
    re: /^(?:client|business|commercial|enterprise|pro)[-_](?:workflows?|receiver|delivery|deliverable|report|reports|license[-_](?:issuer|verifier|signer|generator|key)|issuer|verifier|ops|deploy|deployment|pricing|roadmap|strategy)(?:[-_.].*)?$/i,
  },
];

const PUBLIC_CONTENT_EXCEPTIONS = new Map([
  [
    "tests/open-core.test.js",
    new Set(["private-license-code"]),
  ],
  // Public scrubber regression tests deliberately embed synthetic PEM-shaped
  // strings to verify redaction. They are not real key material.
  [
    "tests/scrub-parity.test.js",
    new Set(["private-key-material"]),
  ],
  [
    "tests/support.test.js",
    new Set(["private-key-material"]),
  ],
]);

// ---------------------------------------------------------------------------
// Content signatures
// ---------------------------------------------------------------------------

const PRIVATE_KEY_HEADER_RE = rx([
  "-----",
  "BEGIN ",
  "[A-Z0-9 ]*",
  "PRIVATE ",
  "KEY",
  "(?: BLOCK)?",
  "-----",
]);
const MINISIGN_SECRET_RE = rx(["untrusted comment: ", "minisign encrypted secret key"]);
const AGE_SECRET_RE = rx(["\\bAGE-SECRET-KEY-1[0-9A-Z]{50,}\\b"]);

const SECRET_ASSIGN_RE = rx([
  "(?:^|[\\s{;,])",
  "(?:TAURI_SIGNING_PRIVATE_",
  "KEY(?:_PASSWORD)?|NPM_",
  "TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|",
  "LINVISOR_(?:LICENSE|SIGNING)_(?:SECRET|PRIVATE_KEY)|",
  "LICENSE_(?:SIGNING_)?SECRET|PRIVATE_KEY)",
  "\\s*[:=]\\s*[\"']?",
  "[A-Za-z0-9+/=_-]{32,}",
], "m");

const TOKEN_SHAPE_RE = rx([
  "\\b(?:",
  "npm_[A-Za-z0-9]{20,}|",
  "gh[pousr]_[A-Za-z0-9]{20,}|",
  "github_pat_[A-Za-z0-9_]{20,}|",
  "AGE-SECRET-KEY-1[0-9A-Z]{50,}",
  ")\\b",
]);

const NPM_AUTH_TOKEN_RE = rx([
  "//[^\\s/]+/:_authToken\\s*=\\s*",
  "[A-Za-z0-9._-]{20,}",
]);

const alt = (tokens, flags = "") =>
  new RegExp(`\\b(?:${tokens.map((parts) => parts.join("")).join("|")})\\b`, flags);
const LICENSE_CONTEXT_RE = alt([
  ["ld", "pro"],
  ["PRO_", "API_VERSION"],
  ["license", "Key"],
  ["license", "_key"],
  ["licens", "ing"],
  ["entitlement", "s?"],
  ["license", "(?:Issuer|Verifier|Signer|Generator|Secret|Private", "Key)"],
  ["issue", "License"],
  ["verify", "License"],
  ["sign", "License"],
  ["parse", "License"],
  ["generate", "LicenseKey"],
], "i");
const LICENSE_IMPL_STANDALONE_RE = new RegExp(
  `(?<![A-Za-z0-9_-])(?:${[
    ["issue", "License"],
    ["verify", "License"],
    ["sign", "License"],
    ["parse", "LicenseKey"],
    ["verify", "LicenseKey"],
    ["generate", "LicenseKey"],
    ["license", "Issuer"],
    ["license", "Verifier"],
    ["license", "Secret"],
    ["private", "LicenseKey"],
    ["LICENSE_", "(?:SECRET|PRIVATE_KEY|SIGNING_KEY)"],
    ["DEFAULT_", "SECRET"],
    ["license", "-", "gen"],
  ].map((parts) => parts.join("")).join("|")})\\b`,
  "i",
);
const LICENSE_CRYPTO_RE = alt([
  ["create", "Hmac"],
  ["create", "Sign"],
  ["create", "Verify"],
  ["generate", "KeyPair(?:Sync)?"],
  ["generate", "Key"],
  ["private", "Key"],
  ["secret", "Key"],
], "i");

const PROPRIETARY_REPORT_RE = rx([
  "(?:Client|Business|Commercial)(?:Ready)?(?:Report|Deliverable|Portal)|",
  "(?:client|business|commercial)[_-](?:ready[_-]?)?(?:report|deliverable|portal)|",
  "deliver(?:Client|Business|Commercial)Report|send(?:Client|Business|Commercial)Report",
], "i");

const RECEIVER_IMPL_RE = rx([
  "(?:Enterprise|Fleet)(?:Receiver|Ingest(?:ion)?|Collector|Server|Backend|Admin|Deploy(?:ment)?|Ops)|",
  "(?:enterprise|fleet)[_-](?:receiver|ingest(?:ion)?|collector|server|backend|admin|deploy(?:ment)?|ops)|",
  "(?:receive|ingest|collect)(?:Enterprise|Fleet)(?:Report|Heartbeat|Telemetry)",
], "i");

const CLASSIFICATION_BANNER_RE = rx([
  "(?:^|\\n)\\s*(?:#+\\s*)?(?:classification\\s*[:=]\\s*)?(?:",
  "confidential|internal\\s+use\\s+only|do\\s+not\\s+distribute|",
  "not\\s+for\\s+(?:public|external)\\s+(?:release|distribution)|",
  "proprietary\\s+and\\s+confidential)\\b",
], "i");
const PRICING_HEADING_RE = rx([
  "(?:^|\\n)#{1,6}\\s*(?:internal\\s+|private\\s+|commercial\\s+|proprietary\\s+)?(?:",
  "pricing|price\\s+book|commercial\\s+roadmap|product\\s+roadmap|launch\\s+plan|",
  "go-to-market|revenue\\s+model|monetization\\s+strategy|business\\s+plan)\\b",
], "i");
const PRICING_FIELD_RE = rx([
  "(?:^|\\n)\\s*(?:[-*]\\s*)?(?:pricing|price|seat\\s+price|monthly|annual|per[-_ ]seat|",
  "pro\\s+plan|business\\s+plan|enterprise\\s+plan)\\s*[:=|—-]\\s*(?:\\$|€|£|USD|EUR|GBP)\\s*\\d",
], "i");
const PRICING_TABLE_RE = rx([
  "\\b(?:Pro|Business|Enterprise)\\b[^\\n]{0,80}(?:\\$|€|£|USD|EUR)\\s*\\d",
], "i");
const CLIENT_DOC_RE = rx([
  "(?:^|\\n)#{1,6}\\s*(?:client|business|commercial)\\s+(?:report|proposal|audit|plan)\\b|",
  "\\b(?:statement\\s+of\\s+work|master\\s+services\\s+agreement)\\b",
], "i");

const FORBIDDEN_PATH_REF_RE = rx([
  "[\"'`(=\\s](?:\\.\\.?\\/)?(?:[A-Za-z0-9._-]+\\/)*",
  "(?:internal|pro|business|enterprise|launch|private|proprietary|secrets|commercial)\\/",
]);

const DOCUMENT_EXTENSIONS = new Set([
  ".md",
  ".txt",
  ".rst",
  ".csv",
  ".tsv",
  ".json",
  ".yml",
  ".yaml",
]);

const IMPLICIT_NPM_FILES = [
  /^package\.json$/,
  /^README(?:\.[^/]+)?$/i,
  /^LICEN[CS]E(?:\.[^/]+)?$/i,
];

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

function normalizeRel(value) {
  let p = String(value).replace(/\\/g, "/");
  while (p.startsWith("./")) p = p.slice(2);
  return p;
}

function isSafeRelative(value) {
  if (typeof value !== "string" || value === "" || value.includes("\0")) return false;
  if (value.startsWith("/") || /^[A-Za-z]:/.test(value)) return false;
  return !value.split(/[\\/]/).includes("..");
}

function isInside(rootAbs, abs) {
  const rel = relative(rootAbs, abs);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}

function isExcepted(rel, rule) {
  const set = PUBLIC_CONTENT_EXCEPTIONS.get(normalizeRel(rel));
  return !!set && set.has(rule);
}

function newResult(boundary) {
  return { boundary, ok: false, findings: [], errors: [], stats: {} };
}

function addFinding(result, rule, rel, reason, detail) {
  const path = normalizeRel(rel);
  const finding = { rule, path, reason: String(reason) };
  if (detail) finding.detail = String(detail);
  result.findings.push(finding);
}

function addError(result, code, message) {
  result.errors.push({
    code,
    message: String(message ?? "unknown error").replace(/[\u0000-\u001f\u007f]+/g, " ").replace(/\s+/g, " ").trim().slice(0, 500),
  });
}

function finalizeResult(result) {
  const fmap = new Map();
  for (const f of result.findings) {
    const key = [f.rule, f.path, f.reason, f.detail ?? ""].join("\0");
    if (!fmap.has(key)) fmap.set(key, f);
  }
  result.findings = [...fmap.values()].sort((a, b) => {
    for (const k of ["path", "rule", "reason", "detail"]) {
      const av = a[k] ?? "";
      const bv = b[k] ?? "";
      if (av < bv) return -1;
      if (av > bv) return 1;
    }
    return 0;
  });
  const emap = new Map();
  for (const e of result.errors) emap.set(`${e.code}\0${e.message}`, e);
  result.errors = [...emap.values()].sort((a, b) => {
    if (a.code < b.code) return -1;
    if (a.code > b.code) return 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });
  result.ok = result.findings.length === 0 && result.errors.length === 0;
  return result;
}

function pathFindings(result, rel) {
  const norm = normalizeRel(rel);
  if (!isSafeRelative(norm)) {
    addFinding(result, "unsafe-path", norm, "path is absolute or traverses outside the repository");
    return;
  }
  const segments = norm.split("/").filter(Boolean);
  const lower = segments.map((s) => s.toLowerCase());
  const base = lower[lower.length - 1] ?? "";

  for (const seg of lower) {
    if (FORBIDDEN_DIR_SEGMENTS.has(seg)) {
      addFinding(result, "private-path", norm, `forbidden private directory/file segment "${seg}"`);
      break;
    }
  }

  for (const r of BASENAME_RULES) {
    if (r.re.test(base)) addFinding(result, r.rule, norm, r.reason);
  }

  const ext = extname(base);
  if (SECRET_EXTENSIONS.has(ext) || SECRET_BASENAMES.has(base)) {
    addFinding(result, "secret-artifact", norm, `sensitive credential/key artifact (${base})`);
  }
  if (base === ".env" || (base.startsWith(".env.") && base !== ".env.example")) {
    addFinding(result, "secret-artifact", norm, "environment credential file must stay outside the public tree");
  }
}

function scanContent(result, rel, text, { dynamicCopyScript = false } = {}) {
  const norm = normalizeRel(rel);
  const ext = extname(norm).toLowerCase();
  const emit = (rule, reason) => {
    if (!isExcepted(norm, rule)) addFinding(result, rule, norm, reason);
  };

  if (PRIVATE_KEY_HEADER_RE.test(text)) {
    emit("private-key-material", "holder of an embedded private key block");
  }
  if (MINISIGN_SECRET_RE.test(text)) {
    emit("private-key-material", "minisign secret-key material");
  }
  if (AGE_SECRET_RE.test(text) || TOKEN_SHAPE_RE.test(text) || NPM_AUTH_TOKEN_RE.test(text)) {
    emit("credential-material", "credential/token shape detected");
  }
  if (SECRET_ASSIGN_RE.test(text)) {
    emit("credential-material", "secret-like assignment with a long literal value");
  }

  // Implementation signatures are checked in every text file, regardless of
  // extension: a misleading extension must not hide private implementation.
  const cleaned = text.replace(/SPDX-License-Identifier:[^\n]*/g, "");
  if (LICENSE_IMPL_STANDALONE_RE.test(cleaned)) {
    emit("private-license-code", "proprietary license issuance/verification implementation signature");
  } else if (LICENSE_CONTEXT_RE.test(cleaned) && LICENSE_CRYPTO_RE.test(cleaned)) {
    emit("private-license-code", "license implementation with cryptographic signing/verification");
  }
  if (PROPRIETARY_REPORT_RE.test(cleaned)) {
    emit("private-report-code", "private commercial report generation/delivery implementation signature");
  }
  if (RECEIVER_IMPL_RE.test(cleaned)) {
    emit("private-receiver-code", "private enterprise or fleet receiver implementation signature");
  }

  if (DOCUMENT_EXTENSIONS.has(ext)) {
    if (CLASSIFICATION_BANNER_RE.test(text)) {
      emit("private-document", "confidential or internal classification banner");
    }
    if (PRICING_HEADING_RE.test(text) || PRICING_FIELD_RE.test(text) || PRICING_TABLE_RE.test(text)) {
      emit("private-document", "pricing or strategy document shape");
    }
    if (CLIENT_DOC_RE.test(text)) {
      emit("private-document", "commercial client document shape");
    }
  }

  if (dynamicCopyScript && FORBIDDEN_PATH_REF_RE.test(text)) {
    emit("forbidden-resource-reference", "build or packaging script references a private path");
  }
}

function readHeadBuffer(abs, bytes = 8192) {
  const fd = openSync(abs, "r");
  try {
    const size = statSync(abs).size;
    const want = Math.min(bytes, size);
    const buf = Buffer.alloc(want);
    const got = readSync(fd, buf, 0, want, 0);
    return buf.subarray(0, got);
  } finally {
    closeSync(fd);
  }
}

function readTextForScan(abs) {
  const size = statSync(abs).size;
  if (size === 0) return "";
  const head = readHeadBuffer(abs, 8192);
  if (head.includes(0)) return null; // binary: path rules still apply
  return readFileSync(abs, "utf8");
}

function scanPathEntry(result, rootAbs, rel, options = {}) {
  const norm = normalizeRel(rel);
  pathFindings(result, norm);
  if (!isSafeRelative(norm)) return;
  const abs = resolve(rootAbs, norm);
  if (!isInside(rootAbs, abs)) {
    addFinding(result, "unsafe-path", norm, "path escapes the repository root");
    return;
  }
  let lst;
  try {
    lst = lstatSync(abs);
  } catch (err) {
    addError(result, "MISSING_FILE", `${norm}: ${err.code || err.message}`);
    return;
  }
  if (lst.isSymbolicLink()) {
    let target;
    try {
      target = readlinkSync(abs);
    } catch (err) {
      addError(result, "SYMLINK_UNREADABLE", `${norm}: ${err.message}`);
      return;
    }
    if (isAbsolute(target)) {
      addFinding(result, "symlink-outside-root", norm, "symlink uses an absolute target");
    } else {
      const targetAbs = resolve(dirname(abs), target);
      if (!isInside(rootAbs, targetAbs)) {
        addFinding(result, "symlink-outside-root", norm, "symlink target escapes the repository root");
      } else {
        const targetRel = normalizeRel(relative(rootAbs, targetAbs));
        const targetFindings = newResult("symlink-target");
        pathFindings(targetFindings, targetRel);
        for (const f of targetFindings.findings) {
          addFinding(result, f.rule, norm, `symlink target ${targetRel}: ${f.reason}`);
        }
      }
    }
    // Inspect the link target text for credential/key shapes, never follow it.
    scanContent(result, norm, target, options);
    return;
  }
  if (!lst.isFile()) {
    addError(result, "UNSUPPORTED_FILE", `${norm}: not a regular file or symlink`);
    return;
  }
  const text = readTextForScan(abs);
  if (text !== null) scanContent(result, norm, text, options);
  result.stats.scannedFiles = (result.stats.scannedFiles ?? 0) + 1;
}

function walkFiles(rootAbs, relDir, out = []) {
  const absDir = resolve(rootAbs, relDir);
  let entries;
  try {
    entries = readdirSync(absDir, { withFileTypes: true });
  } catch (err) {
    throw new ScanError("DIRECTORY_UNREADABLE", `cannot read ${normalizeRel(relDir)}: ${err.message}`);
  }
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const e of entries) {
    const rel = normalizeRel(relDir ? `${relDir}/${e.name}` : e.name);
    if (e.isDirectory()) {
      walkFiles(rootAbs, rel, out);
    } else {
      out.push(rel);
    }
  }
  return out;
}

function sansControl(value) {
  return String(value).replace(/[\u0000-\u001f\u007f]/g, (c) => {
    if (c === "\n") return "\\n";
    if (c === "\r") return "\\r";
    if (c === "\t") return "\\t";
    return `\\x${c.charCodeAt(0).toString(16).padStart(2, "0")}`;
  });
}

// ---------------------------------------------------------------------------
// Git boundary
// ---------------------------------------------------------------------------

function runGit(root, args, { encoding = "utf8", input } = {}) {
  const res = spawnSync("git", ["-C", root, ...args], {
    encoding: encoding === "buffer" ? undefined : encoding,
    input,
    maxBuffer: 256 * 1024 * 1024,
    env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" },
  });
  if (res.error) {
    throw new ScanError("MISSING_DEPENDENCY", `git is unavailable: ${res.error.code || res.error.message}`);
  }
  if (res.status !== 0) {
    const errText = Buffer.isBuffer(res.stderr) ? res.stderr.toString("utf8") : String(res.stderr || "");
    throw new ScanError("GIT_FAILED", `git ${args[0]} failed: ${errText.trim().split("\n").slice(-1)[0] || "exit " + res.status}`);
  }
  return res.stdout;
}

function assertGitTopLevel(root) {
  const abs = resolve(root);
  if (!existsSync(abs)) throw new ScanError("ROOT_MISSING", `root does not exist: ${root}`);
  const top = String(runGit(abs, ["rev-parse", "--show-toplevel"])).trim();
  if (!top) throw new ScanError("NOT_A_GIT_REPOSITORY", "not inside a Git work tree");
  let realTop;
  let realRoot;
  try {
    realTop = realpathSync(top);
    realRoot = realpathSync(abs);
  } catch (err) {
    throw new ScanError("ROOT_UNREADABLE", err.message);
  }
  if (realTop !== realRoot) {
    throw new ScanError("ROOT_NOT_TOP_LEVEL", `--root must be the repository top level (resolved to ${realTop})`);
  }
}

function parseIndexEntries(root) {
  const raw = runGit(root, ["ls-files", "--stage", "-z"], { encoding: "buffer" });
  const entries = new Map();
  for (const record of raw.toString("utf8").split("\0")) {
    if (!record) continue;
    const tab = record.indexOf("\t");
    if (tab < 0) throw new ScanError("GIT_INDEX_MALFORMED", "index entry has no path separator");
    const meta = record.slice(0, tab).trim().split(/\s+/);
    const path = record.slice(tab + 1);
    if (meta.length !== 3) throw new ScanError("GIT_INDEX_MALFORMED", `malformed index metadata for ${path}`);
    const [mode, oid, stage] = meta;
    if (stage !== "0") throw new ScanError("GIT_INDEX_UNMERGED", `unmerged index entry: ${path}`);
    if (!isSafeRelative(path)) throw new ScanError("UNSAFE_PATH", `unsafe Git path: ${JSON.stringify(path)}`);
    entries.set(path, { mode, oid });
  }
  return entries;
}

function readGitBlob(root, oid) {
  const buf = runGit(root, ["cat-file", "blob", oid], { encoding: "buffer" });
  return Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
}

function parseStagedDiff(root) {
  const raw = runGit(root, [
    "diff", "--cached", "--name-status", "-z",
    "--find-renames=50%", "--find-copies=50%",
  ], { encoding: "buffer" });
  const tokens = raw.toString("utf8").split("\0");
  const records = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const status = tokens[i];
    if (!status) continue;
    if (status.startsWith("R") || status.startsWith("C")) {
      const oldPath = tokens[i + 1];
      const newPath = tokens[i + 2];
      i += 2;
      if (!newPath) throw new ScanError("GIT_DIFF_MALFORMED", "rename/copy record missing destination path");
      records.push({ status, path: newPath, oldPath });
    } else {
      const path = tokens[i + 1];
      i += 1;
      if (!path) throw new ScanError("GIT_DIFF_MALFORMED", "diff record missing path");
      records.push({ status, path });
    }
  }
  return records;
}

export function runRepositoryScan({ root = DEFAULT_ROOT } = {}) {
  const result = newResult("repository");
  try {
    const absRoot = resolve(root);
    assertGitTopLevel(absRoot);
    const raw = runGit(absRoot, ["ls-files", "-z"], { encoding: "buffer" });
    const paths = raw.toString("utf8").split("\0").filter(Boolean).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const rel of paths) scanPathEntry(result, absRoot, rel);
    result.stats.trackedFiles = paths.length;
  } catch (err) {
    if (err instanceof ScanError) addError(result, err.code, err.message);
    else addError(result, "SCAN_FAILED", err?.message || String(err));
  }
  return finalizeResult(result);
}

export function runStagedScan({ root = DEFAULT_ROOT } = {}) {
  const result = newResult("staged");
  try {
    const absRoot = resolve(root);
    assertGitTopLevel(absRoot);
    const index = parseIndexEntries(absRoot);
    const changed = parseStagedDiff(absRoot);
    const renamedFrom = new Map();
    for (const rec of changed) {
      if ((rec.status.startsWith("R") || rec.status.startsWith("C")) && rec.oldPath) {
        renamedFrom.set(rec.path, rec.oldPath);
      }
    }
    const paths = [...index.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const rel of paths) {
      const entry = index.get(rel);
      if (entry.mode === "160000") {
        addError(result, "UNSUPPORTED_GITLINK", `${rel}: submodule entries cannot be audited automatically`);
        continue;
      }
      const before = result.findings.length;
      pathFindings(result, rel);
      let buf;
      try {
        buf = readGitBlob(absRoot, entry.oid);
      } catch (err) {
        addError(result, err.code || "GIT_BLOB_UNREADABLE", `${rel}: ${err.message}`);
        continue;
      }
      if (entry.mode === "120000") {
        const target = buf.toString("utf8");
        // Symlink entries store the target path, not file contents.
        const absTarget = resolve(dirname(resolve(absRoot, rel)), target);
        if (isAbsolute(target)) {
          addFinding(result, "symlink-outside-root", rel, "symlink uses an absolute target");
        } else if (!isInside(absRoot, absTarget)) {
          addFinding(result, "symlink-outside-root", rel, "symlink target escapes the repository root");
        } else {
          const targetRel = normalizeRel(relative(absRoot, absTarget));
          const targetFindings = newResult("symlink-target");
          pathFindings(targetFindings, targetRel);
          for (const f of targetFindings.findings) {
            addFinding(result, f.rule, rel, `symlink target ${targetRel}: ${f.reason}`);
          }
        }
        scanContent(result, rel, target);
      } else if (!buf.includes(0)) {
        scanContent(result, rel, buf.toString("utf8"));
      }
      if (renamedFrom.has(rel)) {
        for (let i = before; i < result.findings.length; i += 1) {
          if (!result.findings[i].detail) result.findings[i].detail = `staged rename from ${renamedFrom.get(rel)}`;
        }
      }
      result.stats.scannedFiles = (result.stats.scannedFiles ?? 0) + 1;
    }
    result.stats.stagedChanged = changed.length;
  } catch (err) {
    if (err instanceof ScanError) addError(result, err.code, err.message);
    else addError(result, "SCAN_FAILED", err?.message || String(err));
  }
  return finalizeResult(result);
}

// ---------------------------------------------------------------------------
// npm distribution boundary
// ---------------------------------------------------------------------------

function globToRegExp(pattern) {
  if (/[{}[\]]/.test(pattern)) {
    throw new ScanError("UNSUPPORTED_PATTERN", `unsupported glob syntax in package pattern: ${pattern}`);
  }
  let out = "^";
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === "*") {
      if (pattern[i + 1] === "*") {
        i += 1;
        if (pattern[i + 1] === "/") i += 1;
        out += ".*";
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else {
      out += ch.replace(/[.+^${}()|\\]/g, "\\$&");
    }
  }
  out += "$";
  return new RegExp(out);
}

function patternCoversPath(entryPattern, rel) {
  const pat = normalizeRel(entryPattern).replace(/\/+$/, "");
  if (!pat) return false;
  if (/[*?]/.test(pat)) return globToRegExp(pat).test(rel);
  return rel === pat || rel.startsWith(`${pat}/`);
}

function filesEntryCovers(rel, files) {
  let included = false;
  for (const raw of files) {
    const entry = normalizeRel(raw);
    if (entry.startsWith("!")) {
      if (patternCoversPath(entry.slice(1), rel)) included = false;
    } else if (patternCoversPath(entry, rel)) {
      included = true;
    }
  }
  return included;
}

function parseNpmPackOutput(stdout) {
  let parsed;
  try {
    parsed = JSON.parse(String(stdout).trim());
  } catch (err) {
    throw new ScanError("NPM_PACK_UNREADABLE", `npm pack did not return valid JSON: ${err.message}`);
  }
  const entries = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object" ? Object.values(parsed) : [];
  if (entries.length === 0) throw new ScanError("NPM_PACK_UNREADABLE", "npm pack returned no package metadata");
  const files = new Set();
  for (const entry of entries) {
    if (!entry || typeof entry !== "object" || !Array.isArray(entry.files) || entry.files.length === 0) {
      throw new ScanError("NPM_PACK_UNREADABLE", "npm pack metadata is missing the packaged file list");
    }
    for (const f of entry.files) {
      const p = typeof f === "string" ? f : f && typeof f === "object" ? f.path : null;
      if (typeof p !== "string" || !p) {
        throw new ScanError("NPM_PACK_UNREADABLE", "npm pack file entry has no path");
      }
      const norm = normalizeRel(p);
      if (!isSafeRelative(norm)) throw new ScanError("UNSAFE_PATH", `npm pack listed unsafe path ${JSON.stringify(p)}`);
      files.add(norm);
    }
  }
  return [...files].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function parseNpmPackJson(stdout) {
  return parseNpmPackOutput(stdout);
}

function packageRootForbidden(rel) {
  const first = normalizeRel(rel).split("/")[0];
  return new Set([
    ".git",
    ".github",
    ".obsidian",
    "node_modules",
    "scripts",
    "src-tauri",
    "tests",
  ]).has(first);
}

export function runNpmScan({ root = DEFAULT_ROOT, npmCommand = "npm" } = {}) {
  const result = newResult("npm");
  try {
    const absRoot = resolve(root);
    if (!existsSync(absRoot)) throw new ScanError("ROOT_MISSING", `root does not exist: ${root}`);
    const pkgPath = join(absRoot, "package.json");
    if (!existsSync(pkgPath)) throw new ScanError("PACKAGE_JSON_MISSING", "package.json is missing");
    let pkg;
    try {
      pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
    } catch (err) {
      throw new ScanError("PACKAGE_JSON_INVALID", `package.json is malformed: ${err.message}`);
    }
    if (!pkg || typeof pkg !== "object" || Array.isArray(pkg)) {
      throw new ScanError("PACKAGE_JSON_INVALID", "package.json must be a JSON object");
    }
    if (!Array.isArray(pkg.files) || pkg.files.length === 0 || !pkg.files.every((f) => typeof f === "string" && f.trim() !== "")) {
      throw new ScanError("PACKAGE_FILES_INVALID", "package.json#files must be a non-empty array of path patterns");
    }
    for (const entry of pkg.files) {
      const p = normalizeRel(entry.replace(/^!/, ""));
      if (!isSafeRelative(p)) throw new ScanError("PACKAGE_FILES_INVALID", `package.json#files contains unsafe path ${JSON.stringify(entry)}`);
    }

    const pack = spawnSync(npmCommand, ["pack", "--dry-run", "--json"], {
      cwd: absRoot,
      encoding: "utf8",
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env },
    });
    if (pack.error) {
      throw new ScanError("MISSING_DEPENDENCY", `npm is unavailable (${pack.error.code || pack.error.message})`);
    }
    if (pack.status !== 0) {
      const line = String(pack.stderr || pack.stdout || "").trim().split("\n").slice(-1)[0] || `exit ${pack.status}`;
      throw new ScanError("NPM_PACK_FAILED", `npm pack failed: ${line}`);
    }
    const packed = parseNpmPackOutput(pack.stdout);
    result.stats.packedFiles = packed.length;

    const packedSet = new Set(packed);
    const binPaths = typeof pkg.bin === "string" ? [pkg.bin] : pkg.bin && typeof pkg.bin === "object" ? Object.values(pkg.bin) : [];
    for (const binPath of binPaths) {
      if (typeof binPath !== "string" || !packedSet.has(normalizeRel(binPath))) {
        addFinding(result, "community-content-missing", String(binPath), "declared CLI executable is missing from the npm package");
      }
    }
    for (const required of ["package.json", "src-gui/index.html", "src/cli.js", "src/checks/index.js"]) {
      if (!packedSet.has(required)) {
        addFinding(result, "community-content-missing", required, "required Community CLI/GUI/diagnostic file is missing from the npm package");
      }
    }
    if (!packed.some((p) => /^src\/checks\/[^/]+\.js$/.test(p) && !["index.js", "define.js", "shared.js"].includes(basename(p)))) {
      addFinding(result, "community-content-missing", "src/checks", "no Community diagnostic check modules are present in the npm package");
    }

    for (const rel of packed) {
      if (packageRootForbidden(rel)) {
        addFinding(result, "unexpected-package-entry", rel, "unexpected non-Community top-level path in npm package");
      }
      if (!filesEntryCovers(rel, pkg.files) && !IMPLICIT_NPM_FILES.some((re) => re.test(rel))) {
        addFinding(result, "unexpected-package-entry", rel, "packed file is not covered by package.json#files");
      }
      scanPathEntry(result, absRoot, rel);
    }
  } catch (err) {
    if (err instanceof ScanError) addError(result, err.code, err.message);
    else addError(result, "SCAN_FAILED", err?.message || String(err));
  }
  return finalizeResult(result);
}

// ---------------------------------------------------------------------------
// Tauri desktop resource boundary
// ---------------------------------------------------------------------------

function expandTauriPattern(result, rootAbs, configDir, pattern) {
  if (typeof pattern !== "string" || pattern.trim() === "") {
    addError(result, "TAURI_CONFIG_INVALID", "Tauri resource pattern must be a non-empty string");
    return [];
  }
  if (isAbsolute(pattern)) {
    addFinding(result, "resource-outside-root", pattern, "Tauri resource path must be relative to the project");
    return [];
  }
  const normalized = normalizeRel(relative(rootAbs, resolve(configDir, pattern)));
  if (!isSafeRelative(normalized)) {
    addFinding(result, "resource-outside-root", pattern, "Tauri resource path escapes the repository root");
    return [];
  }
  if (/[{}[\]]/.test(pattern)) {
    addError(result, "UNSUPPORTED_PATTERN", `unsupported glob syntax in Tauri resource: ${pattern}`);
    return [];
  }
  const hasMagic = /[*?]/.test(normalized);
  if (hasMagic) {
    const parts = normalized.split("/");
    const firstMagic = parts.findIndex((s) => /[*?]/.test(s));
    const baseRel = parts.slice(0, firstMagic).join("/") || ".";
    if (baseRel === "." || baseRel === "") {
      addError(result, "TAURI_CONFIG_INVALID", `Tauri resource glob cannot start at the repository root: ${pattern}`);
      return [];
    }
    const baseAbs = resolve(rootAbs, baseRel);
    if (!isInside(rootAbs, baseAbs) || !existsSync(baseAbs)) {
      addError(result, "TAURI_RESOURCE_MISSING", `Tauri resource glob base is missing: ${pattern}`);
      return [];
    }
    if (!isInside(rootAbs, realpathSync(baseAbs))) {
      addError(result, "TAURI_RESOURCE_OUTSIDE_ROOT", `Tauri resource glob base resolves outside the repository: ${pattern}`);
      return [];
    }
    const re = globToRegExp(normalized);
    const candidates = [];
    const walkBase = (relDir) => {
      const absDir = resolve(rootAbs, relDir);
      const entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      for (const e of entries) {
        const rel = normalizeRel(relDir ? `${relDir}/${e.name}` : e.name);
        if (e.isDirectory()) walkBase(rel);
        else if (re.test(rel)) candidates.push(rel);
      }
    };
    walkBase(baseRel === "." ? "" : baseRel);
    if (candidates.length === 0) {
      addError(result, "TAURI_RESOURCE_MATCH_EMPTY", `Tauri resource pattern matched no files: ${pattern}`);
      return [];
    }
    return candidates;
  }
  const rel = normalized;
  if (rel === "") {
    addError(result, "TAURI_CONFIG_INVALID", "Tauri resource cannot be the repository root directory");
    return [];
  }
  const abs = resolve(rootAbs, rel);
  if (!existsSync(abs)) {
    if (rel === "src-tauri/runtime/node") {
      const producer = join(rootAbs, "scripts", "fetch-node-runtime.mjs");
      if (existsSync(producer) && readFileSync(producer, "utf8").includes("runtime/node")) {
        result.stats.generatedResources = (result.stats.generatedResources ?? 0) + 1;
        return [];
      }
      addError(result, "TAURI_RESOURCE_MISSING", `generated runtime resource has no validated producer: ${pattern}`);
      return [];
    }
    addError(result, "TAURI_RESOURCE_MISSING", `Tauri resource is missing: ${pattern}`);
    return [];
  }
  let lst;
  try {
    lst = lstatSync(abs);
  } catch (err) {
    addError(result, "TAURI_RESOURCE_MISSING", `${pattern}: ${err.message}`);
    return [];
  }
  if (lst.isDirectory()) return walkFiles(rootAbs, rel);
  return [rel];
}

function addTauriSourceFile(files, rootAbs, configDir, pattern, result, { optional = false } = {}) {
  if (typeof pattern !== "string" || pattern.trim() === "") {
    addError(result, "TAURI_CONFIG_INVALID", "Tauri bundle source path must be a non-empty string");
    return;
  }
  if (isAbsolute(pattern)) {
    addFinding(result, "resource-outside-root", pattern, "Tauri desktop asset path must be relative to the project");
    return;
  }
  const rel = normalizeRel(relative(rootAbs, resolve(configDir, pattern)));
  if (!isSafeRelative(rel)) {
    addFinding(result, "resource-outside-root", pattern, "Tauri desktop asset path escapes the repository root");
    return;
  }
  const abs = resolve(rootAbs, rel);
  if (!existsSync(abs)) {
    if (!optional) addError(result, "TAURI_ASSET_MISSING", `Tauri desktop asset is missing: ${pattern}`);
    return;
  }
  let lst;
  try {
    lst = lstatSync(abs);
  } catch (err) {
    if (!optional) addError(result, "TAURI_ASSET_MISSING", `${pattern}: ${err.message}`);
    return;
  }
  if (lst.isDirectory()) {
    for (const f of walkFiles(rootAbs, rel)) files.add(f);
  } else {
    files.add(rel);
  }
}

function validDestination(dest, result) {
  if (typeof dest !== "string" || dest.trim() === "") {
    addError(result, "TAURI_CONFIG_INVALID", "Tauri resource destination must be a non-empty string");
    return;
  }
  if (isAbsolute(dest)) {
    addFinding(result, "resource-destination-private", dest, "Tauri resource destination must be relative");
    return;
  }
  const norm = normalizeRel(dest);
  if (!isSafeRelative(norm)) {
    addFinding(result, "resource-destination-private", dest, "Tauri resource destination traverses outside the bundle");
    return;
  }
  pathFindings(result, norm);
}

function parseTauriConfig(rootAbs) {
  const configPath = join(rootAbs, "src-tauri", "tauri.conf.json");
  if (!existsSync(configPath)) throw new ScanError("TAURI_CONFIG_MISSING", "src-tauri/tauri.conf.json is missing");
  let text;
  try {
    text = readFileSync(configPath, "utf8");
  } catch (err) {
    throw new ScanError("TAURI_CONFIG_UNREADABLE", `cannot read tauri.conf.json: ${err.message}`);
  }
  let conf;
  try {
    conf = JSON.parse(text);
  } catch (err) {
    throw new ScanError("TAURI_CONFIG_INVALID", `tauri.conf.json is malformed JSON: ${err.message}`);
  }
  if (!conf || typeof conf !== "object" || Array.isArray(conf)) {
    throw new ScanError("TAURI_CONFIG_INVALID", "tauri.conf.json must be a JSON object");
  }
  return { conf, configPath, configDir: dirname(configPath), configRel: "src-tauri/tauri.conf.json" };
}

export function runTauriScan({ root = DEFAULT_ROOT } = {}) {
  const result = newResult("tauri");
  try {
    const absRoot = resolve(root);
    if (!existsSync(absRoot)) throw new ScanError("ROOT_MISSING", `root does not exist: ${root}`);
    const { conf, configDir, configRel } = parseTauriConfig(absRoot);
    const files = new Set();
    const dynamicCopyScripts = new Set();

    // The config file itself.
    files.add(configRel);

    // frontendDist is bundled into the desktop app even though it is not in
    // bundle.resources. Walk that directory only.
    const dist = conf.build && conf.build.frontendDist;
    if (typeof dist !== "string" || dist.trim() === "") {
      throw new ScanError("TAURI_CONFIG_INVALID", "build.frontendDist must be a non-empty string");
    }
    if (isAbsolute(dist)) throw new ScanError("TAURI_CONFIG_INVALID", "build.frontendDist must be relative");
    const distRel = normalizeRel(relative(absRoot, resolve(configDir, dist)));
    if (!isSafeRelative(distRel) || distRel === "") {
      throw new ScanError("TAURI_CONFIG_INVALID", "build.frontendDist must be a relative subdirectory inside the repository");
    }
    const distAbs = resolve(absRoot, distRel);
    if (!existsSync(distAbs) || !statSync(distAbs).isDirectory()) {
      throw new ScanError("TAURI_FRONTEND_MISSING", `frontendDist directory is missing: ${dist}`);
    }
    if (!isInside(absRoot, realpathSync(distAbs))) {
      throw new ScanError("TAURI_CONFIG_INVALID", "build.frontendDist resolves outside the repository root");
    }
    for (const f of walkFiles(absRoot, distRel)) files.add(f);

    // bundle.resources supports array or source→destination object.
    const resources = conf.bundle?.resources;
    if (resources !== undefined) {
      if (Array.isArray(resources)) {
        for (const source of resources) {
          if (typeof source !== "string") {
            addError(result, "TAURI_CONFIG_INVALID", "Tauri resource array entries must be strings");
            continue;
          }
          for (const rel of expandTauriPattern(result, absRoot, configDir, source)) files.add(rel);
        }
      } else if (resources && typeof resources === "object") {
        for (const [source, dest] of Object.entries(resources)) {
          for (const rel of expandTauriPattern(result, absRoot, configDir, source)) files.add(rel);
          validDestination(dest, result);
        }
      } else {
        addError(result, "TAURI_CONFIG_INVALID", "bundle.resources must be an array or object");
      }
    }

    // Icons and Linux packaging assets.
    const icons = conf.bundle?.icon;
    if (icons !== undefined) {
      if (!Array.isArray(icons)) addError(result, "TAURI_CONFIG_INVALID", "bundle.icon must be an array");
      else for (const icon of icons) addTauriSourceFile(files, absRoot, configDir, icon, result);
    }
    const linux = conf.bundle?.linux;
    if (linux && typeof linux === "object") {
      for (const target of ["deb", "rpm", "appimage"]) {
        const entry = linux[target];
        if (!entry || typeof entry !== "object") continue;
        if (entry.desktopTemplate !== undefined) {
          addTauriSourceFile(files, absRoot, configDir, entry.desktopTemplate, result);
        }
        if (entry.files !== undefined) {
          if (!entry.files || typeof entry.files !== "object" || Array.isArray(entry.files)) {
            addError(result, "TAURI_CONFIG_INVALID", `bundle.linux.${target}.files must be an object`);
          } else {
            for (const source of Object.values(entry.files)) {
              addTauriSourceFile(files, absRoot, configDir, source, result);
            }
          }
        }
      }
    }

    // Files that are compiled into the desktop shell.
    for (const rel of ["src-tauri/build.rs", "src-tauri/Cargo.toml"]) {
      addTauriSourceFile(files, absRoot, configDir, `../${rel}`, result, { optional: true });
    }
    for (const rel of ["src-tauri/src", "src-tauri/capabilities"]) {
      const abs = join(absRoot, rel);
      if (existsSync(abs)) for (const f of walkFiles(absRoot, rel)) files.add(f);
    }

    // Build/packaging scripts (including our own scanner; rules must be clean
    // on them) and packaging metadata that can copy resources dynamically.
    for (const relDir of ["scripts", "packaging"]) {
      const abs = join(absRoot, relDir);
      if (existsSync(abs)) {
        for (const f of walkFiles(absRoot, relDir)) {
          files.add(f);
          dynamicCopyScripts.add(f);
        }
      }
    }
    for (const rel of ["package.json", "src-tauri/build.rs"]) {
      if (files.has(rel)) dynamicCopyScripts.add(rel);
    }

    for (const rel of [...files].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))) {
      scanPathEntry(result, absRoot, rel, { dynamicCopyScript: dynamicCopyScripts.has(rel) });
    }
    result.stats.inspectedFiles = files.size;
  } catch (err) {
    if (err instanceof ScanError) addError(result, err.code, err.message);
    else addError(result, "SCAN_FAILED", err?.message || String(err));
  }
  return finalizeResult(result);
}

// ---------------------------------------------------------------------------
// Self-test
// ---------------------------------------------------------------------------

function syntheticContent(parts) {
  return parts.join("");
}

export function runSelfTest() {
  const cases = [];
  const probe = (name, rel, content, expectRule, opts = {}) => {
    const res = newResult("self-test");
    scanPathEntryFromContent(res, rel, content, opts);
    const hit = expectRule ? res.findings.some((f) => f.rule === expectRule) : res.findings.length === 0;
    cases.push({ name, ok: hit, findings: res.findings });
  };

  const keyMaterial = syntheticContent(["-----BEGIN ", "PRIVATE KEY-----", "\nsynthetic-not-a-key\n", "-----END PRIVATE KEY-----"]);
  probe("allows public Pro API loader", "src/pro.js", "export const PRO_API_VERSION = 1;\nexport function init(core) { return { checks: [], licensing: {} }; }\n", null);
  probe("allows public licensing relay", "src/license.js", "export const PRO_ENTITLEMENTS = Object.freeze({ ALERTING: 'alerting' });\nexport function isPro() { return false; }\n", null);
  probe("allows public fleet client", "src/fleet.js", "export async function pushReport(url, data) { return fetch(url, { method: 'POST' }); }\n", null);
  probe("allows public documentation mentioning tiers", "docs/overview.md", "# LinVisor\n\nPro, Business and Enterprise editions are described separately.\n", null);
  probe("allows empty file", "src/empty.js", "", null);
  probe("rejects private directory", syntheticContent(["src/", "business", "/client.js"]), "export const x = 1;\n", "private-path");
  probe("rejects proprietary license implementation", "src/feature.js", syntheticContent(["export function issue", "License() { return ", "'", "create", "Hmac", "'; }\n"]), "private-license-code");
  probe("rejects commercial report implementation", "src/feature.js", syntheticContent(["export function generate", "Client", "Report() { return null; }\n"]), "private-report-code");
  probe("rejects enterprise receiver implementation", "src/feature.js", syntheticContent(["export function create", "Enterprise", "Receiver() { return null; }\n"]), "private-receiver-code");
  probe("rejects private key material", "assets/notes.txt", keyMaterial, "private-key-material");
  probe("rejects internal pricing document", "docs/notes.md", syntheticContent(["# Internal ", "pricing", "\nPro: $99 per seat\n"]), "private-document");
  probe("rejects private filename", "docs/pricing.md", "# Notes\n", "private-artifact-filename");
  probe("rejects credential artifact extension", "config/service.key", "placeholder\n", "secret-artifact");

  const failed = cases.filter((c) => !c.ok);
  return { ok: failed.length === 0, cases, failed };
}

function scanPathEntryFromContent(result, rel, text, opts = {}) {
  pathFindings(result, rel);
  scanContent(result, rel, String(text ?? ""), opts);
  return result;
}

// ---------------------------------------------------------------------------
// CLI formatting helper (also used by tests)
// ---------------------------------------------------------------------------

export function combineResults(results) {
  const findings = results.flatMap((r) => r.findings.map((f) => ({ ...f, boundary: r.boundary })));
  const errors = results.flatMap((r) => r.errors.map((e) => ({ ...e, boundary: r.boundary })));
  findings.sort((a, b) => {
    if (a.boundary < b.boundary) return -1;
    if (a.boundary > b.boundary) return 1;
    if (a.path < b.path) return -1;
    if (a.path > b.path) return 1;
    if (a.rule < b.rule) return -1;
    if (a.rule > b.rule) return 1;
    return a.reason < b.reason ? -1 : a.reason > b.reason ? 1 : 0;
  });
  errors.sort((a, b) => {
    if (a.boundary < b.boundary) return -1;
    if (a.boundary > b.boundary) return 1;
    if (a.code < b.code) return -1;
    if (a.code > b.code) return 1;
    return a.message < b.message ? -1 : a.message > b.message ? 1 : 0;
  });
  return {
    ok: errors.length === 0 && findings.length === 0,
    exitCode: errors.length > 0 ? EXIT_ERROR : findings.length > 0 ? EXIT_VIOLATION : EXIT_CLEAN,
    findings,
    errors,
    results,
  };
}

export function formatFindings(combined) {
  const lines = [];
  for (const e of combined.errors) lines.push(`ERROR [${e.boundary}/${e.code}] ${e.message}`);
  for (const f of combined.findings) lines.push(`VIOLATION [${f.boundary}/${f.rule}] ${sansControl(f.path)}: ${f.reason}${f.detail ? ` (${f.detail})` : ""}`);
  return lines;
}

export function formatSummary(combined) {
  const lines = [];
  for (const r of combined.results) {
    const extra = r.stats?.trackedFiles !== undefined
      ? ` (${r.stats.trackedFiles} tracked files)`
      : r.stats?.packedFiles !== undefined
        ? ` (${r.stats.packedFiles} packed files)`
        : r.stats?.inspectedFiles !== undefined
          ? ` (${r.stats.inspectedFiles} files inspected)`
          : r.stats?.scannedFiles !== undefined
            ? ` (${r.stats.scannedFiles} files scanned)`
            : "";
    const status = r.ok ? "clean" : r.errors.length ? "error" : "violations";
    lines.push(`public-boundary: ${r.boundary} ${status}${extra}`);
  }
  return lines;
}

export { ScanError };
