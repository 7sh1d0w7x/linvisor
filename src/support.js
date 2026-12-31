// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Support bundle — a single, privacy-safe JSON file a user can attach to a
 * forum post, GitHub issue, or support ticket when asking for help. It is the
 * read-only mirror of a normal run plus a short history tail, with
 * high-confidence credentials redacted.
 *
 * What is deliberately excluded (see PRIVACY_EXCLUDED): hostnames, usernames,
 * IP/MAC addresses, hardware serial numbers, and file contents. The `system`
 * block only ever carries the normalized, already-public distro fields, and
 * any IPv4/IPv6 literal in finding text is redacted before the bundle is
 * written. IPs in `evidence`/`detail` are occasionally useful for debugging but
 * are never worth leaking — redact first, ask later. Credentials with a
 * recognizable shape (auth headers, URL userinfo, private-key blocks, common
 * token prefixes, labelled KEY=value assignments) are redacted too; an
 * unlabelled secret can still survive, which `privacy.warning` says out loud.
 *
 * Zero dependencies: plain node:fs + the package version. Writing is atomic
 * (temp file + rename) so a crash mid-write never leaves a half-written bundle.
 */
import { readFileSync } from "node:fs";
import os from "node:os";

import { atomicWrite } from "./fsx.js";
import { join } from "node:path";

const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

/** Fields we intentionally never put in a bundle, surfaced in `privacy.excluded`. */
export const PRIVACY_EXCLUDED = ["hostname", "username", "ip-address", "mac-address", "serial-number", "file-contents"];

/**
 * No pattern list can recognise a secret that has no shape: an unlabelled
 * password in a sentence, a token split across lines, or a credential in a
 * format we do not know. The bundle redacts what it can prove and says what it
 * cannot, instead of promising complete protection.
 */
export const PRIVACY_WARNING =
  "High-confidence credentials are redacted automatically: Authorization and Cookie headers, URL userinfo, private-key blocks, common API-token prefixes, and labelled KEY=value secrets. A secret without a recognizable shape can still survive. Read the file before sharing it.";

/**
 * Names too generic to redact: replacing "user" or "root" everywhere would
 * mangle ordinary prose ("the user closed the app") without protecting anyone.
 * A real hostname or account that happens to collide with one of these was
 * never identifying information to begin with.
 */
const GENERIC_IDENTITIES = new Set([
  "root", "user", "users", "admin", "administrator", "system", "daemon", "nobody",
  "localhost", "linux", "ubuntu", "debian", "fedora", "arch", "bazzite", "silverblue",
  "desktop", "laptop", "test", "guest", "pi", "me", "you",
]);

/**
 * The two names the scrubber can know for certain but the patterns above
 * cannot see: the machine's hostname and the account's username, wherever they
 * appear in free text (a unit name, a mount path outside /home, a log line).
 *
 * `avoid` carries the distro fields that legitimately belong in the bundle. On
 * a stock Bazzite the hostname is literally "bazzite", so redacting it would
 * rewrite the `distro` field into nonsense while leaking nothing — the distro
 * name is public. A hostname that is already part of the distro string is
 * therefore left alone.
 */
export function redactionTargets({ hostname = "", username = "", avoid = "" } = {}) {
  const avoidLc = String(avoid).toLowerCase();
  const usable = (s) => {
    const v = String(s || "").trim();
    if (v.length < 3) return false;
    const lc = v.toLowerCase();
    if (GENERIC_IDENTITIES.has(lc)) return false;
    if (avoidLc.includes(lc)) return false;
    return true;
  };
  return {
    hosts: usable(hostname) ? [String(hostname).trim()] : [],
    users: usable(username) ? [String(username).trim()] : [],
  };
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function applyTargets(text, targets) {
  let out = text;
  for (const h of targets?.hosts || []) out = out.replace(new RegExp(escapeRe(h), "gi"), "<host-redacted>");
  for (const u of targets?.users || []) out = out.replace(new RegExp(escapeRe(u), "gi"), "<user-redacted>");
  return out;
}

/** Number of past runs included in the bundle's `history` tail (codes only). */
export const BUNDLE_HISTORY_LIMIT = 5;

/**
 * High-confidence credential shapes. These are deliberately narrow: the bundle
 * must keep enough evidence to be useful, so only values that are labelled as
 * secrets, use a well-known token prefix, or appear in an auth header or URL
 * userinfo are removed. A secret with no recognizable shape can still survive;
 * see PRIVACY_WARNING.
 */
const SECRET_NAME =
  "[A-Za-z0-9_.-]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|AUTH[_-]?TOKEN|CONNECTION[_-]?STRING|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|MYSQL_PWD|REDISCLI_AUTH|DOCKER_AUTH_CONFIG)[A-Za-z0-9_.-]*";
const SECRET_NAME_ONLY =
  "(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CLIENT[_-]?SECRET|AUTH[_-]?TOKEN|CONNECTION[_-]?STRING|SIGNING[_-]?KEY|ENCRYPTION[_-]?KEY|MYSQL_PWD|REDISCLI_AUTH|DOCKER_AUTH_CONFIG)";
const SECRET_PLACEHOLDER = "<secret-redacted>";
const PRIVATE_KEY_BLOCK_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/g;
const PRIVATE_KEY_OPEN_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----[\s\S]*/g;
const JSON_HEADER_RE = /(["'](?:proxy-)?(?:authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|private-token|x-amz-security-token)["']\s*:\s*)(["'])[^"']*\2/gi;
const AUTH_HEADER_RE = /\b((?:proxy-)?authorization\s*:\s*)([^\r\n]*)/gi;
const COOKIE_HEADER_RE = /\b((?:set-)?cookie\s*:\s*)[^\r\n]*/gi;
const SENSITIVE_HEADER_RE = /\b((?:x-)?(?:api[-_]?key|auth[-_]?token|access[-_]?token|private-token|x-amz-security-token)\s*:\s*)[^\r\n]*/gi;
const BEARER_RE = /\b(Bearer\s+)[A-Za-z0-9._~+\/=-]{8,}/gi;
const URL_PASSWORD_RE = /\b([a-z][a-z0-9+.-]*:\/\/)[^\/\s@:]*:[^\/\s@]+@/gi;
const URL_LONG_USER_RE = /\b([a-z][a-z0-9+.-]*:\/\/)[^\/\s@]{16,}@/gi;
const QUOTED_ASSIGN_RE = new RegExp(`"([^"\\r\\n]*${SECRET_NAME_ONLY}[^"\\r\\n]*)"(\\s*[:=]\\s*)"[^"\\r\\n]*"`, "gi");
const SINGLE_QUOTED_ASSIGN_RE = new RegExp(`'([^'\\r\\n]*${SECRET_NAME_ONLY}[^'\\r\\n]*)'(\\s*[:=]\\s*)'[^'\\r\\n]*'`, "gi");
const ASSIGN_RE = new RegExp(`\\b(${SECRET_NAME})(\\s*[:=]\\s*)([^\\s&,;]+)`, "gi");
const CLI_SECRET_RE = /(^|[\s"'`])(--?(?:password|passwd|token|api[-_]?key|secret|auth[-_]?token|access[-_]?key|private[-_]?key)(?:\s*=\s*|\s+))("[^"]*"|'[^']*'|\S+)/gi;
const TOKEN_SHAPES = [
  /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,}\b/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  /\bsk-[A-Za-z0-9_-]{20,}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bnpm_[A-Za-z0-9]{36}\b/g,
  /\bdckr_pat_[A-Za-z0-9_-]{20,}\b/g,
  /\bhf_[A-Za-z0-9]{30,}\b/g,
  /\bAGE-SECRET-KEY-1[0-9A-Z]{50,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
];

/**
 * Remove credentials whose shape is recognizable without guessing. Returns the
 * text with the surrounding labels kept, so an evidence line still says which
 * header/key failed while the value itself is gone.
 */
export function scrubSecrets(text) {
  if (!text) return text;
  let out = String(text);
  out = out.replace(PRIVATE_KEY_BLOCK_RE, "<private-key-redacted>");
  out = out.replace(PRIVATE_KEY_OPEN_RE, "<private-key-redacted>");
  out = out.replace(JSON_HEADER_RE, "$1$2<secret-redacted>$2");
  out = out.replace(AUTH_HEADER_RE, (m, prefix, value) => {
    const scheme = /^(bearer|basic|token|digest|negotiate)\s+/i.exec(value);
    return prefix + (scheme ? scheme[0] : "") + SECRET_PLACEHOLDER;
  });
  out = out.replace(COOKIE_HEADER_RE, "$1" + SECRET_PLACEHOLDER);
  out = out.replace(SENSITIVE_HEADER_RE, "$1" + SECRET_PLACEHOLDER);
  out = out.replace(BEARER_RE, "$1" + SECRET_PLACEHOLDER);
  out = out.replace(URL_PASSWORD_RE, "$1<credentials-redacted>@");
  out = out.replace(URL_LONG_USER_RE, "$1<credentials-redacted>@");
  out = out.replace(QUOTED_ASSIGN_RE, `"$1"$2"` + SECRET_PLACEHOLDER + `"`);
  out = out.replace(SINGLE_QUOTED_ASSIGN_RE, `'$1'$2'` + SECRET_PLACEHOLDER + `'`);
  out = out.replace(ASSIGN_RE, (m, key, sep, value) => {
    if (/^(?:null|undefined|true|false|<[^>]+>)$/i.test(value)) return m;
    return key + sep + SECRET_PLACEHOLDER;
  });
  out = out.replace(CLI_SECRET_RE, "$1$2" + SECRET_PLACEHOLDER);
  for (const re of TOKEN_SHAPES) out = out.replace(re, SECRET_PLACEHOLDER);
  return out;
}

/** Redact IPv4 and IPv6 literals so a bundle never leaks a network address. */
export function scrub(text, targets = null) {
  if (!text) return text;
  const out = scrubSecrets(text)
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "<uuid-redacted>")
    .replace(/\b[0-9a-f]{2}(?:-[0-9a-f]{2}){5}\b/gi, "<mac-redacted>")
    .replace(/\b(serial(?:\s+number)?\s*[:=]\s*)\S+/gi, "$1<serial-redacted>")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g, "<ip-redacted>")
    // IPv6, linear by construction. The old (?:[0-9A-Fa-f]{0,4}:){2,} shape
    // allowed empty groups, so a colon run backtracked quadratically and a
    // crafted log line could hang the run. Every repeat below consumes at
    // least one hex digit, and the compressed form is anchored on "::" with
    // bounded groups. Time strings like 12:34:56 stay intact (pure digits,
    // no "::"), which the trailing post-filter enforces for the full form.
    .replace(/(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6}(?![0-9A-Fa-f:])/g, "<ip-redacted>")
    .replace(/::[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6}(?![0-9A-Fa-f:])/g, "<ip-redacted>")
    .replace(/(?:[0-9A-Fa-f]{1,4}:){2,}[0-9A-Fa-f]{1,4}(?![0-9A-Fa-f:])/g, (m) => /[A-Fa-f]/.test(m) ? "<ip-redacted>" : m)
    .replace(/\bfe80::[0-9A-Fa-f:]*\b/gi, "<ip-redacted>")
    .replace(/::1\b/g, "<ip-redacted>")
    // Home directories leak the account username ("/home/alice/.config/...").
    // Redact the user segment but keep the rest of the path so the context
    // (a dotfile, a log) stays useful for whoever reads the bundle.
    // /var/home covers the atomic distros (Fedora Silverblue, Bazzite);
    // /run/media and /media cover removable-media mount points.
    .replace(/\/((?:var\/)?home|Users)\/[^\/\s]+/g, "/$1/<user-redacted>")
    .replace(/\/(run\/media|media)\/[^\/\s]+/g, "/$1/<user-redacted>")
    // Per-user runtime dirs are keyed by numeric UID, not name — still redact.
    .replace(/\/run\/user\/\d+/g, "/run/user/<uid-redacted>");
  return applyTargets(out, targets);
}

/** A finding with every free-text field scrubbed (title/detail/evidence/fix). */
export function scrubFinding(f, targets = null) {
  const out = { ...f };
  for (const k of ["title", "detail", "evidence", "fix"]) {
    if (typeof out[k] === "string") out[k] = scrub(out[k], targets);
  }
  return out;
}

/**
 * Recursively scrub every string in a JSON-like value. Used for share-ready
 * exports whose whole payload leaves the machine (the --html file), so a
 * field added later is redacted without anyone remembering to scrub it.
 */
export function scrubDeep(value, targets = null) {
  if (typeof value === "string") return scrub(value, targets);
  if (Array.isArray(value)) return value.map((v) => scrubDeep(v, targets));
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = scrubDeep(v, targets);
    return out;
  }
  return value;
}

/**
 * Privacy pass for the structured telemetry block in share/static artifacts.
 * Mirrors the free-text scrubber's IP redaction but also removes network
 * identifiers that are not plain IP literals: interface names, routes, DNS
 * search domains/options, and socket bind endpoints. Numeric health/rate
 * values and source/status metadata remain useful and are preserved.
 */
export function redactTelemetry(telemetry) {
  if (!telemetry || typeof telemetry !== "object") return telemetry;
  const out = scrubDeep(JSON.parse(JSON.stringify(telemetry)));
  out.redacted = true;
  const net = out.network && typeof out.network === "object" ? out.network : null;
  if (net) {
    if (net.interfaces && Array.isArray(net.interfaces.items)) {
      net.interfaces.items.forEach((item, i) => {
        if (!item || typeof item !== "object") return;
        item.name = `<interface-${i + 1}-redacted>`;
        if (item.addresses && typeof item.addresses === "object") {
          if (Array.isArray(item.addresses.ipv4)) item.addresses.ipv4 = item.addresses.ipv4.map(() => "<ip-redacted>");
          if (Array.isArray(item.addresses.ipv6)) item.addresses.ipv6 = item.addresses.ipv6.map(() => "<ip-redacted>");
        }
      });
    }
    if (net.routes && typeof net.routes === "object") {
      const redactRoute = (r) => {
        if (!r || typeof r !== "object") return r;
        if (r.gateway != null) r.gateway = "<ip-redacted>";
        if (r.sourceAddress != null) r.sourceAddress = "<ip-redacted>";
        if (r.interface != null) r.interface = "<interface-redacted>";
        if (r.destination != null && r.destination !== "default") r.destination = "<route-redacted>";
        return r;
      };
      if (Array.isArray(net.routes.defaultGateways)) net.routes.defaultGateways = net.routes.defaultGateways.map(redactRoute);
      if (Array.isArray(net.routes.items)) net.routes.items = net.routes.items.map(redactRoute);
    }
    if (net.dns && typeof net.dns === "object") {
      if (Array.isArray(net.dns.servers)) net.dns.servers = net.dns.servers.map(() => "<ip-redacted>");
      if (Array.isArray(net.dns.searchDomains)) net.dns.searchDomains = net.dns.searchDomains.map(() => "<domain-redacted>");
      if (net.dns.domain != null) net.dns.domain = "<domain-redacted>";
      if (Array.isArray(net.dns.options)) net.dns.options = net.dns.options.map(() => "<option-redacted>");
    }
    if (net.listening && typeof net.listening === "object") {
      // Socket rows carry bind addresses, ports and interface bindings. Drop
      // the rows in share artifacts while preserving aggregate scope counts.
      if (Array.isArray(net.listening.items)) net.listening.items = [];
    }
  }
  return scrubDeep(out);
}

/**
 * Full payload pass for --html / --client-report (share-shaped artifacts):
 * scrub every string (IPs, home paths, credentials, known hostname/username),
 * replace the hostname, then apply the telemetry-specific network-identifier
 * redaction. Used by the CLI so tests can exercise the exact same boundary
 * without writing files.
 *
 * `redaction` can supply explicit `{ hostname, username }` (deterministic
 * tests/sample fixtures); otherwise the report's hostname and the local
 * account name are used where safe (generic names and distro-name collisions
 * stay untouched, matching the support-bundle rules).
 */
export function scrubReportForShare(payload, { redaction = null } = {}) {
  if (!payload || typeof payload !== "object") return payload;
  const system = payload.system && typeof payload.system === "object" ? payload.system : {};
  const explicit = redaction && typeof redaction === "object" ? redaction : {};
  const explicitHost = Object.prototype.hasOwnProperty.call(explicit, "hostname");
  const explicitUser = Object.prototype.hasOwnProperty.call(explicit, "username");
  let hostname = explicitHost ? explicit.hostname : system.hostname;
  if (!explicitHost && !hostname) {
    try { hostname = os.hostname(); } catch { /* none */ }
  }
  let username = explicitUser ? explicit.username : "";
  const envNames = [];
  if (!explicitUser) {
    try { username = os.userInfo().username; } catch { /* no passwd entry */ }
    for (const key of ["SUDO_USER", "USER", "LOGNAME"]) {
      if (process.env[key]) envNames.push(process.env[key]);
    }
  }
  const avoid = `${system.distro || ""} ${system.family || ""} ${system.atomicVariant || ""}`;
  const targets = redactionTargets({ hostname, username, avoid });
  const addUser = (name) => {
    for (const u of redactionTargets({ username: name, avoid }).users) {
      if (!targets.users.includes(u)) targets.users.push(u);
    }
  };
  for (const name of envNames) addUser(name);
  // A home path names its account even when the report came from another
  // machine or ran under sudo. Redact that bare account name too, not just
  // the /home/<user> segment.
  for (const name of collectHomeUsernames(payload)) addUser(name);
  const out = scrubDeep(payload, targets);
  if (out && out.system && typeof out.system === "object") out.system.hostname = "<hostname-redacted>";
  if (out && out.telemetry) out.telemetry = redactTelemetry(out.telemetry);
  return out;
}

/** Collect bare usernames found in /home, /var/home and /Users paths. */
function collectHomeUsernames(value, out = new Set()) {
  if (typeof value === "string") {
    const re = /\/(?:(?:var\/)?home|Users)\/([^/\s"'`<>]+)/g;
    let m;
    while ((m = re.exec(value))) {
      if (m[1] && m[1] !== "<user-redacted>") out.add(m[1]);
    }
  } else if (Array.isArray(value)) {
    for (const v of value) collectHomeUsernames(v, out);
  } else if (value && typeof value === "object") {
    for (const v of Object.values(value)) collectHomeUsernames(v, out);
  }
  return out;
}

/** Privacy-safe subset of system info — only the already-public distro fields. */
function safeSystem(system) {
  if (!system) return null;
  return {
    distro: system.distro,
    family: system.family,
    kernel: system.kernel,
    cores: system.cores,
    uptime: system.uptime,
    immutable: !!system.immutable,
    imageBased: !!system.imageBased,
    atomicVariant: system.atomicVariant ?? null,
  };
}

/**
 * Build the bundle object. Pure (no I/O) so it is trivially testable. `history`
 * is the full run list from loadHistory(); only the last BUNDLE_HISTORY_LIMIT
 * runs are kept and only their score/counts — not their findings — so the
 * bundle stays small and never re-exposes a historical issue's detail.
 */
export function buildSupportBundle({ system, findings = [], score = null, scoreStatus = null, scoreReasons = [], assessment = null, newCount = 0, fixedCount = 0, diffSinceLast = { added: [], fixed: [], unchanged: 0 }, counts = null, checksRun = 0, checksSkipped = 0, checksAtomicSkipped = 0, checkErrors = [], history = [] } = {}) {
  // The two names the pattern list cannot see. `avoid` keeps the distro fields
  // intact: on a stock image the hostname is the distro name, and that name is
  // public.
  let username = "";
  try { username = os.userInfo().username; } catch { /* no passwd entry (container, NSS oddity) */ }
  let hostname = "";
  try { hostname = system?.hostname || os.hostname(); } catch { /* no hostname */ }
  const targets = redactionTargets({
    hostname,
    username,
    avoid: `${system?.distro || ""} ${system?.family || ""} ${system?.atomicVariant || ""}`,
  });
  // scrubDeep over the whole finding: a plugin can attach arbitrary extra
  // fields, and scrubbing only the four known ones let those travel raw.
  const safeFindings = findings.map((f) => scrubDeep({ ...f }, targets));
  // Diff entries carry finding titles too — same redaction rules apply.
  const safeDiff = diffSinceLast ? {
    added: (Array.isArray(diffSinceLast.added) ? diffSinceLast.added : []).map((f) => scrubDeep({ ...f }, targets)),
    fixed: (Array.isArray(diffSinceLast.fixed) ? diffSinceLast.fixed : []).map((f) => scrubDeep({ ...f }, targets)),
    unchanged: diffSinceLast.unchanged ?? 0,
  } : diffSinceLast;
  const tail = (Array.isArray(history) ? history : []).slice(-BUNDLE_HISTORY_LIMIT).map((r) => ({
    at: r.at,
    score: r.score,
    counts: r.counts,
  }));
  const bundle = {
    schemaVersion: 1,
    tool: "linvisor",
    kind: "support-bundle",
    version: pkg.version,
    generatedAt: new Date().toISOString(),
    system: safeSystem(system),
    score,
    scoreStatus,
    scoreReasons,
    assessment,
    newCount,
    fixedCount,
    diffSinceLast: safeDiff,
    counts,
    checksRun,
    checksSkipped,
    checksAtomicSkipped,
    checkErrors: checkErrors.map((e) => ({ check: e.check, error: scrub(e.error, targets), reasonCode: e.reasonCode ?? null })),
    findings: safeFindings,
    history: tail,
    privacy: { excluded: PRIVACY_EXCLUDED, warning: PRIVACY_WARNING },
  };
  // Belt and braces: the fields above are scrubbed where they are built, but a
  // final deep pass also covers system facts, the history tail, check ids and
  // any field a later change adds. scrub() is idempotent.
  return scrubDeep(bundle, targets);
}

/** A timestamped default file name, written to `dir` (default cwd). */
export function defaultBundlePath(dir = process.cwd()) {
  const ts = new Date().toISOString().replace(/[:.]/g, "-").replace("T", "_").slice(0, 19);
  return join(dir, `linvisor-support-${ts}.json`);
}

/**
 * Atomically write the bundle to `path` (default defaultBundlePath()). Returns
 * the path written. Never throws a raw error to the caller's flow — returns
 * null on failure so the CLI can print a friendly message instead.
 */
export function writeSupportBundle(bundle, path = defaultBundlePath()) {
  return atomicWrite(path, JSON.stringify(bundle, null, 2) + "\n") ? path : null;
}

/** The message shown after a successful write — tells the user what to do next. */
export function supportMessage(path) {
  return [
    `Support bundle written to: ${path}`,
    "",
    "This file contains your distro, findings, and a short history — but no",
    "hostnames, usernames, IP/MAC addresses, or serial numbers.",
    "",
    "High-confidence credentials are also redacted (auth headers, URL",
    "passwords, private keys, common token formats, labelled KEY=value",
    "secrets), but a secret without a recognizable shape can still survive.",
    "Read the file before sharing it.",
    "Attach it to a LinVisor forum post, GitHub issue, or support ticket.",
  ].join("\n");
}
