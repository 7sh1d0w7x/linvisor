// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Local web dashboard. `doctor --web` serves a dark, card-based report in the
 * browser at 127.0.0.1. Zero dependencies: plain node:http + inline HTML/CSS/JS.
 */
import http from "node:http";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { atomicWrite } from "./fsx.js";
import { exec } from "node:child_process";
import { addIgnore, addIgnoreCode, removeIgnore, removeIgnoreCode } from "./ignore.js";
import { loadConfig, configFile } from "./config.js";
import { DEFAULT_THRESHOLDS, coerceThreshold } from "./thresholds.js";
import { timerStatus } from "./units.js";
import { clearHistory, scoreComparableRuns } from "./history.js";
import { shq } from "./utils.js";

/**
 * Start the dashboard. `collect` must return { system, findings, generatedAt }.
 * `render` post-processes the report before it is served at /api/report — pass
 * one to make the endpoint emit the same versioned envelope as --json.
 * `quiet` suppresses the URL banner on stdout — needed when embedding the
 * server in tests, where stdout must stay a clean TAP stream.
 */

// The only hostnames the dashboard accepts in the Host header. Binding to
// 127.0.0.1 alone does not stop a DNS-rebinding attack: a page at
// http://evil.example (resolving to 127.0.0.1) would otherwise be served with
// an attacker-chosen Host header and could read the report from the victim's
// browser. Rejecting non-loopback Host headers closes that hole.
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
const CAPABILITY_HEADER = "x-linvisor-capability";
// 32 random bytes rendered as lowercase hex: 256 bits, no padding/URL chars.
const CAPABILITY_BYTES = 32;

// Human-typeable terminal pairing code: 16 Crockford-style base32 chars
// (80 bits). Alphabet length is 32, so one uniform byte maps to one char.
const PAIRING_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PAIRING_CODE_LENGTH = 16;
const PAIRING_DEFAULT_MAX_ATTEMPTS = 10;
const MAX_ACTIVE_CAPABILITIES = 16;

// The config-writing endpoints take a small JSON object. Refuse anything
// larger instead of buffering an unbounded request body in memory.
const MAX_JSON_BODY = 64 * 1024;
async function readJsonBody(req) {
  let body = "";
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_JSON_BODY) {
      const err = new Error("request body too large");
      err.status = 413;
      throw err;
    }
    body += chunk;
  }
  return body;
}

/** "127.0.0.1:43901" / "[::1]:43901" → loopback? Missing Host → not allowed. */
function isLoopbackHost(hostHeader) {
  if (!hostHeader) return false;
  const h = String(hostHeader).trim().toLowerCase();
  const name = h.startsWith("[") ? h.slice(1, h.indexOf("]")) : h.replace(/:\d+$/, "");
  return LOOPBACK_HOSTS.has(name);
}

/**
 * Browsers always send Origin on POST requests; curl/scripts do not. A POST
 * whose Origin names a non-loopback site is a cross-site request forged
 * against the config-writing endpoints (/api/ignore, /api/thresholds) and is
 * rejected. No Origin header means a non-browser client — allowed once it
 * presents the per-launch capability.
 */
function isLoopbackOrigin(origin) {
  try {
    const u = new URL(origin);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return LOOPBACK_HOSTS.has(u.hostname.replace(/^\[|\]$/g, ""));
  } catch {
    return false;
  }
}

/** Per-launch, unguessable bearer capability (256 bits, hex). */
function createCapability() {
  return randomBytes(CAPABILITY_BYTES).toString("hex");
}

/** Human-format a raw pairing code for the terminal (groups of four). */
function formatPairingCode(raw) {
  return raw.match(/.{1,4}/g).join("-");
}

function normalizePairingCode(value) {
  if (typeof value !== "string") return "";
  return value.toUpperCase().replace(/[\s-]+/g, "");
}

function isValidPairingCode(raw) {
  if (typeof raw !== "string" || raw.length !== PAIRING_CODE_LENGTH) return false;
  for (const ch of raw) if (!PAIRING_ALPHABET.includes(ch)) return false;
  return true;
}

function generatePairingCode() {
  const bytes = randomBytes(PAIRING_CODE_LENGTH);
  let raw = "";
  for (const byte of bytes) raw += PAIRING_ALPHABET[byte % PAIRING_ALPHABET.length];
  return raw;
}

function hashText(value) {
  return createHash("sha256").update(value, "utf8").digest();
}

/** Constant-time comparison for equal-length UTF-8 header values. */
function capabilityMatches(provided, expected) {
  if (typeof provided !== "string" || typeof expected !== "string" || !expected) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function requestCapability(req) {
  const value = req.headers[CAPABILITY_HEADER];
  return typeof value === "string" ? value : null;
}

function sendJson(res, status, payload) {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(JSON.stringify(payload));
}

function isReportMutationQuery(url) {
  return url.searchParams.has("save") || url.searchParams.has("refresh");
}

export async function startWeb({
  collect, history = () => [], checkList = async () => [], schedule = () => timerStatus(),
  port = 43901, open = true, quiet = false, render = (d) => d, reportTtlMs = 10000,
  pairingCode: providedPairingCode = null, pairingTtlMs = null, sessionTtlMs = null,
  maxPairingAttempts = PAIRING_DEFAULT_MAX_ATTEMPTS,
}) {
  // The pairing code is a terminal-only bootstrap secret. It is never placed
  // in the served HTML or any URL/log; the browser user enters it manually.
  const rawPairingCode = providedPairingCode === null
    ? generatePairingCode()
    : normalizePairingCode(providedPairingCode);
  if (!isValidPairingCode(rawPairingCode)) {
    throw new Error("pairingCode must be 16 characters from the LinVisor pairing alphabet");
  }
  if (!Number.isInteger(maxPairingAttempts) || maxPairingAttempts < 1) {
    throw new Error("maxPairingAttempts must be a positive integer");
  }
  for (const [name, value] of [["pairingTtlMs", pairingTtlMs], ["sessionTtlMs", sessionTtlMs]]) {
    if (value !== null && (!Number.isFinite(value) || value <= 0)) {
      throw new Error(`${name} must be null or a positive number of milliseconds`);
    }
  }
  const displayPairingCode = formatPairingCode(rawPairingCode);
  const expectedPairingHash = hashText(rawPairingCode);
  const pairingExpiresAt = pairingTtlMs === null ? null : Date.now() + pairingTtlMs;
  let failedPairingAttempts = 0;
  // Active session capabilities are held in memory only. A restart creates a
  // new map and new pairing code, invalidating everything from prior launches.
  const capabilities = new Map();

  const pruneCapabilities = () => {
    const now = Date.now();
    for (const [token, expiresAt] of capabilities) {
      if (expiresAt !== null && now >= expiresAt) capabilities.delete(token);
    }
  };
  const issueCapability = () => {
    pruneCapabilities();
    while (capabilities.size >= MAX_ACTIVE_CAPABILITIES) {
      const oldest = capabilities.keys().next().value;
      capabilities.delete(oldest);
    }
    const token = createCapability();
    capabilities.set(token, sessionTtlMs === null ? null : Date.now() + sessionTtlMs);
    return token;
  };
  const hasValidCapability = (req) => {
    const provided = requestCapability(req);
    if (typeof provided !== "string" || provided.length !== CAPABILITY_BYTES * 2) return false;
    let matched = false;
    const now = Date.now();
    for (const [token, expiresAt] of capabilities) {
      if (expiresAt !== null && now >= expiresAt) {
        capabilities.delete(token);
        continue;
      }
      if (capabilityMatches(provided, token)) matched = true;
    }
    return matched;
  };

  // A short report cache with single-flight. GETs need no Origin, and all
  // API requests require a paired session capability, so an unauthorized
  // page cannot force a scan at all. Concurrent/repeated authorized reads
  // share one scan; the dashboard's explicit Re-run is an authorized POST.
  const REPORT_TTL_MS = reportTtlMs;
  let reportCache = { at: 0, body: null };
  let reportInflight = null;
  const startScan = () => {
    if (reportInflight) return reportInflight;
    reportInflight = (async () => {
      const data = await collect(false);
      const out = render(data);
      const body = typeof out === "string" ? out : JSON.stringify(out);
      reportCache = { at: Date.now(), body };
      return body;
    })().finally(() => { reportInflight = null; });
    return reportInflight;
  };
  const collectReport = async (save) => {
    const data = await collect(save);
    const out = render(data);
    const body = typeof out === "string" ? out : JSON.stringify(out);
    reportCache = { at: Date.now(), body };
    return body;
  };

  const server = http.createServer(async (req, res) => {
    if (!isLoopbackHost(req.headers.host)) {
      res.writeHead(403, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
      res.end("Forbidden — the dashboard answers to loopback Host headers only");
      return;
    }
    if (req.method !== "GET" && req.method !== "HEAD" && req.headers.origin && !isLoopbackOrigin(req.headers.origin)) {
      res.writeHead(403, { "Content-Type": "text/plain", "Cache-Control": "no-store" });
      res.end("Forbidden — cross-origin requests are not accepted");
      return;
    }
    const url = new URL(req.url, "http://localhost");

    // The shell HTML is public, contains no report data and no credentials.
    // Never cache it. Pairing happens out-of-band via the terminal code.
    if ((url.pathname === "/" || url.pathname === "/index.html") && (req.method === "GET" || req.method === "HEAD")) {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      res.end(req.method === "GET" ? PAGE : undefined);
      return;
    }

    // Pairing exchange: public-but-code-gated bootstrap. POST body carries the
    // terminal pairing code; success returns a fresh 256-bit session
    // capability in the JSON body. Attempts are globally bounded and fail
    // closed; no credential ever appears in a URL or response header.
    if (url.pathname === "/api/pair" && req.method === "POST") {
      if (failedPairingAttempts >= maxPairingAttempts) {
        sendJson(res, 429, { ok: false, error: "Pairing locked after too many attempts. Restart linvisor --web." });
        return;
      }
      if (pairingExpiresAt !== null && Date.now() >= pairingExpiresAt) {
        sendJson(res, 401, { ok: false, error: "Pairing code expired. Restart linvisor --web." });
        return;
      }
      // Reserve an attempt before awaiting the body so concurrent guesses
      // cannot bypass the bound. A successful pairing releases its slot.
      failedPairingAttempts += 1;
      let provided = "";
      try {
        const raw = await readJsonBody(req);
        const parsed = raw ? JSON.parse(raw) : null;
        provided = parsed && typeof parsed.code === "string" ? parsed.code : "";
      } catch (err) {
        const status = err && err.status === 413 ? 413 : 400;
        sendJson(res, status, { ok: false, error: status === 413 ? "request body too large" : "invalid pairing request" });
        return;
      }
      const candidateHash = hashText(normalizePairingCode(provided));
      const matches = timingSafeEqual(candidateHash, expectedPairingHash);
      if (!matches) {
        if (failedPairingAttempts >= maxPairingAttempts) {
          sendJson(res, 429, { ok: false, error: "Pairing locked after too many attempts. Restart linvisor --web." });
        } else {
          sendJson(res, 401, { ok: false, error: "Invalid pairing code." });
        }
        return;
      }
      // Correct code: issue a fresh session capability and release the
      // reserved attempt slot.
      failedPairingAttempts = Math.max(0, failedPairingAttempts - 1);
      const capability = issueCapability();
      sendJson(res, 200, { ok: true, capability });
      return;
    }

    // Every other API/read/write request must present a valid session
    // capability before it can trigger collection, touch config/history, or
    // read data.
    if (!hasValidCapability(req)) {
      sendJson(res, 401, { error: "Unauthorized — missing or invalid session capability" });
      return;
    }

    // HEAD is deliberately rejected for API routes: it can never mutate or
    // start a scan. Read-only consumers use GET, writes/re-runs use POST.
    if (req.method === "HEAD") {
      sendJson(res, 405, { error: "Method Not Allowed — use GET for reads or POST for actions" });
      return;
    }

    if (url.pathname === "/api/report") {
      if (req.method === "GET") {
        // GET is strictly read-only. Mutation/refresh controls live on POST.
        if (isReportMutationQuery(url)) {
          sendJson(res, 400, { error: "GET /api/report is read-only; re-run or save via POST /api/report" });
          return;
        }
        try {
          const hasCache = typeof reportCache.body === "string";
          const fresh = hasCache && Date.now() - reportCache.at < REPORT_TTL_MS;
          let body;
          if (fresh) {
            body = reportCache.body;
          } else if (hasCache) {
            // Stale-while-revalidate: a background poll answers instantly with
            // the last report and regenerates behind it, so the UI never waits
            // on a full scan. The next poll picks up the new report.
            body = reportCache.body;
            startScan().catch(() => {});
          } else {
            // First paint: block on the initial read-only scan.
            body = await startScan();
          }
          res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
          res.end(body);
        } catch (err) {
          sendJson(res, 500, { error: err.message });
        }
        return;
      }
      if (req.method === "POST") {
        try {
          const raw = await readJsonBody(req);
          let parsed = {};
          if (raw) {
            try {
              parsed = JSON.parse(raw);
            } catch {
              sendJson(res, 400, { ok: false, error: "invalid JSON" });
              return;
            }
          }
          // save=true records history; POST is the only way to request a fresh
          // run. Accept the legacy ?save=1 on POST for compatibility.
          const save = (parsed && parsed.save === true) || url.searchParams.get("save") === "1";
          const body = await collectReport(save);
          res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
          res.end(body);
        } catch (err) {
          const status = err && err.status === 413 ? 413 : 500;
          sendJson(res, status, { ok: false, error: status === 413 ? "request body too large" : err.message });
        }
        return;
      }
    }
    if (url.pathname === "/api/history" && req.method === "GET") {
      const runs = history();
      // Raw runs stay in the payload; the dashboard plots the comparable
      // subset so a scoring-methodology change is not drawn as progress.
      sendJson(res, 200, { runs, comparableRuns: scoreComparableRuns(runs) });
      return;
    }
    if (url.pathname === "/api/checks" && req.method === "GET") {
      try {
        const checks = await checkList();
        sendJson(res, 200, { checks });
      } catch (err) {
        sendJson(res, 500, { error: err.message });
      }
      return;
    }
    // Read-only schedule state for the dashboard's "Daily check" strip:
    // whether the user timer is installed/enabled/active. No actions here —
    // installing stays a CLI decision (linvisor --install-timer).
    if (url.pathname === "/api/schedule" && req.method === "GET") {
      try {
        sendJson(res, 200, { schedule: schedule() });
      } catch (err) {
        sendJson(res, 500, { error: err.message });
      }
      return;
    }
    if (url.pathname === "/api/ignore" && req.method === "GET") {
      const cfg = loadConfig();
      sendJson(res, 200, {
        patterns: Array.isArray(cfg.ignore) ? cfg.ignore : [],
        codes: Array.isArray(cfg.ignoreCodes) ? cfg.ignoreCodes : [],
        path: configFile(),
      });
      return;
    }
    if (url.pathname === "/api/history/clear" && req.method === "POST") {
      const ok = clearHistory();
      sendJson(res, ok ? 200 : 500, { ok });
      return;
    }
    if (url.pathname === "/api/ignore" && req.method === "POST") {
      try {
        const body = await readJsonBody(req);
        const { pattern, code, remove } = JSON.parse(body || "{}");
        const ok = code
          ? (remove ? removeIgnoreCode(code) : addIgnoreCode(code))
          : (remove ? removeIgnore(pattern) : addIgnore(pattern));
        sendJson(res, ok ? 200 : 400, { ok });
      } catch (err) {
        const status = err && err.status === 413 ? 413 : 400;
        sendJson(res, status, { ok: false, error: status === 413 ? "request body too large" : "invalid JSON" });
      }
      return;
    }
    if (url.pathname === "/api/thresholds" && req.method === "GET") {
      try {
        const cfg = loadConfig();
        const thresholds = { ...DEFAULT_THRESHOLDS, ...(cfg.thresholds || {}) };
        sendJson(res, 200, { thresholds, defaults: DEFAULT_THRESHOLDS });
      } catch (err) {
        sendJson(res, 500, { error: err.message });
      }
      return;
    }
    if (url.pathname === "/api/thresholds" && req.method === "POST") {
      try {
        const body = await readJsonBody(req);
        const incoming = JSON.parse(body || "{}").thresholds || JSON.parse(body || "{}");
        const cfg = loadConfig();
        const next = { ...cfg, thresholds: { ...(cfg.thresholds || {}), ...incoming } };
        // only allow known keys; drop non-numeric values (e.g. "90%")
        const clean = {};
        for (const k of Object.keys(DEFAULT_THRESHOLDS)) if (k in next.thresholds) {
          const v = coerceThreshold(next.thresholds[k]);
          if (v !== null) clean[k] = v;
        }
        next.thresholds = clean;
        const file = configFile();
        if (!atomicWrite(file, JSON.stringify(next, null, 2) + "\n")) throw new Error("could not write " + file);
        sendJson(res, 200, { ok: true, thresholds: clean });
      } catch (err) {
        const status = err && err.status === 413 ? 413 : 400;
        sendJson(res, status, { ok: false, error: status === 413 ? "request body too large" : err.message });
      }
      return;
    }
    sendJson(res, 404, { error: "Not found" });
  });

  // The default port (43901) gives the dashboard a stable, predictable URL —
  // it survives across runs and across browsers. If it is already taken (a
  // second instance), fall back to a random free port instead of crashing.
  const listen = (p) =>
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(p, "127.0.0.1", resolve);
    });
  try {
    await listen(port);
  } catch {
    await listen(0);
  }
  const url = `http://127.0.0.1:${server.address().port}`;

  if (open) {
    try {
      const opener = process.platform === "darwin" ? "open" : process.platform === "win32" ? 'start ""' : "xdg-open";
      exec(`${opener} ${shq(url)} >/dev/null 2>&1 &`, () => {});
    } catch {
      /* browser may not exist; the printed URL is enough */
    }
  }
  if (!quiet) {
    console.log(`🩺 LinVisor dashboard: ${url}  (Ctrl+C to stop)`);
    console.log(`🔐 Pairing code: ${displayPairingCode}  (enter it in the browser; never share it)`);
  }
  // In-process access for the CLI/tests; non-enumerable so it never leaks via
  // object serialization or inspection. The code is never written to a URL,
  // response body, file or report by the server.
  Object.defineProperty(server, "pairingCode", {
    value: displayPairingCode,
    enumerable: false,
    configurable: false,
  });
  return server;
}

const PAGE = readFileSync(new URL("../src-gui/index.html", import.meta.url), "utf8");
