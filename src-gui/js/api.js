// SPDX-License-Identifier: GPL-3.0-or-later
/* === Data fetching === */
/* Desktop detection must not rely on the injected Tauri global alone: on this
   stack (wry + WebKitGTK) it has been reported missing, and the page is served
   from tauri://localhost regardless. Any of these signals is enough. */
const isDesktop = () => {
  if (typeof window === "undefined") return false;
  if (window.__TAURI_INTERNALS__ || window.__TAURI__) return true;
  try {
    return location.protocol === "tauri:" || location.hostname === "tauri.localhost";
  } catch {
    return false;
  }
};
const STATIC_DATA = typeof window !== "undefined" && window.__DATA__ ? window.__DATA__ : null;

/* The local API requires a per-launch bearer capability. Desktop injects it
   out-of-band via the Tauri shell; browser `--web` obtains it only after the
   user enters the terminal pairing code. It lives only in this in-memory
   global — never in URLs, localStorage, reports, logs or support bundles. */
const API_CAPABILITY_HEADER = "X-LinVisor-Capability";
const API_CAPABILITY_RE = /^[0-9a-f]{64}$/;
const API_DESKTOP_ORIGIN = "http://127.0.0.1:17321";
let pairingPromise = null;

function apiCapability() {
  try {
    return typeof window !== "undefined" && typeof window.__LINVISOR_API_CAPABILITY__ === "string"
      ? window.__LINVISOR_API_CAPABILITY__
      : "";
  } catch {
    return "";
  }
}

function apiStartupError() {
  try {
    return typeof window !== "undefined" && typeof window.__LINVISOR_API_ERROR__ === "string"
      ? window.__LINVISOR_API_ERROR__
      : "";
  } catch {
    return "";
  }
}

function apiSessionError(message) {
  const err = new Error(message || "The local LinVisor service could not be verified. Restart LinVisor.");
  err.linvisorSession = true;
  return err;
}

function isLoopbackHostname(hostname) {
  const host = String(hostname || "").replace(/^\[|\]$/g, "").toLowerCase();
  return host === "127.0.0.1" || host === "localhost" || host === "::1";
}

function browserPageOrigin() {
  try {
    if (typeof location === "undefined") return "";
    if (location.origin) return location.origin;
    if (location.protocol && location.host) return location.protocol + "//" + location.host;
  } catch {}
  return "";
}

function isBrowserLoopbackPage() {
  try {
    return (location.protocol === "http:" || location.protocol === "https:")
      && isLoopbackHostname(location.hostname);
  } catch {
    return false;
  }
}

/* Credentials may only go to the exact backend origin/port: the fixed Tauri
   loopback service in the desktop app, or the exact same origin that served
   the `--web` dashboard. Arbitrary loopback ports/hosts are refused. */
function isAuthorizedBackendUrl(input) {
  const value = typeof input === "string" ? input : (input && input.url) || "";
  if (!value || value.includes("\\")) return false;
  const desktop = isDesktop();
  if (value.startsWith("/")) {
    if (value.startsWith("//") || desktop) return false;
    return isBrowserLoopbackPage();
  }
  try {
    const u = new URL(value);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    if (u.username || u.password) return false;
    if (desktop) return u.origin === API_DESKTOP_ORIGIN;
    if (!isBrowserLoopbackPage()) return false;
    const pageOrigin = browserPageOrigin();
    if (!pageOrigin) return false;
    const base = new URL(pageOrigin);
    if (!isLoopbackHostname(base.hostname)) return false;
    return u.origin === base.origin;
  } catch {
    return false;
  }
}

function assertNotRedirected(res) {
  if (res && (res.redirected || res.type === "opaqueredirect")) {
    throw apiSessionError("Refusing a redirected response from the local LinVisor service.");
  }
  return res;
}

function ensureAuthorizedResponseOrigin(res) {
  if (!res || !res.url) return res;
  try {
    const expected = isDesktop() ? API_DESKTOP_ORIGIN : browserPageOrigin();
    const actual = new URL(res.url, expected).origin;
    if (!expected || actual !== expected) {
      throw apiSessionError("Refusing a response from an unexpected backend origin.");
    }
  } catch (err) {
    if (err && err.linvisorSession) throw err;
    throw apiSessionError("Refusing a response from an unexpected backend origin.");
  }
  return res;
}

/* Pair the browser dashboard with the code shown in the trusted terminal.
   The code is sent only in a same-origin POST body, never in a URL/header. */
async function pairWithTerminalCode() {
  if (STATIC_DATA) throw apiSessionError("Static reports do not pair with a live service.");
  if (isDesktop()) throw apiSessionError("The desktop app provides its own session capability.");
  if (!isAuthorizedBackendUrl("/api/pair") || !isBrowserLoopbackPage()) {
    throw apiSessionError("Refusing to pair outside the local LinVisor dashboard origin.");
  }
  if (typeof window === "undefined" || typeof window.prompt !== "function") {
    throw apiSessionError("The local LinVisor dashboard session is not paired. Reload the page and enter the terminal pairing code.");
  }
  const entered = window.prompt("Enter the pairing code shown in the LinVisor terminal:");
  if (entered === null || entered === undefined) {
    throw apiSessionError("Pairing cancelled. Reload the page and enter the terminal pairing code.");
  }
  const code = String(entered).trim();
  if (!code) throw apiSessionError("No pairing code entered. Reload the page and try again.");
  let res;
  try {
    res = await fetch("/api/pair", {
      method: "POST",
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ code }),
    });
  } catch {
    throw apiSessionError("Could not reach the local LinVisor service to pair. Is `linvisor --web` still running?");
  }
  assertNotRedirected(res);
  ensureAuthorizedResponseOrigin(res);
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    let msg = "";
    try { msg = JSON.parse(body).error || ""; } catch {}
    throw apiSessionError(msg || `Pairing failed (HTTP ${res.status}).`);
  }
  const data = await res.json().catch(() => null);
  const capability = data && typeof data.capability === "string" ? data.capability : "";
  if (!API_CAPABILITY_RE.test(capability)) {
    throw apiSessionError("The local LinVisor service returned an invalid pairing response.");
  }
  try { window.__LINVISOR_API_CAPABILITY__ = capability; } catch {}
  try { window.dispatchEvent(new Event("linvisor:session")); } catch {}
  return capability;
}

function pairThroughTerminal() {
  if (!pairingPromise) {
    pairingPromise = pairWithTerminalCode().finally(() => { pairingPromise = null; });
  }
  return pairingPromise;
}

/* Desktop injection can land slightly after the page script starts; wait for
   it instead of ever issuing a request without a verified capability. If the
   backend failed to start (e.g. fixed port occupied), the shell publishes an
   error and we reject without contacting the port at all. In browser `--web`
   mode, pair via the trusted terminal code instead of accepting page-injected
   credentials. */
function waitForApiCapability() {
  const present = apiCapability();
  if (present) return Promise.resolve(present);
  const startupError = apiStartupError();
  if (startupError) return Promise.reject(apiSessionError(startupError));
  if (!isDesktop()) {
    if (STATIC_DATA) return Promise.reject(apiSessionError("Static reports do not use the local API."));
    return pairThroughTerminal();
  }
  const deadline = Date.now() + 8000;
  return new Promise((resolve, reject) => {
    let timer = null;
    let done = false;
    const finish = (fn, value) => {
      if (done) return;
      done = true;
      if (timer) clearTimeout(timer);
      try { window.removeEventListener("linvisor:session", onSession); } catch {}
      fn(value);
    };
    const check = () => {
      const capability = apiCapability();
      if (capability) { finish(resolve, capability); return; }
      const error = apiStartupError();
      if (error) { finish(reject, apiSessionError(error)); return; }
      if (Date.now() >= deadline) {
        finish(reject, apiSessionError("The LinVisor service could not be verified on 127.0.0.1:17321. Restart the app."));
        return;
      }
      timer = setTimeout(check, 25);
    };
    function onSession() {
      if (timer) { clearTimeout(timer); timer = null; }
      check();
    }
    try { window.addEventListener("linvisor:session", onSession); } catch {}
    check();
  });
}

/* All calls to the local dashboard/desktop API go through this helper so the
   capability header is attached uniformly, the destination is the exact
   authorized backend origin, redirects cannot forward credentials, and
   missing capability fails closed before fetch() is called. External API
   calls (update check) do not use it. */
async function apiFetch(input, options = {}) {
  if (!isAuthorizedBackendUrl(input)) {
    throw apiSessionError("Refusing to send the local session capability outside the authorized backend origin.");
  }
  const capability = await waitForApiCapability();
  if (!capability) {
    throw apiSessionError("The local LinVisor dashboard session has no capability.");
  }
  const headers = Object.assign({}, options.headers || {});
  headers[API_CAPABILITY_HEADER] = capability;
  const res = await fetch(input, {
    ...options,
    cache: "no-store",
    redirect: "error",
    credentials: "omit",
    referrerPolicy: "no-referrer",
    headers,
  });
  assertNotRedirected(res);
  ensureAuthorizedResponseOrigin(res);
  if (res.status === 401 && !STATIC_DATA && !isDesktop()) {
    // Expired/invalidated session: drop the in-memory token so the next user
    // action prompts for a fresh pairing code instead of retrying forever.
    try {
      if (window.__LINVISOR_API_CAPABILITY__ === capability) delete window.__LINVISOR_API_CAPABILITY__;
    } catch {}
  }
  return res;
}

/* Ask the desktop shell's loopback service. Its errors carry the real reason
   (missing CLI, bad resource copy) — surface them, never swallow them. */
async function desktopFetch(path, q = "", options = {}) {
  let res;
  try {
    res = await apiFetch("http://127.0.0.1:17321" + path + q, options);
  } catch (err) {
    if (err && err.linvisorSession) throw err;
    throw new Error("the LinVisor service is not reachable on 127.0.0.1:17321 (is the app still starting?)");
  }
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    let msg = body;
    try { msg = JSON.parse(body).error || body; } catch {}
    throw new Error(msg || `report service error (HTTP ${res.status})`);
  }
  return res.json();
}

async function browserJson(res) {
  if (!res.ok) {
    const body = await res.text().catch(() => "");
    let msg = body;
    try { msg = JSON.parse(body).error || body; } catch {}
    throw new Error(msg || `HTTP ${res.status}`);
  }
  return res.json();
}

/* Background polling uses GET (read-only). A re-run or save is an explicit
   authorized POST; GET never carries mutation flags. */
async function fetchReport({ refresh = false, save = false } = {}) {
  if (STATIC_DATA) return STATIC_DATA;
  const desktop = isDesktop();
  if (refresh || save) {
    const opts = {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ save: !!save }),
    };
    if (desktop) return desktopFetch("/report", "", opts);
    return browserJson(await apiFetch("/api/report", opts));
  }
  if (desktop) return desktopFetch("/report");
  return browserJson(await apiFetch("/api/report"));
}

let lastHistoryMeta = { rawRuns: 0, comparableRuns: null, error: false };
/* Raw stored runs (including incomplete/withheld/incompatible entries) for
   the History timeline. fetchHistory() keeps returning the comparable score
   series so existing trend consumers stay unchanged. */
let lastHistoryRaw = [];

function readHistoryBody(body) {
  if (Array.isArray(body)) {
    lastHistoryMeta = { rawRuns: body.length, comparableRuns: body.length, error: false };
    lastHistoryRaw = body;
    return body;
  }
  const raw = Array.isArray(body && body.runs) ? body.runs : [];
  const comparable = Array.isArray(body && body.comparableRuns) ? body.comparableRuns : raw;
  lastHistoryMeta = {
    rawRuns: raw.length,
    comparableRuns: Array.isArray(body && body.comparableRuns) ? comparable.length : null,
    error: false,
  };
  lastHistoryRaw = raw;
  return comparable;
}

async function fetchHistory() {
  if (STATIC_DATA) {
    lastHistoryMeta = { rawRuns: 0, comparableRuns: 0, error: false };
    lastHistoryRaw = [];
    return [];
  }
  try {
    const url = isDesktop() ? "http://127.0.0.1:17321/history" : "/api/history";
    const res = await apiFetch(url);
    if (res.ok) return readHistoryBody(await res.json());
  } catch {}
  lastHistoryMeta = { rawRuns: 0, comparableRuns: null, error: true };
  lastHistoryRaw = [];
  return [];
}

async function fetchChecks() {
  if (STATIC_DATA) return [];
  try {
    const url = isDesktop() ? "http://127.0.0.1:17321/checks" : "/api/checks";
    const res = await apiFetch(url);
    if (res.ok) return (await res.json()).checks || [];
  } catch {}
  return [];
}

/* check id → category map + cached catalog metadata, fetched once and reused
   across renders. Fills the shared checksCategoryMap/checkCatalog; never throws. */
let checkCatalog = [];
async function loadCategoryMap() {
  try {
    const list = await fetchChecks();
    checkCatalog = Array.isArray(list) ? list : [];
    checksCategoryMap = new Map(checkCatalog.map((c) => [c.id, c.category || "other"]));
  } catch {
    checkCatalog = [];
    checksCategoryMap = new Map();
  }
  return checksCategoryMap;
}

/* Ignore list + history clearing. The desktop shell's loopback service answers
   the same shapes on 17321; in the browser the dashboard serves them directly.
   Both are best-effort: a missing route leaves the section empty, never throws. */
async function fetchIgnore() {
  if (STATIC_DATA) return { patterns: [], codes: [], path: "" };
  try {
    const url = isDesktop() ? "http://127.0.0.1:17321/api/ignore" : "/api/ignore";
    const res = await apiFetch(url);
    if (res.ok) return await res.json();
  } catch {}
  return { patterns: [], codes: [], path: "" };
}

async function postJson(url, payload) {
  try {
    const res = await apiFetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    return res.ok && (await res.json()).ok !== false;
  } catch {
    return false;
  }
}

async function editIgnore(payload) {
  const url = isDesktop() ? "http://127.0.0.1:17321/api/ignore" : "/api/ignore";
  return postJson(url, payload);
}

async function clearHistoryApi() {
  try {
    const url = isDesktop() ? "http://127.0.0.1:17321/api/history/clear" : "/api/history/clear";
    const res = await apiFetch(url, { method: "POST" });
    return res.ok && (await res.json()).ok !== false;
  } catch {
    return false;
  }
}
