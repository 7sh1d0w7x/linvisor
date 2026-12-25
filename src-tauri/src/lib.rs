// SPDX-License-Identifier: GPL-3.0-or-later
//! LinVisor desktop shell.
//!
//! This crate is intentionally thin: it renders the shared dashboard
//! (`src-gui/index.html`) in a native window and runs the existing Node CLI
//! (`bin/linvisor.js --json`) to produce the report. All health-check logic
//! lives in the Node side — the Rust code only shells out to it.
//!
//! ## Why a loopback HTTP server instead of Tauri IPC?
//!
//! Tauri's IPC relies on initialization scripts injected into the webview
//! (`window.__TAURI_INTERNALS__`). With wry 0.55 + WebKitGTK 2.52 these
//! injected scripts do not work: `__TAURI_INTERNALS__` is never defined, and
//! enabling `withGlobalTauri` breaks the page's own scripts entirely. Serving
//! the report over `127.0.0.1` is a small, dependency-free workaround — the
//! dashboard already fetches its data over HTTP in browser mode (`--web`).
//!
//! Every Node child process strips LD_LIBRARY_PATH/LD_PRELOAD: inside the
//! AppImage those point at the bundled libraries, and the host's `node`
//! would otherwise load them and abort (symbol/version mismatch).

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use tauri::webview::PageLoadEvent;
use tauri::Manager;
use tauri_plugin_autostart::ManagerExt;

/// Loopback port the report server listens on. Must match the URL in
/// `src-gui/js/api.js`. Capability injection/fail-closed startup prevents an
/// unrelated local process on this port from being mistaken for our backend.
const REPORT_PORT: u16 = 17321;

/// Header carrying the per-launch session capability. Never a URL/cookie.
const CAPABILITY_HEADER: &str = "x-linvisor-capability";
/// 32 random bytes (256 bits) rendered as lowercase hex.
const CAPABILITY_BYTES: usize = 32;
/// Hard cap for a single raw request head + body read.
const MAX_REQUEST_BYTES: usize = 256 * 1024;

/// A report may be served from cache for this long unless a POST /report
/// explicitly re-runs the checks.
const REPORT_TTL: Duration = Duration::from_secs(10);
/// Check metadata is static; cache it far longer.
const CHECKS_TTL: Duration = Duration::from_secs(300);

type Cache = Arc<Mutex<Option<(Instant, Vec<u8>)>>>;

/// Process-local session state. The capability is generated on launch, lives
/// only in memory and is invalidated when the process exits/restarts. It is
/// injected into the webview only after the loopback listener is bound.
struct ApiState {
    capability: String,
    ready: AtomicBool,
    startup_error: Mutex<Option<String>>,
}

impl ApiState {
    fn with_capability(capability: String) -> Self {
        Self {
            capability,
            ready: AtomicBool::new(false),
            startup_error: Mutex::new(None),
        }
    }

    fn capability(&self) -> &str {
        &self.capability
    }

    fn mark_ready(&self) {
        self.ready.store(true, Ordering::SeqCst);
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    fn fail(&self, message: String) {
        *self.startup_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(message);
    }

    fn startup_error(&self) -> Option<String> {
        self.startup_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// 256-bit unguessable capability from the OS CSPRNG; hex avoids quoting or
/// URL-encoding ambiguity. Failure is fatal to startup (caller fails closed).
fn generate_capability() -> Result<String, String> {
    let mut bytes = [0u8; CAPABILITY_BYTES];
    let mut file = std::fs::File::open("/dev/urandom")
        .map_err(|e| format!("could not open /dev/urandom: {e}"))?;
    file.read_exact(&mut bytes)
        .map_err(|e| format!("could not read secure randomness: {e}"))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(CAPABILITY_BYTES * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Constant-time byte comparison for equal-length values.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn capability_matches(provided: Option<&str>, expected: &str) -> bool {
    let Some(provided) = provided else {
        return false;
    };
    !expected.is_empty() && constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

/// JavaScript injected into the webview once the session state is settled.
/// On startup failure this publishes only an error, never the capability, so
/// a process squatting on the fixed port can never receive the token.
fn injection_script(state: &ApiState) -> Option<String> {
    if let Some(error) = state.startup_error() {
        let encoded = serde_json::to_string(&error)
            .unwrap_or_else(|_| "\"LinVisor could not start its local service.\"".to_string());
        return Some(format!(
            "window.__LINVISOR_API_ERROR__ = {encoded}; window.dispatchEvent(new Event(\"linvisor:session\"));"
        ));
    }
    if !state.is_ready() {
        return None;
    }
    let encoded = serde_json::to_string(state.capability()).unwrap_or_else(|_| "\"\"".to_string());
    Some(format!(
        "window.__LINVISOR_API_CAPABILITY__ = {encoded}; window.dispatchEvent(new Event(\"linvisor:session\"));"
    ))
}

fn is_app_origin(scheme: &str, host: &str) -> bool {
    (scheme == "tauri" && host == "localhost")
        || (matches!(scheme, "http" | "https") && host == "tauri.localhost")
}

fn bind_report_listener(port: u16) -> std::io::Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", port))
}

/// TTL cache with single-flight: the mutex is held for the entire collection,
/// so a burst of requests (a drive-by page, repeated polls) triggers exactly
/// one scan — the others wait and then read the fresh cache. `refresh`
/// bypasses a still-fresh entry for an explicit "Re-run checks".
fn cached_collect(
    slot: &Cache,
    ttl: Duration,
    refresh: bool,
    collect: impl FnOnce() -> Result<Vec<u8>, String>,
) -> Result<Vec<u8>, String> {
    let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
    if !refresh {
        if let Some((at, data)) = guard.as_ref() {
            if at.elapsed() < ttl {
                return Ok(data.clone());
            }
        }
    }
    let data = collect()?;
    *guard = Some((Instant::now(), data.clone()));
    Ok(data)
}

fn env_compat(primary: &str, legacy: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var(legacy).ok().filter(|v| !v.is_empty()))
}

/// Where the LinVisor Node CLI lives, in priority order:
/// 1. `$LINVISOR_ROOT` (or the legacy `$LINUX_DOCTOR_ROOT`) — explicit override.
/// 2. Bundled resources — production installs (see `bundle.resources`).
/// 3. The current working directory — `tauri dev` runs from the project root.
fn repo_root(app: &tauri::AppHandle) -> PathBuf {
    if let Some(root) = env_compat("LINVISOR_ROOT", "LINUX_DOCTOR_ROOT") {
        let p = PathBuf::from(&root);
        if p.join("bin").join("linvisor.js").exists() || p.join("bin").join("doctor.js").exists() {
            return p;
        }
    }
    if let Ok(dir) = app.path().resource_dir() {
        // tauri-build's glob mapping only preserves file names, so a partial
        // or stale copy is possible; require a nested file too, not just
        // `bin/linvisor.js`, or we'd silently run a broken CLI.
        let candidate = dir.join("bin").join("linvisor.js");
        let checks_ok = dir.join("src").join("checks").join("memory.js").exists();
        if candidate.exists() && checks_ok {
            return dir;
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("bin").join("linvisor.js").exists() {
            return cwd;
        }
    }
    // Last resort — let node report the missing file.
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

/// Resolves the Node interpreter used to run the CLI, in priority order:
/// 1. `$LINVISOR_NODE` — explicit override for custom installs.
/// 2. `<resources>/runtime/node` — a bundled runtime shipped inside the
///    package (release packaging can drop a Node binary there so end users
///    need nothing on their PATH).
/// 3. `LINVISOR_NODE=nodejs` fallback — Debian/Ubuntu sometimes ships
///    the binary as `nodejs` instead of `node`.
/// 4. Plain `"node"` from PATH — the common case today.
fn node_bin(app: &tauri::AppHandle) -> PathBuf {
    if let Some(p) = env_compat("LINVISOR_NODE", "LINUX_DOCTOR_NODE") {
        let b = PathBuf::from(&p);
        if !p.is_empty() && b.is_file() {
            return b;
        }
        // Allow bare command name in LINVISOR_NODE (e.g. "nodejs")
        if !p.is_empty() && !p.contains('/') {
            return PathBuf::from(p);
        }
    }
    if let Ok(dir) = app.path().resource_dir() {
        let b = dir.join("runtime").join("node");
        if b.is_file() {
            return b;
        }
        // Also accept runtime/nodejs
        let b2 = dir.join("runtime").join("nodejs");
        if b2.is_file() {
            return b2;
        }
    }
    // Try `node`, fall back to `nodejs` if `node` is not on PATH but `nodejs` is.
    if which("node").is_some() {
        return PathBuf::from("node");
    }
    if which("nodejs").is_some() {
        return PathBuf::from("nodejs");
    }
    PathBuf::from("node")
}

fn which(bin: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(bin);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// Runs every check via the Node CLI and returns the raw JSON report bytes.
/// Exit code 0 (healthy), 1 (findings found) and 3 (incomplete assessment,
/// score withheld) all carry a valid report; 2 is a fatal invocation error.
/// `save` is false for the dashboard's background polls (which must not churn
/// the new/fixed story) and true for an explicit Re-run from the UI.
fn collect_report(root: &PathBuf, node: &PathBuf, save: bool) -> Result<Vec<u8>, String> {
    let mut command = Command::new(node);
    command
        .args(["bin/linvisor.js", "--json"])
        .current_dir(root)
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_PRELOAD")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        // The AppImage shell forces software GL for the webview, and the checks
        // used to inherit it: `gpu` then saw llvmpipe and reported "GPU
        // acceleration is not active" on a machine whose GPU was fine. The
        // diagnostic must observe the system, not the shell's workaround.
        .env_remove("LIBGL_ALWAYS_SOFTWARE");
    if !save {
        command.env("LINVISOR_NO_SAVE", "1");
    }
    let out = command
        .output()
        .map_err(|e| {
            format!(
                "Could not run Node.js ({e}). LinVisor needs Node.js >= 20.\n\
                 Try: `node --version` — if `node` is missing but `nodejs` exists, set LINVISOR_NODE=nodejs,\n\
                 or install Node 20+ (https://nodejs.org) and ensure `node` is on your PATH.\n\
                 AppImage users: the bundle will use <resources>/runtime/node if present — see README #download."
            )
        })?;
    let code = out.status.code().unwrap_or(-1);
    if code != 0 && code != 1 && code != 3 {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(format!(
            "linvisor exited with code {code}.\n{stderr}\n{stdout}"
        ));
    }
    Ok(out.stdout)
}

/// Runs the CLI's check catalog (`--check-list`) and wraps it as
/// `{"checks": [...]}` — the shape the dashboard expects from `/checks`.
/// Used for check→category grouping and the checks matrix. Static metadata,
/// no system scanning, so this is cheap.
fn collect_checks(root: &PathBuf, node: &PathBuf) -> Result<Vec<u8>, String> {
    let out = Command::new(node)
        .args(["bin/linvisor.js", "--check-list"])
        .current_dir(root)
        .env_remove("LD_LIBRARY_PATH")
        .env_remove("LD_PRELOAD")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .env_remove("LIBGL_ALWAYS_SOFTWARE")
        .output()
        .map_err(|e| {
            format!(
                "Could not run Node.js ({e}). LinVisor needs Node.js >= 20 with `node` on your PATH — or set LINVISOR_NODE to a Node binary."
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "linvisor --check-list exited with code {}.\n{stderr}",
            out.status.code().unwrap_or(-1)
        ));
    }
    let list: serde_json::Value = serde_json::from_slice(&out.stdout)
        .map_err(|e| format!("Could not parse the check list: {e}"))?;
    serde_json::to_vec(&serde_json::json!({ "checks": list }))
        .map_err(|e| format!("Could not serialize the check list: {e}"))
}

/// Runs the Node CLI with the given arguments and returns (exit_code, stdout, stderr).
/// A spawn failure (no Node) is reported as exit code 127 with the OS error text.
fn run_cli(root: &PathBuf, node: &PathBuf, args: &[&str]) -> (i32, String, String) {
    match Command::new(node).args(args).current_dir(root).env_remove("LD_LIBRARY_PATH").env_remove("LD_PRELOAD").env_remove("NODE_OPTIONS").env_remove("NODE_PATH").env_remove("LIBGL_ALWAYS_SOFTWARE").output() {
        Ok(out) => (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ),
        Err(e) => (
            127,
            String::new(),
            format!(
                "Could not run Node.js ({e}). LinVisor needs Node.js >= 20 with `node` on your PATH — or set LINVISOR_NODE to a Node binary."
            ),
        ),
    }
}

/// Serves the dashboard API (and CORS preflight) on loopback. Runs in a
/// background thread; each connection is handled on its own thread so
/// "Re-run checks" can overlap safely (all checks are read-only; the POST
/// endpoints only write the app's own config/history files).
///
/// Requests are guarded like the CLI dashboard's server (src/web.js):
/// loopback Host headers only (anti DNS-rebinding), cross-origin writes
/// refused (CSRF), CORS reads allowed only for our own origins — never a
/// wildcard — and every non-preflight request must present the per-launch
/// session capability. GET/HEAD are read-only; mutations are POST-only.
fn serve_report(listener: TcpListener, root: PathBuf, node: PathBuf, state: Arc<ApiState>) {
    thread::spawn(move || {
        eprintln!("🩺 LinVisor report server: http://127.0.0.1:{REPORT_PORT}/report");
        let report_cache: Cache = Arc::new(Mutex::new(None));
        let checks_cache: Cache = Arc::new(Mutex::new(None));
        for stream in listener.incoming().flatten() {
            let root = root.clone();
            let node = node.clone();
            let rc = report_cache.clone();
            let cc = checks_cache.clone();
            let capability = state.capability().to_string();
            thread::spawn(move || handle_client(stream, &root, &node, &rc, &cc, &capability));
        }
    });
}

/// Extracts Content-Length from raw request head bytes (0 when absent/invalid).
fn content_length(head: &[u8]) -> usize {
    let head = String::from_utf8_lossy(head);
    for line in head.lines() {
        let mut parts = line.splitn(2, ':');
        let name = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        if name == "content-length" {
            return parts.next().unwrap_or("").trim().parse().unwrap_or(0);
        }
    }
    0
}

/// Extracts one request header value from the raw request head
/// (case-insensitive on both name and value handling; skips the request
/// line). First match wins.
fn request_header(head: &str, name: &str) -> Option<String> {
    let wanted = name.trim().to_ascii_lowercase();
    head.lines().skip(1).find_map(|line| {
        let mut parts = line.splitn(2, ':');
        let field = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        (field == wanted)
            .then(|| parts.next().unwrap_or("").trim().to_string())
            .filter(|v| !v.is_empty())
    })
}

/// Hostnames a Host header or Origin authority must carry to be trusted.
/// Loopback only — same rule as the CLI dashboard server (`src/web.js`):
/// binding to 127.0.0.1 alone does not stop DNS rebinding, because a page at
/// http://evil.example (resolving to 127.0.0.1) arrives with an attacker-chosen
/// Host header and would otherwise be served the victim's report.
const LOOPBACK_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "::1"];

/// Origins the desktop dashboard may talk cross-origin from. The Tauri webview
/// serves the frontend from `tauri://localhost` (Linux) or
/// `http(s)://tauri.localhost` (Windows), so its authority is `tauri.localhost`
/// — plus the loopback names for opening the report URL in a local browser.
const ALLOWED_ORIGIN_HOSTS: [&str; 4] = ["127.0.0.1", "localhost", "::1", "tauri.localhost"];

/// "127.0.0.1:43901" / "[::1]:43901" / "evil.example" → bare hostname.
fn host_name(header_value: &str) -> Option<String> {
    let h = header_value.trim().to_ascii_lowercase();
    if h.is_empty() {
        return None;
    }
    if let Some(rest) = h.strip_prefix('[') {
        return rest.find(']').map(|i| rest[..i].to_string());
    }
    // A bare IPv6 literal contains several colons; exact-match before any
    // port stripping would mangle it.
    if LOOPBACK_HOSTS.contains(&h.as_str()) {
        return Some(h);
    }
    h.rsplit_once(':')
        .map(|(name, _)| name.to_string())
        .or(Some(h))
}

fn is_loopback_host(header_value: &str) -> bool {
    host_name(header_value).is_some_and(|n| LOOPBACK_HOSTS.contains(&n.as_str()))
}

/// Is this Origin one the dashboard may answer cross-origin?
/// Requires a scheme://authority shape; the scheme must be one of ours and
/// the authority's host in the allowlist. Anything else — any public website —
/// is refused on writes and gets no CORS read permission.
fn origin_allowed(origin: &str) -> bool {
    let Some((scheme, rest)) = origin.trim().split_once("://") else {
        return false;
    };
    // Explicit scheme allowlist — "ftp://localhost" is not ours either.
    if !matches!(scheme, "http" | "https" | "tauri") {
        return false;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    host_name(&rest[..authority_end]).is_some_and(|n| ALLOWED_ORIGIN_HOSTS.contains(&n.as_str()))
}

/// Builds the HTTP response head. `cors` is either empty or a full block
/// of CRLF-terminated CORS lines; either way, the blank line that ends the
/// headers comes exactly once, after Connection — never in the middle
/// (a stray CRLF once leaked Content-Length/Connection into the body and
/// broke every JSON parse in the dashboard).
fn response_head_with_type(
    status: &str,
    content_type: &str,
    cors: &str,
    body_len: usize,
) -> String {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nCache-Control: no-store\r\n{cors}Content-Length: {body_len}\r\nConnection: close\r\n\r\n"
    )
}

#[cfg(test)]
fn response_head(status: &str, cors: &str, body_len: usize) -> String {
    response_head_with_type(status, "application/json", cors, body_len)
}

struct HttpRequest {
    method: String,
    route: String,
    query: String,
    head: String,
    body: String,
}

impl HttpRequest {
    fn header(&self, name: &str) -> Option<String> {
        request_header(&self.head, name)
    }
}

fn build_http_request(method: String, path: &str, body: String, head: String) -> HttpRequest {
    let (route, query) = match path.split_once('?') {
        Some((r, q)) => (r.to_string(), q.to_string()),
        None => (path.to_string(), String::new()),
    };
    HttpRequest {
        method,
        route,
        query,
        head,
        body,
    }
}

struct HttpResponse {
    status: &'static str,
    body: Vec<u8>,
    cors: String,
    content_type: &'static str,
}

impl HttpResponse {
    fn json(status: &'static str, value: serde_json::Value, cors: &str) -> Self {
        Self {
            status,
            body: serde_json::to_vec(&value).unwrap_or_default(),
            cors: cors.to_string(),
            content_type: "application/json",
        }
    }

    fn text(status: &'static str, message: &str, cors: &str) -> Self {
        Self {
            status,
            body: message.as_bytes().to_vec(),
            cors: cors.to_string(),
            content_type: "text/plain; charset=utf-8",
        }
    }
}

trait ApiBackend: Sync {
    fn report_uncached(&self, save: bool) -> Result<Vec<u8>, String>;
    fn checks_uncached(&self) -> Result<Vec<u8>, String>;
    fn history(&self) -> (&'static str, Vec<u8>);
    fn ignore_list(&self) -> (&'static str, Vec<u8>);
    fn history_clear(&self) -> (&'static str, Vec<u8>);
    fn thresholds(&self) -> (&'static str, Vec<u8>);
    fn thresholds_set(&self, body: &str) -> (&'static str, Vec<u8>);
    fn ignore_add(&self, pattern: &str) -> (&'static str, Vec<u8>);
}

struct CliBackend<'a> {
    root: &'a PathBuf,
    node: &'a PathBuf,
}

fn cli_json(root: &PathBuf, node: &PathBuf, args: &[&str]) -> (&'static str, Vec<u8>) {
    let (code, stdout, stderr) = run_cli(root, node, args);
    match code {
        0 => ("200 OK", stdout.into_bytes()),
        1 => ("400 Bad Request", stdout.into_bytes()),
        _ => (
            "500 Internal Server Error",
            serde_json::to_vec(&serde_json::json!({ "error": stderr })).unwrap_or_default(),
        ),
    }
}

impl ApiBackend for CliBackend<'_> {
    fn report_uncached(&self, save: bool) -> Result<Vec<u8>, String> {
        collect_report(self.root, self.node, save)
    }

    fn checks_uncached(&self) -> Result<Vec<u8>, String> {
        collect_checks(self.root, self.node)
    }

    fn history(&self) -> (&'static str, Vec<u8>) {
        cli_json(self.root, self.node, &["bin/linvisor.js", "--history-json"])
    }

    fn ignore_list(&self) -> (&'static str, Vec<u8>) {
        cli_json(
            self.root,
            self.node,
            &["bin/linvisor.js", "--ignore-list-json"],
        )
    }

    fn history_clear(&self) -> (&'static str, Vec<u8>) {
        let (code, _out, _err) = run_cli(
            self.root,
            self.node,
            &["bin/linvisor.js", "--history-clear"],
        );
        if code == 0 {
            (
                "200 OK",
                serde_json::to_vec(&serde_json::json!({ "ok": true })).unwrap_or_default(),
            )
        } else {
            (
                "500 Internal Server Error",
                serde_json::to_vec(&serde_json::json!({ "ok": false })).unwrap_or_default(),
            )
        }
    }

    fn thresholds(&self) -> (&'static str, Vec<u8>) {
        cli_json(
            self.root,
            self.node,
            &["bin/linvisor.js", "--thresholds-json"],
        )
    }

    fn thresholds_set(&self, body: &str) -> (&'static str, Vec<u8>) {
        cli_json(
            self.root,
            self.node,
            &["bin/linvisor.js", "--thresholds-set", body],
        )
    }

    fn ignore_add(&self, pattern: &str) -> (&'static str, Vec<u8>) {
        cli_json(
            self.root,
            self.node,
            &["bin/linvisor.js", "--ignore-add", pattern],
        )
    }
}

fn route_is(route: &str, path: &str) -> bool {
    route == path || route.strip_prefix(path).is_some_and(|rest| rest == "/")
}

fn query_has_key(query: &str, name: &str) -> bool {
    query.split('&').any(|kv| {
        let key = kv.split_once('=').map(|(k, _)| k).unwrap_or(kv);
        key == name
    })
}

fn query_value<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').find_map(|kv| {
        let (key, value) = kv.split_once('=')?;
        (key == name).then_some(value)
    })
}

fn parse_save_flag(body: &str, query: &str) -> Result<bool, ()> {
    let query_save = query_value(query, "save") == Some("1");
    if body.trim().is_empty() {
        return Ok(query_save);
    }
    let parsed: serde_json::Value = serde_json::from_str(body).map_err(|_| ())?;
    Ok(parsed
        .get("save")
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
        || query_save)
}

fn from_backend((status, body): (&'static str, Vec<u8>), cors: &str) -> HttpResponse {
    HttpResponse {
        status,
        body,
        cors: cors.to_string(),
        content_type: "application/json",
    }
}

/// Pure request policy: Host/Origin/CORS checks, per-launch capability auth,
/// read-only GET/HEAD semantics and route dispatch. No socket I/O here, so
/// unit tests exercise every route against a synthetic backend.
fn handle_api_request(
    req: &HttpRequest,
    capability: &str,
    backend: &dyn ApiBackend,
    report_cache: &Cache,
    checks_cache: &Cache,
) -> HttpResponse {
    // Guard 1 — anti DNS-rebinding: only requests addressed at loopback are
    // answered, whatever socket they arrive on (same rule as src/web.js).
    if !req
        .header("host")
        .map(|h| is_loopback_host(&h))
        .unwrap_or(false)
    {
        return HttpResponse::text(
            "403 Forbidden",
            "Forbidden — the report API answers to loopback Host headers only",
            "",
        );
    }

    // Guard 2 — CSRF: browsers always send Origin on cross-site writes; a
    // POST/OPTIONS naming any other site is refused. No Origin means a
    // non-browser client, still subject to capability auth below.
    let origin = req.header("origin");
    let origin_allowed = origin.as_deref().map(origin_allowed).unwrap_or(false);
    if !matches!(req.method.as_str(), "GET" | "HEAD") && origin.is_some() && !origin_allowed {
        return HttpResponse::text(
            "403 Forbidden",
            "Forbidden — cross-origin requests are not accepted",
            "",
        );
    }

    // CORS, dynamically scoped: echo the Origin back only when it is one of
    // ours (the webview's tauri://localhost or loopback). Never "*": a public
    // website must not be able to read the report from the victim's browser.
    let cors = match (&origin, origin_allowed) {
        (Some(o), true) => format!(
            "Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: Content-Type, X-LinVisor-Capability\r\nVary: Origin\r\n"
        ),
        _ => String::new(),
    };

    // Preflight never carries the capability header and must never reach a
    // collection or mutation path.
    if req.method == "OPTIONS" {
        return HttpResponse {
            status: "204 No Content",
            body: Vec::new(),
            cors,
            content_type: "application/json",
        };
    }

    // Guard 3 — per-launch bearer capability for every data/action route.
    if !capability_matches(req.header(CAPABILITY_HEADER).as_deref(), capability) {
        return HttpResponse::json(
            "401 Unauthorized",
            serde_json::json!({ "error": "Unauthorized — missing or invalid session capability" }),
            &cors,
        );
    }

    // HEAD is rejected before dispatch: it can never mutate or start a scan.
    if req.method == "HEAD" {
        return HttpResponse::json(
            "405 Method Not Allowed",
            serde_json::json!({ "error": "Method Not Allowed — use GET for reads or POST for actions" }),
            &cors,
        );
    }

    let route = req.route.as_str();
    match req.method.as_str() {
        "GET" if route_is(route, "/report") => {
            // GET /report is strictly read-only. Re-run/save controls live on
            // POST and never on a query string attached to GET.
            if query_has_key(&req.query, "save") || query_has_key(&req.query, "refresh") {
                return HttpResponse::json(
                    "400 Bad Request",
                    serde_json::json!({ "error": "GET /report is read-only; re-run or save via POST /report" }),
                    &cors,
                );
            }
            match cached_collect(report_cache, REPORT_TTL, false, || {
                backend.report_uncached(false)
            }) {
                Ok(bytes) => HttpResponse {
                    status: "200 OK",
                    body: bytes,
                    cors,
                    content_type: "application/json",
                },
                Err(msg) => HttpResponse::json(
                    "500 Internal Server Error",
                    serde_json::json!({ "error": msg }),
                    &cors,
                ),
            }
        }
        "POST" if route_is(route, "/report") => {
            let save = match parse_save_flag(&req.body, &req.query) {
                Ok(save) => save,
                Err(()) => {
                    return HttpResponse::json(
                        "400 Bad Request",
                        serde_json::json!({ "ok": false, "error": "invalid JSON" }),
                        &cors,
                    )
                }
            };
            // Explicit re-run bypasses and refreshes the poll cache.
            match cached_collect(report_cache, REPORT_TTL, true, || {
                backend.report_uncached(save)
            }) {
                Ok(bytes) => HttpResponse {
                    status: "200 OK",
                    body: bytes,
                    cors,
                    content_type: "application/json",
                },
                Err(msg) => HttpResponse::json(
                    "500 Internal Server Error",
                    serde_json::json!({ "error": msg }),
                    &cors,
                ),
            }
        }
        "GET" if route_is(route, "/checks") => {
            match cached_collect(checks_cache, CHECKS_TTL, false, || {
                backend.checks_uncached()
            }) {
                Ok(bytes) => HttpResponse {
                    status: "200 OK",
                    body: bytes,
                    cors,
                    content_type: "application/json",
                },
                Err(msg) => HttpResponse::json(
                    "500 Internal Server Error",
                    serde_json::json!({ "error": msg }),
                    &cors,
                ),
            }
        }
        "GET" if route_is(route, "/history") => from_backend(backend.history(), &cors),
        "GET" if route_is(route, "/api/ignore") => from_backend(backend.ignore_list(), &cors),
        "POST" if route_is(route, "/api/history/clear") => {
            from_backend(backend.history_clear(), &cors)
        }
        "GET" if route_is(route, "/thresholds") => from_backend(backend.thresholds(), &cors),
        "POST" if route_is(route, "/thresholds") => {
            from_backend(backend.thresholds_set(&req.body), &cors)
        }
        "POST" if route_is(route, "/api/ignore") => {
            let pattern = serde_json::from_str::<serde_json::Value>(&req.body)
                .ok()
                .and_then(|v| v.get("pattern").and_then(|p| p.as_str()).map(String::from));
            match pattern {
                Some(p) if !p.is_empty() => {
                    let (status, bytes) = backend.ignore_add(&p);
                    if status == "200 OK" {
                        HttpResponse::json("200 OK", serde_json::json!({ "ok": true }), &cors)
                    } else {
                        HttpResponse {
                            status,
                            body: bytes,
                            cors,
                            content_type: "application/json",
                        }
                    }
                }
                _ => {
                    HttpResponse::json("400 Bad Request", serde_json::json!({ "ok": false }), &cors)
                }
            }
        }
        _ => HttpResponse::json(
            "404 Not Found",
            serde_json::json!({ "error": "Not found" }),
            &cors,
        ),
    }
}

fn serve_stream(
    mut stream: TcpStream,
    capability: &str,
    backend: &dyn ApiBackend,
    report_cache: &Cache,
    checks_cache: &Cache,
) {
    // A client that opens a socket and never finishes its request must not
    // pin a thread forever (slowloris).
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    // Read the full request head, then any POST body (the config-writing
    // endpoints carry small JSON payloads). Capped well below any sane size.
    let mut data: Vec<u8> = Vec::with_capacity(4096);
    let mut buf = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            let need = pos
                .saturating_add(4)
                .saturating_add(content_length(&data[..pos]));
            if data.len() >= need {
                break Some(pos);
            }
        }
        if data.len() > MAX_REQUEST_BYTES {
            break None;
        }
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break None;
        }
        data.extend_from_slice(&buf[..n]);
    };

    let (method, path, body, head) = match head_end {
        Some(pos) => {
            let head = String::from_utf8_lossy(&data[..pos]).to_string();
            let mut parts = head.lines().next().unwrap_or("").split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let cl = content_length(&data[..pos]).min(MAX_REQUEST_BYTES);
            let end = (pos + 4 + cl).min(data.len());
            let body = String::from_utf8_lossy(&data[pos + 4..end]).to_string();
            (method, path, body, head)
        }
        None => (String::new(), String::new(), String::new(), String::new()),
    };
    let req = build_http_request(method, &path, body, head);
    let response = handle_api_request(&req, capability, backend, report_cache, checks_cache);
    let is_head = req.method == "HEAD";
    let HttpResponse {
        status,
        body,
        cors,
        content_type,
    } = response;
    if is_head {
        let _ = write!(
            stream,
            "{}",
            response_head_with_type(status, content_type, &cors, 0)
        );
        return;
    }
    let _ = write!(
        stream,
        "{}",
        response_head_with_type(status, content_type, &cors, body.len())
    );
    let _ = stream.write_all(&body);
}

fn handle_client(
    stream: TcpStream,
    root: &PathBuf,
    node: &PathBuf,
    report_cache: &Cache,
    checks_cache: &Cache,
    capability: &str,
) {
    let backend = CliBackend { root, node };
    serve_stream(stream, capability, &backend, report_cache, checks_cache);
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    disable_webkit_dmabuf();
    software_gl_fallback();
    let capability = match generate_capability() {
        Ok(capability) => capability,
        Err(err) => {
            eprintln!(
                "⚠️  linvisor: could not initialize a secure local session capability ({err}) — refusing to start"
            );
            std::process::exit(1);
        }
    };
    let api_state = Arc::new(ApiState::with_capability(capability));
    let state_for_pages = api_state.clone();
    let state_for_setup = api_state.clone();
    tauri::Builder::default()
        // Deliver the per-launch capability out-of-band (no URL, no file, no
        // localStorage) only to our own Tauri page, and only after the
        // backend listener was bound successfully.
        .on_page_load(move |webview, payload| {
            let url = payload.url();
            if payload.event() == PageLoadEvent::Finished
                && is_app_origin(url.scheme(), url.host_str().unwrap_or(""))
            {
                if let Some(script) = injection_script(&state_for_pages) {
                    let _ = webview.eval(script);
                }
            }
        })
        // Must be the first registered plugin: the callback runs when a
        // second instance starts — instead of a second window (and a second
        // report server that would lose the fixed port), the existing one
        // surfaces.
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        // Auto-update (analysis "app needs" P0-2): the updater and the native
        // prompt are driven from Rust, like the tray — Tauri's JS IPC does not
        // work on this stack.
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let root = repo_root(app.handle());
            let node = node_bin(app.handle());
            // Bind synchronously and fail closed before any capability is
            // delivered: a pre-bound fixed port must never impersonate the
            // real backend or receive the session token.
            match bind_report_listener(REPORT_PORT) {
                Ok(listener) => {
                    state_for_setup.mark_ready();
                    serve_report(listener, root.clone(), node.clone(), state_for_setup.clone());
                }
                Err(err) => {
                    let message = format!(
                        "LinVisor could not start its local report service on 127.0.0.1:{REPORT_PORT}: {err}. Close the application using this port and restart LinVisor."
                    );
                    eprintln!("⚠️  {message}");
                    state_for_setup.fail(message);
                }
            }
            // If the page already finished loading before setup ran, inject
            // the settled state now; the on_page_load hook covers later loads.
            if let Some(window) = app.get_webview_window("main") {
                if let Some(script) = injection_script(&state_for_setup) {
                    let _ = window.eval(script);
                }
            }
            // Fail-soft on purpose: libappindicator loads dynamically and
            // PANICS when the system has no tray library at all. A missing
            // tray must never cost the user the app — log and continue.
            // (Packages ship appindicator as a dependency; this is for
            // minimal-shaped systems.)
            let tray_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                build_tray(app, &root, &node)
            }));
            match tray_result {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    eprintln!("⚠️  linvisor: tray unavailable ({e}) — continuing without it")
                }
                Err(_) => {
                    eprintln!("⚠️  linvisor: no system tray library — continuing without it")
                }
            }
            fit_window(app);
            // Quiet startup update check a few seconds in, so it never races
            // the first paint or the initial scan. Opt out with
            // LINVISOR_NO_UPDATE=1 (also useful in tests/dev).
            if env_compat("LINVISOR_NO_UPDATE", "LINUX_DOCTOR_NO_UPDATE").is_none() {
                let handle = app.handle().clone();
                thread::spawn(move || {
                    thread::sleep(Duration::from_secs(12));
                    check_for_updates(&handle, false);
                });
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running LinVisor");
}

/// Check GitHub Releases for a newer signed build and, with the user's
/// consent, install it and restart. Runs on Tauri's async runtime; the dialog
/// is non-blocking so the event loop is never stalled. Any failure is a log
/// line — an update check must never disturb a running diagnostic.
fn check_for_updates(app: &tauri::AppHandle, user_initiated: bool) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
    use tauri_plugin_updater::UpdaterExt;

    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let updater = match app.updater() {
            Ok(u) => u,
            Err(e) => {
                eprintln!("linvisor: updater unavailable: {e}");
                return;
            }
        };
        match updater.check().await {
            Ok(Some(update)) => {
                let version = update.version.clone();
                let app_after = app.clone();
                app.dialog()
                    .message(format!(
                        "LinVisor {version} is available. Install it now and restart?"
                    ))
                    .title("Update available")
                    .kind(MessageDialogKind::Info)
                    .buttons(MessageDialogButtons::OkCancelCustom(
                        "Install".to_string(),
                        "Later".to_string(),
                    ))
                    .show(move |install| {
                        if !install {
                            return;
                        }
                        let app_install = app_after.clone();
                        tauri::async_runtime::spawn(async move {
                            match update.download_and_install(|_, _| {}, || {}).await {
                                Ok(()) => {
                                    eprintln!("linvisor: update installed — restarting");
                                    app_install.restart();
                                }
                                Err(e) => eprintln!("linvisor: update install failed: {e}"),
                            }
                        });
                    });
            }
            Ok(None) => {
                if user_initiated {
                    app.dialog()
                        .message("LinVisor is up to date.")
                        .title("No updates")
                        .kind(MessageDialogKind::Info)
                        .show(|_| {});
                }
            }
            Err(e) => {
                eprintln!("linvisor: update check failed: {e}");
                if user_initiated {
                    app.dialog()
                        .message(format!("Could not check for updates: {e}"))
                        .title("Update check failed")
                        .kind(MessageDialogKind::Warning)
                        .show(|_| {});
                }
            }
        }
    });
}

/// Tray icon with the desktop-app actions (app-needs research P1-3/P1-4):
/// presence with Open / Run checks now / Start at login / Quit. Everything
/// is handled Rust-side — Tauri IPC does not work in this stack, so the
/// menu never touches the webview.
fn build_tray(
    app: &tauri::App,
    root: &Path,
    node: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    use tauri::menu::{CheckMenuItemBuilder, MenuBuilder, MenuItemBuilder};
    use tauri::tray::TrayIconBuilder;

    // Owned copies: the menu-event closure is 'static (registered for the
    // app's lifetime), so borrowed parameters cannot outlive this call.
    let root = root.to_path_buf();
    let node = node.to_path_buf();

    let open = MenuItemBuilder::with_id("open", "Open LinVisor").build(app)?;
    let runnow = MenuItemBuilder::with_id("runnow", "Run checks now").build(app)?;
    let autostart = CheckMenuItemBuilder::with_id("autostart", "Start at login")
        .checked(app.autolaunch().is_enabled().unwrap_or(false))
        .build(app)?;
    let quit = MenuItemBuilder::with_id("quit", "Quit").build(app)?;
    let update = MenuItemBuilder::with_id("update", "Check for updates").build(app)?;
    let menu = MenuBuilder::new(app)
        .item(&open)
        .item(&runnow)
        .separator()
        .item(&autostart)
        .separator()
        .item(&update)
        .separator()
        .item(&quit)
        .build()?;

    let mut tray = TrayIconBuilder::with_id("ld-tray")
        .menu(&menu)
        .show_menu_on_left_click(true)
        .tooltip("LinVisor — read-only health checks");
    if let Some(icon) = app.default_window_icon().cloned() {
        tray = tray.icon(icon);
    }
    tray.build(app)?;

    app.on_menu_event(move |app_handle, event| {
        match event.id().as_ref() {
            "open" => focus_main(app_handle),
            "runnow" => {
                // One run at a time: each scan spawns four parallel checks and
                // dozens of subprocesses, so an impatient double-click must
                // coalesce, not stack.
                static RUN_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
                if RUN_IN_FLIGHT.swap(true, Ordering::SeqCst) {
                    eprintln!("linvisor: a check run is already in flight — ignoring the click");
                } else {
                    // Same discipline as the report server's children: no env
                    // leakage, daemon-style one-shot with the desktop
                    // notification path; the dashboard picks the fresh report
                    // up on its next poll. Run off the main thread.
                    let root = root.clone();
                    let node = node.clone();
                    thread::spawn(move || {
                        let (_code, _out, _err) =
                            run_cli(&root, &node, &["bin/linvisor.js", "--notify"]);
                        RUN_IN_FLIGHT.store(false, Ordering::SeqCst);
                    });
                }
            }
            "autostart" => {
                // Truthful toggle: attempt the change, then re-read the real
                // state and reflect THAT in the checkbox and the log. muda
                // toggles the check on click regardless, so a failed
                // enable()/disable() would otherwise leave the user believing
                // persistence is on. Panic-safe: auto-launch unwraps
                // home_dir, and this handler runs outside the tray
                // catch_unwind.
                let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let manager = app_handle.autolaunch();
                    let current = manager.is_enabled().unwrap_or(false);
                    if current {
                        let _ = manager.disable();
                    } else {
                        let _ = manager.enable();
                    }
                    manager.is_enabled().unwrap_or(current)
                }));
                match outcome {
                    Ok(on) => {
                        let _ = autostart.set_checked(on);
                        eprintln!(
                            "linvisor: start at login {}",
                            if on { "enabled" } else { "disabled" }
                        );
                    }
                    Err(_) => {
                        eprintln!("⚠️  linvisor: could not change start-at-login");
                    }
                }
            }
            "quit" => app_handle.exit(0),
            "update" => check_for_updates(app_handle, true),
            _ => {}
        }
    });
    Ok(())
}

/// Sizes the window to the screen instead of a fixed default: up to
/// 1500×950 (the full wide-desktop workbench) but never larger than the
/// monitor minus a margin, never smaller than 900×640. A 1366×768 laptop
/// therefore gets a comfortable ~1286×688 window, a 4K monitor gets the
/// 1500×950 workbench, and nothing ever opens larger than the display.
fn fit_window(app: &tauri::App) {
    let Some(win) = app.get_webview_window("main") else {
        return;
    };
    if let Ok(Some(monitor)) = win.current_monitor() {
        let logical = monitor.size().to_logical::<f64>(monitor.scale_factor());
        let w = (logical.width - 80.0).clamp(900.0, 1500.0);
        let h = (logical.height - 80.0).clamp(640.0, 950.0);
        let _ = win.set_size(tauri::LogicalSize::new(w, h));
        let _ = win.center();
    }
    // The window starts hidden (tauri.conf.json) so the user never sees the
    // default-size flash; show it once the geometry above is applied. This
    // also guarantees it becomes visible even if the monitor query failed.
    let _ = win.show();
}

/// Shows and focuses the main window (tray "Open" and second-launch paths).
fn focus_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Inside the AppImage, the bundled WebKitGTK comes from an older LTS base
/// and its accelerated paths can abort against a bleeding-edge host Mesa
/// ("Could not create default EGL display") — on AMD and Intel alike, since
/// both run on Mesa (NVIDIA's proprietary driver ships its own stack). A
/// diagnostics dashboard does not need GPU acceleration, so when running
/// from an AppImage we default to software GL before any GTK/WebKit code
/// initializes. Opt out with LINVISOR_HARDWARE_GL=1. The .deb and CLI
/// are untouched: they use the host's matching WebKitGTK.
fn software_gl_fallback() {
    let appimage = std::env::var_os("APPIMAGE").is_some();
    let already_set = std::env::var_os("LIBGL_ALWAYS_SOFTWARE").is_some();
    let hardware_requested = env_compat("LINVISOR_HARDWARE_GL", "LINUX_DOCTOR_HARDWARE_GL")
        .map(|v| v == "1")
        .unwrap_or(false);
    if appimage && !already_set && !hardware_requested {
        std::env::set_var("LIBGL_ALWAYS_SOFTWARE", "1");
        eprintln!(
            "linvisor: running from an AppImage — defaulting to software GL \
             (set LINVISOR_HARDWARE_GL=1 to use hardware rendering)"
        );
    }
}

/// WebKitGTK's DMA-BUF renderer can produce a blank/white webview on many
/// Linux setups (NVIDIA proprietary, very recent Mesa, some Wayland
/// compositors). A diagnostics dashboard does not need it, so disable it
/// before any GTK/WebKit code initializes. Set
/// `WEBKIT_DISABLE_DMABUF_RENDERER=0` to opt back in.
fn disable_webkit_dmabuf() {
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
        std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_name_strips_ports_and_brackets() {
        assert_eq!(host_name("127.0.0.1:17321").as_deref(), Some("127.0.0.1"));
        assert_eq!(host_name("[::1]:43901").as_deref(), Some("::1"));
        assert_eq!(host_name("localhost").as_deref(), Some("localhost"));
        assert_eq!(host_name("LOCALHOST:8080").as_deref(), Some("localhost"));
        assert_eq!(host_name(""), None);
    }

    #[test]
    fn only_loopback_host_headers_are_accepted() {
        // What the dashboard itself sends.
        assert!(is_loopback_host("127.0.0.1:17321"));
        assert!(is_loopback_host("localhost:17321"));
        assert!(is_loopback_host("[::1]:17321"));
        assert!(is_loopback_host("::1"));
        // DNS rebinding: the page is evil.example, the socket is ours.
        assert!(!is_loopback_host("evil.example"));
        assert!(!is_loopback_host("evil.example:17321"));
        assert!(!is_loopback_host("127.0.0.1.evil.example"));
        assert!(!is_loopback_host("app.localhost.evil.example"));
        // Missing Host (HTTP/1.0) is refused, like src/web.js.
        assert!(!is_loopback_host(""));
    }

    #[test]
    fn allowed_origins_are_ours_only() {
        // The Tauri webview origin(s).
        assert!(origin_allowed("tauri://localhost"));
        assert!(origin_allowed("http://tauri.localhost"));
        assert!(origin_allowed("https://tauri.localhost"));
        // Opening the report URL in a local browser.
        assert!(origin_allowed("http://127.0.0.1:43901"));
        assert!(origin_allowed("http://localhost:43901"));
        // Any public website — the whole point of the guard.
        assert!(!origin_allowed("https://evil.example"));
        assert!(!origin_allowed("http://evil.example:17321"));
        assert!(!origin_allowed("null"));
        // Malformed / scheme tricks.
        assert!(!origin_allowed(""));
        assert!(!origin_allowed("ftp://localhost"));
        assert!(!origin_allowed("http://"));
        assert!(!origin_allowed("http://tauri.localhost.evil.example"));
    }

    #[test]
    fn response_head_has_exactly_one_header_terminator() {
        // Regression: a stray CRLF after the CORS block ended the headers
        // early and leaked Content-Length/Connection into the JSON body,
        // which broke every dashboard fetch in the desktop app.
        let plain = response_head("200 OK", "", 42);
        assert_eq!(plain.matches("\r\n\r\n").count(), 1, "plain: {plain:?}");
        assert!(plain.ends_with("\r\n\r\n"));
        assert!(plain.contains("\r\nContent-Length: 42\r\nConnection: close\r\n\r\n"));

        let cors = "Access-Control-Allow-Origin: tauri://localhost\r\nVary: Origin\r\n";
        let with_cors = response_head("200 OK", cors, 7);
        assert_eq!(
            with_cors.matches("\r\n\r\n").count(),
            1,
            "cors: {with_cors:?}"
        );
        assert!(with_cors.ends_with("\r\n\r\n"));
        assert!(with_cors.contains("Vary: Origin\r\nContent-Length: 7\r\n"));
    }

    #[test]
    fn request_header_is_case_insensitive_and_skips_the_request_line() {
        let head = "POST /thresholds HTTP/1.1\r\nHost: 127.0.0.1:17321\r\ncontent-type: application/json\r\nOrigin: https://evil.example\r\n\r\n";
        assert_eq!(
            request_header(head, "host").as_deref(),
            Some("127.0.0.1:17321")
        );
        assert_eq!(
            request_header(head, "HOST").as_deref(),
            Some("127.0.0.1:17321")
        );
        assert_eq!(
            request_header(head, "origin").as_deref(),
            Some("https://evil.example")
        );
        assert_eq!(request_header(head, "accept"), None);
        // The request line must never be mistaken for a header.
        assert_eq!(request_header(head, "post /thresholds http/1.1"), None);
    }

    #[test]
    fn report_cache_serves_within_ttl_and_refresh_bypasses_it() {
        use std::sync::atomic::{AtomicUsize, Ordering as O};
        let slot: Cache = Arc::new(Mutex::new(None));
        let calls = AtomicUsize::new(0);
        let run = || {
            calls.fetch_add(1, O::SeqCst);
            Ok::<Vec<u8>, String>(vec![7])
        };
        assert_eq!(
            cached_collect(&slot, Duration::from_secs(60), false, run).unwrap(),
            vec![7]
        );
        assert_eq!(
            cached_collect(&slot, Duration::from_secs(60), false, run).unwrap(),
            vec![7]
        );
        assert_eq!(
            calls.load(O::SeqCst),
            1,
            "a second call within the TTL must hit the cache"
        );
        assert_eq!(
            cached_collect(&slot, Duration::from_secs(60), true, run).unwrap(),
            vec![7]
        );
        assert_eq!(
            calls.load(O::SeqCst),
            2,
            "refresh must bypass a fresh cache entry"
        );
    }

    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    #[derive(Default)]
    struct FixtureBackend {
        report_calls: Mutex<Vec<bool>>,
        checks_calls: AtomicUsize,
        history_calls: AtomicUsize,
        ignore_list_calls: AtomicUsize,
        history_clear_calls: AtomicUsize,
        thresholds_calls: AtomicUsize,
        thresholds_set_calls: Mutex<Vec<String>>,
        ignore_add_calls: Mutex<Vec<String>>,
    }

    impl FixtureBackend {
        fn total_calls(&self) -> usize {
            self.report_calls.lock().unwrap().len()
                + self.checks_calls.load(AtomicOrdering::SeqCst)
                + self.history_calls.load(AtomicOrdering::SeqCst)
                + self.ignore_list_calls.load(AtomicOrdering::SeqCst)
                + self.history_clear_calls.load(AtomicOrdering::SeqCst)
                + self.thresholds_calls.load(AtomicOrdering::SeqCst)
                + self.thresholds_set_calls.lock().unwrap().len()
                + self.ignore_add_calls.lock().unwrap().len()
        }
    }

    impl ApiBackend for FixtureBackend {
        fn report_uncached(&self, save: bool) -> Result<Vec<u8>, String> {
            self.report_calls.lock().unwrap().push(save);
            Ok(serde_json::to_vec(&serde_json::json!({
                "findings": [],
                "saved": save
            }))
            .unwrap())
        }

        fn checks_uncached(&self) -> Result<Vec<u8>, String> {
            self.checks_calls.fetch_add(1, AtomicOrdering::SeqCst);
            Ok(serde_json::to_vec(&serde_json::json!({ "checks": [] })).unwrap())
        }

        fn history(&self) -> (&'static str, Vec<u8>) {
            self.history_calls.fetch_add(1, AtomicOrdering::SeqCst);
            ("200 OK", b"{}".to_vec())
        }

        fn ignore_list(&self) -> (&'static str, Vec<u8>) {
            self.ignore_list_calls.fetch_add(1, AtomicOrdering::SeqCst);
            ("200 OK", b"{}".to_vec())
        }

        fn history_clear(&self) -> (&'static str, Vec<u8>) {
            self.history_clear_calls
                .fetch_add(1, AtomicOrdering::SeqCst);
            ("200 OK", b"{\"ok\":true}".to_vec())
        }

        fn thresholds(&self) -> (&'static str, Vec<u8>) {
            self.thresholds_calls.fetch_add(1, AtomicOrdering::SeqCst);
            ("200 OK", b"{}".to_vec())
        }

        fn thresholds_set(&self, body: &str) -> (&'static str, Vec<u8>) {
            self.thresholds_set_calls
                .lock()
                .unwrap()
                .push(body.to_string());
            ("200 OK", b"{\"ok\":true}".to_vec())
        }

        fn ignore_add(&self, pattern: &str) -> (&'static str, Vec<u8>) {
            self.ignore_add_calls
                .lock()
                .unwrap()
                .push(pattern.to_string());
            ("200 OK", b"{\"ok\":true}".to_vec())
        }
    }

    fn test_request(
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> HttpRequest {
        let mut head = format!("{method} {target} HTTP/1.1\r\n");
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str("\r\n");
        build_http_request(method.to_string(), target, body.to_string(), head)
    }

    fn authed_request(method: &str, target: &str, capability: &str, body: &str) -> HttpRequest {
        test_request(
            method,
            target,
            &[
                ("Host", "127.0.0.1:17321"),
                ("X-LinVisor-Capability", capability),
            ],
            body,
        )
    }

    fn fresh_caches() -> (Cache, Cache) {
        (Arc::new(Mutex::new(None)), Arc::new(Mutex::new(None)))
    }

    fn body_string(response: &HttpResponse) -> String {
        String::from_utf8_lossy(&response.body).to_string()
    }

    #[test]
    fn capability_generation_is_256_bit_hex_and_unique() {
        let a = generate_capability().unwrap();
        let b = generate_capability().unwrap();
        assert_eq!(a.len(), CAPABILITY_BYTES * 2);
        assert!(a
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_ne!(a, b, "each launch must generate fresh randomness");
    }

    #[test]
    fn capability_comparison_requires_an_exact_constant_time_match() {
        let cap = "ab".repeat(CAPABILITY_BYTES);
        assert!(capability_matches(Some(&cap), &cap));
        assert!(!capability_matches(None, &cap));
        assert!(!capability_matches(Some(&"cd".repeat(32)), &cap));
        assert!(!capability_matches(Some("ab"), &cap));
        assert!(!capability_matches(Some(&format!("{cap}00")), &cap));
        assert!(!capability_matches(Some(&cap), ""));
        assert!(constant_time_eq(b"same", b"same"));
        assert!(!constant_time_eq(b"same", b"samf"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn capability_injection_is_absent_before_ready_and_never_leaked_on_failure() {
        let cap = "ab".repeat(CAPABILITY_BYTES);
        let pending = ApiState::with_capability(cap.clone());
        assert!(
            injection_script(&pending).is_none(),
            "nothing delivered before bind succeeds"
        );

        let ready = ApiState::with_capability(cap.clone());
        ready.mark_ready();
        let script = injection_script(&ready).unwrap();
        assert!(script.contains("__LINVISOR_API_CAPABILITY__"));
        assert!(script.contains(&cap));
        assert!(!script.contains("__LINVISOR_API_ERROR__"));

        let failed = ApiState::with_capability(cap.clone());
        failed.fail("port 17321 already in use".to_string());
        let error_script = injection_script(&failed).unwrap();
        assert!(error_script.contains("__LINVISOR_API_ERROR__"));
        assert!(
            !error_script.contains(&cap),
            "a failed backend must never deliver the session capability"
        );
        assert!(!failed.is_ready());
    }

    #[test]
    fn app_url_guard_only_matches_the_tauri_dashboard_origins() {
        assert!(is_app_origin("tauri", "localhost"));
        assert!(is_app_origin("http", "tauri.localhost"));
        assert!(is_app_origin("https", "tauri.localhost"));
        assert!(!is_app_origin("https", "evil.example"));
        assert!(!is_app_origin("http", "localhost"));
        assert!(!is_app_origin("tauri", "tauri.localhost"));
        assert!(!is_app_origin("tauri", ""));
    }

    #[test]
    fn every_protected_route_rejects_missing_wrong_short_and_previous_capabilities() {
        let cap = generate_capability().unwrap();
        let previous = generate_capability().unwrap();
        let wrong = "00".repeat(CAPABILITY_BYTES);
        let routes: [(&str, &str, &str); 9] = [
            ("GET", "/report", ""),
            ("GET", "/checks", ""),
            ("GET", "/history", ""),
            ("GET", "/api/ignore", ""),
            ("GET", "/thresholds", ""),
            ("POST", "/api/history/clear", ""),
            ("POST", "/api/ignore", r#"{"pattern":"Noisy"}"#),
            ("POST", "/thresholds", "{}"),
            ("POST", "/report", r#"{"save":true}"#),
        ];
        let candidates: [Option<&str>; 4] = [
            None,
            Some(wrong.as_str()),
            Some("short"),
            Some(previous.as_str()),
        ];
        for (method, target, body) in routes {
            for candidate in candidates {
                let backend = FixtureBackend::default();
                let (rc, cc) = fresh_caches();
                let headers: Vec<(&str, &str)> = match candidate {
                    Some(value) => vec![
                        ("Host", "127.0.0.1:17321"),
                        ("X-LinVisor-Capability", value),
                    ],
                    None => vec![("Host", "127.0.0.1:17321")],
                };
                let req = test_request(method, target, &headers, body);
                let response = handle_api_request(&req, &cap, &backend, &rc, &cc);
                assert_eq!(
                    response.status, "401 Unauthorized",
                    "{method} {target} with {candidate:?} must be unauthorized"
                );
                assert!(
                    !body_string(&response).contains(&cap),
                    "error response must never echo the valid capability"
                );
                assert_eq!(
                    backend.total_calls(),
                    0,
                    "{method} {target}: unauthorized request reached backend work"
                );
            }
        }
    }

    #[test]
    fn head_and_get_mutation_query_are_rejected_without_collection() {
        let cap = generate_capability().unwrap();
        let backend = FixtureBackend::default();
        let (rc, cc) = fresh_caches();

        for target in [
            "/report?save=1",
            "/report?refresh=1",
            "/report?save=1&refresh=1",
        ] {
            let response = handle_api_request(
                &authed_request("GET", target, &cap, ""),
                &cap,
                &backend,
                &rc,
                &cc,
            );
            assert_eq!(response.status, "400 Bad Request", "GET {target}");
            assert_eq!(backend.total_calls(), 0, "GET {target} must not collect");
        }
        for target in ["/report", "/api/ignore", "/api/history/clear"] {
            let response = handle_api_request(
                &authed_request("HEAD", target, &cap, ""),
                &cap,
                &backend,
                &rc,
                &cc,
            );
            assert_eq!(response.status, "405 Method Not Allowed", "HEAD {target}");
            assert_eq!(
                backend.total_calls(),
                0,
                "HEAD {target} must not have side effects"
            );
        }
    }

    #[test]
    fn authorized_post_rerun_and_save_are_the_only_report_mutations() {
        let cap = generate_capability().unwrap();
        let backend = FixtureBackend::default();
        let (rc, cc) = fresh_caches();

        // GET serves a read-only cached report.
        let first = handle_api_request(
            &authed_request("GET", "/report", &cap, ""),
            &cap,
            &backend,
            &rc,
            &cc,
        );
        assert_eq!(first.status, "200 OK");
        let second = handle_api_request(
            &authed_request("GET", "/report", &cap, ""),
            &cap,
            &backend,
            &rc,
            &cc,
        );
        assert_eq!(second.status, "200 OK");
        assert_eq!(
            *backend.report_calls.lock().unwrap(),
            vec![false],
            "plain GETs share the cache and never save"
        );

        // Pages/scripts submitting mutation flags on GET do not get through.
        let rejected = handle_api_request(
            &authed_request("GET", "/report?save=1", &cap, ""),
            &cap,
            &backend,
            &rc,
            &cc,
        );
        assert_eq!(rejected.status, "400 Bad Request");
        assert_eq!(*backend.report_calls.lock().unwrap(), vec![false]);

        // Authorized POST re-run records history and refreshes the cache.
        let saved = handle_api_request(
            &authed_request("POST", "/report", &cap, r#"{"save":true}"#),
            &cap,
            &backend,
            &rc,
            &cc,
        );
        assert_eq!(saved.status, "200 OK");
        assert!(body_string(&saved).contains("\"saved\":true"));
        assert_eq!(*backend.report_calls.lock().unwrap(), vec![false, true]);

        // Legacy query flag on POST is still explicit POST, and JSON false
        // re-runs without saving.
        let saved_query = handle_api_request(
            &authed_request("POST", "/report?save=1", &cap, ""),
            &cap,
            &backend,
            &rc,
            &cc,
        );
        assert_eq!(saved_query.status, "200 OK");
        let unsaved = handle_api_request(
            &authed_request("POST", "/report", &cap, r#"{"save":false}"#),
            &cap,
            &backend,
            &rc,
            &cc,
        );
        assert_eq!(unsaved.status, "200 OK");
        assert_eq!(
            *backend.report_calls.lock().unwrap(),
            vec![false, true, true, false]
        );

        let bad_json = handle_api_request(
            &authed_request("POST", "/report", &cap, "{"),
            &cap,
            &backend,
            &rc,
            &cc,
        );
        assert_eq!(bad_json.status, "400 Bad Request");
        assert_eq!(backend.report_calls.lock().unwrap().len(), 4);
    }

    #[test]
    fn authorized_reads_and_config_mutations_reach_the_backend_once() {
        let cap = generate_capability().unwrap();
        let backend = FixtureBackend::default();
        let (rc, cc) = fresh_caches();

        let get = |target: &str| {
            handle_api_request(
                &authed_request("GET", target, &cap, ""),
                &cap,
                &backend,
                &rc,
                &cc,
            )
        };
        let post = |target: &str, body: &str| {
            handle_api_request(
                &authed_request("POST", target, &cap, body),
                &cap,
                &backend,
                &rc,
                &cc,
            )
        };

        assert_eq!(get("/checks").status, "200 OK");
        assert_eq!(get("/history").status, "200 OK");
        assert_eq!(get("/api/ignore").status, "200 OK");
        assert_eq!(get("/thresholds").status, "200 OK");
        assert_eq!(post("/api/history/clear", "").status, "200 OK");
        assert_eq!(
            post("/thresholds", r#"{"thresholds":{"diskFullPct":80}}"#).status,
            "200 OK"
        );
        assert_eq!(
            post("/api/ignore", r#"{"pattern":"Noisy"}"#).status,
            "200 OK"
        );
        let missing = post("/api/ignore", "{}");
        assert_eq!(missing.status, "400 Bad Request");

        assert_eq!(backend.checks_calls.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(backend.history_calls.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(backend.ignore_list_calls.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(backend.thresholds_calls.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(backend.history_clear_calls.load(AtomicOrdering::SeqCst), 1);
        assert_eq!(backend.thresholds_set_calls.lock().unwrap().len(), 1);
        assert_eq!(
            backend.ignore_add_calls.lock().unwrap().as_slice(),
            ["Noisy".to_string()]
        );
    }

    #[test]
    fn host_origin_and_cors_guards_are_preserved_with_capability_auth() {
        let cap = generate_capability().unwrap();
        let backend = FixtureBackend::default();
        let (rc, cc) = fresh_caches();

        // Valid token cannot bypass the loopback Host guard.
        let bad_host = test_request(
            "GET",
            "/report",
            &[("Host", "evil.example"), ("X-LinVisor-Capability", &cap)],
            "",
        );
        let response = handle_api_request(&bad_host, &cap, &backend, &rc, &cc);
        assert_eq!(response.status, "403 Forbidden");
        assert!(response.cors.is_empty());
        assert_eq!(backend.total_calls(), 0);

        // Valid token cannot bypass the write Origin guard.
        let bad_origin = test_request(
            "POST",
            "/thresholds",
            &[
                ("Host", "127.0.0.1:17321"),
                ("Origin", "https://evil.example"),
                ("X-LinVisor-Capability", &cap),
            ],
            "{}",
        );
        let response = handle_api_request(&bad_origin, &cap, &backend, &rc, &cc);
        assert_eq!(response.status, "403 Forbidden");
        assert!(response.cors.is_empty());
        assert_eq!(backend.total_calls(), 0);

        // Tauri origin is allowed and gets the capability header in CORS.
        let good_origin = test_request(
            "POST",
            "/thresholds",
            &[
                ("Host", "127.0.0.1:17321"),
                ("Origin", "tauri://localhost"),
                ("X-LinVisor-Capability", &cap),
            ],
            "{}",
        );
        let response = handle_api_request(&good_origin, &cap, &backend, &rc, &cc);
        assert_eq!(response.status, "200 OK");
        assert!(response
            .cors
            .contains("Access-Control-Allow-Origin: tauri://localhost"));
        assert!(response.cors.contains("X-LinVisor-Capability"));
        assert_eq!(backend.thresholds_set_calls.lock().unwrap().len(), 1);

        // Preflight needs no capability, still checks Host/Origin, and allows
        // the custom capability header for our own origin.
        let preflight = test_request(
            "OPTIONS",
            "/report",
            &[("Host", "127.0.0.1:17321"), ("Origin", "tauri://localhost")],
            "",
        );
        let response = handle_api_request(&preflight, &cap, &backend, &rc, &cc);
        assert_eq!(response.status, "204 No Content");
        assert!(response
            .cors
            .contains("Access-Control-Allow-Origin: tauri://localhost"));
        assert!(response.cors.contains("X-LinVisor-Capability"));
        assert_eq!(backend.total_calls(), 1);

        let bad_preflight = test_request(
            "OPTIONS",
            "/report",
            &[
                ("Host", "127.0.0.1:17321"),
                ("Origin", "https://evil.example"),
            ],
            "",
        );
        assert_eq!(
            handle_api_request(&bad_preflight, &cap, &backend, &rc, &cc).status,
            "403 Forbidden"
        );
    }

    #[test]
    fn port_collision_fails_closed_when_binding_the_fixed_listener() {
        let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = occupied.local_addr().unwrap().port();
        assert!(
            bind_report_listener(port).is_err(),
            "binding a port already owned by another process must fail, never share/impersonate"
        );
    }

    #[test]
    fn loopback_roundtrip_rejects_unauthorized_and_accepts_session_capability() {
        use std::io::{Read as _, Write as _};
        let cap = generate_capability().unwrap();
        let backend = Arc::new(FixtureBackend::default());
        let (rc, cc) = fresh_caches();
        let listener = bind_report_listener(0).unwrap();
        let addr = listener.local_addr().unwrap();
        let cap_for_thread = cap.clone();
        let backend_for_thread = backend.clone();
        let rc_for_thread = rc.clone();
        let cc_for_thread = cc.clone();
        let server = thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let stream = stream.unwrap();
                serve_stream(
                    stream,
                    &cap_for_thread,
                    backend_for_thread.as_ref(),
                    &rc_for_thread,
                    &cc_for_thread,
                );
            }
        });

        let raw = |request: String| -> String {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(request.as_bytes()).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            response
        };

        let unauthorized =
            raw("GET /report HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".to_string());
        assert!(
            unauthorized.starts_with("HTTP/1.1 401 Unauthorized"),
            "{unauthorized}"
        );
        assert!(!unauthorized.contains(&cap));
        assert_eq!(backend.total_calls(), 0);

        let authorized = raw(format!(
            "GET /report HTTP/1.1\r\nHost: 127.0.0.1\r\nX-LinVisor-Capability: {cap}\r\nConnection: close\r\n\r\n"
        ));
        assert!(authorized.starts_with("HTTP/1.1 200 OK"), "{authorized}");
        assert!(!authorized.contains(&cap));
        assert_eq!(*backend.report_calls.lock().unwrap(), vec![false]);

        server.join().unwrap();
    }
}
