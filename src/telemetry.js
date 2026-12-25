// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Structured, read-only Linux performance and network telemetry.
 *
 * Collection is deliberately separate from the 55 diagnostic checks:
 *   - it uses the same bounded ctx.run()/run() seam as checks (so fixtures and
 *     LINVISOR_RECORD replay work without timers or real host probes);
 *   - it never adds findings, outcomes, score reasons or remediation actions;
 *   - every metric is nullable and carries a truthful status/source;
 *   - rates require two valid counter samples separated by a valid interval.
 *
 * Contract version is additive. Units are encoded in field names:
 * Bytes, Pct (0..100), BytesPerSec, OpsPerSec, Mbps, celsius, ms, Us.
 * The top-level `telemetry` report field is optional for older payloads.
 */

import { detectContainer } from "./checks/shared.js";

export const TELEMETRY_VERSION = 1;

export const TELEMETRY_STATUS = Object.freeze({
  AVAILABLE: "available",
  PARTIAL: "partial",
  UNAVAILABLE: "unavailable",
  UNSUPPORTED: "unsupported",
  PERMISSION_DENIED: "permission-denied",
  STALE: "stale",
});

export const TELEMETRY_DEFAULTS = Object.freeze({
  intervalMs: 250,
  minIntervalMs: 50,
  maxIntervalMs: 60000,
});

const DF_CMD = "df -P -B1 --exclude-type=tmpfs --exclude-type=devtmpfs --exclude-type=squashfs --exclude-type=overlay --exclude-type=proc --exclude-type=sysfs --exclude-type=cgroup2";
const THERMAL_CMD = "for z in /sys/class/thermal/thermal_zone*; do [ -d \"$z\" ] || continue; if [ -r \"$z/type\" ] && [ -r \"$z/temp\" ]; then printf '%s:%s\\n' \"$(cat \"$z/type\" 2>/dev/null)\" \"$(cat \"$z/temp\" 2>/dev/null)\"; fi; done";
const DISKSTATS_CMD = "for d in /sys/block/*; do [ -d \"$d\" ] || continue; n=${d##*/}; case \"$n\" in loop*|ram*|zram*|fd*|dm-*|md*) continue;; esac; awk -v n=\"$n\" '$3==n {print}' /proc/diskstats 2>/dev/null; done";
const NET_SYSFS_CMD = "for d in /sys/class/net/*; do [ -d \"$d\" ] || continue; n=${d##*/}; echo \"iface|$n\"; for f in operstate carrier speed duplex mtu; do v=\"\"; [ -r \"$d/$f\" ] && v=$(cat \"$d/$f\" 2>/dev/null); echo \"attr|$f|$v\"; done; done";
const AMD_GPU_CMD = "for d in /sys/class/drm/card*/device; do [ -d \"$d\" ] || continue; c=${d%/device}; c=${c##*/}; u=NA; m=NA; t=NA; [ -e \"$d/gpu_busy_percent\" ] && u=$(cat \"$d/gpu_busy_percent\" 2>/dev/null || echo ERR); [ -e \"$d/mem_info_vram_used\" ] && m=$(cat \"$d/mem_info_vram_used\" 2>/dev/null || echo ERR); [ -e \"$d/mem_info_vram_total\" ] && t=$(cat \"$d/mem_info_vram_total\" 2>/dev/null || echo ERR); if [ \"$u\" != NA ] || [ \"$m\" != NA ] || [ \"$t\" != NA ]; then echo \"amd|$c|$u|$m|$t\"; fi; done";
const NVIDIA_QUERY_CMD = "nvidia-smi --query-gpu=utilization.gpu,memory.used,memory.total --format=csv,noheader,nounits";

const FIRST_PROBES = {
  stat: "cat /proc/stat",
  loadavg: "cat /proc/loadavg",
  pressureCpu: "cat /proc/pressure/cpu 2>/dev/null",
  pressureMemory: "cat /proc/pressure/memory 2>/dev/null",
  pressureIo: "cat /proc/pressure/io 2>/dev/null",
  free: "free -b",
  meminfo: "cat /proc/meminfo",
  swapon: "swapon --show --bytes",
  df: DF_CMD,
  diskstats: DISKSTATS_CMD,
  thermal: THERMAL_CMD,
  nvidiaBin: "command -v nvidia-smi 2>/dev/null",
  amdGpu: AMD_GPU_CMD,
  netSysfs: NET_SYSFS_CMD,
  netDev: "cat /proc/net/dev",
  ipAddr: "ip -o addr show",
  ipRoute4: "ip route show",
  ipRoute6: "ip -6 route show",
  resolv: "cat /etc/resolv.conf",
  ssTcp: "ss -tlnH 2>/dev/null",
  ssUdp: "ss -ulnH 2>/dev/null",
};

const SECOND_PROBES = {
  stat: FIRST_PROBES.stat,
  diskstats: FIRST_PROBES.diskstats,
  netDev: FIRST_PROBES.netDev,
};

const EXCLUDED_FS = new Set([
  "tmpfs", "devtmpfs", "squashfs", "overlay", "proc", "sysfs",
  "cgroup2", "efivarfs", "securityfs", "debugfs", "tracefs", "fusectl",
  "devpts", "mqueue", "configfs", "binfmt_misc", "autofs", "ramfs",
  "bpf", "pstore", "hugetlbfs",
]);

const PERMISSION_RE = /permission denied|operation not permitted|not permitted|you need to be root|must be root|need to be root|not authorized|authorization failed|polkit|eacces|eperm/i;
const round2 = (n) => Math.round(n * 100) / 100;
const clampPct = (n) => Math.max(0, Math.min(100, round2(n)));

function isFiniteNumber(n) {
  return typeof n === "number" && Number.isFinite(n);
}

/** Classify a failed probe result into a telemetry status/reason pair. */
export function probeStatus(result) {
  if (!result || typeof result !== "object") return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "NO_RESULT" };
  if (result.timedOut) return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_TIMEOUT" };
  if (result.truncated) return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_TRUNCATED" };
  const text = `${result.stderr || ""}\n${result.stdout || ""}`;
  if (result.code === 126 || PERMISSION_RE.test(text)) return { status: TELEMETRY_STATUS.PERMISSION_DENIED, reason: "PERMISSION_DENIED" };
  if (result.missing || result.code === 127) return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "MISSING_TOOL" };
  if (!result.ok) return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_UNREADABLE" };
  return null;
}

export function combineStatus(statuses) {
  const list = (statuses || []).filter((s) => typeof s === "string" && s);
  if (list.length === 0) return TELEMETRY_STATUS.UNAVAILABLE;
  if (list.every((s) => s === TELEMETRY_STATUS.AVAILABLE)) return TELEMETRY_STATUS.AVAILABLE;
  if (list.every((s) => s === TELEMETRY_STATUS.UNSUPPORTED)) return TELEMETRY_STATUS.UNSUPPORTED;
  if (list.every((s) => s === TELEMETRY_STATUS.PERMISSION_DENIED)) return TELEMETRY_STATUS.PERMISSION_DENIED;
  if (list.every((s) => s === TELEMETRY_STATUS.UNAVAILABLE)) return TELEMETRY_STATUS.UNAVAILABLE;
  if (list.every((s) => s === TELEMETRY_STATUS.STALE)) return TELEMETRY_STATUS.STALE;
  if (list.some((s) => s === TELEMETRY_STATUS.AVAILABLE || s === TELEMETRY_STATUS.PARTIAL)) return TELEMETRY_STATUS.PARTIAL;
  if (list.some((s) => s === TELEMETRY_STATUS.STALE)) return TELEMETRY_STATUS.STALE;
  if (list.some((s) => s === TELEMETRY_STATUS.PERMISSION_DENIED)) return TELEMETRY_STATUS.PERMISSION_DENIED;
  return list[0];
}

function firstReason(...objects) {
  for (const obj of objects) {
    if (!obj) continue;
    if (Array.isArray(obj)) {
      const r = firstReason(...obj);
      if (r) return r;
    } else if (obj.reason) return obj.reason;
  }
  return null;
}

/* === Pure parsers (exported for isolated fixture tests) === */

export function parseCpuStat(text) {
  const lines = String(text || "").split(/\r?\n/);
  const cpuLine = lines.find((l) => /^cpu\s/.test(l));
  if (!cpuLine) return null;
  const parts = cpuLine.trim().split(/\s+/).slice(1);
  if (parts.length < 4) return null;
  const vals = parts.map((v) => Number(v));
  if (vals.some((v) => !Number.isFinite(v) || v < 0)) return null;
  const counters = vals.slice(0, Math.min(vals.length, 8));
  const idle = (counters[3] || 0) + (counters[4] || 0);
  const total = counters.reduce((a, b) => a + b, 0);
  const logicalCores = lines.filter((l) => /^cpu[0-9]+\s/.test(l)).length;
  return { total, idle, counters, logicalCores: logicalCores > 0 ? logicalCores : null };
}

export function parseLoadAverage(text) {
  const m = /^\s*([0-9]+(?:\.[0-9]+)?)\s+([0-9]+(?:\.[0-9]+)?)\s+([0-9]+(?:\.[0-9]+)?)\b/.exec(String(text || ""));
  if (!m) return null;
  const [one, five, fifteen] = [Number(m[1]), Number(m[2]), Number(m[3])];
  if (![one, five, fifteen].every((v) => Number.isFinite(v) && v >= 0)) return null;
  return { one, five, fifteen };
}

export function parsePressureFile(text) {
  const src = String(text || "").trim();
  if (!src) return null;
  const out = { some: null, full: null };
  for (const raw of src.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const m = /^(some|full)\s+(.*)$/.exec(line);
    if (!m) return null;
    const kind = m[1];
    const fields = {};
    for (const part of m[2].trim().split(/\s+/)) {
      const eq = part.indexOf("=");
      if (eq <= 0) return null;
      const key = part.slice(0, eq);
      const val = Number(part.slice(eq + 1));
      if (!["avg10", "avg60", "avg300", "total"].includes(key) || !Number.isFinite(val) || val < 0) return null;
      fields[key] = val;
    }
    if (!["avg10", "avg60", "avg300", "total"].every((k) => k in fields)) return null;
    out[kind] = { avg10: fields.avg10, avg60: fields.avg60, avg300: fields.avg300, totalUs: fields.total };
  }
  if (!out.some) return null;
  return out;
}

export function parseFreeBytes(text) {
  const rows = String(text || "").split(/\r?\n/);
  const headerLine = rows.find((l) => /\btotal\b/i.test(l) && /\bavailable\b/i.test(l));
  if (!headerLine) return null;
  const header = headerLine.trim().split(/\s+/).map((s) => s.toLowerCase());
  const totalIdx = header.indexOf("total");
  const availIdx = header.indexOf("available");
  if (totalIdx < 0 || availIdx < 0) return null;
  const memLine = rows.find((l) => /^\s*Mem:/.test(l));
  if (!memLine) return null;
  const p = memLine.trim().split(/\s+/);
  const total = Number(p[totalIdx + 1]);
  const available = Number(p[availIdx + 1]);
  if (!Number.isFinite(total) || !Number.isFinite(available) || total <= 0 || available < 0 || available > total) return null;
  return { totalBytes: total, availableBytes: available, usedBytes: total - available };
}

export function parseMeminfo(text) {
  const vals = {};
  for (const raw of String(text || "").split(/\r?\n/)) {
    const m = /^([A-Za-z0-9()_]+):\s+(\d+)\s+kB\b/.exec(raw.trim());
    if (!m) continue;
    vals[m[1]] = Number(m[2]) * 1024;
  }
  const total = vals.MemTotal;
  const available = vals.MemAvailable;
  if (!Number.isFinite(total) || !Number.isFinite(available) || total <= 0 || available < 0 || available > total) return null;
  const out = { totalBytes: total, availableBytes: available, usedBytes: total - available };
  if (Number.isFinite(vals.SwapTotal)) out.swapTotalBytes = vals.SwapTotal;
  if (Number.isFinite(vals.SwapFree)) out.swapFreeBytes = vals.SwapFree;
  return out;
}

export function parseSwapon(text) {
  const lines = String(text || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) return { totalBytes: 0, usedBytes: 0, freeBytes: 0, utilizationPct: null, kind: "none", deviceCount: 0 };
  const hasHeader = /^NAME\b/i.test(lines[0]);
  const rows = [];
  const start = hasHeader ? 1 : 0;
  for (let i = start; i < lines.length; i += 1) {
    const p = lines[i].split(/\s+/);
    if (p.length < 4) return null;
    const size = Number(p[2]);
    const used = Number(p[3]);
    if (!Number.isFinite(size) || !Number.isFinite(used) || size < 0 || used < 0 || used > size) return null;
    rows.push({ name: p[0], type: p[1], sizeBytes: size, usedBytes: used });
  }
  if (rows.length === 0 && !hasHeader) return null;
  const totalBytes = rows.reduce((a, r) => a + r.sizeBytes, 0);
  const usedBytes = rows.reduce((a, r) => a + r.usedBytes, 0);
  if (totalBytes === 0) {
    return { totalBytes: 0, usedBytes: 0, freeBytes: 0, utilizationPct: null, kind: "none", deviceCount: 0 };
  }
  const allZram = rows.every((r) => /zram/i.test(r.name));
  const kind = allZram ? "zram" : rows.some((r) => /zram/i.test(r.name)) ? "mixed" : "disk";
  return {
    totalBytes,
    usedBytes,
    freeBytes: Math.max(0, totalBytes - usedBytes),
    utilizationPct: clampPct((usedBytes / totalBytes) * 100),
    kind,
    deviceCount: rows.length,
  };
}

export function parseDf(text) {
  const lines = String(text || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return null;
  const rows = [];
  for (const line of lines.slice(1)) {
    const p = line.split(/\s+/);
    if (p.length < 6) return null;
    const size = Number(p[1]);
    const used = Number(p[2]);
    const avail = Number(p[3]);
    const capMatch = /^(\d+)%$/.exec(p[4]);
    if (!capMatch || !Number.isFinite(size) || !Number.isFinite(used) || !Number.isFinite(avail) || size < 0 || used < 0 || avail < 0) return null;
    const utilizationPct = Number(capMatch[1]);
    if (utilizationPct < 0 || utilizationPct > 100) return null;
    rows.push({
      device: p[0],
      mount: p.slice(5).join(" "),
      sizeBytes: size,
      usedBytes: used,
      availableBytes: avail,
      utilizationPct,
    });
  }
  return rows.length ? rows : null;
}

export function parseDiskstats(text) {
  const out = [];
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const p = line.split(/\s+/);
    if (p.length < 14) continue;
    const name = p[2];
    const reads = Number(p[3]);
    const sectorsRead = Number(p[5]);
    const writes = Number(p[7]);
    const sectorsWritten = Number(p[9]);
    const msIo = Number(p[12]);
    if (!name || ![reads, sectorsRead, writes, sectorsWritten, msIo].every((n) => Number.isFinite(n) && n >= 0)) continue;
    out.push({ name, reads, sectorsRead, writes, sectorsWritten, msIo });
  }
  return out;
}

export function parseThermalZones(text) {
  const sensors = [];
  let malformed = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const idx = line.lastIndexOf(":");
    if (idx <= 0) { malformed += 1; continue; }
    const label = line.slice(0, idx).trim();
    const milli = Number(line.slice(idx + 1).trim());
    if (!label || !Number.isFinite(milli) || milli <= 0) { malformed += 1; continue; }
    sensors.push({ label, celsius: round2(milli / 1000) });
  }
  return { sensors, malformed };
}

function parseGpuField(token, { percent = false, bytes = false, nvidiaMib = false } = {}) {
  const raw = String(token ?? "").trim();
  if (!raw || /^\[?(?:N\/A|NA)\]?$/i.test(raw) || /^\[?not supported\]?$/i.test(raw)) {
    return { value: null, status: TELEMETRY_STATUS.UNSUPPORTED, reason: "NOT_SUPPORTED_BY_DRIVER" };
  }
  if (/^ERR$/i.test(raw)) return { value: null, status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_UNREADABLE" };
  const n = Number(raw);
  if (!Number.isFinite(n) || n < 0) return { value: null, status: TELEMETRY_STATUS.UNAVAILABLE, reason: "MALFORMED_SOURCE" };
  if (percent && n > 100) return { value: null, status: TELEMETRY_STATUS.UNAVAILABLE, reason: "MALFORMED_SOURCE" };
  const value = percent ? round2(n) : nvidiaMib ? Math.round(n * 1024 * 1024) : bytes ? Math.round(n) : n;
  return { value, status: TELEMETRY_STATUS.AVAILABLE, reason: null };
}

export function parseNvidiaGpuQuery(text) {
  const devices = [];
  let malformed = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const p = line.split(",").map((s) => s.trim());
    if (p.length < 3) { malformed += 1; continue; }
    const u = parseGpuField(p[0], { percent: true });
    const used = parseGpuField(p[1], { nvidiaMib: true });
    const total = parseGpuField(p[2], { nvidiaMib: true });
    let vramStatus = TELEMETRY_STATUS.AVAILABLE;
    let vramReason = null;
    let vramUsedBytes = used.value;
    let vramTotalBytes = total.value;
    if (used.status !== TELEMETRY_STATUS.AVAILABLE || total.status !== TELEMETRY_STATUS.AVAILABLE || total.value <= 0 || used.value > total.value) {
      if (total.status === TELEMETRY_STATUS.UNSUPPORTED || used.status === TELEMETRY_STATUS.UNSUPPORTED) {
        vramStatus = TELEMETRY_STATUS.UNSUPPORTED;
        vramReason = "NOT_SUPPORTED_BY_DRIVER";
      } else {
        vramStatus = TELEMETRY_STATUS.UNAVAILABLE;
        vramReason = "MALFORMED_SOURCE";
      }
      vramUsedBytes = null;
      vramTotalBytes = null;
    }
    devices.push({
      label: `NVIDIA GPU ${devices.length}`,
      vendor: "nvidia",
      utilizationPct: u.value,
      utilizationStatus: u.status,
      utilizationReason: u.reason,
      vramUsedBytes,
      vramTotalBytes,
      vramStatus,
      vramReason,
    });
  }
  return { devices, malformed };
}

export function parseAmdGpu(text) {
  const devices = [];
  let malformed = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const p = line.split("|");
    if (p.length < 5 || p[0] !== "amd") { malformed += 1; continue; }
    const card = p[1] || `card${devices.length}`;
    const u = parseGpuField(p[2], { percent: true });
    const used = parseGpuField(p[3], { bytes: true });
    const total = parseGpuField(p[4], { bytes: true });
    let vramStatus = TELEMETRY_STATUS.AVAILABLE;
    let vramReason = null;
    let vramUsedBytes = used.value;
    let vramTotalBytes = total.value;
    if (used.status !== TELEMETRY_STATUS.AVAILABLE || total.status !== TELEMETRY_STATUS.AVAILABLE || total.value <= 0 || used.value > total.value) {
      if (total.status === TELEMETRY_STATUS.UNSUPPORTED || used.status === TELEMETRY_STATUS.UNSUPPORTED) {
        vramStatus = TELEMETRY_STATUS.UNSUPPORTED;
        vramReason = "NO_VRAM_SOURCE";
      } else {
        vramStatus = TELEMETRY_STATUS.UNAVAILABLE;
        vramReason = "MALFORMED_SOURCE";
      }
      vramUsedBytes = null;
      vramTotalBytes = null;
    }
    devices.push({
      label: `AMD GPU ${card}`,
      vendor: "amd",
      utilizationPct: u.value,
      utilizationStatus: u.status,
      utilizationReason: u.reason,
      vramUsedBytes,
      vramTotalBytes,
      vramStatus,
      vramReason,
    });
  }
  return { devices, malformed };
}

export function parseNetSysfs(text) {
  const entries = [];
  let current = null;
  for (const raw of String(text || "").split(/\r?\n/)) {
    if (!raw.trim()) continue;
    const p = raw.split("|");
    if (p[0] === "iface" && p.length >= 2 && p.slice(1).join("|").trim()) {
      current = { name: p.slice(1).join("|").trim(), attrs: {} };
      entries.push(current);
    } else if (p[0] === "attr" && p.length >= 3 && current) {
      current.attrs[p[1]] = p.slice(2).join("|").trim();
    }
  }
  return entries;
}

function validIpv4Cidr(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(String(s || ""));
  if (!m) return false;
  return [m[1], m[2], m[3], m[4]].every((oct) => Number(oct) <= 255) && Number(m[5]) <= 32;
}

function validIpv6Cidr(s) {
  const m = /^([0-9A-Fa-f:]+)(?:\/(\d{1,3}))?$/.exec(String(s || ""));
  if (!m || !m[1].includes(":")) return false;
  if (m[2] !== undefined && Number(m[2]) > 128) return false;
  const groups = m[1].split("::");
  if (groups.length > 2) return false;
  return m[1].split(":").every((g) => g === "" || /^[0-9A-Fa-f]{1,4}$/.test(g));
}

export function parseIpAddr(text) {
  const items = [];
  let malformed = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const m = /^\d+:\s+(\S+?)(?:@\S+)?\s+(inet6?)\s+(\S+)(?:\s+(.*))?$/.exec(line);
    if (!m) { malformed += 1; continue; }
    const iface = m[1];
    const family = m[2] === "inet" ? "ipv4" : "ipv6";
    const address = m[3];
    const ok = family === "ipv4" ? validIpv4Cidr(address) : validIpv6Cidr(address);
    if (!ok) { malformed += 1; continue; }
    const rest = m[4] || "";
    const scopeM = /\bscope\s+(\S+)/.exec(rest);
    items.push({ interface: iface, family, address, scope: scopeM ? scopeM[1] : null });
  }
  return { items, malformed };
}

export function parseNetDev(text) {
  const items = [];
  let malformed = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.includes("|")) continue;
    const m = /^([^:]+):\s*(.*)$/.exec(line);
    if (!m) { malformed += 1; continue; }
    const name = m[1].trim();
    const f = m[2].trim().split(/\s+/);
    if (!name || f.length < 10) { malformed += 1; continue; }
    const nums = [f[0], f[1], f[8], f[9]].map((v) => Number(v));
    if (!nums.every((n) => Number.isFinite(n) && n >= 0)) { malformed += 1; continue; }
    items.push({
      name,
      rxBytes: nums[0],
      rxPackets: nums[1],
      txBytes: nums[2],
      txPackets: nums[3],
    });
  }
  return { items, malformed };
}

function validRouteDestination(s) {
  if (s === "default") return true;
  if (/^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/.test(s)) return true;
  return s.includes(":") && /^[0-9A-Fa-f:]+(?:\/\d{1,3})?$/.test(s);
}

const ROUTE_TYPE_WORDS = new Set(["unicast", "local", "broadcast", "multicast", "unreachable", "blackhole", "prohibit", "throw", "nat", "anycast"]);
const ROUTE_KEYS = new Set(["via", "dev", "proto", "scope", "src", "metric", "table", "pref", "mtu", "advmss", "hoplimit", "initcwnd", "initrwnd", "rto_min", "quickack", "congctl", "expires", "error", "weight", "nexthop", "encap", "nhid", "linkdown", "onlink", "pervasive", "dead"]);

export function parseRoutes(text, family) {
  const routes = [];
  let malformed = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const tokens = line.split(/\s+/);
    let i = 0;
    if (ROUTE_TYPE_WORDS.has(tokens[0])) i = 1;
    const destination = tokens[i++];
    if (!destination || !validRouteDestination(destination)) { malformed += 1; continue; }
    const out = {
      family,
      destination,
      gateway: null,
      interface: null,
      metric: null,
      protocol: null,
      scope: null,
      sourceAddress: null,
    };
    while (i < tokens.length) {
      const key = tokens[i];
      if (!ROUTE_KEYS.has(key)) { i += 1; continue; }
      const value = tokens[i + 1];
      if (value === undefined) { i += 1; continue; }
      if (key === "via") out.gateway = value;
      else if (key === "dev") out.interface = value;
      else if (key === "proto") out.protocol = value;
      else if (key === "scope") out.scope = value;
      else if (key === "src") out.sourceAddress = value;
      else if (key === "metric") {
        const n = Number(value);
        out.metric = Number.isInteger(n) && n >= 0 ? n : null;
      }
      i += 2;
    }
    routes.push(out);
  }
  return { routes, malformed };
}

function looksLikeIp(value) {
  const s = String(value || "").replace(/%.*$/, "");
  if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(s)) {
    return s.split(".").every((o) => Number(o) <= 255);
  }
  return validIpv6Cidr(s);
}

export function parseResolvConf(text) {
  const out = { servers: [], searchDomains: [], domain: null, options: [] };
  let malformed = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.replace(/[#;].*$/, "").trim();
    if (!line) continue;
    const tokens = line.split(/\s+/);
    const key = tokens[0].toLowerCase();
    if (key === "nameserver") {
      if (!tokens[1] || !looksLikeIp(tokens[1])) { malformed += 1; continue; }
      out.servers.push(tokens[1]);
    } else if (key === "search") {
      if (tokens.length < 2) { malformed += 1; continue; }
      out.searchDomains.push(...tokens.slice(1));
    } else if (key === "domain") {
      if (!tokens[1]) { malformed += 1; continue; }
      out.domain = tokens[1];
    } else if (key === "options") {
      if (tokens.length < 2) { malformed += 1; continue; }
      out.options.push(...tokens.slice(1));
    }
  }
  return malformed ? null : out;
}

function normalizeAddress(addr) {
  return String(addr || "").trim().replace(/^\[|\]$/g, "").toLowerCase();
}

export function isLoopbackAddress(addr) {
  let a = normalizeAddress(addr);
  if (a.startsWith("::ffff:")) a = a.slice(7);
  if (a === "::1") return true;
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(a)) {
    return a.split(".").every((o) => Number(o) <= 255);
  }
  return false;
}

function parseSsEndpoint(token) {
  const t = String(token || "").trim();
  if (!t) return null;
  let addrPart;
  let portPart;
  if (t.startsWith("[")) {
    const end = t.lastIndexOf("]");
    if (end < 0) return null;
    addrPart = t.slice(1, end);
    const rest = t.slice(end + 1);
    if (!rest.startsWith(":")) return null;
    portPart = rest.slice(1);
  } else {
    const m = /^(.*):(\d+|\*)$/.exec(t);
    if (!m) return null;
    addrPart = m[1];
    portPart = m[2];
  }
  if (!/^\d+$/.test(portPart)) return null;
  const port = Number(portPart);
  if (!Number.isInteger(port) || port < 0 || port > 65535) return null;
  let iface = null;
  const pct = addrPart.indexOf("%");
  if (pct >= 0) {
    iface = addrPart.slice(pct + 1) || null;
    addrPart = addrPart.slice(0, pct);
  }
  const bindAddress = addrPart.trim();
  if (!bindAddress) return null;
  let scope;
  if (isLoopbackAddress(bindAddress)) scope = "loopback";
  else if (bindAddress === "0.0.0.0" || bindAddress === "::" || bindAddress === "*") scope = "all-interfaces";
  else scope = "address";
  const reachability = scope === "loopback"
    ? "local-only"
    : iface
      ? "interface-bound-not-tested"
      : scope === "all-interfaces"
        ? "all-interfaces-not-tested"
        : "address-bound-not-tested";
  return { bindAddress, port, scope, interface: iface, reachability };
}

export function parseSsListening(text, protocol) {
  const items = [];
  let malformed = 0;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    const tokens = line.split(/\s+/);
    if (/^State\b/i.test(tokens[0])) continue;
    if (tokens.length < 4) { malformed += 1; continue; }
    const ep = parseSsEndpoint(tokens[3]);
    if (!ep) { malformed += 1; continue; }
    items.push({ protocol, ...ep });
  }
  return { items, malformed };
}

/* === Collection === */

function iso(ms) {
  return new Date(ms).toISOString();
}

async function safeRun(run, cmd) {
  try {
    const res = await run(cmd);
    if (!res || typeof res !== "object") return { ok: false, code: 1, stdout: "", stderr: "", missing: false };
    return res;
  } catch (err) {
    return { ok: false, code: 1, stdout: "", stderr: String(err?.message || err || "") };
  }
}

async function takeFirstSample(run) {
  const entries = await Promise.all(Object.entries(FIRST_PROBES).map(async ([key, cmd]) => [key, await safeRun(run, cmd)]));
  const raw = Object.fromEntries(entries);
  const hasNvidia = raw.nvidiaBin && raw.nvidiaBin.ok && String(raw.nvidiaBin.stdout || "").trim() !== "";
  if (hasNvidia) raw.nvidiaQuery = await safeRun(run, NVIDIA_QUERY_CMD);
  return raw;
}

async function takeSecondSample(run) {
  const entries = await Promise.all(Object.entries(SECOND_PROBES).map(async ([key, cmd]) => [key, await safeRun(run, cmd)]));
  return Object.fromEntries(entries);
}

function emptyCpu(status, reason) {
  return {
    status,
    reason,
    source: "proc:/proc/stat + proc:/proc/loadavg",
    utilizationSource: "proc:/proc/stat",
    loadSource: "proc:/proc/loadavg",
    utilizationStatus: status,
    utilizationReason: reason,
    loadStatus: status,
    loadReason: reason,
    logicalCores: null,
    utilizationPct: null,
    loadAverage: null,
  };
}

function emptyPressure(status = TELEMETRY_STATUS.UNAVAILABLE, reason = "NO_RESULT") {
  const resource = () => ({ status, reason, some: null, full: null });
  return {
    status,
    reason,
    source: "proc:/proc/pressure",
    cpu: resource(),
    memory: resource(),
    io: resource(),
  };
}

function emptySwap(status = TELEMETRY_STATUS.UNAVAILABLE, reason = "NO_RESULT") {
  return {
    status,
    reason,
    source: "cmd:swapon --show --bytes",
    totalBytes: null,
    usedBytes: null,
    freeBytes: null,
    utilizationPct: null,
    kind: null,
  };
}

function emptyMemory(status, reason) {
  return {
    status,
    reason,
    source: null,
    totalBytes: null,
    availableBytes: null,
    usedBytes: null,
    utilizationPct: null,
    swap: emptySwap(status, reason),
  };
}

function emptyCapacity(status, reason) {
  return {
    status,
    reason,
    source: "cmd:df -P -B1",
    filesystems: [],
  };
}

function emptyIo(status, reason) {
  return {
    status,
    reason,
    source: "proc:/proc/diskstats + sysfs:/sys/block",
    intervalMs: null,
    deviceCount: null,
    readBytesPerSec: null,
    writeBytesPerSec: null,
    readOpsPerSec: null,
    writeOpsPerSec: null,
    utilizationPct: null,
  };
}

function emptyGpu(status, reason) {
  return {
    status,
    reason,
    source: "nvidia-smi | sysfs:/sys/class/drm",
    devices: [],
  };
}

function emptyTelemetryShell({ startedMs, collectedMs, requestedIntervalMs, reason = "NO_RATE_SOURCES" }) {
  return {
    version: TELEMETRY_VERSION,
    collectedAt: iso(collectedMs),
    status: TELEMETRY_STATUS.UNAVAILABLE,
    reason,
    sample: {
      startedAt: iso(startedMs),
      endedAt: iso(collectedMs),
      intervalMs: null,
      requestedIntervalMs,
      minimumIntervalMs: TELEMETRY_DEFAULTS.minIntervalMs,
      maximumIntervalMs: TELEMETRY_DEFAULTS.maxIntervalMs,
      status: TELEMETRY_STATUS.UNAVAILABLE,
      reason,
    },
    performance: {
      status: TELEMETRY_STATUS.UNAVAILABLE,
      reason,
      cpu: emptyCpu(TELEMETRY_STATUS.UNAVAILABLE, reason),
      pressure: emptyPressure(TELEMETRY_STATUS.UNAVAILABLE, reason),
      memory: emptyMemory(TELEMETRY_STATUS.UNAVAILABLE, reason),
      storage: {
        status: TELEMETRY_STATUS.UNAVAILABLE,
        reason,
        capacity: emptyCapacity(TELEMETRY_STATUS.UNAVAILABLE, reason),
        io: emptyIo(TELEMETRY_STATUS.UNAVAILABLE, reason),
      },
      temperatures: {
        status: TELEMETRY_STATUS.UNAVAILABLE,
        reason,
        source: "sysfs:/sys/class/thermal",
        sensors: [],
        maxCelsius: null,
      },
      gpu: emptyGpu(TELEMETRY_STATUS.UNAVAILABLE, reason),
    },
    network: {
      status: TELEMETRY_STATUS.UNAVAILABLE,
      reason,
      interfaces: {
        status: TELEMETRY_STATUS.UNAVAILABLE,
        reason,
        source: "sysfs:/sys/class/net + proc:/proc/net/dev + cmd:ip -o addr show",
        items: [],
      },
      routes: {
        status: TELEMETRY_STATUS.UNAVAILABLE,
        reason,
        source: "cmd:ip route show + cmd:ip -6 route show",
        defaultGateways: [],
        items: [],
      },
      dns: {
        status: TELEMETRY_STATUS.UNAVAILABLE,
        reason,
        source: "file:/etc/resolv.conf",
        servers: [],
        searchDomains: [],
        domain: null,
        options: [],
      },
      listening: {
        status: TELEMETRY_STATUS.UNAVAILABLE,
        reason,
        source: "cmd:ss -tlnH + cmd:ss -ulnH",
        items: [],
        counts: { total: 0, loopback: 0, address: 0, allInterfaces: 0, interfaceBound: 0 },
      },
    },
  };
}

export function unavailableTelemetry(reason = "COLLECTOR_ERROR") {
  const now = Date.now();
  return emptyTelemetryShell({
    startedMs: now,
    collectedMs: now,
    requestedIntervalMs: TELEMETRY_DEFAULTS.intervalMs,
    reason,
  });
}

function parseCpuSection(first, second, sample) {
  const statRes = first.stat;
  const statErr = probeStatus(statRes);
  const stat1 = statRes && statRes.ok ? parseCpuStat(statRes.stdout) : null;
  const loadRes = first.loadavg;
  const loadErr = probeStatus(loadRes);
  const load = loadRes && loadRes.ok ? parseLoadAverage(loadRes.stdout) : null;

  let loadStatus;
  let loadReason;
  if (load) { loadStatus = TELEMETRY_STATUS.AVAILABLE; loadReason = null; }
  else if (loadErr) { loadStatus = loadErr.status; loadReason = loadErr.reason; }
  else { loadStatus = TELEMETRY_STATUS.UNAVAILABLE; loadReason = "MALFORMED_SOURCE"; }

  let utilizationStatus;
  let utilizationReason;
  let utilizationPct = null;
  if (statErr) {
    utilizationStatus = statErr.status;
    utilizationReason = statErr.reason;
  } else if (!stat1) {
    utilizationStatus = TELEMETRY_STATUS.UNAVAILABLE;
    utilizationReason = "MALFORMED_SOURCE";
  } else if (sample.status !== TELEMETRY_STATUS.AVAILABLE || !second) {
    utilizationStatus = sample.status === TELEMETRY_STATUS.STALE ? TELEMETRY_STATUS.STALE : TELEMETRY_STATUS.UNAVAILABLE;
    utilizationReason = sample.reason || "NO_RATE_SAMPLE";
  } else {
    const s2res = second.stat;
    const s2err = probeStatus(s2res);
    if (s2err) {
      utilizationStatus = s2err.status;
      utilizationReason = s2err.reason;
    } else {
      const stat2 = s2res && s2res.ok ? parseCpuStat(s2res.stdout) : null;
      if (!stat2) {
        utilizationStatus = TELEMETRY_STATUS.UNAVAILABLE;
        utilizationReason = "MALFORMED_SOURCE";
      } else {
        const reset = stat1.counters.length !== stat2.counters.length
          || stat1.counters.some((v, i) => stat2.counters[i] < v)
          || stat2.total < stat1.total
          || stat2.idle < stat1.idle;
        const dTotal = stat2.total - stat1.total;
        const dIdle = stat2.idle - stat1.idle;
        if (reset) {
          utilizationStatus = TELEMETRY_STATUS.UNAVAILABLE;
          utilizationReason = "COUNTER_RESET";
        } else if (dTotal <= 0) {
          utilizationStatus = TELEMETRY_STATUS.UNAVAILABLE;
          utilizationReason = "NO_COUNTER_CHANGE";
        } else {
          utilizationPct = clampPct(((dTotal - dIdle) / dTotal) * 100);
          utilizationStatus = TELEMETRY_STATUS.AVAILABLE;
          utilizationReason = null;
        }
      }
    }
  }

  const logicalCores = stat1 ? stat1.logicalCores : null;
  const coreStatus = logicalCores != null
    ? TELEMETRY_STATUS.AVAILABLE
    : statErr
      ? statErr.status
      : stat1
        ? TELEMETRY_STATUS.UNAVAILABLE
        : TELEMETRY_STATUS.UNAVAILABLE;
  const coreReason = logicalCores != null ? null : (statErr?.reason || (stat1 ? "NO_CORES_REPORTED" : "MALFORMED_SOURCE"));
  const status = combineStatus([coreStatus, utilizationStatus, loadStatus]);
  const reason = status === TELEMETRY_STATUS.AVAILABLE
    ? null
    : (coreStatus !== TELEMETRY_STATUS.AVAILABLE ? coreReason : utilizationStatus !== TELEMETRY_STATUS.AVAILABLE ? utilizationReason : loadReason) || null;
  return {
    status,
    reason,
    source: "proc:/proc/stat + proc:/proc/loadavg",
    utilizationSource: "proc:/proc/stat",
    loadSource: "proc:/proc/loadavg",
    utilizationStatus,
    utilizationReason,
    loadStatus,
    loadReason,
    logicalCores,
    utilizationPct,
    loadAverage: load,
    coreStatus,
    coreReason,
  };
}

function parsePressureResource(res) {
  const err = probeStatus(res);
  if (err) {
    if (err.status === TELEMETRY_STATUS.UNAVAILABLE && err.reason === "SOURCE_UNREADABLE" && !String(res?.stderr || "").trim() && !String(res?.stdout || "").trim()) {
      return { status: TELEMETRY_STATUS.UNSUPPORTED, reason: "PSI_UNAVAILABLE", some: null, full: null };
    }
    return { status: err.status, reason: err.reason, some: null, full: null };
  }
  const parsed = parsePressureFile(res.stdout);
  if (!parsed) return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "MALFORMED_SOURCE", some: null, full: null };
  return { status: TELEMETRY_STATUS.AVAILABLE, reason: null, some: parsed.some, full: parsed.full };
}

function parsePressureSection(first) {
  const cpu = parsePressureResource(first.pressureCpu);
  const memory = parsePressureResource(first.pressureMemory);
  const io = parsePressureResource(first.pressureIo);
  const status = combineStatus([cpu.status, memory.status, io.status]);
  const reason = status === TELEMETRY_STATUS.AVAILABLE ? null : firstReason(cpu, memory, io);
  return { status, reason, source: "proc:/proc/pressure", cpu, memory, io };
}

function parseMemorySection(first) {
  const freeRes = first.free;
  const freeErr = probeStatus(freeRes);
  let ram = null;
  let ramSource = null;
  let ramStatus = null;
  let ramReason = null;
  if (freeRes && freeRes.ok) {
    const parsed = parseFreeBytes(freeRes.stdout);
    if (parsed) {
      ram = parsed;
      ramSource = "cmd:free -b";
      ramStatus = TELEMETRY_STATUS.AVAILABLE;
    }
  }
  const meminfoRes = first.meminfo;
  const meminfoErr = probeStatus(meminfoRes);
  if (!ram && meminfoRes && meminfoRes.ok) {
    const parsed = parseMeminfo(meminfoRes.stdout);
    if (parsed) {
      ram = parsed;
      ramSource = "proc:/proc/meminfo";
      ramStatus = TELEMETRY_STATUS.AVAILABLE;
    }
  }
  if (!ram) {
    if (freeErr) { ramStatus = freeErr.status; ramReason = freeErr.reason; }
    else if (freeRes && freeRes.ok) { ramStatus = TELEMETRY_STATUS.UNAVAILABLE; ramReason = "MALFORMED_SOURCE"; }
    else if (meminfoErr) { ramStatus = meminfoErr.status; ramReason = meminfoErr.reason; }
    else if (meminfoRes && meminfoRes.ok) { ramStatus = TELEMETRY_STATUS.UNAVAILABLE; ramReason = "MALFORMED_SOURCE"; }
    else { ramStatus = TELEMETRY_STATUS.UNAVAILABLE; ramReason = "NO_SOURCE"; }
  }

  const swapRes = first.swapon;
  const swapErr = probeStatus(swapRes);
  let swap;
  if (swapErr) {
    swap = emptySwap(swapErr.status, swapErr.reason);
  } else if (!swapRes.ok) {
    swap = emptySwap(TELEMETRY_STATUS.UNAVAILABLE, "SOURCE_UNREADABLE");
  } else {
    const parsed = parseSwapon(swapRes.stdout);
    if (!parsed) swap = emptySwap(TELEMETRY_STATUS.UNAVAILABLE, "MALFORMED_SOURCE");
    else swap = {
      status: TELEMETRY_STATUS.AVAILABLE,
      reason: null,
      source: "cmd:swapon --show --bytes",
      totalBytes: parsed.totalBytes,
      usedBytes: parsed.usedBytes,
      freeBytes: parsed.freeBytes,
      utilizationPct: parsed.utilizationPct,
      kind: parsed.kind,
    };
  }

  const totalBytes = ram ? ram.totalBytes : null;
  const availableBytes = ram ? ram.availableBytes : null;
  const usedBytes = ram ? ram.usedBytes : null;
  const utilizationPct = totalBytes && usedBytes != null ? clampPct((usedBytes / totalBytes) * 100) : null;
  const status = combineStatus([ramStatus, swap.status]);
  const reason = status === TELEMETRY_STATUS.AVAILABLE ? null : (ramStatus !== TELEMETRY_STATUS.AVAILABLE ? ramReason : swap.reason);
  return {
    status,
    reason,
    source: ramSource,
    totalBytes,
    availableBytes,
    usedBytes,
    utilizationPct,
    swap,
    ramStatus,
    ramReason,
  };
}

function parseStorageSection(first, second, sample) {
  // Capacity (point-in-time inside the sample window)
  const dfRes = first.df;
  const dfErr = probeStatus(dfRes);
  let capacity;
  if (dfErr) {
    capacity = emptyCapacity(dfErr.status, dfErr.reason);
  } else if (!dfRes.ok) {
    capacity = emptyCapacity(TELEMETRY_STATUS.UNAVAILABLE, "SOURCE_UNREADABLE");
  } else {
    const parsed = parseDf(dfRes.stdout);
    if (!parsed) {
      capacity = emptyCapacity(TELEMETRY_STATUS.UNAVAILABLE, "MALFORMED_SOURCE");
    } else {
      const fs = parsed.filter((row) => {
        if (row.device.includes(".AppImage") || row.mount.includes("/.mount_")) return false;
        if (EXCLUDED_FS.has(row.device)) return false;
        if (row.mount === "/" && (row.device.includes("composefs") || row.device.includes("ostree"))) return false;
        return true;
      });
      capacity = fs.length
        ? { status: TELEMETRY_STATUS.AVAILABLE, reason: null, source: "cmd:df -P -B1", filesystems: fs }
        : emptyCapacity(TELEMETRY_STATUS.UNAVAILABLE, "NO_REAL_FILESYSTEMS");
    }
  }

  // Disk I/O over two samples
  const d1Res = first.diskstats;
  const d1Err = probeStatus(d1Res);
  let io;
  if (d1Err) {
    io = emptyIo(d1Err.status, d1Err.reason);
  } else if (!d1Res.ok) {
    io = emptyIo(TELEMETRY_STATUS.UNAVAILABLE, "SOURCE_UNREADABLE");
  } else if (!String(d1Res.stdout || "").trim()) {
    io = emptyIo(TELEMETRY_STATUS.UNSUPPORTED, "NO_BLOCK_DEVICES");
  } else {
    const d1 = parseDiskstats(d1Res.stdout);
    if (!d1.length) {
      io = emptyIo(TELEMETRY_STATUS.UNAVAILABLE, "MALFORMED_SOURCE");
    } else if (sample.status !== TELEMETRY_STATUS.AVAILABLE || !second) {
      io = emptyIo(sample.status === TELEMETRY_STATUS.STALE ? TELEMETRY_STATUS.STALE : TELEMETRY_STATUS.UNAVAILABLE, sample.reason || "NO_RATE_SAMPLE");
      io.deviceCount = d1.length;
    } else {
      const d2Res = second.diskstats;
      const d2Err = probeStatus(d2Res);
      if (d2Err) {
        io = emptyIo(d2Err.status, d2Err.reason);
        io.deviceCount = d1.length;
      } else {
        const d2 = d2Res && d2Res.ok ? parseDiskstats(d2Res.stdout) : [];
        if (!d2.length) {
          io = emptyIo(TELEMETRY_STATUS.UNAVAILABLE, "MALFORMED_SOURCE");
          io.deviceCount = d1.length;
        } else {
          const map2 = new Map(d2.map((d) => [d.name, d]));
          const common = d1.filter((d) => map2.has(d.name));
          if (!common.length) {
            io = emptyIo(TELEMETRY_STATUS.UNAVAILABLE, "DEVICE_SET_CHANGED");
            io.deviceCount = 0;
          } else {
            let reset = false;
            let dReads = 0, dSectorsRead = 0, dWrites = 0, dSectorsWritten = 0, dMsIo = 0;
            for (const a of common) {
              const b = map2.get(a.name);
              if (b.reads < a.reads || b.sectorsRead < a.sectorsRead || b.writes < a.writes || b.sectorsWritten < a.sectorsWritten || b.msIo < a.msIo) {
                reset = true;
                break;
              }
              dReads += b.reads - a.reads;
              dSectorsRead += b.sectorsRead - a.sectorsRead;
              dWrites += b.writes - a.writes;
              dSectorsWritten += b.sectorsWritten - a.sectorsWritten;
              dMsIo += b.msIo - a.msIo;
            }
            const intervalMs = sample.intervalMs;
            if (reset) {
              io = emptyIo(TELEMETRY_STATUS.UNAVAILABLE, "COUNTER_RESET");
              io.deviceCount = common.length;
            } else if (!isFiniteNumber(intervalMs) || intervalMs <= 0) {
              io = emptyIo(TELEMETRY_STATUS.UNAVAILABLE, "INVALID_INTERVAL");
              io.deviceCount = common.length;
            } else {
              const sec = intervalMs / 1000;
              const partial = common.length !== d1.length;
              io = {
                status: partial ? TELEMETRY_STATUS.PARTIAL : TELEMETRY_STATUS.AVAILABLE,
                reason: partial ? "DEVICE_SET_CHANGED" : null,
                source: "proc:/proc/diskstats + sysfs:/sys/block",
                intervalMs,
                deviceCount: common.length,
                readBytesPerSec: Math.round((dSectorsRead * 512) / sec),
                writeBytesPerSec: Math.round((dSectorsWritten * 512) / sec),
                readOpsPerSec: round2(dReads / sec),
                writeOpsPerSec: round2(dWrites / sec),
                utilizationPct: clampPct((dMsIo / (intervalMs * common.length)) * 100),
              };
            }
          }
        }
      }
    }
  }

  const status = combineStatus([capacity.status, io.status]);
  const reason = status === TELEMETRY_STATUS.AVAILABLE ? null : (capacity.status !== TELEMETRY_STATUS.AVAILABLE ? capacity.reason : io.reason);
  return { status, reason, capacity, io };
}

function parseThermalSection(first) {
  const res = first.thermal;
  const err = probeStatus(res);
  if (err) {
    return { status: err.status, reason: err.reason, source: "sysfs:/sys/class/thermal", sensors: [], maxCelsius: null };
  }
  if (!res.ok) {
    return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_UNREADABLE", source: "sysfs:/sys/class/thermal", sensors: [], maxCelsius: null };
  }
  if (!String(res.stdout || "").trim()) {
    return { status: TELEMETRY_STATUS.UNSUPPORTED, reason: "NO_THERMAL_ZONES", source: "sysfs:/sys/class/thermal", sensors: [], maxCelsius: null };
  }
  const parsed = parseThermalZones(res.stdout);
  if (!parsed.sensors.length) {
    return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "NO_READABLE_SENSORS", source: "sysfs:/sys/class/thermal", sensors: [], maxCelsius: null };
  }
  const maxCelsius = Math.max(...parsed.sensors.map((s) => s.celsius));
  return { status: TELEMETRY_STATUS.AVAILABLE, reason: null, source: "sysfs:/sys/class/thermal", sensors: parsed.sensors, maxCelsius };
}

function gpuDeviceSummary(devices) {
  const statuses = [];
  let firstBadReason = null;
  for (const d of devices) {
    for (const st of [d.utilizationStatus, d.vramStatus]) {
      statuses.push(st);
      if (st !== TELEMETRY_STATUS.AVAILABLE && !firstBadReason) {
        firstBadReason = d.utilizationStatus !== TELEMETRY_STATUS.AVAILABLE ? d.utilizationReason : d.vramReason;
      }
    }
  }
  if (!statuses.length) return { status: TELEMETRY_STATUS.UNSUPPORTED, reason: "NO_SUPPORTED_GPU" };
  const available = statuses.some((s) => s === TELEMETRY_STATUS.AVAILABLE);
  if (available && statuses.every((s) => s === TELEMETRY_STATUS.AVAILABLE)) return { status: TELEMETRY_STATUS.AVAILABLE, reason: null };
  if (available) return { status: TELEMETRY_STATUS.PARTIAL, reason: firstBadReason || "PARTIAL_GPU_METRICS" };
  if (statuses.some((s) => s === TELEMETRY_STATUS.PERMISSION_DENIED)) return { status: TELEMETRY_STATUS.PERMISSION_DENIED, reason: "PERMISSION_DENIED" };
  if (statuses.every((s) => s === TELEMETRY_STATUS.UNSUPPORTED)) return { status: TELEMETRY_STATUS.UNSUPPORTED, reason: "GPU_METRICS_UNSUPPORTED" };
  return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: firstBadReason || "GPU_METRICS_UNAVAILABLE" };
}

function parseGpuSection(first) {
  const nvBin = first.nvidiaBin;
  const hasNv = nvBin && nvBin.ok && String(nvBin.stdout || "").trim() !== "";
  let nvDevices = [];
  let nvIssue = null;
  if (hasNv) {
    const q = first.nvidiaQuery;
    const qErr = probeStatus(q);
    if (qErr) {
      nvIssue = qErr;
    } else if (!q || !q.ok) {
      nvIssue = { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_UNREADABLE" };
    } else {
      const parsed = parseNvidiaGpuQuery(q.stdout);
      if (parsed.devices.length) nvDevices = parsed.devices;
      else nvIssue = { status: TELEMETRY_STATUS.UNAVAILABLE, reason: parsed.malformed ? "MALFORMED_SOURCE" : "NO_GPU_DEVICES" };
    }
  }
  const amdRes = first.amdGpu;
  const amdErr = probeStatus(amdRes);
  let amdDevices = [];
  let amdIssue = null;
  if (amdErr) {
    amdIssue = amdErr;
  } else if (!amdRes.ok) {
    amdIssue = { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_UNREADABLE" };
  } else {
    const parsed = parseAmdGpu(amdRes.stdout);
    if (parsed.devices.length) amdDevices = parsed.devices;
    else if (parsed.malformed > 0) amdIssue = { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "MALFORMED_SOURCE" };
  }

  if (nvDevices.length || amdDevices.length) {
    const devices = nvDevices.length ? nvDevices : amdDevices;
    const summary = gpuDeviceSummary(devices);
    return {
      status: summary.status,
      reason: summary.reason,
      source: nvDevices.length ? "nvidia-smi" : "sysfs:/sys/class/drm",
      devices,
    };
  }
  if (nvIssue?.status === TELEMETRY_STATUS.PERMISSION_DENIED || amdIssue?.status === TELEMETRY_STATUS.PERMISSION_DENIED) {
    return emptyGpu(TELEMETRY_STATUS.PERMISSION_DENIED, "PERMISSION_DENIED");
  }
  if (nvIssue && (nvIssue.reason === "MALFORMED_SOURCE" || nvIssue.reason === "SOURCE_UNREADABLE" || nvIssue.reason === "SOURCE_TIMEOUT" || nvIssue.reason === "SOURCE_TRUNCATED")) {
    return emptyGpu(TELEMETRY_STATUS.UNAVAILABLE, nvIssue.reason);
  }
  if (amdIssue) return emptyGpu(amdIssue.status, amdIssue.reason);
  return emptyGpu(TELEMETRY_STATUS.UNSUPPORTED, "NO_SUPPORTED_GPU");
}

function trafficStatusFromSample(sample) {
  if (sample.status === TELEMETRY_STATUS.STALE) return { status: TELEMETRY_STATUS.STALE, reason: sample.reason || "SAMPLE_STALE" };
  if (sample.status !== TELEMETRY_STATUS.AVAILABLE) return { status: TELEMETRY_STATUS.UNAVAILABLE, reason: sample.reason || "NO_RATE_SAMPLE" };
  return null;
}

function parseNetworkSection(first, second, sample) {
  // Base interfaces (sysfs attributes)
  const sysfsRes = first.netSysfs;
  const sysfsErr = probeStatus(sysfsRes);
  const sysfsEntries = sysfsRes && sysfsRes.ok ? parseNetSysfs(sysfsRes.stdout) : [];
  const sysfsMalformed = sysfsRes && sysfsRes.ok && String(sysfsRes.stdout || "").trim() && !sysfsEntries.length;

  // Addresses (ip -o addr show)
  const addrRes = first.ipAddr;
  const addrErr = probeStatus(addrRes);
  const addrParsed = addrRes && addrRes.ok ? parseIpAddr(addrRes.stdout) : { items: [], malformed: 0 };
  let addressGlobalStatus;
  let addressGlobalReason;
  if (addrErr) { addressGlobalStatus = addrErr.status; addressGlobalReason = addrErr.reason; }
  else if (!addrRes.ok) { addressGlobalStatus = TELEMETRY_STATUS.UNAVAILABLE; addressGlobalReason = "SOURCE_UNREADABLE"; }
  else if (addrParsed.malformed > 0 && addrParsed.items.length === 0) { addressGlobalStatus = TELEMETRY_STATUS.UNAVAILABLE; addressGlobalReason = "MALFORMED_SOURCE"; }
  else { addressGlobalStatus = TELEMETRY_STATUS.AVAILABLE; addressGlobalReason = null; }

  // Counters (proc/net/dev)
  const netDevRes = first.netDev;
  const netDevErr = probeStatus(netDevRes);
  const netDevParsed = netDevRes && netDevRes.ok ? parseNetDev(netDevRes.stdout) : { items: [], malformed: 0 };
  const netDevMap = new Map(netDevParsed.items.map((it) => [it.name, it]));

  // Build interface catalog as the union of sysfs, addresses, and counters.
  const names = [];
  const seen = new Set();
  const addName = (n) => { if (n && !seen.has(n)) { seen.add(n); names.push(n); } };
  for (const e of sysfsEntries) addName(e.name);
  for (const it of addrParsed.items) addName(it.interface);
  for (const it of netDevParsed.items) addName(it.name);

  const baseError = sysfsErr || netDevErr || addrErr || null;
  let interfacesStatus;
  let interfacesReason;
  if (names.length === 0) {
    if (baseError) {
      interfacesStatus = combineStatus([sysfsErr?.status, netDevErr?.status, addrErr?.status]);
      interfacesReason = firstReason(sysfsErr, netDevErr, addrErr);
    } else if (sysfsMalformed || (netDevRes.ok && String(netDevRes.stdout || "").trim() && netDevParsed.malformed > 0 && !netDevParsed.items.length)) {
      interfacesStatus = TELEMETRY_STATUS.UNAVAILABLE;
      interfacesReason = "MALFORMED_SOURCE";
    } else {
      interfacesStatus = TELEMETRY_STATUS.UNAVAILABLE;
      interfacesReason = "NO_INTERFACES";
    }
  }

  const rateSampleError = trafficStatusFromSample(sample);
  let secondNetBy = null;
  let secondNetErr = null;
  if (!rateSampleError && second) {
    const res2 = second.netDev;
    const err2 = probeStatus(res2);
    if (err2) secondNetErr = err2;
    else if (!res2 || !res2.ok) secondNetErr = { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_UNREADABLE" };
    else {
      const parsed2 = parseNetDev(res2.stdout);
      if (!parsed2.items.length && (parsed2.malformed > 0 || String(res2.stdout || "").trim())) secondNetErr = { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "MALFORMED_SOURCE" };
      else secondNetBy = new Map(parsed2.items.map((it) => [it.name, it]));
    }
  }

  const items = names.map((name) => {
    const sys = sysfsEntries.find((e) => e.name === name);
    const attrs = sys ? sys.attrs : {};
    const rawOper = String(attrs.operstate || "").trim().toLowerCase();
    const operstate = rawOper || null;
    const carrier = attrs.carrier === "1" ? true : attrs.carrier === "0" ? false : null;
    const mtuN = Number(attrs.mtu);
    const mtu = Number.isFinite(mtuN) && mtuN > 0 ? Math.round(mtuN) : null;
    const speedN = Number(attrs.speed);
    const speedMbps = Number.isFinite(speedN) && speedN > 0 && speedN < 1000000 ? speedN : null;
    const duplex = ["full", "half", "unknown"].includes(String(attrs.duplex || "").toLowerCase())
      ? String(attrs.duplex).toLowerCase()
      : null;
    const addrs = addrParsed.items.filter((x) => x.interface === name);
    const addressStatus = addressGlobalStatus;
    const addressReason = addressGlobalReason;
    const addresses = {
      ipv4: addrs.filter((x) => x.family === "ipv4").map((x) => x.address),
      ipv6: addrs.filter((x) => x.family === "ipv6").map((x) => x.address),
    };

    const c1 = netDevMap.get(name) || null;
    const c2 = secondNetBy ? secondNetBy.get(name) || null : null;
    const counters = c2 || c1;
    let trafficStatus;
    let trafficReason;
    let rxBytesPerSec = null;
    let txBytesPerSec = null;
    if (netDevErr) {
      trafficStatus = netDevErr.status; trafficReason = netDevErr.reason;
    } else if (!netDevRes.ok) {
      trafficStatus = TELEMETRY_STATUS.UNAVAILABLE; trafficReason = "SOURCE_UNREADABLE";
    } else if (netDevParsed.malformed > 0 && netDevParsed.items.length === 0) {
      trafficStatus = TELEMETRY_STATUS.UNAVAILABLE; trafficReason = "MALFORMED_SOURCE";
    } else if (!c1) {
      trafficStatus = TELEMETRY_STATUS.UNAVAILABLE; trafficReason = "COUNTERS_MISSING";
    } else if (rateSampleError) {
      trafficStatus = rateSampleError.status; trafficReason = rateSampleError.reason;
    } else if (secondNetErr) {
      trafficStatus = secondNetErr.status; trafficReason = secondNetErr.reason;
    } else if (!c2) {
      trafficStatus = TELEMETRY_STATUS.UNAVAILABLE; trafficReason = "COUNTERS_MISSING";
    } else if (c2.rxBytes < c1.rxBytes || c2.txBytes < c1.txBytes || c2.rxPackets < c1.rxPackets || c2.txPackets < c1.txPackets) {
      trafficStatus = TELEMETRY_STATUS.UNAVAILABLE; trafficReason = "COUNTER_RESET";
    } else if (!isFiniteNumber(sample.intervalMs) || sample.intervalMs <= 0) {
      trafficStatus = TELEMETRY_STATUS.UNAVAILABLE; trafficReason = "INVALID_INTERVAL";
    } else {
      const sec = sample.intervalMs / 1000;
      rxBytesPerSec = Math.round((c2.rxBytes - c1.rxBytes) / sec);
      txBytesPerSec = Math.round((c2.txBytes - c1.txBytes) / sec);
      trafficStatus = TELEMETRY_STATUS.AVAILABLE; trafficReason = null;
    }
    return {
      name,
      operstate,
      carrier,
      mtu,
      speedMbps,
      duplex,
      addresses,
      addressStatus,
      addressReason,
      rxBytes: counters ? counters.rxBytes : null,
      txBytes: counters ? counters.txBytes : null,
      rxPackets: counters ? counters.rxPackets : null,
      txPackets: counters ? counters.txPackets : null,
      rxBytesPerSec,
      txBytesPerSec,
      trafficStatus,
      trafficReason,
    };
  });

  if (names.length) {
    const sourceStatuses = [];
    if (sysfsErr) sourceStatuses.push(sysfsErr.status);
    else if (sysfsMalformed) sourceStatuses.push(TELEMETRY_STATUS.UNAVAILABLE);
    else sourceStatuses.push(TELEMETRY_STATUS.AVAILABLE);
    if (netDevErr) sourceStatuses.push(netDevErr.status);
    else if (netDevParsed.malformed > 0 && !netDevParsed.items.length) sourceStatuses.push(TELEMETRY_STATUS.UNAVAILABLE);
    else sourceStatuses.push(TELEMETRY_STATUS.AVAILABLE);
    sourceStatuses.push(addressGlobalStatus);
    for (const it of items) sourceStatuses.push(it.trafficStatus);
    interfacesStatus = combineStatus(sourceStatuses);
    interfacesReason = interfacesStatus === TELEMETRY_STATUS.AVAILABLE
      ? null
      : (sysfsErr?.reason || netDevErr?.reason || addrErr?.reason ||
          (items.find((it) => it.trafficStatus !== TELEMETRY_STATUS.AVAILABLE)?.trafficReason) ||
          (sysfsMalformed || (netDevParsed.malformed > 0 && !netDevParsed.items.length) ? "MALFORMED_SOURCE" : null));
  }
  const interfaces = {
    status: interfacesStatus || TELEMETRY_STATUS.UNAVAILABLE,
    reason: interfacesReason ?? null,
    source: "sysfs:/sys/class/net + proc:/proc/net/dev + cmd:ip -o addr show",
    items,
  };

  // Routes
  const r4res = first.ipRoute4;
  const r6res = first.ipRoute6;
  const r4err = probeStatus(r4res);
  const r6err = probeStatus(r6res);
  const r4 = r4res && r4res.ok ? parseRoutes(r4res.stdout, "ipv4") : { routes: [], malformed: 0 };
  const r6 = r6res && r6res.ok ? parseRoutes(r6res.stdout, "ipv6") : { routes: [], malformed: 0 };
  const r4bad = r4err || (r4res && !r4res.ok) || (r4.malformed > 0 && !r4.routes.length && String(r4res?.stdout || "").trim());
  const r6bad = r6err || (r6res && !r6res.ok) || (r6.malformed > 0 && !r6.routes.length && String(r6res?.stdout || "").trim());
  const routesItems = [...r4.routes, ...r6.routes];
  let routesStatus;
  let routesReason;
  if (r4bad && r6bad) {
    routesStatus = combineStatus([r4err?.status || (r4bad ? TELEMETRY_STATUS.UNAVAILABLE : null), r6err?.status || (r6bad ? TELEMETRY_STATUS.UNAVAILABLE : null)]);
    routesReason = r4err?.reason || r6err?.reason || "MALFORMED_SOURCE";
  } else if (r4bad || r6bad) {
    routesStatus = TELEMETRY_STATUS.PARTIAL;
    routesReason = r4bad ? (r4err?.reason || "IPV4_SOURCE_UNAVAILABLE") : (r6err?.reason || "IPV6_SOURCE_UNAVAILABLE");
  } else {
    routesStatus = TELEMETRY_STATUS.AVAILABLE;
    routesReason = null;
  }
  const defaultGateways = routesItems
    .filter((r) => r.destination === "default")
    .map((r) => ({
      family: r.family,
      gateway: r.gateway,
      interface: r.interface,
      metric: r.metric,
      sourceAddress: r.sourceAddress,
      protocol: r.protocol,
    }));
  const routes = {
    status: routesStatus,
    reason: routesReason,
    source: "cmd:ip route show + cmd:ip -6 route show",
    defaultGateways,
    items: routesItems,
  };

  // DNS configuration
  const dnsRes = first.resolv;
  const dnsErr = probeStatus(dnsRes);
  let dns;
  if (dnsErr) {
    dns = { status: dnsErr.status, reason: dnsErr.reason, source: "file:/etc/resolv.conf", servers: [], searchDomains: [], domain: null, options: [] };
  } else if (!dnsRes.ok) {
    dns = { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "SOURCE_UNREADABLE", source: "file:/etc/resolv.conf", servers: [], searchDomains: [], domain: null, options: [] };
  } else {
    const parsed = parseResolvConf(dnsRes.stdout);
    dns = parsed
      ? { status: TELEMETRY_STATUS.AVAILABLE, reason: null, source: "file:/etc/resolv.conf", ...parsed }
      : { status: TELEMETRY_STATUS.UNAVAILABLE, reason: "MALFORMED_SOURCE", source: "file:/etc/resolv.conf", servers: [], searchDomains: [], domain: null, options: [] };
  }

  // Listening sockets (TCP + UDP; deliberately no -p process metadata)
  const tcpRes = first.ssTcp;
  const udpRes = first.ssUdp;
  const tcpErr = probeStatus(tcpRes);
  const udpErr = probeStatus(udpRes);
  const tcp = tcpRes && tcpRes.ok ? parseSsListening(tcpRes.stdout, "tcp") : { items: [], malformed: 0 };
  const udp = udpRes && udpRes.ok ? parseSsListening(udpRes.stdout, "udp") : { items: [], malformed: 0 };
  const tcpBad = tcpErr || (tcpRes && !tcpRes.ok) || (tcp.malformed > 0 && !tcp.items.length && String(tcpRes?.stdout || "").trim());
  const udpBad = udpErr || (udpRes && !udpRes.ok) || (udp.malformed > 0 && !udp.items.length && String(udpRes?.stdout || "").trim());
  let listeningStatus;
  let listeningReason;
  if (tcpBad && udpBad) {
    listeningStatus = combineStatus([
      tcpErr?.status || (tcpBad ? TELEMETRY_STATUS.UNAVAILABLE : null),
      udpErr?.status || (udpBad ? TELEMETRY_STATUS.UNAVAILABLE : null),
    ]);
    listeningReason = tcpErr?.reason || udpErr?.reason || "MALFORMED_SOURCE";
  } else if (tcpBad || udpBad) {
    listeningStatus = TELEMETRY_STATUS.PARTIAL;
    listeningReason = tcpBad ? (tcpErr?.reason || "TCP_SOURCE_UNAVAILABLE") : (udpErr?.reason || "UDP_SOURCE_UNAVAILABLE");
  } else {
    listeningStatus = TELEMETRY_STATUS.AVAILABLE;
    listeningReason = null;
  }
  const listeningItems = [...tcp.items, ...udp.items];
  const counts = {
    total: listeningItems.length,
    loopback: listeningItems.filter((s) => s.scope === "loopback").length,
    address: listeningItems.filter((s) => s.scope === "address").length,
    allInterfaces: listeningItems.filter((s) => s.scope === "all-interfaces").length,
    interfaceBound: listeningItems.filter((s) => !!s.interface).length,
  };
  const listening = {
    status: listeningStatus,
    reason: listeningReason,
    source: "cmd:ss -tlnH + cmd:ss -ulnH",
    items: listeningItems,
    counts,
  };

  const status = combineStatus([interfaces.status, routes.status, dns.status, listening.status]);
  const reason = status === TELEMETRY_STATUS.AVAILABLE ? null : firstReason(interfaces, routes, dns, listening);
  return {
    status,
    reason,
    interfaces,
    routes,
    dns,
    listening,
  };
}

/**
 * Collect structured performance and network telemetry.
 *
 * Two counter samples are taken only when at least one rate-capable source
 * parsed successfully (CPU stat, diskstats or netdev). Missing/malformed test
 * fixtures therefore return quickly without waiting. The default 250 ms window
 * is one bounded snapshot interval, not continuous monitoring.
 */
export async function collectTelemetry({
  run,
  intervalMs = TELEMETRY_DEFAULTS.intervalMs,
  minIntervalMs = TELEMETRY_DEFAULTS.minIntervalMs,
  maxIntervalMs = TELEMETRY_DEFAULTS.maxIntervalMs,
  now = () => Date.now(),
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
} = {}) {
  if (typeof run !== "function") return unavailableTelemetry("NO_RUN_SEAM");
  const startedMs = now();
  const containerCtx = { run: (cmd) => safeRun(run, cmd) };
  const [first, container] = await Promise.all([
    takeFirstSample(run),
    detectContainer(containerCtx).catch(() => ({ inContainer: false, virtType: "" })),
  ]);

  const stat1 = first.stat && first.stat.ok ? parseCpuStat(first.stat.stdout) : null;
  const disk1 = first.diskstats && first.diskstats.ok ? parseDiskstats(first.diskstats.stdout) : [];
  const net1 = first.netDev && first.netDev.ok ? parseNetDev(first.netDev.stdout).items : [];
  const hasRateBaseline = !!stat1 || disk1.length > 0 || net1.length > 0;

  let second = null;
  let secondStartMs = null;
  let actualInterval = null;
  let sampleStatus = TELEMETRY_STATUS.UNAVAILABLE;
  let sampleReason = "NO_RATE_SOURCES";

  if (hasRateBaseline) {
    const elapsed = Math.max(0, now() - startedMs);
    const wait = Math.max(0, intervalMs - elapsed);
    if (wait > 0) await sleep(wait);
    secondStartMs = now();
    actualInterval = secondStartMs - startedMs;
    if (actualInterval <= 0) {
      sampleStatus = TELEMETRY_STATUS.UNAVAILABLE;
      sampleReason = "INVALID_SAMPLE_INTERVAL";
    } else if (actualInterval < minIntervalMs) {
      sampleStatus = TELEMETRY_STATUS.UNAVAILABLE;
      sampleReason = "INSUFFICIENT_INTERVAL";
    } else if (actualInterval > maxIntervalMs) {
      sampleStatus = TELEMETRY_STATUS.STALE;
      sampleReason = "SAMPLE_INTERVAL_TOO_LONG";
    } else {
      sampleStatus = TELEMETRY_STATUS.AVAILABLE;
      sampleReason = null;
      second = await takeSecondSample(run);
    }
  }

  const completedMs = now();
  const sample = {
    startedAt: iso(startedMs),
    endedAt: iso(secondStartMs ?? completedMs),
    intervalMs: hasRateBaseline && actualInterval !== null && actualInterval >= 0 ? actualInterval : null,
    requestedIntervalMs: intervalMs,
    minimumIntervalMs: minIntervalMs,
    maximumIntervalMs: maxIntervalMs,
    status: sampleStatus,
    reason: sampleReason,
  };

  let cpu = parseCpuSection(first, second, sample);
  let pressure = parsePressureSection(first);
  let memory = parseMemorySection(first);
  let storage = parseStorageSection(first, second, sample);
  let temperatures = parseThermalSection(first);
  let gpu = parseGpuSection(first);
  if (container && container.inContainer) {
    // /proc/stat, /proc/meminfo, /proc/loadavg, /proc/diskstats, PSI, thermal
    // and DRM sysfs expose the host, not the container. The check suite skips
    // those host-scoped sources (detectContainer); telemetry v1 does the same
    // with an explicit reason instead of presenting host metrics as this
    // container's own. Network data stays namespace-scoped and is preserved.
    const reason = "CONTAINER_HOST_SCOPE";
    cpu = { ...emptyCpu(TELEMETRY_STATUS.UNAVAILABLE, reason), status: TELEMETRY_STATUS.UNAVAILABLE, reason };
    pressure = emptyPressure(TELEMETRY_STATUS.UNAVAILABLE, reason);
    memory = { ...emptyMemory(TELEMETRY_STATUS.UNAVAILABLE, reason), status: TELEMETRY_STATUS.UNAVAILABLE, reason };
    const capacity = storage.capacity;
    const io = emptyIo(TELEMETRY_STATUS.UNAVAILABLE, reason);
    storage = {
      status: combineStatus([capacity.status, io.status]),
      reason: capacity.status === TELEMETRY_STATUS.AVAILABLE ? io.reason : capacity.reason,
      capacity,
      io,
    };
    temperatures = {
      status: TELEMETRY_STATUS.UNAVAILABLE,
      reason,
      source: "sysfs:/sys/class/thermal",
      sensors: [],
      maxCelsius: null,
    };
    gpu = emptyGpu(TELEMETRY_STATUS.UNAVAILABLE, reason);
  }

  const perfStatus = combineStatus([cpu.status, pressure.status, memory.status, storage.status, temperatures.status, gpu.status]);
  const perfReason = perfStatus === TELEMETRY_STATUS.AVAILABLE
    ? null
    : (cpu.status !== TELEMETRY_STATUS.AVAILABLE ? cpu.reason
      : pressure.status !== TELEMETRY_STATUS.AVAILABLE ? pressure.reason
        : memory.status !== TELEMETRY_STATUS.AVAILABLE ? memory.reason
          : storage.status !== TELEMETRY_STATUS.AVAILABLE ? storage.reason
            : temperatures.status !== TELEMETRY_STATUS.AVAILABLE ? temperatures.reason
              : gpu.reason);
  const performance = {
    status: perfStatus,
    reason: perfReason,
    cpu: {
      status: cpu.status,
      reason: cpu.reason,
      source: cpu.source,
      utilizationSource: cpu.utilizationSource,
      loadSource: cpu.loadSource,
      utilizationStatus: cpu.utilizationStatus,
      utilizationReason: cpu.utilizationReason,
      loadStatus: cpu.loadStatus,
      loadReason: cpu.loadReason,
      logicalCores: cpu.logicalCores,
      utilizationPct: cpu.utilizationPct,
      loadAverage: cpu.loadAverage,
    },
    pressure,
    memory: {
      status: memory.status,
      reason: memory.reason,
      source: memory.source,
      totalBytes: memory.totalBytes,
      availableBytes: memory.availableBytes,
      usedBytes: memory.usedBytes,
      utilizationPct: memory.utilizationPct,
      swap: memory.swap,
    },
    storage,
    temperatures,
    gpu,
  };
  const network = parseNetworkSection(first, second, sample);
  const status = sample.status === TELEMETRY_STATUS.STALE
    ? TELEMETRY_STATUS.STALE
    : combineStatus([performance.status, network.status]);
  const reason = status === TELEMETRY_STATUS.STALE
    ? sample.reason
    : status === TELEMETRY_STATUS.AVAILABLE
      ? null
      : firstReason(performance, network);
  return {
    version: TELEMETRY_VERSION,
    collectedAt: iso(completedMs),
    status,
    reason,
    sample,
    performance,
    network,
  };
}
