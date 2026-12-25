// SPDX-License-Identifier: GPL-3.0-or-later
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";

/**
 * Basic security posture under the evidence contract.
 *
 * Firewall evidence is kept in distinct layers:
 *   - installed components: firewall-cmd / ufw / nft binary discovery with
 *     sbin fallbacks;
 *   - service state: systemd is-active for firewalld, ufw and nftables;
 *   - declared configuration: /etc/firewalld/firewalld.conf, /etc/ufw/ufw.conf
 *     and /etc/nftables.conf (presence/readability/summary only);
 *   - manager activity: firewall-cmd --state and ufw status;
 *   - active rules: the kernel nftables ruleset (`nft list ruleset`);
 *   - unsupported backend coverage: iptables-save/ip6tables-save/awall
 *     presence plus legacy ip_tables proc tables.
 *
 * Active input filtering is not inferred from firewall-manager activity, from
 * table/chain structure, or from unreferenced/permissive chains. It requires a
 * readable nftables filter base chain on a relevant hook (input/forward/ingress)
 * with either a drop policy or a reachable drop/reject rule. Conclusions stay
 * narrowly scoped: full policy effectiveness and traffic coverage are not
 * evaluated. An inactive service never implies "no filtering", and a global
 * no-firewall finding is not emitted while unsupported backends remain
 * possible or required evidence is incomplete.
 *
 * The composite check also observes SELinux, AppArmor and automatic-update
 * services. Failure to satisfy their evidence requirements makes the composite
 * outcome incomplete (PARTIAL/UNAVAILABLE), so none of its findings can be
 * reported as VERIFIED.
 */

const SERVICE_UNITS = ["firewalld.service", "ufw.service", "nftables.service"];
const AUTO_UPDATE_UNITS = ["packagekit.service", "dnf-makecache.service"];
const SERVICE_STATES = new Set(["active", "inactive", "failed", "activating", "deactivating", "reloading", "refreshing", "maintenance", "unknown"]);
const ACTIVE_STATES = new Set(["active", "activating", "reloading", "refreshing"]);
const RELEVANT_NFT_HOOKS = new Set(["input", "forward", "ingress"]);
const PERMISSION_RE = /permission denied|operation not permitted|not permitted|you need to be root|must be root|need to be root|not authorized|authorization failed|polkit|eacces|eperm/i;

export const FIREWALL_EVIDENCE_COMMANDS = Object.freeze({
  service: "for c in systemctl /usr/bin/systemctl /bin/systemctl; do if command -v \"$c\" >/dev/null 2>&1; then ctl=\"$c\"; break; fi; done; if [ -z \"$ctl\" ]; then exit 127; fi; for u in firewalld.service ufw.service nftables.service; do printf '%s=%s\\n' \"$u\" \"$(\"$ctl\" is-active \"$u\" 2>/dev/null)\"; done",
  firewalldBin: "for p in \"$(command -v firewall-cmd 2>/dev/null)\" /usr/bin/firewall-cmd /usr/sbin/firewall-cmd /bin/firewall-cmd /sbin/firewall-cmd; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then printf '%s\\n' \"$p\"; exit 0; fi; done; exit 1",
  ufwBin: "for p in \"$(command -v ufw 2>/dev/null)\" /usr/sbin/ufw /usr/bin/ufw /sbin/ufw /bin/ufw; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then printf '%s\\n' \"$p\"; exit 0; fi; done; exit 1",
  nftBin: "for p in \"$(command -v nft 2>/dev/null)\" /usr/sbin/nft /usr/bin/nft /sbin/nft /bin/nft; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then printf '%s\\n' \"$p\"; exit 0; fi; done; exit 1",
  firewalldState: "for p in \"$(command -v firewall-cmd 2>/dev/null)\" /usr/bin/firewall-cmd /usr/sbin/firewall-cmd /bin/firewall-cmd /sbin/firewall-cmd; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then exec \"$p\" --state; fi; done; exit 127",
  ufwStatus: "for p in \"$(command -v ufw 2>/dev/null)\" /usr/sbin/ufw /usr/bin/ufw /sbin/ufw /bin/ufw; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then exec \"$p\" status; fi; done; exit 127",
  nftRules: "for p in \"$(command -v nft 2>/dev/null)\" /usr/sbin/nft /usr/bin/nft /sbin/nft /bin/nft; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then exec \"$p\" list ruleset; fi; done; exit 127",
  firewalldConfigProbe: "if [ -r /etc/firewalld/firewalld.conf ]; then printf 'readable\\n'; elif [ -e /etc/firewalld/firewalld.conf ]; then printf 'unreadable\\n'; else printf 'absent\\n'; fi",
  firewalldConfigRead: "cat /etc/firewalld/firewalld.conf 2>/dev/null",
  ufwConfigProbe: "if [ -r /etc/ufw/ufw.conf ]; then printf 'readable\\n'; elif [ -e /etc/ufw/ufw.conf ]; then printf 'unreadable\\n'; else printf 'absent\\n'; fi",
  ufwConfigRead: "cat /etc/ufw/ufw.conf 2>/dev/null",
  nftConfigProbe: "if [ -r /etc/nftables.conf ]; then printf 'readable\\n'; elif [ -e /etc/nftables.conf ]; then printf 'unreadable\\n'; else printf 'absent\\n'; fi",
  nftConfigRead: "cat /etc/nftables.conf 2>/dev/null",
  unsupported: "found=0; for n in iptables-save ip6tables-save awall; do for p in \"$(command -v \"$n\" 2>/dev/null)\" /usr/sbin/\"$n\" /usr/bin/\"$n\" /sbin/\"$n\" /bin/\"$n\"; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then printf 'bin:%s=%s\\n' \"$n\" \"$p\"; found=1; break; fi; done; done; for f in /proc/net/ip_tables_names /proc/net/ip6_tables_names; do if [ -r \"$f\" ]; then if [ -s \"$f\" ]; then printf 'tables:%s\\n' \"$f\"; fi; elif [ -e \"$f\" ]; then printf 'unreadable:%s\\n' \"$f\"; fi; done; exit 0",
  selinuxBin: "for p in \"$(command -v getenforce 2>/dev/null)\" /usr/sbin/getenforce /usr/bin/getenforce /sbin/getenforce /bin/getenforce; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then printf '%s\\n' \"$p\"; exit 0; fi; done; exit 1",
  selinuxState: "for p in \"$(command -v getenforce 2>/dev/null)\" /usr/sbin/getenforce /usr/bin/getenforce /sbin/getenforce /bin/getenforce; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then exec \"$p\"; fi; done; exit 127",
  apparmorProbe: "if [ -r /sys/kernel/security/apparmor/profiles ]; then printf 'readable\\n'; elif [ -e /sys/kernel/security/apparmor/profiles ]; then printf 'unreadable\\n'; else printf 'absent\\n'; fi",
  apparmorRead: "head -3 /sys/kernel/security/apparmor/profiles",
  autoUpdateService: "for c in systemctl /usr/bin/systemctl /bin/systemctl; do if command -v \"$c\" >/dev/null 2>&1; then ctl=\"$c\"; break; fi; done; if [ -z \"$ctl\" ]; then exit 127; fi; for u in packagekit.service dnf-makecache.service; do printf '%s=%s\\n' \"$u\" \"$(\"$ctl\" is-active \"$u\" 2>/dev/null)\"; done",
});

function outcome(state, { findings = [], reasons = [], requiredComplete = false } = {}) {
  return { state, findings, reasons: reasons.map((code) => ({ code })), evidence: { requiredComplete } };
}

function issue(reason, detail) {
  return { reason, detail };
}

function chooseReason(issues) {
  for (const reason of ["REQUIRED_SOURCE_TIMEOUT", "PERMISSION_DENIED", "MISSING_TOOL", "SOURCE_UNREADABLE"]) {
    if (issues.some((i) => i.reason === reason)) return reason;
  }
  return "SOURCE_UNREADABLE";
}

function probeReason(result) {
  if (result?.timedOut || result?.truncated) return "REQUIRED_SOURCE_TIMEOUT";
  if (result?.missing || result?.code === 127) return "MISSING_TOOL";
  return "SOURCE_UNREADABLE";
}

function permissionFailure(result) {
  return PERMISSION_RE.test(`${result?.stderr || ""}\n${result?.stdout || ""}`);
}

function parseServiceStates(result, issues, units = SERVICE_UNITS, label = "firewall service state") {
  if (!result || result.ok !== true) {
    issues.push(issue(probeReason(result), `${label} probe failed`));
    return { observed: false, entries: [] };
  }
  if (result.timedOut || result.truncated || result.missing) {
    issues.push(issue(probeReason(result), `${label} probe unavailable`));
    return { observed: false, entries: [] };
  }
  const entries = [];
  for (const line of String(result.stdout || "").split("\n")) {
    const at = line.indexOf("=");
    if (at < 0) continue;
    const unit = line.slice(0, at).trim();
    const state = line.slice(at + 1).trim().toLowerCase();
    if (!unit) continue;
    entries.push({ unit, state });
  }
  const valid = entries.length === units.length
    && new Set(entries.map((e) => e.unit)).size === units.length
    && units.every((u) => entries.some((e) => e.unit === u))
    && entries.every((e) => SERVICE_STATES.has(e.state));
  if (!valid) {
    issues.push(issue("SOURCE_UNREADABLE", `${label} probe returned malformed or empty output`));
    return { observed: false, entries };
  }
  return { observed: true, entries };
}

function parseBinaryProbe(result, label, issues) {
  if (!result) {
    const i = issue("SOURCE_UNREADABLE", `${label} binary probe returned no result`);
    issues.push(i);
    return { state: "unknown", path: null, issue: i };
  }
  if (result.timedOut || result.truncated || result.missing || result.code === 127) {
    const i = issue(probeReason(result), `${label} binary probe failed`);
    issues.push(i);
    return { state: "unknown", path: null, issue: i };
  }
  const stdout = String(result.stdout || "").trim();
  const stderr = String(result.stderr || "").trim();
  if (result.ok === true) {
    if (!stdout) {
      const i = issue("SOURCE_UNREADABLE", `${label} binary probe returned empty output`);
      issues.push(i);
      return { state: "unknown", path: null, issue: i };
    }
    return { state: "installed", path: stdout, issue: null };
  }
  if (result.ok === false && result.code === 1 && stdout === "" && stderr === "") {
    return { state: "absent", path: null, issue: null };
  }
  const i = issue(permissionFailure(result) ? "PERMISSION_DENIED" : "SOURCE_UNREADABLE", `${label} binary probe failed`);
  issues.push(i);
  return { state: "unknown", path: null, issue: i };
}

function parseFirewalldState(result, issues) {
  if (!result) {
    const i = issue("SOURCE_UNREADABLE", "firewall-cmd --state returned no result");
    issues.push(i);
    return { status: "unknown", summary: "unreadable", issue: i };
  }
  if (result.timedOut || result.truncated || result.missing || result.code === 127) {
    const i = issue(probeReason(result), "firewall-cmd --state failed");
    issues.push(i);
    return { status: "unknown", summary: "unavailable", issue: i };
  }
  const text = String(result.stdout || "").trim().toLowerCase();
  if (text === "running") return { status: "active", summary: "running", issue: null };
  if (text === "not running") return { status: "inactive", summary: "not running", issue: null };
  if (!result.ok) {
    const i = issue(permissionFailure(result) ? "PERMISSION_DENIED" : "SOURCE_UNREADABLE", "firewall-cmd --state failed or was denied");
    issues.push(i);
    return { status: "unknown", summary: "unreadable", issue: i };
  }
  const i = issue("SOURCE_UNREADABLE", "firewall-cmd --state returned empty or unrecognized output");
  issues.push(i);
  return { status: "unknown", summary: "malformed", issue: i };
}

function parseUfwStatus(result, issues) {
  if (!result) {
    const i = issue("SOURCE_UNREADABLE", "ufw status returned no result");
    issues.push(i);
    return { status: "unknown", summary: "unreadable", issue: i };
  }
  if (result.timedOut || result.truncated || result.missing || result.code === 127) {
    const i = issue(probeReason(result), "ufw status failed");
    issues.push(i);
    return { status: "unknown", summary: "unavailable", issue: i };
  }
  const text = String(result.stdout || "").trim();
  if (!result.ok) {
    const i = issue(permissionFailure(result) ? "PERMISSION_DENIED" : "SOURCE_UNREADABLE", "ufw status failed or was denied");
    issues.push(i);
    return { status: "unknown", summary: "unreadable", issue: i };
  }
  const first = text.split(/\r?\n/).map((l) => l.trim()).find(Boolean) || "";
  if (/^Status:\s*active\b/i.test(first)) return { status: "active", summary: "active", issue: null };
  if (/^Status:\s*inactive\b/i.test(first)) return { status: "inactive", summary: "inactive", issue: null };
  const i = issue("SOURCE_UNREADABLE", "ufw status returned empty or unrecognized output");
  issues.push(i);
  return { status: "unknown", summary: "malformed", issue: i };
}

function parseNftChains(text) {
  const lines = text.split(/\r?\n/);
  const chains = [];
  let table = null;
  let current = null;
  for (const line of lines) {
    const trimmed = line.trim();
    if (!current) {
      const tableMatch = trimmed.match(/^table\s+(inet|ip|ip6|arp|bridge|netdev)\s+([A-Za-z0-9_.-]+)\s*\{\s*$/);
      if (tableMatch) {
        table = `${tableMatch[1]} ${tableMatch[2]}`;
        continue;
      }
      const chainMatch = trimmed.match(/^chain\s+([A-Za-z0-9_.-]+)\s*\{\s*$/);
      if (chainMatch) {
        current = { table: table || "unknown", name: chainMatch[1], lines: [], depth: 1 };
      }
      continue;
    }
    const opens = (line.match(/\{/g) || []).length;
    const closes = (line.match(/\}/g) || []).length;
    current.depth += opens - closes;
    current.lines.push(line);
    if (current.depth <= 0) {
      chains.push({ table: current.table, name: current.name, lines: current.lines });
      current = null;
    }
  }
  if (current) return { error: "unterminated chain block" };
  const seen = new Set();
  for (const chain of chains) {
    const key = `${chain.table}\0${chain.name}`;
    if (seen.has(key)) return { error: `duplicate chain "${chain.name}" in table ${chain.table}` };
    seen.add(key);
  }
  return { chains };
}

/**
 * Classify an nftables ruleset narrowly: relevant filtering requires a filter
 * base chain on input/forward/ingress with policy drop, or a reachable
 * drop/reject rule (following jump/goto within the same table). Unreferenced
 * chains, non-filter tables/chains, and permissive empty base chains do not
 * establish active input filtering.
 */
function analyzeNftRuleset(text) {
  const chainsResult = parseNftChains(text);
  if (chainsResult.error) return { status: "unsupported", summary: "unsupported ruleset" };
  const chains = chainsResult.chains;
  if (chains.length === 0) return { status: "unsupported", summary: "unsupported ruleset" };

  const byTable = new Map();
  for (const chain of chains) {
    if (!byTable.has(chain.table)) byTable.set(chain.table, new Map());
    byTable.get(chain.table).set(chain.name, chain);
  }

  const baseChains = [];
  for (const chain of chains) {
    for (const raw of chain.lines) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const m = line.match(/^type\s+filter\s+hook\s+([a-z]+)(?:\s+device\s+\S+)?\s+priority\s+[^;]+;(?:\s*policy\s+(accept|drop)\s*;)?/i);
      if (m) {
        baseChains.push({
          chain,
          hook: m[1].toLowerCase(),
          policy: (m[2] || "accept").toLowerCase(),
        });
        break;
      }
    }
  }

  const restrictive = [];
  let unresolved = null;
  for (const base of baseChains) {
    if (!RELEVANT_NFT_HOOKS.has(base.hook)) continue;
    if (base.policy === "drop") {
      restrictive.push({ hook: base.hook, reason: "policy drop" });
      continue;
    }
    const tableChains = byTable.get(base.chain.table) || new Map();
    const queue = [base.chain];
    const seen = new Set();
    let found = false;
    while (queue.length > 0 && !found) {
      const chain = queue.shift();
      const key = `${chain.table}\0${chain.name}`;
      if (seen.has(key)) continue;
      seen.add(key);
      for (const raw of chain.lines) {
        const line = raw.replace(/#.*$/, "").trim();
        if (!line || /^type\s+/i.test(line) || /^policy\s+/i.test(line)) continue;
        const refs = [...line.matchAll(/\b(?:jump|goto)\s+([A-Za-z0-9_.-]+)\b/g)];
        if (refs.length > 0) {
          for (const ref of refs) {
            const target = tableChains.get(ref[1]);
            if (!target) {
              unresolved = `${ref[1]} (table ${chain.table})`;
              break;
            }
            queue.push(target);
          }
          if (unresolved) break;
          continue;
        }
        if (/(?:^|\s)(?:drop|reject)(?:\s|$)/.test(line) && !/^chain\s+/.test(line) && line !== "}") {
          found = true;
          break;
        }
      }
      if (unresolved) break;
    }
    if (unresolved) break;
    if (found) restrictive.push({ hook: base.hook, reason: "drop/reject rule" });
  }

  if (unresolved) return { status: "unsupported", summary: `unsupported ruleset (missing chain ${unresolved})` };
  if (restrictive.length > 0) {
    const hooks = [...new Set(restrictive.map((r) => r.hook))].join(",");
    const reasons = [...new Set(restrictive.map((r) => r.reason))].join("/");
    return {
      status: "filtering",
      summary: `restrictive base chain on hook ${hooks} (${reasons})`,
    };
  }
  return {
    status: "nonfiltering",
    summary: `rules present without a restrictive base chain on input/forward/ingress`,
  };
}

function parseNftRuleset(result, issues) {
  if (!result) {
    const i = issue("SOURCE_UNREADABLE", "nft list ruleset returned no result");
    issues.push(i);
    return { status: "unknown", summary: "unreadable", issue: i };
  }
  if (result.timedOut || result.truncated || result.missing || result.code === 127) {
    const i = issue(probeReason(result), "nft list ruleset failed");
    issues.push(i);
    return { status: "unknown", summary: "unavailable", issue: i };
  }
  if (result.ok !== true) {
    const i = issue(permissionFailure(result) ? "PERMISSION_DENIED" : "SOURCE_UNREADABLE", "nftables ruleset could not be read");
    issues.push(i);
    return { status: "unknown", summary: "unreadable", issue: i };
  }
  const text = String(result.stdout || "");
  if (text.trim() === "") {
    return { status: "empty", summary: "empty", issue: null };
  }
  const opens = (text.match(/\{/g) || []).length;
  const closes = (text.match(/\}/g) || []).length;
  const tables = (text.match(/^\s*table\s+(?:inet|ip|ip6|arp|bridge|netdev)\s+[A-Za-z0-9_.-]+\s*\{\s*$/gm) || []).length;
  if (opens === 0 || opens !== closes || tables === 0) {
    const i = issue("SOURCE_UNREADABLE", "nftables ruleset is non-empty but not a recognized table/chain ruleset");
    issues.push(i);
    return { status: "unsupported", summary: "unsupported ruleset", issue: i };
  }
  const analysis = analyzeNftRuleset(text);
  if (analysis.status === "unsupported") {
    const i = issue("SOURCE_UNREADABLE", `nftables ruleset is not a recognized supported structure: ${analysis.summary}`);
    issues.push(i);
    return { status: "unsupported", summary: analysis.summary, issue: i };
  }
  return { status: analysis.status, summary: analysis.summary, issue: null };
}

function parseUnsupportedBackends(result, issues) {
  if (!result || result.timedOut || result.truncated || result.missing || result.code === 127 || result.ok !== true) {
    const i = issue(probeReason(result), "unsupported-backend discovery failed");
    issues.push(i);
    return { summaries: [], observed: false };
  }
  const detected = [];
  const unreadable = [];
  const malformed = [];
  for (const raw of String(result.stdout || "").split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    let m = line.match(/^bin:(iptables-save|ip6tables-save|awall)=(.+)$/);
    if (m) {
      detected.push(`${m[1]} (${m[2]})`);
      continue;
    }
    m = line.match(/^tables:(\/proc\/net\/ip6?_tables_names)$/);
    if (m) {
      detected.push(`${m[1]} has loaded tables`);
      continue;
    }
    m = line.match(/^unreadable:(\/proc\/net\/ip6?_tables_names)$/);
    if (m) {
      unreadable.push(m[1]);
      continue;
    }
    malformed.push(line);
  }
  if (malformed.length > 0) {
    issues.push(issue("SOURCE_UNREADABLE", "unsupported-backend discovery returned unrecognized output"));
  }
  if (unreadable.length > 0) {
    issues.push(issue("PERMISSION_DENIED", `${unreadable.join(", ")} exist but are unreadable`));
  }
  if (detected.length > 0) {
    issues.push(issue("SOURCE_UNREADABLE", `unsupported firewall backend(s) present: ${detected.join(", ")}`));
  }
  return { summaries: [...detected, ...unreadable.map((f) => `${f} unreadable`)], observed: true };
}

async function inspectConfig(ctx, { label, probeCmd, readCmd, summarize }, issues) {
  const probeRes = await ctx.run(probeCmd);
  if (!probeRes || probeRes.timedOut || probeRes.truncated || probeRes.missing || probeRes.code === 127 || probeRes.ok !== true) {
    const i = issue(probeReason(probeRes), `${label} readability probe failed`);
    issues.push(i);
    return { summary: `${label} unread`, issue: i };
  }
  const state = String(probeRes.stdout || "").trim();
  if (state === "absent") return { summary: `${label} absent`, issue: null };
  if (state === "unreadable") {
    const i = issue("PERMISSION_DENIED", `${label} exists but is unreadable`);
    issues.push(i);
    return { summary: `${label} unreadable`, issue: i };
  }
  if (state !== "readable") {
    const i = issue("SOURCE_UNREADABLE", `${label} readability probe returned malformed output`);
    issues.push(i);
    return { summary: `${label} unreadable`, issue: i };
  }
  const readRes = await ctx.run(readCmd);
  if (!readRes || readRes.timedOut || readRes.truncated || readRes.missing || readRes.code === 127 || readRes.ok !== true) {
    const i = issue(probeReason(readRes), `${label} read failed`);
    issues.push(i);
    return { summary: `${label} unreadable`, issue: i };
  }
  const parsed = summarize(String(readRes.stdout || ""));
  if (parsed.issue) issues.push(parsed.issue);
  return { summary: parsed.summary, issue: parsed.issue ?? null };
}

function summarizeFirewalldConfig(text) {
  const parts = [];
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const match = trimmed.match(/^([A-Za-z][A-Za-z0-9]*)\s*=\s*(.*)$/);
    if (!match) continue;
    const key = match[1];
    if (key === "FirewallBackend" || key === "DefaultZone") parts.push(`${key}=${match[2].trim()}`);
  }
  return {
    summary: parts.length > 0 ? `firewalld.conf (${parts.join(", ")})` : "firewalld.conf (present, no FirewallBackend/DefaultZone)",
  };
}

function summarizeUfwConfig(text) {
  let enabled = null;
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const match = trimmed.match(/^ENABLED\s*=\s*(\S+)/i);
    if (match) {
      enabled = match[1].toLowerCase();
      break;
    }
  }
  if (enabled === null) return { summary: "ufw.conf (ENABLED not declared)" };
  if (enabled === "yes" || enabled === "no") return { summary: `ufw.conf ENABLED=${enabled}` };
  return {
    summary: `ufw.conf ENABLED=${enabled} (unsupported)`,
    issue: issue("SOURCE_UNREADABLE", `ufw.conf has unsupported ENABLED value "${enabled}"`),
  };
}

function summarizeNftConfig(text) {
  const declared = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).length;
  return { summary: declared > 0 ? `nftables.conf (${declared} declared line(s))` : "nftables.conf (empty)" };
}

async function inspectSelinux(ctx, issues) {
  const bin = parseBinaryProbe(await ctx.run(FIREWALL_EVIDENCE_COMMANDS.selinuxBin), "getenforce", issues);
  if (bin.state === "absent") return { summary: "getenforce absent", enforcing: false };
  if (bin.state !== "installed") return { summary: "getenforce discovery failed", enforcing: false };
  const res = await ctx.run(FIREWALL_EVIDENCE_COMMANDS.selinuxState);
  if (!res || res.timedOut || res.truncated || res.missing || res.code === 127 || res.ok !== true) {
    issues.push(issue(probeReason(res), "getenforce failed"));
    return { summary: "getenforce unreadable", enforcing: false };
  }
  const out = String(res.stdout || "").trim();
  const mode = out.toLowerCase();
  if (!["enforcing", "permissive", "disabled"].includes(mode)) {
    issues.push(issue("SOURCE_UNREADABLE", "getenforce returned empty or unrecognized output"));
    return { summary: "getenforce malformed", enforcing: false };
  }
  return { summary: `getenforce: ${out}`, enforcing: mode === "enforcing" };
}

async function inspectAppArmor(ctx, issues) {
  const probeRes = await ctx.run(FIREWALL_EVIDENCE_COMMANDS.apparmorProbe);
  if (!probeRes || probeRes.timedOut || probeRes.truncated || probeRes.missing || probeRes.code === 127 || probeRes.ok !== true) {
    issues.push(issue(probeReason(probeRes), "AppArmor profiles readability probe failed"));
    return { summary: "AppArmor profiles unreadable", profiles: [] };
  }
  const state = String(probeRes.stdout || "").trim();
  if (state === "absent") return { summary: "AppArmor profiles absent", profiles: [] };
  if (state === "unreadable") {
    issues.push(issue("PERMISSION_DENIED", "/sys/kernel/security/apparmor/profiles exists but is unreadable"));
    return { summary: "AppArmor profiles unreadable", profiles: [] };
  }
  if (state !== "readable") {
    issues.push(issue("SOURCE_UNREADABLE", "AppArmor profiles readability probe returned malformed output"));
    return { summary: "AppArmor profiles unreadable", profiles: [] };
  }
  const readRes = await ctx.run(FIREWALL_EVIDENCE_COMMANDS.apparmorRead);
  if (!readRes || readRes.timedOut || readRes.truncated || readRes.missing || readRes.code === 127 || readRes.ok !== true) {
    issues.push(issue(permissionFailure(readRes) ? "PERMISSION_DENIED" : probeReason(readRes), "AppArmor profiles read failed"));
    return { summary: "AppArmor profiles unreadable", profiles: [] };
  }
  const lines = String(readRes.stdout || "").split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) return { summary: "AppArmor profiles empty", profiles: [] };
  if (lines.some((line) => !/^.+ \((?:enforce|complain|kill|unconfined)\)$/.test(line))) {
    issues.push(issue("SOURCE_UNREADABLE", "AppArmor profiles output was malformed"));
    return { summary: "AppArmor profiles malformed", profiles: [] };
  }
  return { summary: `AppArmor profiles (${lines.length} line(s))`, profiles: lines };
}

function serviceActive(service, unit) {
  if (!service.observed) return null;
  const state = service.entries.find((e) => e.unit === unit)?.state ?? null;
  return state !== null && ACTIVE_STATES.has(state);
}

export const security = defineCheck({
  id: "security",
  title: "Basic security posture",
  category: "security",
  contractVersion: 1,
  detectionVersion: 2,
  requiredSources: [
    "cmd:systemctl is-active firewalld.service,ufw.service,nftables.service",
    "cmd:firewall-cmd,ufw,nft binary discovery (PATH + sbin fallbacks)",
    "cmd:firewall-cmd --state (when firewalld CLI installed)",
    "cmd:ufw status (when ufw CLI installed)",
    "cmd:nft list ruleset (when nft installed; relevant filter base-chain analysis)",
    "cmd:unsupported backend discovery (iptables-save,ip6tables-save,awall + /proc/net/ip_tables_names,ip6_tables_names)",
    "cmd:getenforce binary discovery + state (when installed)",
    "file:/sys/kernel/security/apparmor/profiles (optional absent; unreadable when present is incomplete)",
    "cmd:systemctl is-active packagekit.service,dnf-makecache.service",
  ],
  optionalSources: [
    "file:/etc/firewalld/firewalld.conf (optional; absent normal, unreadable when present is incomplete)",
    "file:/etc/ufw/ufw.conf (optional; absent normal, unreadable when present is incomplete)",
    "file:/etc/nftables.conf (optional; absent normal, unreadable when present is incomplete)",
  ],
  async run(ctx) {
    const firewallIssues = [];
    const auxIssues = [];

    const [serviceRes, firewalldBinRes, ufwBinRes, nftBinRes, unsupportedRes] = await Promise.all([
      ctx.run(FIREWALL_EVIDENCE_COMMANDS.service),
      ctx.run(FIREWALL_EVIDENCE_COMMANDS.firewalldBin),
      ctx.run(FIREWALL_EVIDENCE_COMMANDS.ufwBin),
      ctx.run(FIREWALL_EVIDENCE_COMMANDS.nftBin),
      ctx.run(FIREWALL_EVIDENCE_COMMANDS.unsupported),
    ]);
    const service = parseServiceStates(serviceRes, firewallIssues, SERVICE_UNITS, "firewall service state");
    const firewalldBin = parseBinaryProbe(firewalldBinRes, "firewalld", firewallIssues);
    const ufwBin = parseBinaryProbe(ufwBinRes, "ufw", firewallIssues);
    const nftBin = parseBinaryProbe(nftBinRes, "nft", firewallIssues);
    const unsupported = parseUnsupportedBackends(unsupportedRes, firewallIssues);

    let firewalldState = null;
    let ufwStatus = null;
    let nftRules = null;
    let firewalldConfig = { summary: "firewalld.conf not probed (component absent)" };
    let ufwConfig = { summary: "ufw.conf not probed (component absent)" };
    let nftConfig = { summary: "nftables.conf not probed (component absent)" };

    if (firewalldBin.state === "installed") {
      firewalldState = parseFirewalldState(await ctx.run(FIREWALL_EVIDENCE_COMMANDS.firewalldState), firewallIssues);
      firewalldConfig = await inspectConfig(ctx, {
        label: "firewalld.conf",
        probeCmd: FIREWALL_EVIDENCE_COMMANDS.firewalldConfigProbe,
        readCmd: FIREWALL_EVIDENCE_COMMANDS.firewalldConfigRead,
        summarize: summarizeFirewalldConfig,
      }, firewallIssues);
    }
    if (ufwBin.state === "installed") {
      ufwStatus = parseUfwStatus(await ctx.run(FIREWALL_EVIDENCE_COMMANDS.ufwStatus), firewallIssues);
      ufwConfig = await inspectConfig(ctx, {
        label: "ufw.conf",
        probeCmd: FIREWALL_EVIDENCE_COMMANDS.ufwConfigProbe,
        readCmd: FIREWALL_EVIDENCE_COMMANDS.ufwConfigRead,
        summarize: summarizeUfwConfig,
      }, firewallIssues);
    }
    if (nftBin.state === "installed") {
      nftRules = parseNftRuleset(await ctx.run(FIREWALL_EVIDENCE_COMMANDS.nftRules), firewallIssues);
      nftConfig = await inspectConfig(ctx, {
        label: "nftables.conf",
        probeCmd: FIREWALL_EVIDENCE_COMMANDS.nftConfigProbe,
        readCmd: FIREWALL_EVIDENCE_COMMANDS.nftConfigRead,
        summarize: summarizeNftConfig,
      }, firewallIssues);
    }

    const firewalldSvcActive = serviceActive(service, "firewalld.service");
    const ufwSvcActive = serviceActive(service, "ufw.service");
    const nftSvcActive = serviceActive(service, "nftables.service");

    let firewalldContradiction = false;
    if (firewalldSvcActive && firewalldState?.status === "inactive") {
      firewalldContradiction = true;
      firewallIssues.push(issue("SOURCE_UNREADABLE", "firewalld.service is active but firewall-cmd --state reports not running"));
    }
    let ufwContradiction = false;
    if (ufwSvcActive && ufwStatus?.status === "inactive") {
      ufwContradiction = true;
      firewallIssues.push(issue("SOURCE_UNREADABLE", "ufw.service is active but ufw status reports inactive"));
    }
    if (firewalldSvcActive && firewalldBin.state === "absent") {
      firewallIssues.push(issue("SOURCE_UNREADABLE", "firewalld.service is active but firewall-cmd was not found"));
    }
    if (ufwSvcActive && ufwBin.state === "absent") {
      firewallIssues.push(issue("SOURCE_UNREADABLE", "ufw.service is active but ufw was not found"));
    }
    if (nftSvcActive && nftBin.state === "absent") {
      firewallIssues.push(issue("SOURCE_UNREADABLE", "nftables.service is active but nft was not found"));
    }

    // Manager activity is recorded separately from relevant packet filtering.
    const managerActive = [];
    if (firewalldState?.status === "active") managerActive.push("firewall-cmd --state: running");
    if (firewalldSvcActive && !firewalldContradiction) managerActive.push("firewalld.service=active");
    if (ufwStatus?.status === "active") managerActive.push("ufw status: active");
    if (ufwSvcActive && !ufwContradiction) managerActive.push("ufw.service=active");
    if (nftSvcActive && (nftRules === null || nftRules.status === "unknown" || nftRules.status === "unsupported")) {
      managerActive.push("nftables.service=active");
    }

    const verifiedFiltering = [];
    if (nftRules?.status === "filtering") verifiedFiltering.push(nftRules.summary);
    const positiveActive = [...new Set([...verifiedFiltering, ...managerActive])];

    const [selinux, apparmor, autoUpdateRes] = await Promise.all([
      inspectSelinux(ctx, auxIssues),
      inspectAppArmor(ctx, auxIssues),
      ctx.run(FIREWALL_EVIDENCE_COMMANDS.autoUpdateService),
    ]);
    const autoUpdate = parseServiceStates(autoUpdateRes, auxIssues, AUTO_UPDATE_UNITS, "automatic-update service state");
    const autoUpdateActive = autoUpdate.observed
      ? autoUpdate.entries.filter((e) => ACTIVE_STATES.has(e.state)).map((e) => `${e.unit}=${e.state}`)
      : [];

    const serviceLayer = service.observed
      ? service.entries.map((e) => `${e.unit}=${e.state}`).join(", ")
      : "service state unobserved";
    const installedLayer = [
      `firewalld=${firewalldBin.state === "installed" ? firewalldBin.path : firewalldBin.state}`,
      `ufw=${ufwBin.state === "installed" ? ufwBin.path : ufwBin.state}`,
      `nft=${nftBin.state === "installed" ? nftBin.path : nftBin.state}`,
    ].join(", ");
    const managerLayer = [
      `firewalld=${firewalldState?.summary ?? (firewalldBin.state === "installed" ? "unreadable" : "not installed")}`,
      `ufw=${ufwStatus?.summary ?? (ufwBin.state === "installed" ? "unreadable" : "not installed")}`,
    ].join(", ");
    const rulesLayer = nftRules?.summary ?? (nftBin.state === "installed" ? "unreadable" : "not installed");
    const declaredLayer = [firewalldConfig.summary, ufwConfig.summary, nftConfig.summary].join("; ");
    const unsupportedLayer = unsupported.summaries.length > 0 ? unsupported.summaries.join(", ") : "none observed";
    const auxLayer = [
      `selinux=${selinux.summary}`,
      `apparmor=${apparmor.summary}`,
      `auto-update=${autoUpdate.observed ? autoUpdate.entries.map((e) => `${e.unit}=${e.state}`).join(",") : "service state unobserved"}`,
    ].join("; ");
    const allIssues = [...firewallIssues, ...auxIssues];
    const issueLayer = allIssues.length > 0
      ? `; issues: ${allIssues.map((i) => `${i.reason} (${i.detail})`).join("; ")}`
      : "";
    const evidence = `installed: ${installedLayer}; services: ${serviceLayer}; manager activity: ${managerLayer}; active rules: nft=${rulesLayer}; declared: ${declaredLayer}; unsupported backends: ${unsupportedLayer}; composite evidence: ${auxLayer}${issueLayer}; scope: supported backends only, full policy effectiveness not evaluated`;

    const findings = [];
    let firewallState;
    let firewallReasons = [];
    let firewallRequiredComplete = false;

    if (firewallIssues.length === 0) {
      if (verifiedFiltering.length > 0) {
        const managerNote = managerActive.length > 0 ? `; manager activity: ${managerActive.join(", ")}` : "";
        findings.push(finding({
          severity: "info",
          code: "security/firewall",
          title: "Restrictive nftables filtering observed",
          detail: `Restrictive nftables filtering was observed in the inspected ruleset (${verifiedFiltering.join("; ")}${managerNote}). This verifies only the observed base-chain policy/rules; full policy effectiveness and traffic coverage are not evaluated.`,
          evidence,
          fix: null,
          confidence: "high",
        }));
        firewallState = "FINDINGS";
        firewallRequiredComplete = true;
      } else if (managerActive.length > 0) {
        findings.push(finding({
          severity: "info",
          code: "security/firewall",
          title: "Firewall manager is active — filtering not verified",
          detail: `Firewall manager activity was observed (${[...new Set(managerActive)].join("; ")}), but no restrictive active input filtering base chain was verified; this finding is not verified security.`,
          evidence,
          fix: null,
          confidence: "medium",
        }));
        firewallState = "PARTIAL";
        firewallReasons = ["PARTIAL_EVIDENCE"];
      } else {
        const rulesNote = nftRules?.status === "nonfiltering"
          ? ` nftables rules are present (${nftRules.summary}), but they do not establish active input filtering.`
          : "";
        findings.push(finding({
          severity: "info",
          code: "security/no-firewall",
          title: "No active firewall detected",
          detail: `No active firewall filtering was observed in the inspected evidence (${serviceLayer}; nft rules: ${rulesLayer}).${rulesNote} Declared configuration alone does not prove active filtering. On many distros the firewall is off by default, which is fine on a trusted home network but risky on public Wi-Fi.`,
          evidence,
          fix: "Enabling a firewall is your call, and every family has its own front end (firewalld on Fedora and openSUSE, the ufw tool on Ubuntu, nftables on Debian and Arch, awall on Alpine, nftables through runit or OpenRC on Void and Gentoo). This tool only reports the state; it never changes firewall rules.",
          confidence: "medium",
        }));
        firewallState = "FINDINGS";
        firewallRequiredComplete = true;
      }
    } else if (positiveActive.length > 0) {
      const issueSummary = firewallIssues.map((i) => `${i.reason}: ${i.detail}`).join("; ");
      findings.push(finding({
        severity: "info",
        code: "security/firewall",
        title: "Firewall activity observed — policy not verified",
        detail: `Firewall activity was observed (${positiveActive.join("; ")}), but required firewall evidence is incomplete (${issueSummary}); this finding is not verified security.`,
        evidence,
        fix: null,
        confidence: "medium",
      }));
      firewallState = "PARTIAL";
      firewallReasons = ["PARTIAL_EVIDENCE"];
    } else {
      const issueSummary = firewallIssues.map((i) => `${i.reason}: ${i.detail}`).join("; ");
      findings.push(finding({
        severity: "info",
        code: "security/firewall-unknown",
        title: "Firewall status could not be determined",
        detail: `Firewall status could not be determined from the inspected evidence: ${issueSummary}. No active-firewall or no-firewall conclusion is claimed.`,
        evidence,
        fix: null,
        confidence: "medium",
      }));
      firewallState = "UNAVAILABLE";
      firewallReasons = [chooseReason(firewallIssues)];
    }

    if (selinux.enforcing) {
      findings.push(finding({
        severity: "info",
        code: "security/selinux",
        title: "SELinux is enforcing",
        detail: "SELinux is running in enforcing mode. Occasional SELinux messages in the log are normal and usually harmless.",
        evidence: "getenforce: Enforcing",
        fix: null,
        confidence: "high",
      }));
    }

    if (apparmor.profiles.length > 0) {
      const modes = [...new Set(apparmor.profiles
        .map((line) => (line.match(/\((enforce|complain|kill|unconfined)\)$/) || [])[1])
        .filter(Boolean))];
      const notEnforcing = modes.some((mode) => mode === "complain" || mode === "unconfined");
      findings.push(finding({
        severity: "info",
        code: "security/apparmor",
        title: "AppArmor profiles are loaded",
        detail: notEnforcing
          ? `AppArmor profiles are loaded, but among the sampled profiles the modes include ${modes.join(", ")}; complain/unconfined profiles do not enforce confinement.`
          : `AppArmor profiles are loaded (sampled modes: ${modes.join(", ") || "unknown"}). This check reads only the first profiles, not every profile's policy.`,
        evidence: apparmor.profiles.slice(0, 2).join("\n"),
        fix: null,
        confidence: "high",
      }));
    }

    if (autoUpdateActive.length > 0) {
      findings.push(finding({
        severity: "info",
        code: "security/auto-update",
        title: "Package update service or cache is active",
        detail: "An active package service or metadata-cache unit was observed; this alone does not verify that security updates are installed automatically.",
        evidence: autoUpdateActive.join(", "),
        fix: null,
        confidence: "medium",
      }));
    }

    let state = firewallState;
    let reasons = firewallReasons;
    let requiredComplete = firewallRequiredComplete;
    if (state === "FINDINGS" && auxIssues.length > 0) {
      state = "PARTIAL";
      reasons = ["PARTIAL_EVIDENCE"];
      requiredComplete = false;
    }

    return outcome(state, { findings, reasons, requiredComplete });
  },
});
