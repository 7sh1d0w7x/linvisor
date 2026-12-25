// SPDX-License-Identifier: GPL-3.0-or-later
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { svcCmd } from "../distro.js";

/**
 * SSH server configuration posture under the evidence contract.
 *
 * Evidence scopes are kept separate and never conflated:
 *   - observed runtime state: systemd service/socket activity for both unit
 *     naming schemes (sshd/ssh) and sshd binary discovery with sbin fallbacks;
 *   - declared on-disk configuration: main sshd_config plus the standard
 *     `Include /etc/ssh/sshd_config.d/*.conf` drop-ins, parsed with OpenSSH's
 *     first-obtained-value-wins rule;
 *   - resolved on-disk configuration: unscoped `sshd -T` output. This is the
 *     effective on-disk global configuration, NOT the configuration loaded by
 *     a running daemon and not a per-Match/runtime guarantee.
 *
 * Match blocks, unsupported Include paths, and unreadable included drop-ins
 * make evidence incomplete rather than guessed. A complete claim requires
 * readable declared config, a valid resolved configuration, and an observed
 * runtime state. Positive absence of both service/socket and binary in the
 * standard locations is a policy skip (SKIPPED / POLICY_SKIP); it is not the
 * profile/atomic NOT_APPLICABLE outcome owned by the runner. A failed runtime
 * probe is never treated as positive absence.
 */

const STANDARD_INCLUDES = new Set(["/etc/ssh/sshd_config.d/*.conf", "sshd_config.d/*.conf"]);

export const SSH_EVIDENCE_COMMANDS = Object.freeze({
  service: "for c in systemctl /usr/bin/systemctl /bin/systemctl; do if command -v \"$c\" >/dev/null 2>&1; then ctl=\"$c\"; break; fi; done; if [ -z \"$ctl\" ]; then exit 127; fi; for u in sshd.service ssh.service sshd.socket ssh.socket; do printf '%s=%s\\n' \"$u\" \"$(\"$ctl\" is-active \"$u\" 2>/dev/null)\"; done",
  binary: "for p in \"$(command -v sshd 2>/dev/null)\" /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then printf '%s\\n' \"$p\"; exit 0; fi; done; exit 1",
  mainProbe: "if [ -r /etc/ssh/sshd_config ]; then printf 'readable\\n'; elif [ -e /etc/ssh/sshd_config ]; then printf 'unreadable\\n'; else printf 'missing\\n'; fi",
  dropinProbe: "if [ -d /etc/ssh/sshd_config.d ]; then if [ -r /etc/ssh/sshd_config.d ] && [ -x /etc/ssh/sshd_config.d ]; then printf 'readable\\n'; else printf 'unreadable\\n'; fi; else printf 'absent\\n'; fi",
  mainRead: "cat /etc/ssh/sshd_config 2>/dev/null",
  dropinsRead: "for f in /etc/ssh/sshd_config.d/*.conf; do if [ -f \"$f\" ]; then if [ -r \"$f\" ]; then printf '__SSH_DROPIN__ %s\\n' \"$f\"; cat \"$f\" 2>/dev/null; else printf '__SSH_DROPIN_UNREADABLE__ %s\\n' \"$f\"; fi; fi; done",
  resolved: "for p in \"$(command -v sshd 2>/dev/null)\" /usr/sbin/sshd /usr/local/sbin/sshd /sbin/sshd; do if [ -n \"$p\" ] && [ -f \"$p\" ] && [ -x \"$p\" ]; then exec \"$p\" -T 2>/dev/null; fi; done; exit 127",
});

const ROOT_VALUES = new Set(["yes", "no", "prohibit-password", "without-password", "forced-commands-only"]);
const PASSWORD_VALUES = new Set(["yes", "no"]);
const SERVICE_STATES = new Set(["active", "inactive", "failed", "activating", "deactivating", "reloading", "refreshing", "maintenance", "unknown"]);
const ACTIVE_STATES = new Set(["active", "activating", "reloading", "refreshing"]);

function outcome(state, { findings = [], reasons = [], requiredComplete = false } = {}) {
  return { state, findings, reasons: reasons.map((code) => ({ code })), evidence: { requiredComplete } };
}

function normalizeRoot(value) {
  return value === "without-password" ? "prohibit-password" : value;
}

function stripQuotes(value) {
  return String(value ?? "").replace(/^["']|["']$/g, "");
}

function skippedFinding(title, detail, evidence, fix = null) {
  return finding({
    severity: "info",
    code: "ssh/skipped",
    title,
    detail,
    evidence,
    fix,
    confidence: "medium",
  });
}

function parseServiceStates(result) {
  const empty = { entries: [], observed: false, active: false };
  if (!result || result.ok !== true || result.timedOut || result.truncated || result.missing) return empty;
  const entries = [];
  for (const line of String(result.stdout || "").split("\n")) {
    const at = line.indexOf("=");
    if (at < 0) continue;
    const unit = line.slice(0, at).trim();
    const state = line.slice(at + 1).trim().toLowerCase();
    if (!unit) continue;
    entries.push({ unit, state });
  }
  const observed = entries.length === 4 && entries.every((e) => SERVICE_STATES.has(e.state));
  return {
    entries,
    observed,
    active: observed && entries.some((e) => ACTIVE_STATES.has(e.state)),
  };
}

function runtimeProbeReason(result) {
  if (result?.timedOut || result?.truncated) return "REQUIRED_SOURCE_TIMEOUT";
  if (result?.missing || result?.code === 127) return "MISSING_TOOL";
  return "SOURCE_UNREADABLE";
}

function parseDropins(stdout) {
  const files = [];
  let current = null;
  for (const line of String(stdout || "").split("\n")) {
    if (line.startsWith("__SSH_DROPIN_UNREADABLE__ ")) {
      current = { path: line.slice("__SSH_DROPIN_UNREADABLE__ ".length).trim(), unreadable: true, lines: [] };
      files.push(current);
      continue;
    }
    if (line.startsWith("__SSH_DROPIN__ ")) {
      current = { path: line.slice("__SSH_DROPIN__ ".length).trim(), unreadable: false, lines: [] };
      files.push(current);
      continue;
    }
    if (current) current.lines.push(line);
  }
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return files;
}

function parseConfigLine(text) {
  const match = text.match(/^([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+)(.*)$/);
  if (!match) {
    const bare = text.trim().toLowerCase();
    return bare ? { key: bare, args: [] } : null;
  }
  const rest = match[2].trim();
  return {
    key: match[1].toLowerCase(),
    args: rest === "" ? [] : rest.split(/\s+/),
  };
}

/**
 * Parse declared OpenSSH config with first-obtained-value-wins semantics.
 * Only PermitRootLogin/PasswordAuthentication are interpreted. The standard
 * top-level sshd_config.d Include is followed in place (lexicographic file
 * order, matching glob sort); any other Include or a Match block makes the
 * context incomplete instead of guessing at conditional or unknown files.
 */
function parseDeclared(mainText, dropinFiles) {
  let rootRaw = null;
  let pwRaw = null;
  let rootExplicit = false;
  let pwExplicit = false;
  let matchSeen = false;
  let unsupportedInclude = false;
  let standardIncludeUsed = false;
  const processed = new Set();

  const applyLine = (line, isMain, depth) => {
    const text = line.trim();
    if (!text || text.startsWith("#")) return;
    const parsed = parseConfigLine(text);
    if (!parsed) return;
    const { key, args } = parsed;
    const raw = stripQuotes(args[0] ?? "");
    const value = raw.toLowerCase();

    if (key === "match") {
      matchSeen = true;
      return;
    }
    if (key === "include") {
      if (matchSeen || !isMain || depth > 0 || args.length !== 1 || !STANDARD_INCLUDES.has(raw)) {
        unsupportedInclude = true;
        return;
      }
      standardIncludeUsed = true;
      for (const file of dropinFiles) {
        if (file.unreadable || processed.has(file.path)) continue;
        processed.add(file.path);
        for (const child of file.lines) applyLine(child, false, 1);
      }
      return;
    }
    if (matchSeen) return; // directives under Match are conditional, not global
    if (key === "permitrootlogin" && !rootExplicit) {
      rootExplicit = true;
      rootRaw = value;
    }
    if (key === "passwordauthentication" && !pwExplicit) {
      pwExplicit = true;
      pwRaw = value;
    }
  };

  for (const line of String(mainText || "").split("\n")) applyLine(line, true, 0);

  const rootKnown = rootExplicit && ROOT_VALUES.has(rootRaw);
  const pwKnown = pwExplicit && PASSWORD_VALUES.has(pwRaw);
  return {
    root: rootKnown ? normalizeRoot(rootRaw) : null,
    pw: pwKnown ? pwRaw : null,
    rootRaw,
    pwRaw,
    rootKnown,
    pwKnown,
    rootExplicit,
    pwExplicit,
    matchSeen,
    unsupportedInclude,
    standardIncludeUsed,
    unreadableDropin: dropinFiles.some((f) => f.unreadable),
  };
}

/**
 * Parse unscoped `sshd -T` output. Conflicting duplicate keys or values this
 * check does not understand are invalid rather than resolved by position
 * (no last-match-wins assumption).
 */
function parseResolved(result) {
  if (!result || result.ok !== true || result.timedOut || result.truncated || result.missing) {
    return { status: "unavailable" };
  }
  const seen = new Map();
  for (const line of String(result.stdout || "").split("\n")) {
    const parsed = parseConfigLine(line.trim());
    if (!parsed) continue;
    const { key, args } = parsed;
    if (key !== "permitrootlogin" && key !== "passwordauthentication") continue;
    if (args.length === 0) return { status: "invalid", detail: `${key} has no value` };
    const value = stripQuotes(args[0]).toLowerCase();
    if (!seen.has(key)) seen.set(key, new Set());
    seen.get(key).add(value);
  }
  const rootValues = seen.get("permitrootlogin");
  const pwValues = seen.get("passwordauthentication");
  if (!rootValues || !pwValues) return { status: "invalid", detail: "sshd -T output is missing required options" };
  if (rootValues.size !== 1 || pwValues.size !== 1) {
    return { status: "invalid", detail: "sshd -T output contains conflicting duplicate options" };
  }
  const rootRaw = [...rootValues][0];
  const pwRaw = [...pwValues][0];
  if (!ROOT_VALUES.has(rootRaw) || !PASSWORD_VALUES.has(pwRaw)) {
    return { status: "invalid", detail: "sshd -T output contains an unsupported value" };
  }
  return {
    status: "complete",
    root: normalizeRoot(rootRaw),
    pw: pwRaw,
    rootRaw,
    pwRaw,
  };
}

function restartHint(ctx) {
  const unit = ctx?.dist?.family === "debian" ? "ssh" : "sshd";
  const cmd = svcCmd(ctx?.dist, "restart", unit);
  return cmd ? `restart the SSH service (\`${cmd}\`)` : "restart the SSH service";
}

function configFinding(ctx, { root, pw, evidence, source }) {
  const scope = source === "resolved"
    ? "resolved on-disk SSH configuration (sshd -T; the running daemon's loaded configuration was not queried)"
    : "declared on-disk SSH configuration (sshd -T unavailable or incomplete; the running daemon was not queried)";
  const rootLabel = `PermitRootLogin=${root}`;
  const pwLabel = pw === null ? "PasswordAuthentication not determined" : `PasswordAuthentication=${pw}`;
  const values = `${rootLabel}, ${pwLabel}`;
  const riskConfidence = source === "resolved" ? "high" : "medium";

  if (root === "yes" && pw === "yes") {
    return finding({
      severity: "high",
      code: "ssh/root-password",
      title: "SSH configuration allows root login with a password",
      detail: `The ${scope} permits direct root logins with password authentication (${values}). This describes configuration files only; it does not assert that a running SSH daemon loaded them.`,
      evidence,
      fix: `In the on-disk SSH configuration (/etc/ssh/sshd_config or a drop-in in sshd_config.d) set \`PermitRootLogin no\` (or \`prohibit-password\` to keep key-only root logins), validate with \`sshd -t\`, then ${restartHint(ctx)}.`,
      confidence: riskConfidence,
    });
  }
  if (root === "yes") {
    return finding({
      severity: "medium",
      code: "ssh/root-login",
      title: "SSH configuration allows direct root login",
      detail: `The ${scope} permits direct root logins (${values}). This describes configuration files only; it does not assert that a running SSH daemon loaded them.`,
      evidence,
      fix: `Set \`PermitRootLogin prohibit-password\` (SSH keys still work) in /etc/ssh/sshd_config or the included drop-in, validate with \`sshd -t\`, then ${restartHint(ctx)}.`,
      confidence: riskConfidence,
    });
  }
  return finding({
    severity: "info",
    code: "ssh/ok",
    title: "SSH configuration restricts root login",
    detail: `The ${scope} restricts root login (${values}). This describes configuration files only; it does not assert that a running SSH daemon loaded them.`,
    evidence,
    fix: null,
    confidence: "medium",
  });
}

export const ssh = defineCheck({
  id: "ssh",
  title: "SSH server configuration",
  category: "security",
  contractVersion: 1,
  detectionVersion: 2,
  // Required for a complete on-disk configuration claim: readable main config,
  // resolved effective config via sshd -T, and observed service/socket state.
  requiredSources: [
    "file:/etc/ssh/sshd_config",
    "cmd:sshd -T",
    "cmd:systemctl is-active sshd.service,ssh.service,sshd.socket,ssh.socket",
  ],
  // Optional: the standard drop-in directory (absent is normal; when included
  // by sshd_config its unreadable contents make required evidence unavailable)
  // and binary discovery with sbin fallbacks for minimal PATH environments.
  optionalSources: [
    "dir:/etc/ssh/sshd_config.d (optional; absent is normal, required when included by sshd_config)",
    "cmd:sshd binary discovery (PATH + /usr/sbin,/usr/local/sbin,/sbin fallbacks)",
  ],
  async run(ctx) {
    const serviceRes = await ctx.run(SSH_EVIDENCE_COMMANDS.service);
    const service = parseServiceStates(serviceRes);

    const binRes = await ctx.run(SSH_EVIDENCE_COMMANDS.binary);
    const binResFailedCleanly = binRes && !binRes.timedOut && !binRes.truncated && !binRes.missing;
    const binPath = binResFailedCleanly ? String(binRes.stdout || "").trim() : "";
    const binaryPresent = binRes?.ok === true && binPath !== "";
    const binaryAbsentPositive = binResFailedCleanly
      && binRes.ok === false
      && binRes.code === 1
      && binPath === "";

    // Positive absence only: every service/socket unit was observed in a known
    // non-active state AND the sshd binary is positively absent from PATH and
    // standard sbin locations. This is a policy skip, not NOT_APPLICABLE.
    if (!service.active && service.observed && binaryAbsentPositive) {
      return outcome("SKIPPED", { reasons: ["POLICY_SKIP"] });
    }

    // Runtime probe failed/unobserved and no binary was found: do not guess
    // absence or health.
    if (!service.observed && !binaryPresent) {
      const reason = runtimeProbeReason(serviceRes);
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH runtime state could not be determined",
          "Neither a running SSH service/socket nor the sshd binary could be positively observed, so SSH posture is unknown.",
          "probed sshd.service, ssh.service, sshd.socket, ssh.socket and sshd binary fallback paths",
          "Re-run with systemctl available, or verify whether an SSH server is installed.",
        )],
        reasons: [reason],
      });
    }

    const runtimeStates = service.observed
      ? service.entries.map((e) => `${e.unit}=${e.state}`).join(", ")
      : "service/socket state unobserved";
    const scopeNote = "on-disk configuration only; running daemon's loaded configuration not queried";

    // Required main configuration readability.
    const mainProbeRes = await ctx.run(SSH_EVIDENCE_COMMANDS.mainProbe);
    const mainState = mainProbeRes.ok === true ? String(mainProbeRes.stdout || "").trim() : "";
    if (mainProbeRes.timedOut || mainProbeRes.truncated) {
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH configuration could not be read",
          "The SSH server config probe timed out or produced truncated output, so the root-login and password-authentication posture is unknown.",
          "probed /etc/ssh/sshd_config",
          "Re-run when the host is responsive.",
        )],
        reasons: ["REQUIRED_SOURCE_TIMEOUT"],
      });
    }
    if (mainProbeRes.missing || mainProbeRes.code === 127) {
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH configuration could not be read",
          "The shell/tool needed to probe the SSH config was unavailable, so the posture is unknown.",
          "probed /etc/ssh/sshd_config",
          "Re-run as a user who can read the SSH config (often root).",
        )],
        reasons: ["MISSING_TOOL"],
      });
    }
    if (mainState !== "readable") {
      const denied = mainState === "unreadable";
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH configuration could not be read",
          "The SSH server config could not be read, so the root-login and password-authentication posture is unknown.",
          `probed /etc/ssh/sshd_config: ${mainState || "probe failed"}`,
          "Re-run as a user who can read the SSH config (often root).",
        )],
        reasons: [denied ? "PERMISSION_DENIED" : "SOURCE_UNREADABLE"],
      });
    }

    const mainReadRes = await ctx.run(SSH_EVIDENCE_COMMANDS.mainRead);
    if (mainReadRes.timedOut || mainReadRes.truncated) {
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH configuration could not be read",
          "Reading /etc/ssh/sshd_config timed out or produced truncated output, so the posture is unknown.",
          "read /etc/ssh/sshd_config: timed out or truncated",
          "Re-run when the host is responsive.",
        )],
        reasons: ["REQUIRED_SOURCE_TIMEOUT"],
      });
    }
    if (mainReadRes.missing || mainReadRes.code === 127) {
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH configuration could not be read",
          "The tool needed to read the SSH config was unavailable, so the posture is unknown.",
          "read /etc/ssh/sshd_config: tool missing",
          "Re-run as a user who can read the SSH config (often root).",
        )],
        reasons: ["MISSING_TOOL"],
      });
    }
    if (mainReadRes.ok !== true) {
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH configuration could not be read",
          "The SSH server config could not be read, so the root-login and password-authentication posture is unknown.",
          "read /etc/ssh/sshd_config",
          "Re-run as a user who can read the SSH config (often root).",
        )],
        reasons: ["SOURCE_UNREADABLE"],
      });
    }

    // Optional drop-in directory. Probe failure only matters when the main
    // config actually includes the standard drop-in path.
    const dropinProbeRes = await ctx.run(SSH_EVIDENCE_COMMANDS.dropinProbe);
    let dropinFiles = [];
    let dropinFailure = null;
    let dropinState = "";
    if (dropinProbeRes.timedOut || dropinProbeRes.truncated) {
      dropinFailure = { reason: "REQUIRED_SOURCE_TIMEOUT", detail: "drop-in probe timed out or output was truncated" };
    } else if (dropinProbeRes.missing || dropinProbeRes.code === 127) {
      dropinFailure = { reason: "MISSING_TOOL", detail: "drop-in probe tool missing" };
    } else if (dropinProbeRes.ok !== true) {
      dropinFailure = { reason: "SOURCE_UNREADABLE", detail: "drop-in probe failed" };
    } else {
      dropinState = String(dropinProbeRes.stdout || "").trim();
      if (dropinState === "readable") {
        const dropRes = await ctx.run(SSH_EVIDENCE_COMMANDS.dropinsRead);
        if (dropRes.timedOut || dropRes.truncated) {
          dropinFailure = { reason: "REQUIRED_SOURCE_TIMEOUT", detail: "drop-in read timed out or output was truncated" };
        } else if (dropRes.missing || dropRes.code === 127) {
          dropinFailure = { reason: "MISSING_TOOL", detail: "drop-in read tool missing" };
        } else if (dropRes.ok !== true) {
          dropinFailure = { reason: "SOURCE_UNREADABLE", detail: "drop-in files could not be read" };
        } else {
          dropinFiles = parseDropins(dropRes.stdout);
        }
      } else if (dropinState === "unreadable") {
        dropinFailure = { reason: "PERMISSION_DENIED", detail: "/etc/ssh/sshd_config.d is unreadable" };
      } else if (dropinState !== "absent") {
        dropinFailure = { reason: "SOURCE_UNREADABLE", detail: "drop-in probe returned an unknown state" };
      }
    }

    const declared = parseDeclared(mainReadRes.stdout, dropinFiles);

    // If the main config includes the standard drop-in path, its unreadable
    // contents are required evidence, not an optional absence.
    if (declared.standardIncludeUsed && dropinFailure) {
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH drop-in configuration could not be read",
          "The SSH config includes /etc/ssh/sshd_config.d/*.conf but that required drop-in configuration could not be read, so the posture is unknown.",
          `included drop-in evidence: ${dropinFailure.detail}`,
          "Re-run as a user who can read /etc/ssh/sshd_config.d and its files (often root).",
        )],
        reasons: [dropinFailure.reason],
      });
    }
    if (declared.standardIncludeUsed && declared.unreadableDropin) {
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "SSH drop-in configuration could not be read",
          "At least one included file in /etc/ssh/sshd_config.d could not be read, so the posture is unknown.",
          "included drop-in evidence: an unreadable file was present in /etc/ssh/sshd_config.d",
          "Re-run as a user who can read /etc/ssh/sshd_config.d and its files (often root).",
        )],
        reasons: ["PERMISSION_DENIED"],
      });
    }

    const resolved = parseResolved(await ctx.run(SSH_EVIDENCE_COMMANDS.resolved));
    const resolvedComplete = resolved.status === "complete";

    const declaredValues = [
      declared.rootExplicit ? `PermitRootLogin=${declared.rootRaw}` : "PermitRootLogin not set explicitly",
      declared.pwExplicit ? `PasswordAuthentication=${declared.pwRaw}` : "PasswordAuthentication not set explicitly",
    ].join(", ");
    const resolvedNote = resolvedComplete
      ? `resolved on-disk via sshd -T: permitrootlogin=${resolved.rootRaw}, passwordauthentication=${resolved.pwRaw}`
      : resolved.status === "invalid"
        ? `sshd -T output unusable (${resolved.detail})`
        : "sshd -T unavailable";
    const scopeEvidence = `${scopeNote}; ${resolvedNote}; declared config: ${declaredValues}; runtime observed: ${runtimeStates}`;

    // Match blocks and unsupported Include paths make declared/resolved
    // parsing incomplete: never claim a global posture from them.
    if (declared.matchSeen || declared.unsupportedInclude) {
      const title = declared.matchSeen
        ? "SSH configuration uses Match blocks"
        : "SSH configuration uses an unsupported Include";
      return outcome("PARTIAL", {
        findings: [skippedFinding(
          title,
          "The SSH configuration contains context-dependent or unsupported Include/Match state, so a global root-login/password posture cannot be claimed from this evidence.",
          scopeEvidence,
          "Review the Match/Include configuration manually; this check does not evaluate conditional SSH policy.",
        )],
        reasons: ["PARTIAL_EVIDENCE"],
      });
    }

    const requiredComplete = service.observed && resolvedComplete;

    if (requiredComplete) {
      return outcome("FINDINGS", {
        findings: [configFinding(ctx, {
          root: resolved.root,
          pw: resolved.pw,
          evidence: scopeEvidence,
          source: "resolved",
        })],
        reasons: [],
        requiredComplete: true,
      });
    }

    // Partial evidence: preserve supported findings from the resolved view if
    // available, otherwise from explicit declared directives. Findings remain
    // unverified and never become remediation-eligible.
    if (resolvedComplete) {
      return outcome("PARTIAL", {
        findings: [configFinding(ctx, {
          root: resolved.root,
          pw: resolved.pw,
          evidence: scopeEvidence,
          source: "resolved",
        })],
        reasons: ["PARTIAL_EVIDENCE"],
      });
    }

    if (declared.rootKnown) {
      return outcome("PARTIAL", {
        findings: [configFinding(ctx, {
          root: declared.root,
          pw: declared.pwKnown ? declared.pw : null,
          evidence: scopeEvidence,
          source: "declared",
        })],
        reasons: ["PARTIAL_EVIDENCE"],
      });
    }

    if (declared.rootExplicit && !declared.rootKnown) {
      return outcome("PARTIAL", {
        findings: [skippedFinding(
          "SSH configuration uses an unsupported PermitRootLogin value",
          "The declared PermitRootLogin value is not recognized by this check, so the root-login posture is only partially known.",
          scopeEvidence,
          "Review /etc/ssh/sshd_config for the supported OpenSSH values, or run as root so sshd -T can resolve the effective configuration.",
        )],
        reasons: ["PARTIAL_EVIDENCE"],
      });
    }

    return outcome("PARTIAL", {
      findings: [skippedFinding(
        "SSH effective configuration could not be resolved",
        "No explicit PermitRootLogin directive was found and sshd -T could not resolve the effective configuration, so the posture is unknown.",
        scopeEvidence,
        "Run as root so sshd -T can resolve the effective on-disk configuration, or review /etc/ssh/sshd_config manually.",
      )],
      reasons: ["PARTIAL_EVIDENCE"],
    });
  },
});
