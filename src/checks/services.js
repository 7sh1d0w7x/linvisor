// SPDX-License-Identifier: GPL-3.0-or-later
import { shq } from "../utils.js";

import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { svcCmd, svcLogs } from "../distro.js";

/**
 * Failed services and restart loops under the evidence contract.
 *
 * Evidence scopes:
 *   - system manager: `systemctl --failed` plus raw `list-units` parsed in JS;
 *   - current user's manager: `systemctl --user --failed`, conditionally not
 *     applicable when the user manager is legitimately absent (e.g. headless
 *     servers), incomplete when it is inaccessible or its probe fails;
 *   - auto-restart units: `NRestarts` is queried explicitly per unit and never
 *     fabricated as zero when `systemctl show` fails;
 *   - OpenRC: raw `rc-status --crashed` with a raw `rc-status --all` fallback;
 *   - non-systemd: explicit skip only when the init is positively non-systemd.
 *
 * No shell pipelines are used: every failure/exit status belongs to the
 * command being inspected. Complete clean evidence is PASS; complete evidence
 * with findings is FINDINGS (verified); any incomplete applicable evidence
 * yields PARTIAL preserving supported findings as unverified; unavailable
 * required scopes yield UNAVAILABLE with an existing reason code.
 */

const LOAD_STATES = new Set(["loaded", "not-found", "bad-setting", "error", "masked"]);
const ACTIVE_STATES = new Set(["active", "inactive", "failed", "activating", "deactivating", "reloading", "refreshing", "maintenance", "unknown"]);
const OPENRC_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.@:-]*$/;
const PERMISSION_RE = /permission denied|operation not permitted|not permitted|access denied|not authorized|authorization failed|polkit|eacces|eperm|must be root|you need to be root/i;
const USER_MANAGER_ABSENT_RE = /Failed to connect to bus:\s*(?:No such file or directory|No medium found)|\$XDG_RUNTIME_DIR.*not (?:defined|set)|\$DBUS_SESSION_BUS_ADDRESS.*not (?:defined|set)|No such file or directory/i;

export const SERVICES_EVIDENCE_COMMANDS = Object.freeze({
  systemFailed: "systemctl --failed --no-legend --plain",
  userFailed: "systemctl --user --failed --no-legend --plain",
  listUnits: "systemctl list-units --type=service --no-legend --plain",
  openrcCrashed: "rc-status --crashed",
  openrcAll: "rc-status --all",
  pid1: "ps -p 1 -o comm= 2>/dev/null",
});

export function restartCountCommand(unit) {
  return `systemctl show ${shq(unit)} -p NRestarts --value`;
}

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

function permissionFailure(result) {
  return PERMISSION_RE.test(`${result?.stderr || ""}\n${result?.stdout || ""}`);
}

function isMissingTool(result) {
  return result?.missing === true || result?.code === 127;
}

function probeFailureReason(result) {
  if (result?.timedOut || result?.truncated) return "REQUIRED_SOURCE_TIMEOUT";
  if (isMissingTool(result)) return "MISSING_TOOL";
  if (permissionFailure(result)) return "PERMISSION_DENIED";
  return "SOURCE_UNREADABLE";
}

function skippedFinding(title, detail, evidence) {
  return finding({
    severity: "info",
    code: "services/skipped",
    title,
    detail,
    evidence,
    fix: null,
    confidence: "medium",
  });
}

function nonSystemdSkipped(initName) {
  const shown = initName || "unknown";
  return outcome("SKIPPED", {
    findings: [finding({
      severity: "info",
      code: "services/skipped",
      title: "Non-systemd system — services check skipped",
      detail: `This system does not run systemd (init: ${shown}), so the failed-services check does not apply.`,
      evidence: initName || "init unknown",
      fix: null,
      confidence: "high",
    })],
    reasons: ["POLICY_SKIP"],
  });
}

function failedEntry(name, scope) {
  return { name, scope };
}

function parseFailedLines(stdout, scope) {
  const entries = [];
  let malformed = false;
  for (const raw of String(stdout || "").split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    let tokens = line.split(/\s+/);
    if (tokens[0] === "●" || tokens[0] === "*") tokens = tokens.slice(1);
    const name = tokens[0];
    if (!name || tokens.length < 4 || !LOAD_STATES.has(tokens[1]) || !ACTIVE_STATES.has(tokens[2])) {
      malformed = true;
      continue;
    }
    entries.push(failedEntry(name, scope));
  }
  return { entries, malformed };
}

function inspectSystemFailed(result, issues) {
  if (!result || result.timedOut || result.truncated) {
    issues.push(issue("REQUIRED_SOURCE_TIMEOUT", "system failed-unit probe timed out or was truncated"));
    return { complete: false, entries: [], missingTool: false };
  }
  if (isMissingTool(result)) {
    return { complete: false, entries: [], missingTool: true };
  }
  if (result.ok !== true) {
    issues.push(issue(probeFailureReason(result), "system failed-unit probe failed"));
    return { complete: false, entries: [], missingTool: false };
  }
  const parsed = parseFailedLines(result.stdout, "system");
  if (parsed.malformed) {
    issues.push(issue("SOURCE_UNREADABLE", "system failed-unit probe returned malformed output"));
  }
  return { complete: !parsed.malformed, entries: parsed.entries, missingTool: false };
}

function inspectUserFailed(result, issues) {
  if (!result || result.timedOut || result.truncated) {
    issues.push(issue("REQUIRED_SOURCE_TIMEOUT", "current user manager probe timed out or was truncated"));
    return { kind: "incomplete", complete: false, entries: [] };
  }
  if (isMissingTool(result)) {
    issues.push(issue("MISSING_TOOL", "current user manager probe could not run because systemctl is missing"));
    return { kind: "incomplete", complete: false, entries: [] };
  }
  if (result.ok === true) {
    const parsed = parseFailedLines(result.stdout, "user");
    if (parsed.malformed) {
      issues.push(issue("SOURCE_UNREADABLE", "current user manager probe returned malformed output"));
      return { kind: "incomplete", complete: false, entries: parsed.entries };
    }
    return { kind: "observed", complete: true, entries: parsed.entries };
  }
  const combined = `${result.stderr || ""}\n${result.stdout || ""}`;
  if (String(result.stdout || "").trim() === "" && USER_MANAGER_ABSENT_RE.test(combined)) {
    return { kind: "absent", complete: false, entries: [] };
  }
  issues.push(issue(
    permissionFailure(result) ? "PERMISSION_DENIED" : "SOURCE_UNREADABLE",
    "current user manager probe failed"
  ));
  return { kind: "incomplete", complete: false, entries: [] };
}

function parseLoopUnits(result, issues) {
  if (!result || result.timedOut || result.truncated) {
    issues.push(issue("REQUIRED_SOURCE_TIMEOUT", "restart-loop unit listing timed out or was truncated"));
    return { complete: false, units: [] };
  }
  if (isMissingTool(result)) {
    issues.push(issue("MISSING_TOOL", "restart-loop unit listing could not run because systemctl is missing"));
    return { complete: false, units: [] };
  }
  if (result.ok !== true) {
    issues.push(issue(probeFailureReason(result), "restart-loop unit listing failed"));
    return { complete: false, units: [] };
  }
  const units = [];
  let malformed = false;
  for (const raw of String(result.stdout || "").split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    let tokens = line.split(/\s+/);
    if (tokens[0] === "●" || tokens[0] === "*") tokens = tokens.slice(1);
    const name = tokens[0];
    if (!name || tokens.length < 4 || !LOAD_STATES.has(tokens[1]) || !ACTIVE_STATES.has(tokens[2])) {
      malformed = true;
      continue;
    }
    if ((tokens[3] || "").toLowerCase() === "auto-restart") units.push(name);
  }
  if (malformed) {
    issues.push(issue("SOURCE_UNREADABLE", "restart-loop unit listing returned malformed output"));
  }
  return { complete: !malformed, units };
}

async function inspectRestartCounts(ctx, units, issues) {
  const loops = [];
  let complete = true;
  for (const name of units) {
    const res = await ctx.run(restartCountCommand(name));
    if (!res || res.timedOut || res.truncated) {
      issues.push(issue("REQUIRED_SOURCE_TIMEOUT", `NRestarts probe for ${name} timed out or was truncated`));
      loops.push({ name, count: null, complete: false });
      complete = false;
      continue;
    }
    if (isMissingTool(res)) {
      issues.push(issue("MISSING_TOOL", `NRestarts probe for ${name} could not run because systemctl is missing`));
      loops.push({ name, count: null, complete: false });
      complete = false;
      continue;
    }
    if (res.ok !== true) {
      issues.push(issue(probeFailureReason(res), `NRestarts probe for ${name} failed`));
      loops.push({ name, count: null, complete: false });
      complete = false;
      continue;
    }
    const raw = String(res.stdout || "").trim();
    if (!/^\d+$/.test(raw)) {
      issues.push(issue("SOURCE_UNREADABLE", `NRestarts probe for ${name} returned malformed output`));
      loops.push({ name, count: null, complete: false });
      complete = false;
      continue;
    }
    loops.push({ name, count: parseInt(raw, 10), complete: true });
  }
  return { complete, loops };
}

function loopDisplay(loop) {
  if (!loop.complete) return `${loop.name} (NRestarts unavailable)`;
  return loop.count >= 3 ? `${loop.name} (${loop.count} restarts)` : loop.name;
}

function buildFailedFinding(ctx, failed, init) {
  const hasSystemFailure = failed.some((f) => f.scope === "system");
  const hasUserFailure = failed.some((f) => f.scope === "user");
  const first = failed[0];
  const isUser = first.scope === "user" && init === "systemd";
  const status = isUser
    ? `systemctl --user status ${first.name}`
    : svcCmd(ctx.dist, "status", first.name);
  const logs = isUser ? `journalctl --user -u ${first.name} -b` : svcLogs(ctx.dist, first.name);
  const clear = init !== "systemd"
    ? null
    : isUser
      ? `systemctl --user reset-failed ${first.name}`
      : `sudo systemctl reset-failed ${first.name}`;
  const subject = failed.length === 1
    ? `This unit is in a failed state: ${failed[0].name} (${failed[0].scope}).`
    : `These ${failed.length} units are in a failed state: ${failed.map((f) => `\`${f.name}\` (${f.scope})`).join(", ")}.`;
  const scopeNote = hasUserFailure
    ? " User-scope findings cover only the current user's systemd manager, not other users."
    : "";
  return finding({
    severity: hasSystemFailure ? "high" : "medium",
    code: "services/failed",
    title: `${failed.length} unit${failed.length > 1 ? "s" : ""} failed`,
    detail: `${subject} The state is a fact, not a diagnosis — read the unit's log before concluding anything. Oneshot units and timer-driven ones often fail once on a transient problem (a network fetch, a resource someone else was holding) and keep the mark until it is cleared, while a unit that exits over and over is a real fault.${scopeNote}`,
    evidence: failed.map((f) => `${f.name}\t${f.scope}`).join("\n"),
    fix: `Read why it failed: \`${logs}\`. Then \`${status}\`.${clear ? ` Once you understand it, \`${clear}\` clears the failed mark without changing what the unit does.` : ""} Do not disable a unit you have not read — a refresh timer that failed on a network error still does work you want.`,
    confidence: "high",
  });
}

function buildLoopFinding(ctx, loops) {
  const display = loops.map(loopDisplay);
  const first = loops[0].name;
  return finding({
    severity: "high",
    code: "services/restart-loop",
    title: `${loops.length} service${loops.length > 1 ? "s" : ""} in auto-restart state`,
    detail: `These services are listed in systemd's "auto-restart" state (${display.join(", ")}): systemd starts them again after they exit. Repeated restarts (3+ recorded NRestarts) point to a loop — usually a broken config, a missing dependency, or an out-of-memory kill (exit 137); a low count may just be a recent single failure waiting to restart.`,
    evidence: display.join("\n"),
    fix: `Find the root error with \`${svcLogs(ctx.dist, first)}\`. Fix the cause, then restart it with \`${svcCmd(ctx.dist, "restart", first)}\`.`,
    confidence: "high",
  });
}

function parseOpenRc(stdout, onlyCrashedLines) {
  const names = [];
  let malformed = false;
  for (const raw of String(stdout || "").split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    if (onlyCrashedLines && !/\bcrashed\b/i.test(line)) continue;
    const first = line.split(/\s+/)[0] || "";
    if (!first) continue;
    if (first.startsWith("*")) continue;
    if (!OPENRC_NAME_RE.test(first)) {
      malformed = true;
      continue;
    }
    if (!names.includes(first)) names.push(first);
  }
  return { names, malformed };
}

function openRcFinding(ctx, names) {
  return finding({
    severity: "high",
    code: "services/failed",
    title: `${names.length} service${names.length > 1 ? "s" : ""} crashed`,
    detail: `OpenRC reports ${names.length === 1 ? "a crashed service" : "crashed services"}: ${names.map((n) => `\`${n}\``).join(", ")}. A crashed service stopped and did not come back; read its log before deciding whether it matters.`,
    evidence: names.map((n) => `${n}\topenrc`).join("\n"),
    fix: `Read why: \`${svcLogs(ctx.dist, names[0])}\`, then \`${svcCmd(ctx.dist, "status", names[0])}\`. Restart it with \`${svcCmd(ctx.dist, "restart", names[0])}\` once the cause is clear.`,
    confidence: "high",
  });
}

function openRcUnavailable(reason) {
  return outcome("UNAVAILABLE", {
    findings: [skippedFinding(
      "OpenRC service state could not be read",
      "`rc-status` did not return a usable crashed-service list, so the failed-services check could not run.",
      `rc-status: ${reason}`,
    )],
    reasons: [reason],
  });
}

async function runOpenRc(ctx) {
  const issues = [];
  const crashed = await ctx.run(SERVICES_EVIDENCE_COMMANDS.openrcCrashed);
  if (!crashed || crashed.timedOut || crashed.truncated) {
    return openRcUnavailable("REQUIRED_SOURCE_TIMEOUT");
  }
  if (isMissingTool(crashed)) {
    return openRcUnavailable("MISSING_TOOL");
  }
  if (crashed.ok === true) {
    const parsed = parseOpenRc(crashed.stdout, false);
    if (parsed.malformed) {
      issues.push(issue("SOURCE_UNREADABLE", "OpenRC crashed-service list was malformed"));
    }
    if (!parsed.malformed) {
      if (parsed.names.length === 0) {
        return outcome("PASS", { requiredComplete: true });
      }
      return outcome("FINDINGS", {
        findings: [openRcFinding(ctx, parsed.names)],
        requiredComplete: true,
      });
    }
    if (parsed.names.length > 0) {
      return outcome("PARTIAL", {
        findings: [openRcFinding(ctx, parsed.names)],
        reasons: ["PARTIAL_EVIDENCE"],
      });
    }
    return openRcUnavailable("SOURCE_UNREADABLE");
  }

  // Older OpenRC lacks `--crashed`: fall back to raw `rc-status --all`
  // without a pipeline, parsing the crashed markers in JavaScript.
  if (permissionFailure(crashed)) {
    return openRcUnavailable("PERMISSION_DENIED");
  }
  const all = await ctx.run(SERVICES_EVIDENCE_COMMANDS.openrcAll);
  if (!all || all.timedOut || all.truncated) {
    return openRcUnavailable("REQUIRED_SOURCE_TIMEOUT");
  }
  if (isMissingTool(all)) {
    return openRcUnavailable("MISSING_TOOL");
  }
  if (all.ok !== true) {
    issues.push(issue(probeFailureReason(all), "OpenRC `rc-status --all` fallback failed"));
    return openRcUnavailable(chooseReason(issues));
  }
  const parsed = parseOpenRc(all.stdout, true);
  if (parsed.malformed) {
    issues.push(issue("SOURCE_UNREADABLE", "OpenRC `rc-status --all` output was malformed"));
  }
  if (parsed.malformed) {
    if (parsed.names.length > 0) {
      return outcome("PARTIAL", {
        findings: [openRcFinding(ctx, parsed.names)],
        reasons: ["PARTIAL_EVIDENCE"],
      });
    }
    return openRcUnavailable(chooseReason(issues));
  }
  if (parsed.names.length === 0) {
    return outcome("PASS", { requiredComplete: true });
  }
  return outcome("FINDINGS", {
    findings: [openRcFinding(ctx, parsed.names)],
    requiredComplete: true,
  });
}

async function inspectPid1(ctx) {
  const res = await ctx.run(SERVICES_EVIDENCE_COMMANDS.pid1);
  if (!res || res.ok !== true || isMissingTool(res)) return "";
  return String(res.stdout || "").trim();
}

export const services = defineCheck({
  id: "services",
  title: "Failed services",
  category: "software",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:systemctl --failed --no-legend --plain",
    "cmd:systemctl list-units --type=service --no-legend --plain",
    "cmd:systemctl show <unit> -p NRestarts --value (observed auto-restart units)",
    "cmd:systemctl --user --failed --no-legend --plain (current user manager; absent is conditionally not applicable)",
  ],
  optionalSources: [
    "cmd:rc-status --crashed (OpenRC backend)",
    "cmd:rc-status --all (OpenRC fallback when --crashed is unsupported)",
    "cmd:ps -p 1 -o comm= (init detection when systemctl is missing)",
  ],
  async run(ctx) {
    const init = ctx.dist?.init || "systemd";

    // OpenRC (Alpine, Gentoo): keep the dedicated crashed-service path.
    if (init === "openrc") {
      return runOpenRc(ctx);
    }

    // Other explicitly non-systemd inits (runit etc.) are skipped, not probed.
    if (init !== "systemd") {
      return nonSystemdSkipped(init);
    }

    const issues = [];
    const [sysRes, userRes] = await Promise.all([
      ctx.run(SERVICES_EVIDENCE_COMMANDS.systemFailed),
      ctx.run(SERVICES_EVIDENCE_COMMANDS.userFailed),
    ]);

    // A missing systemctl binary is distinct from permission/timeout failures.
    if (isMissingTool(sysRes)) {
      const initName = await inspectPid1(ctx);
      if (initName && initName.toLowerCase() !== "systemd") {
        return nonSystemdSkipped(initName);
      }
      return outcome("UNAVAILABLE", {
        findings: [skippedFinding(
          "Failed-services check unavailable",
          "`systemctl` was not found, so failed services could not be inspected.",
          initName ? `systemctl: not found; pid 1: ${initName}` : "systemctl: not found",
        )],
        reasons: ["MISSING_TOOL"],
      });
    }

    const system = inspectSystemFailed(sysRes, issues);
    const user = inspectUserFailed(userRes, issues);

    const loopRes = await ctx.run(SERVICES_EVIDENCE_COMMANDS.listUnits);
    const listing = parseLoopUnits(loopRes, issues);
    const restarts = await inspectRestartCounts(ctx, listing.units, issues);

    const findings = [];
    const failed = [...system.entries, ...user.entries];
    if (failed.length > 0) {
      findings.push(buildFailedFinding(ctx, failed, init));
    }
    if (restarts.loops.length > 0) {
      findings.push(buildLoopFinding(ctx, restarts.loops));
    }

    const systemComplete = system.complete;
    const userComplete = user.kind === "absent" || (user.kind === "observed" && user.complete);
    const loopComplete = listing.complete && restarts.complete;
    const complete = systemComplete && userComplete && loopComplete;

    if (complete) {
      if (findings.length > 0) {
        return outcome("FINDINGS", { findings, requiredComplete: true });
      }
      return outcome("PASS", { requiredComplete: true });
    }

    if (findings.length > 0) {
      return outcome("PARTIAL", {
        findings,
        reasons: ["PARTIAL_EVIDENCE"],
      });
    }

    // No supported finding could be preserved. If every applicable required
    // scope is unavailable, report UNAVAILABLE; otherwise PARTIAL with an
    // explicit skip so a failed probe is never a silent clean result.
    const allRequiredUnavailable = !system.complete && user.kind !== "observed";
    const issueSummary = issues.map((i) => `${i.reason}: ${i.detail}`).join("; ") || "required probe incomplete";
    const skip = skippedFinding(
      allRequiredUnavailable ? "Failed-services check unavailable" : "Service state could not be fully read",
      allRequiredUnavailable
        ? `Failed-services evidence could not be read: ${issueSummary}.`
        : `Failed-services evidence is incomplete: ${issueSummary}. No clean result is claimed.`,
      issueSummary,
    );
    if (allRequiredUnavailable) {
      return outcome("UNAVAILABLE", {
        findings: [skip],
        reasons: [chooseReason(issues)],
      });
    }
    return outcome("PARTIAL", {
      findings: [skip],
      reasons: ["PARTIAL_EVIDENCE"],
    });
  },
});
