// SPDX-License-Identifier: GPL-3.0-or-later
import { lines, shq } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { pkgInstall } from "../distro.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Checks whether this system has any backup or snapshot mechanism set up:
 * common backup tools on PATH, Snapper (btrfs) configs, a Timeshift config,
 * and any scheduled backup systemd timers. All reads only — nothing is
 * mounted, created, or modified.
 */

export const backup = defineCheck({
  id: "backup",
  title: "Backups and snapshots",
  category: "data",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:for t in borg restic rclone duplicity timeshift pika-backup backintime deja-dup; do command -v \"$t\" 2>/dev/null; done",
    "cmd:ls /etc/snapper/configs 2>/dev/null",
    "cmd:[ -f /etc/timeshift/timeshift.json ] && echo configured",
    "cmd:systemctl list-timers --all --no-pager 2>/dev/null | grep -iE 'backup|borg|restic|timeshift|snapper|pika|deja' ...",
    "cmd:command -v systemctl 2>/dev/null + systemctl show <timer> -p LastTriggerUSec --value 2>/dev/null",
    "file:/proc/uptime",
  ],
  optionalSources: [],
  async run(ctx) {
    const findings = [];

    const [tools, snapper, timeshift, timers, sysctlBin] = await Promise.all([
      ctx.run("for t in borg restic rclone duplicity timeshift pika-backup backintime deja-dup; do command -v \"$t\" 2>/dev/null; done"),
      ctx.run("ls /etc/snapper/configs 2>/dev/null"),
      ctx.run("[ -f /etc/timeshift/timeshift.json ] && echo configured"),
      ctx.run("systemctl list-timers --all --no-pager 2>/dev/null | grep -iE 'backup|borg|restic|timeshift|snapper|pika|deja' | grep -oE '[A-Za-z0-9_.@-]+\\.timer' | sort -u"),
      ctx.run("command -v systemctl 2>/dev/null"),
    ]);
    const failedProbe = [tools, snapper, timeshift, timers, sysctlBin]
      .find((r) => r.missing || r.timedOut || r.truncated);
    if (failedProbe) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(failedProbe)] });
    }
    // Without systemctl the timer list is empty for a reason that is not "no
    // schedule": a non-systemd system (Alpine, Void) with a backup tool used to
    // get a false "nothing is scheduled".
    const canCheckSchedule = sysctlBin.ok && sysctlBin.stdout.trim() !== "";

    const toolsFound = lines(tools.stdout).map((p) => p.split("/").pop()).filter(Boolean);
    const extras = [];
    if (lines(snapper.stdout).length > 0) extras.push("snapper");
    if (timeshift.ok && timeshift.stdout.trim() !== "") extras.push("timeshift");
    const present = [...new Set([...toolsFound, ...extras])];
    const timerNames = lines(timers.stdout);

    if (present.length === 0) {
      // No backup tool is a deliberate setup choice, not a detected fault —
      // informational so the health score is not penalized for it.
      findings.push(finding({
        severity: "info",
        code: "backup/none",
        title: "No backup or snapshot tool detected",
        detail: "No supported local backup tool (Borg, Restic, Timeshift, …) or snapshot config (Snapper, Timeshift) was detected. If you rely on a backup elsewhere it is not visible to this check; if this disk fails without one, its data could be lost.",
        evidence: "tools: none · snapper configs: none · timeshift: none",
        fix: ctx.dist?.imageBased
          ? "Install one at user level rather than layering the base image — e.g. `brew install borgbackup`, or a Flatpak backup app — and point it at an external disk."
          : `Install one and point it at an external disk — ${pkgInstall(ctx.dist, { fedora: "borgbackup", debian: "borgbackup", arch: "borg", suse: "borgbackup", alpine: "borgbackup", void: "borg", "*": "borgbackup" })}. Timeshift also works on Debian-family.`,
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    if (timerNames.length === 0) {
      if (!canCheckSchedule) {
        findings.push(finding({
          severity: "info",
          code: "backup/unknown",
          title: "Backup scheduling could not be checked",
          detail: `${present.join(", ")} ${present.length > 1 ? "are" : "is"} installed, but \`systemctl\` is not available (this is not a systemd system), so whether the backup actually runs could not be verified.`,
          evidence: "scheduled: could not check (no systemctl)",
          fix: null,
          confidence: "high",
        }));
        return checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"], findings });
      }
      findings.push(finding({
        severity: "info",
        code: "backup/unscheduled",
        title: "Backup tools are installed, but nothing is scheduled",
        detail: `${present.join(", ")} ${present.length > 1 ? "are" : "is"} installed, but no matching backup systemd timer was found. A backup only protects you if it actually runs.`,
        evidence: "tools: " + present.join(", ") + "\nscheduled: none",
        fix: "Create a timer or cron job that runs the backup regularly, e.g. daily with a systemd timer, or use the tool's built-in scheduling (Timeshift/Snapper schedule their own snapshots).",
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    // A scheduled backup that never actually ran is the most expensive
    // silent failure in self-hosting ("stopped in March, found in
    // September"). LastTriggerUSec is 0 for a timer that never triggered;
    // an unreadable value (non-systemd) means "unknown", never "stale".
    //
    // But 0 is also what every non-Persistent timer reports after a reboot,
    // because systemd resets the property at boot and only fills it in when the
    // timer first elapses. Read as "never ran" that produced a medium about
    // backups on a healthy machine every time it rebooted before the timer's
    // first elapse — observed on a desktop whose daily timer fired at noon,
    // flagged from boot until then. The evidence for a broken timer is not
    // "no trigger since boot"; it is "no trigger for longer than the stale
    // window while the machine was up the whole time".
    const staleLimit = ctx.thresholds.backupStaleDays ?? 30;
    const up = await ctx.run("cat /proc/uptime 2>/dev/null");
    const uptimeRaw = String(up.stdout || "").trim().split(/\s+/)[0];
    const uptimeDays = up.ok && uptimeRaw ? Number(uptimeRaw) / 86400 : NaN;
    let unknownTimer = false;
    const stale = [];
    for (const name of timerNames) {
      const show = await ctx.run(`systemctl show ${shq(name)} -p LastTriggerUSec --value 2>/dev/null`);
      if (!show.ok) { unknownTimer = true; continue; }
      const rawTrigger = show.stdout.trim();
      const numeric = Number(rawTrigger);
      // Some systemd versions print the raw usec value, others a formatted
      // timestamp via --value. Accept both and reject anything unparseable.
      let triggerMs = Number.isFinite(numeric) ? (numeric === 0 ? 0 : numeric / 1000) : Date.parse(rawTrigger);
      if (!Number.isFinite(triggerMs)) {
        const local = rawTrigger.replace(/^[A-Z][a-z]{2}\s+/, "").replace(/\s+[A-Z]{2,5}$/, "");
        triggerMs = Date.parse(local);
      }
      if (!Number.isFinite(triggerMs)) { unknownTimer = true; continue; }
      if (triggerMs === 0) {
        // Uptime unknown means "unknown", for the same reason an unreadable
        // trigger value does: never turn missing evidence into an alarm.
        if (Number.isFinite(uptimeDays)) {
          if (uptimeDays > staleLimit) {
            stale.push(`${name} (scheduled but never ran in ${Math.floor(uptimeDays)} days up)`);
          }
        } else {
          unknownTimer = true;
        }
      } else {
        const days = (Date.now() - triggerMs) / 86400000;
        if (days > staleLimit) stale.push(`${name} (last ran ${Math.floor(days)} days ago)`);
      }
    }
    if (stale.length > 0) {
      findings.push(finding({
        severity: "medium",
        code: "backup/stale",
        title: "Scheduled backups are not running",
        detail: `Scheduled timer${stale.length > 1 ? "s" : ""} with no recent trigger: ${stale.join(", ")}. A schedule that never fires protects nothing — the timer may be inactive, its condition unmet, or the machine was off for the window.`,
        evidence: stale.join("\n"),
        fix: `Check the timer state with \`systemctl status ${stale[0].split(" ")[0]}\` and the triggered service log with \`journalctl -u ${stale[0].split(" ")[0].replace(/\.timer$/, ".service")} --since "7 days ago"\`.`,
        confidence: "high",
      }));
      return unknownTimer
        ? checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"], findings })
        : checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    const snapTimers = timerNames.filter((t) => /^snapper-/i.test(t));
    const otherTimers = timerNames.filter((t) => !/^snapper-/i.test(t));
    const backupTools = toolsFound.filter((t) => t !== "snapper");
    const hasBackupTimer = otherTimers.length > 0;
    let title = "Backup or snapshot timers are present";
    let detail = `${present.join(", ")} ${present.length > 1 ? "are" : "is"} available and scheduled timer${timerNames.length > 1 ? "s" : ""} (${timerNames.join(", ")}) ${timerNames.length > 1 ? "are" : "is"} listed.`;
    if (snapTimers.length > 0) {
      title = "Local snapshots are scheduled — not an off-disk backup";
      detail = `Snapper timer${snapTimers.length > 1 ? "s" : ""} (${snapTimers.join(", ")}) ${snapTimers.length > 1 ? "are" : "is"} scheduled. Snapper makes local Btrfs snapshots (rollback points) and prunes old ones; local snapshots do not protect against disk failure or theft.`;
      if (backupTools.length > 0 && !hasBackupTimer) {
        detail += ` ${backupTools.join(", ")} ${backupTools.length > 1 ? "are" : "is"} installed, but no matching backup timer was found.`;
      } else if (otherTimers.length > 0) {
        detail += ` Other scheduled timers: ${otherTimers.join(", ")}.`;
      }
    } else if (backupTools.length > 0 && !hasBackupTimer) {
      title = "Backup tools are installed, but no matching timer was found";
      detail = `${present.join(", ")} ${present.length > 1 ? "are" : "is"} available, and timer${timerNames.length > 1 ? "s" : ""} (${timerNames.join(", ")}) ${timerNames.length > 1 ? "are" : "is"} scheduled, but no timer matches the installed backup tool${backupTools.length > 1 ? "s" : ""}.`;
    }
    findings.push(finding({
      severity: "info",
      code: "backup/ok",
      title,
      detail,
      evidence: "tools: " + present.join(", ") + "\ntimers: " + timerNames.join(", "),
      fix: null,
      confidence: "high",
    }));
    return unknownTimer
      ? checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"], findings })
      : checkOutcome("FINDINGS", { findings, requiredComplete: true });
  },
});
