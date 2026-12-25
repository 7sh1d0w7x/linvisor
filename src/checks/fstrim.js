// SPDX-License-Identifier: GPL-3.0-or-later
import { lines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { pkgInstall } from "../distro.js";
import { detectContainer, checkOutcome, probeFailureReason } from "./shared.js";

/**
 * SSD TRIM health. Without periodic TRIM an SSD slowly loses write
 * performance and the drive cannot do wear leveling properly — a silent
 * degradation most users never notice until the disk feels old. Most distros
 * ship `fstrim.timer` (weekly TRIM); some setups instead mount filesystems
 * with the continuous `discard` option, which is equally fine. Read-only.
 */

export const fstrim = defineCheck({
  id: "fstrim",
  title: "SSD TRIM (fstrim)",
  category: "data",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:systemd-detect-virt --container 2>/dev/null + container marker files",
    "cmd:lsblk -dno NAME,ROTA 2>/dev/null",
    "cmd:systemctl is-enabled fstrim.timer 2>/dev/null",
    "cmd:systemctl is-enabled btrfs-trim.timer 2>/dev/null",
    "cmd:grep -rl fstrim /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/cron.hourly /etc/periodic/weekly 2>/dev/null",
    "cmd:findmnt -no OPTIONS -t ext4,xfs,btrfs,f2fs 2>/dev/null",
  ],
  optionalSources: [],
  async run(ctx) {
    const findings = [];

    // `lsblk` and the fstrim timer describe the HOST's disks inside a
    // container, not this container's, so the check stays quiet there.
    const { inContainer, virtType } = await detectContainer(ctx);
    if (inContainer) {
      findings.push(finding({
        severity: "info",
        code: "fstrim/skipped",
        title: "TRIM check skipped (container)",
        detail: "Inside a container `lsblk` and the fstrim timer describe the HOST's disks, not this container's, so the check stays quiet. Run it on the host.",
        evidence: `container detected: ${virtType && virtType !== "none" ? virtType : "container marker"}`,
        fix: null,
        confidence: "high",
      }));
      return checkOutcome("SKIPPED", { reasons: ["POLICY_SKIP"], findings });
    }

    // Only relevant when at least one non-rotational device exists. ROTA=1 is
    // spinning rust; ROTA=0 covers SSDs and NVMe.
    const rota = await ctx.run("lsblk -dno NAME,ROTA 2>/dev/null");
    if (!rota.ok) {
      const reason = probeFailureReason(rota);
      findings.push(finding({
        severity: "info",
        code: "fstrim/skipped",
        title: "TRIM check skipped",
        detail: "The disk rotation type could not be read (`lsblk` missing or failed), so TRIM could not be checked.",
        evidence: rota.missing ? "lsblk: not found" : `lsblk: ${reason}`,
        fix: rota.missing ? `Install util-linux (${pkgInstall(ctx.dist, { fedora: "util-linux", "*": "util-linux" })}) and re-run.` : null,
        confidence: "high",
      }));
      return checkOutcome("UNAVAILABLE", { reasons: [reason], findings });
    }
    const ssds = lines(rota.stdout).filter((l) => {
      const name = l.trim().split(/\s+/)[0];
      // zram (RAM-backed swap), loop, ram, optical and floppy devices report
      // ROTA=0 but are not trimmable storage.
      if (/^(zram|loop|ram|sr|fd)/.test(name)) return false;
      return l.trim().endsWith("0");
    });
    if (ssds.length === 0) return checkOutcome("PASS", { requiredComplete: true }); // HDD-only system: TRIM does not apply

    // Scheduled by whatever mechanism this host actually uses: the systemd
    // timer, openSUSE's Btrfs maintenance timer, or a cron/periodic script
    // (Void, Gentoo and Alpine have no fstrim unit at all). A systemd-only
    // probe reported working cron setups as "SSDs are never trimmed".
    const [fstrimTimer, btrfsTimer, cron] = await Promise.all([
      ctx.run("systemctl is-enabled fstrim.timer 2>/dev/null"),
      ctx.run("systemctl is-enabled btrfs-trim.timer 2>/dev/null"),
      ctx.run("grep -rl fstrim /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/cron.hourly /etc/periodic/weekly 2>/dev/null"),
    ]);
    const enabledTimer = [["fstrim.timer", fstrimTimer], ["btrfs-trim.timer", btrfsTimer]]
      .find(([, r]) => r.ok && /^enabled/.test(r.stdout.trim()));
    const timerOn = !!enabledTimer;
    const cronFiles = cron.ok ? lines(cron.stdout).filter(Boolean) : [];

    if (timerOn || cronFiles.length > 0) {
      const how = enabledTimer
        ? `${enabledTimer[0]} is enabled`
        : `scheduled by ${cronFiles[0]}`;
      findings.push(finding({
        severity: "info",
        code: "fstrim/ok",
        title: "SSD TRIM is scheduled",
        detail: `TRIM is scheduled (${how}), so deleted blocks on the covered filesystems are returned to the drive periodically and write performance stays steady.`,
        evidence: ["lsblk -dno NAME,ROTA", rota.stdout.trim(), "", how].join("\n"),
        fix: null,
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    // …or when some mounted filesystem uses continuous discard.
    const mounts = await ctx.run("findmnt -no OPTIONS -t ext4,xfs,btrfs,f2fs 2>/dev/null");
    if (mounts.ok && /\bdiscard\b/.test(mounts.stdout)) {
      findings.push(finding({
        severity: "info",
        code: "fstrim/ok-discard",
        title: "TRIM runs continuously (discard mount)",
        detail: "At least one mounted filesystem uses the discard option, so the kernel trims freed blocks on that filesystem continuously. Other filesystems may rely on a periodic timer; check the mounted options if not all SSDs use discard.",
        evidence: mounts.stdout.trim(),
        fix: null,
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    const systemdAvailable = !fstrimTimer.missing;
    findings.push(finding({
      severity: "medium",
      code: "fstrim/disabled",
      title: "No SSD TRIM schedule detected",
      detail: `You have ${ssds.length} solid-state device(s), but no enabled fstrim.timer or btrfs-trim.timer, matching fstrim cron file, or discard mount option was found. Without TRIM, deleted blocks may not be returned to the drive promptly.`,
      evidence: ["lsblk -dno NAME,ROTA", rota.stdout.trim(), "", `fstrim.timer: ${fstrimTimer.stdout.trim() || "not found"}`].join("\n"),
      fix: systemdAvailable
        ? "Enable the weekly TRIM timer: `sudo systemctl enable --now fstrim.timer`. It runs quietly in the background once a week — nothing else to do."
        : "This system does not use systemd. Schedule a weekly trim with your init: a cron entry running `fstrim -a` (e.g. `/etc/cron.weekly/fstrim`), or the weekly service your init provides.",
      confidence: "high",
    }));
    return mounts.ok
      ? checkOutcome("FINDINGS", { findings, requiredComplete: true })
      : checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"], findings });
  },
});
