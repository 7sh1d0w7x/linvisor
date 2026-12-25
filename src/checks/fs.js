// SPDX-License-Identifier: GPL-3.0-or-later
import { lines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { kernelLogReadable, checkOutcome } from "./shared.js";

/**
 * "Btrfs loaded, zoned=yes, fsverity=yes" is a module load banner: the kernel
 * prints it at boot on any build with btrfs compiled in, whether or not a btrfs
 * filesystem is mounted. It is not an error, and it is not evidence that btrfs
 * is in use. XFS has no equivalent — it announces itself as "SGI XFS with ACLs,
 * security attributes, ... enabled", which carries none of these keywords.
 */
function isModuleBanner(line) {
  return /\bbtrfs\b[^\n]*\bloaded\b/i.test(line) && !/error|critical|failed|corrupt/i.test(line);
}

/**
 * Filesystem errors — EXT4/XFS/BTRFS I/O errors and read-only remounts.
 * These are rare but catastrophic when they happen, and `disk` (full) does
 * not catch them — a filesystem can be 30% full and still be corrupt.
 * Read-only: dmesg + journalctl -k, bounded to recent 500 lines.
 */
export const fs = defineCheck({
  id: "fs",
  title: "Filesystem errors",
  category: "system",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:kernel log readability probes (journalctl -k -n0, dmesg)",
    "cmd:journalctl -k -n 500 --no-pager | grep filesystem errors",
    "cmd:dmesg | grep filesystem errors",
    "cmd:dmesg | grep read-only remount",
  ],
  optionalSources: [],
  async run(ctx) {
    const hasLog = await kernelLogReadable(ctx);
    const [kmsg, dmsg, ro] = await Promise.all([
      ctx.run("journalctl -k --no-pager -n 500 2>/dev/null | grep -iE 'EXT4-fs error|I/O error|buffer I/O error|BTRFS.*(error|critical|failed|corrupt)|XFS.*error|I/O stall' | tail -n 20"),
      ctx.run("dmesg 2>/dev/null | grep -iE 'EXT4-fs error|I/O error|buffer I/O error|BTRFS.*(error|critical|failed|corrupt)|XFS.*error|Remounting filesystem read-only' | tail -n 20"),
      ctx.run("dmesg 2>/dev/null | grep -i 'Remounting filesystem read-only' | tail -n 5"),
    ]);

    const combined = [...lines(kmsg.stdout), ...lines(dmsg.stdout)];
    const uniq = [...new Set(combined)].filter(Boolean).filter((l) => !isModuleBanner(l));
    const roLines = lines(ro.stdout).filter(Boolean);

    // Read-only remount is the most user-visible symptom — promote it.
    if (roLines.length > 0) {
      return checkOutcome("FINDINGS", {
        requiredComplete: true,
        findings: [finding({
          severity: "high",
          code: "fs/readonly-remount",
          title: "Filesystem was remounted read-only",
          detail: "The kernel remounted a filesystem read-only after an I/O error. Writes now fail with read-only filesystem errors (EROFS) and the system is at risk of data loss — this is the classic symptom of a failing disk or a corrupt filesystem.",
          evidence: roLines.slice(-5).join("\n"),
          fix: "Do not write further if possible. Check `dmesg | tail -n 100`, run `sudo smartctl -a /dev/nvme0n1` (or /dev/sda), and schedule `sudo fsck` or `btrfs check` from a live USB. Back up immediately.",
          confidence: "high",
        })],
      });
    }

    if (uniq.length === 0) {
      if (!hasLog) {
        return checkOutcome("UNAVAILABLE", {
          reasons: ["SOURCE_UNREADABLE"],
          findings: [finding({
            severity: "info",
            code: "fs/skipped",
            title: "Filesystem log could not be read",
            detail: "Neither the kernel journal nor dmesg is readable by this user, so filesystem I/O errors could not be checked. A zero here would not mean the filesystem is healthy.",
            evidence: "journalctl -k and dmesg: not readable",
            fix: "Re-run as a user in the systemd-journal group, or with `sudo linvisor`.",
            confidence: "high",
          })],
        });
      }
      return checkOutcome("FINDINGS", {
        requiredComplete: true,
        findings: [finding({
          severity: "info",
          code: "fs/ok",
          title: "No filesystem errors in the recent log",
          detail: "No EXT4/BTRFS/XFS I/O errors were seen in the recent kernel log (journal + dmesg). This does not guarantee the disk is healthy, but there is no active filesystem corruption signal.",
          evidence: "journalctl -k (last 500 lines) + dmesg: no FS error",
          fix: null,
          confidence: "high",
        })],
      });
    }

    const sample = uniq.slice(-5).join("\n");
    const isBtrfs = /btrfs/i.test(sample);
    return checkOutcome("FINDINGS", {
      requiredComplete: true,
      findings: [finding({
        severity: "high",
        code: isBtrfs ? "fs/btrfs-errors" : "fs/io-errors",
        title: `${uniq.length} filesystem error(s) in the recent log`,
        detail: isBtrfs
          ? "BTRFS reported I/O or checksum errors. Copy-on-write protects existing data until a good copy can be written, but it does not repair a failing device or guarantee every read succeeds. Repeated errors point at hardware or filesystem corruption — back up important data and check device health."
          : "The kernel logged filesystem I/O errors. Even a few are worth investigating — they often precede a full disk failure.",
        evidence: sample,
        fix: isBtrfs
          ? "Back up important data first, then run `sudo btrfs scrub start / && sudo btrfs scrub status /` and `sudo btrfs device stats /`. If errors persist, the device is likely failing — replace it."
          : "Run `sudo smartctl -a /dev/nvme0n1` (or /dev/sda), `sudo dmesg | grep -i error`, and schedule a filesystem check from a live USB if needed.",
        confidence: "high",
      })],
    });
  },
});
