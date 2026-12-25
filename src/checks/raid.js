// SPDX-License-Identifier: GPL-3.0-or-later
import { lines, shq } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { checkOutcome, chooseFailureReason } from "./shared.js";

/**
 * Software RAID health: mdadm arrays (parsed from /proc/mdstat, no binary
 * required) and ZFS pools (via `zpool`). Read-only. A degraded array is a
 * data-loss risk; a rebuilding array is recoverable but has no redundancy until
 * it finishes. Servers run RAID far more often than desktops, so this check is
 * server-scoped — pass `--check=raid` to force it anywhere.
 */

export const RAID_EVIDENCE_COMMANDS = Object.freeze({
  // An absent /proc/mdstat is a positive observation: no md arrays configured
  // (the module may not be loaded). An unreadable file is different and stays
  // incomplete; the marker survives the stub/fixture interface.
  mdstat: "if [ -r /proc/mdstat ]; then cat /proc/mdstat; elif [ -e /proc/mdstat ]; then echo __MDSTAT_UNREADABLE__; else echo __MDSTAT_ABSENT__; fi",
  zpoolBin: "command -v zpool 2>/dev/null",
  zpoolList: "zpool list -H -o name 2>/dev/null",
  zpoolStatus: (pool) => `zpool status ${shq(pool)} 2>/dev/null`,
});

export const raid = defineCheck({
  id: "raid",
  title: "RAID array health",
  category: "storage",
  appliesTo: ["server"],
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "file:/proc/mdstat (absent is positively no md arrays; unreadable is incomplete)",
    "cmd:command -v zpool 2>/dev/null",
    "cmd:zpool list -H -o name 2>/dev/null (when zpool is installed)",
    "cmd:zpool status <pool> 2>/dev/null (per listed pool)",
  ],
  optionalSources: [],
  async run(ctx) {
    const degraded = [];
    const rebuilding = [];
    let mdArrays = 0;
    let zpools = 0;
    let mdUnknown = false;
    let zfsUnknown = false;
    const failedProbes = [];

    // --- mdadm arrays (parsed from /proc/mdstat, no binary required) ---
    const mdstat = await ctx.run(RAID_EVIDENCE_COMMANDS.mdstat);
    if (!mdstat.ok) {
      mdUnknown = true;
      failedProbes.push(mdstat);
    } else if (mdstat.stdout.includes("__MDSTAT_UNREADABLE__")) {
      mdUnknown = true;
      failedProbes.push({ ok: false, code: 1, stdout: "", stderr: "permission denied" });
    } else if (!mdstat.stdout.includes("__MDSTAT_ABSENT__") && mdstat.stdout.trim()) {
      const arrays = [];
      let cur = null;
      for (const l of lines(mdstat.stdout)) {
        const head = l.match(/^(md\d+)\s*:\s*(\S+)\s+(raid\S+)/);
        if (head) {
          if (cur) arrays.push(cur);
          cur = { name: head[1], degraded: false, recovery: false };
          continue;
        }
        if (!cur) continue;
        if (/\(F\)/.test(l)) cur.degraded = true;
        const blk = l.match(/\[\d+\/\d+\]\s*\[([U_]+)\]/);
        if (blk && blk[1].includes("_")) cur.degraded = true;
        if (/recovery|resync|reshape/.test(l) && /%/.test(l)) cur.recovery = true;
      }
      if (cur) arrays.push(cur);
      mdArrays = arrays.length;
      for (const a of arrays) {
        if (a.degraded) degraded.push(a.name);
        else if (a.recovery) rebuilding.push(a.name);
      }
    }

    // --- ZFS pools (needs the zpool binary) ---
    const zpoolBin = await ctx.run(RAID_EVIDENCE_COMMANDS.zpoolBin);
    if (zpoolBin.ok && zpoolBin.stdout.trim()) {
      const list = await ctx.run(RAID_EVIDENCE_COMMANDS.zpoolList);
      if (!list.ok) {
        zfsUnknown = true;
        failedProbes.push(list);
      }
      if (list.ok && list.stdout.trim()) {
        for (const pool of lines(list.stdout)) {
          zpools += 1;
          const st = await ctx.run(RAID_EVIDENCE_COMMANDS.zpoolStatus(pool));
          if (!st.ok) {
            zfsUnknown = true;
            failedProbes.push(st);
            continue;
          }
          const state = (st.stdout.match(/^\s*state:\s*(\S+)/im) || [])[1] || "";
          // Only ONLINE is healthy. Everything else (DEGRADED, FAULTED, UNAVAIL,
          // REMOVED, OFFLINE, SUSPENDED) needs the user's attention now; keying
          // on the word "degraded" alone let a FAULTED pool fall through to
          // "RAID arrays are healthy", which is the worst thing this check can
          // say. An unparsed state is left alone rather than called healthy.
          if (!state) {
            zfsUnknown = true;
            failedProbes.push({ ok: false, code: 1, stdout: "", stderr: "unparsed zpool state" });
            continue;
          }
          if (!/^online$/i.test(state)) {
            degraded.push(`zpool:${pool} (${state.toUpperCase()})`);
          } else if (/resilver|recovery/i.test(st.stdout)) {
            // A resilver is the case where redundancy is gone while it runs.
            // A plain `scrub`/`check` is routine maintenance with redundancy
            // intact, and used to be reported as "no redundancy until it
            // finishes".
            rebuilding.push(`zpool:${pool}`);
          }
        }
      }
    }

    const findings = [];
    if (degraded.length > 0) {
      const hasZfs = degraded.some((d) => d.startsWith("zpool:"));
      const hasMd = degraded.some((d) => !d.startsWith("zpool:"));
      const fixes = [];
      if (hasMd) fixes.push("For mdadm inspect `cat /proc/mdstat` and `mdadm --detail <array>`; replace the failed disk and re-add it with `mdadm <array> -a <device>`.");
      if (hasZfs) fixes.push("For ZFS inspect the pool with `zpool status` and replace the faulted disk with `zpool replace <pool> <old> <new>`.");
      findings.push(finding({
        severity: "high",
        code: "raid/degraded",
        title: hasMd
          ? `${degraded.length} RAID array${degraded.length > 1 ? "s" : ""} degraded`
          : `${degraded.length} ZFS pool${degraded.length > 1 ? "s" : ""} not healthy`,
        detail: `These storage arrays or pools need attention: ${degraded.join(", ")}. A degraded array has lost redundancy — one more disk failure can mean data loss; a FAULTED, UNAVAILABLE, OFFLINE or SUSPENDED pool is not currently serving data and needs recovery.`,
        evidence: degraded.join("\n"),
        fix: fixes.join(" "),
        confidence: "high",
      }));
    } else if (rebuilding.length > 0) {
      findings.push(finding({
        severity: "medium",
        code: "raid/rebuilding",
        title: `${rebuilding.length} RAID array${rebuilding.length > 1 ? "s" : ""} rebuilding`,
        detail: `These arrays are resyncing, recovering, or resilvering: ${rebuilding.join(", ")}. This is normal after a disk swap, but redundancy is reduced until it finishes — don't lose another disk in the meantime.`,
        evidence: rebuilding.join("\n"),
        fix: "Monitor progress with `cat /proc/mdstat` (mdadm) or `zpool status` (ZFS). No action is needed unless it stalls.",
        confidence: "high",
      }));
    } else if (mdUnknown || zfsUnknown) {
      findings.push(finding({
        severity: "info",
        code: "raid/skipped",
        title: "RAID health could not be fully read",
        detail: zfsUnknown
          ? "ZFS is present, but at least one pool could not be queried, so this is not a clean RAID result. The mdadm arrays that were readable are included in the evidence."
          : "/proc/mdstat could not be read, so mdadm array state is unknown. This is not a clean RAID result.",
        evidence: `${mdUnknown ? "mdstat unreadable" : `${mdArrays} mdadm readable`} · ${zfsUnknown ? "ZFS status unreadable" : `${zpools} zpool`}`,
        fix: "Run `zpool status` and inspect `/proc/mdstat` manually; an unreadable source may need root or its module may not be loaded.",
        confidence: "medium",
      }));
    } else if (mdArrays > 0 || zpools > 0) {
      findings.push(finding({
        severity: "info",
        code: "raid/ok",
        title: "RAID arrays are healthy",
        detail: `${mdArrays + zpools} RAID array${mdArrays + zpools > 1 ? "s" : ""} ${mdArrays + zpools > 1 ? "are" : "is"} online and not degraded.`,
        evidence: `${mdArrays} mdadm, ${zpools} zpool`,
        fix: null,
        confidence: "high",
      }));
    }

    const complete = !mdUnknown && !zfsUnknown;
    if (complete) {
      if (findings.length > 0) return checkOutcome("FINDINGS", { findings, requiredComplete: true });
      return checkOutcome("PASS", { requiredComplete: true });
    }
    if (findings.some((f) => f.code === "raid/degraded" || f.code === "raid/rebuilding")) {
      return checkOutcome("PARTIAL", { findings, reasons: ["PARTIAL_EVIDENCE"] });
    }
    return checkOutcome("UNAVAILABLE", {
      reasons: [chooseFailureReason(failedProbes)],
      findings,
    });
  },
});
