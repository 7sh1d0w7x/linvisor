#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Generate docs/checks.md from the check registry.
 * Keeps the check catalogue in sync with the code — no manual drift.
 * Run: node scripts/generate-check-docs.mjs
 */
import { checks } from "../src/checks/index.js";
import { REGISTRY } from "../tests/codes-registry.test.js";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

const out = [];
out.push("# Check catalogue");
out.push("");
out.push("Every finding `code` is stable — use it for `--ignore-code`, history diffing, and scripting. Generated from `src/checks/index.js` + `tests/codes-registry.test.js`; do not edit by hand.");
out.push("");
out.push(`Total: **${checks.length} checks** → **${Object.keys(REGISTRY).length} codes**.`);
out.push("");
out.push("| Check | Category | Codes | Severity |");
out.push("|---|---|---|---|");
for (const c of checks) {
  const codes = Object.entries(REGISTRY)
    .filter(([code]) => code.startsWith(c.id + "/") || code === c.id)
    .map(([code, meta]) => `\`${code}\` (${meta.sev.join("/")})`)
    .join("<br>");
  out.push(`| \`${c.id}\` — ${c.title} | ${c.category} | ${codes || "—"} | ${c.appliesTo.join("/")} |`);
}
out.push("");
const migrated = checks.filter((c) => Number.isInteger(c.contractVersion) && Number.isInteger(c.detectionVersion));
if (migrated.length > 0) {
  out.push("## Evidence-contract checks");
  out.push("");
  out.push("Migrated checks return explicit outcome envelopes and publish version/evidence-source metadata for the assessment engine. `ssh` distinguishes declared on-disk configuration (`sshd_config` plus a standard drop-in `Include`), resolved on-disk configuration (`sshd -T`; not the running daemon's loaded configuration) and observed runtime state (`systemctl is-active` for both `sshd`/`ssh` service and socket units, plus `sshd` binary discovery with sbin fallbacks). Match blocks and unsupported `Include` paths are incomplete; an absent drop-in directory is normal while an unreadable included drop-in is unavailable evidence; positive absence of service/socket and binary is `SKIPPED`/`POLICY_SKIP`, not profile/atomic `NOT_APPLICABLE`.");
  out.push("");
  out.push("`security` separates firewall evidence into installed components (`firewall-cmd`, `ufw`, `nft` discovery), service state (`firewalld`, `ufw`, `nftables`), declared configuration files (`firewalld.conf`, `ufw.conf`, `nftables.conf`), manager activity (`firewall-cmd --state`, `ufw status`), active nftables rules (`nft list ruleset`) and unsupported-backend coverage (`iptables-save`/`ip6tables-save`/`awall`, legacy `ip_tables_names`). Active input filtering requires a restrictive nftables filter base chain on a relevant hook (`input`/`forward`/`ingress`) with policy drop or a reachable drop/reject rule; unreferenced/permissive chains and manager-only activity stay partial/unverified, and unsupported or unobservable backends prevent a global no-firewall conclusion. SELinux, AppArmor and automatic-update observations also gate composite completeness, so incomplete auxiliary evidence cannot yield complete state or VERIFIED findings; permission failures, timeouts, malformed/unsupported output and empty failed probes are never verified security.");
  out.push("");
  out.push("`services` uses the evidence envelope for system failed units, the current user's manager (absent = conditionally not applicable; inaccessible/failing = incomplete), raw `list-units` restart-loop parsing and explicit `NRestarts` reads (never a fabricated zero), plus raw OpenRC `rc-status` probes with fallback. Complete clean evidence is `PASS`; complete findings are `VERIFIED`; incomplete scopes preserve findings as `UNVERIFIED`; missing/non-systemd tooling yields explicit skip or `UNAVAILABLE` rather than silence.");
  out.push("");
  out.push("The system/storage batch (`memory`, `load`, `disk`, `inodes`, `fs`, `raid`, `oom`, `processes`, `journald`, `zram`, `kernel`, `inotify`, `thermal`, `locales`) follows the same envelope: complete clean evidence is `PASS` (or `FINDINGS` when the check reports a healthy informational observation), complete findings are `VERIFIED`, and incomplete investigations preserve supported findings as `PARTIAL`/`UNVERIFIED`. Container policy skips (`memory`, `load`, `zram`) and missing thermal zones stay explicit `SKIPPED`/`POLICY_SKIP`; missing tools, unreadable files and failed probes return `UNAVAILABLE` with an existing reason code and a visible skip finding where applicable, never a silent clean result. `raid` treats an absent `/proc/mdstat` as positively no md arrays, while an unreadable `/proc/mdstat` or unreadable ZFS pool status stays incomplete.");
  out.push("");
  out.push("The updates/software batch (`updates`, `ostree`, `snap`, `firmware`, `flatpak`, `reboot`, `packages`, `timers`, `journal`, `suspend`, `containers`, `containerdisk`, `crash`) uses the same contract: distro package-manager queries, fwupd/snap/flatpak update listings, systemd timer/journal probes, container runtime/status scans and coredump/boot history all return explicit outcomes. Positive absence (no rpm-ostree, no snap/fwupd/flatpak tool, no container runtime) is `PASS`/clean observed absence, while an installed-but-unreadable query, partial root refusal, unreadable timer/journal source or missing coredump/boot evidence stays `PARTIAL`/`UNAVAILABLE` rather than a silent clean claim. Cache entries (`updates`, `snap`, `firmware`, `flatpak`, `packages`) store the full outcome envelope with the existing TTL behavior and are bound to the check's contract fingerprint and runtime context (uid/euid plus distro profile); mismatched or legacy unbound entries are ignored instead of serving stale evidence.");
  out.push("");
  out.push("The network batch (`ports`, `network`, `ntp`, `wifi`) distinguishes missing tools (`UNAVAILABLE`/`MISSING_TOOL` with the existing skipped finding where one exists) from real failures. Missing iproute2/ss/timedatectl is not a missing route or unsynced clock; a DNS failure after a readable route is a complete medium finding, while an unavailable resolver tool is `UNAVAILABLE`; exposed risky services with an unreadable firewall stay `PARTIAL`; and a readable observation of no WiFi adapter is a complete informational finding — while a check where every probe failed or timed out is `UNAVAILABLE`, not \"no adapter\".");
  out.push("");
  out.push("The remaining security batch (`secureboot`, `luks`, `autologin`, `certs`) treats confirmed-absent `/sys/firmware/efi` as an informational complete legacy-BIOS observation (an empty/failed listing is confirmed with a directory probe and otherwise stays incomplete), UEFI lacking both readable Secure Boot sources as `PARTIAL` (TPM evidence preserved), unreadable `lsblk`/`openssl` sources as `UNAVAILABLE`, completed autologin scans (wrapper exit 0) as clean while real errors/timeouts/non-zero failures stay unavailable, and partial certbot/live TLS probes as `PARTIAL` rather than clean.");
  out.push("");
  out.push("The hardware/graphics batch (`battery`, `gpu`, `gpu-errors`, `gpu-usage`, `bluetooth`, `wayland`, `smart`, `hardware`, `bringup`, `audio`) preserves positive hardware absence as complete informational observations only when the relevant probe was readable (no battery with readable supply types, no GPU, no Bluetooth controller with readable/confirmed-absent sysfs class, no SMART devices); unreadable supply types, failed Bluetooth listings, missing/empty Wayland session `Type`, compositor timeouts, unreadable kernel logs (content reads the source that passed the readability probe — journalctl or dmesg — and content timeouts stay unavailable), GPU queries, SMART permission errors, failed pactl probes, missing session/log tools and partial bring-up evidence remain `PARTIAL`/`UNAVAILABLE`/`SKIPPED` with their existing findings and dedupe keys.");
  out.push("");
  out.push("The data/rest batch (`backup`, `fstrim`, `orphans`, `boot`, `cache`, `max-map-count`, `fds`) maps image-based `/boot` to `NOT_APPLICABLE`/`NOT_APPLICABLE_ATOMIC`, container TRIM to `SKIPPED`/`POLICY_SKIP`, timed-out/missing backup probes to `UNAVAILABLE`, unreadable backup timestamps/uptime to `PARTIAL` (numeric usec and formatted systemd timestamps both accepted; stale detection still needs readable uptime), failed package-manager orphan queries to `UNAVAILABLE`, unreadable boot/cache/file-nr sources to `UNAVAILABLE`/`PARTIAL`, and low `max_map_count` only reports when gaming presence is observed.");
  out.push("");
  out.push("| Check | Contract | Detection | Required sources | Optional sources |");
  out.push("|---|---|---|---|---|");
  for (const c of migrated) {
    const req = (c.requiredSources || []).map((x) => `\`${x}\``).join(", ") || "—";
    const opt = (c.optionalSources || []).map((x) => `\`${x}\``).join(", ") || "—";
    out.push(`| \`${c.id}\` | ${c.contractVersion} | ${c.detectionVersion} | ${req} | ${opt} |`);
  }
}
out.push("");
out.push("See `docs/severity.md` for how severities are decided, and `src/fix.js` for the safe-fix catalogue.");

const file = join(import.meta.dirname, "..", "docs", "checks.md");
writeFileSync(file, out.join("\n") + "\n");
console.log(`✓ Wrote ${file} (${checks.length} checks)`);
