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
