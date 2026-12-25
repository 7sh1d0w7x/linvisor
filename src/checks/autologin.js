// SPDX-License-Identifier: GPL-3.0-or-later
import { lines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Automatic login detection. Greps the common display-manager configs for
 * autologin settings — read-only and distro-agnostic.
 *
 * The grep is deliberately wide and the decision is made here, because the raw
 * matches include three things that are not autologin:
 *   - commented examples ("# AutomaticLoginEnable=true"), which ship in the
 *     default GDM config on several distros;
 *   - an explicit disable ("AutomaticLoginEnable=false"), which says the
 *     opposite of what the old bare match reported;
 *   - a bare "[Autologin]" section header, which sets nothing on its own.
 * A section header only counts once a User= line follows it, and GDM only
 * autologins when AutomaticLoginEnable is true.
 *
 * Both GDM layouts are searched: Fedora/RHEL/openSUSE keep their config in
 * /etc/gdm/custom.conf, while Debian/Ubuntu/Mint use /etc/gdm3 (the file there
 * is daemon.conf, which `grep -r` reaches). Listing only /etc/gdm meant an
 * enabled autologin on the Debian family was never read at all.
 */
const AUTOLOGIN_GREP =
  "err=0; for p in /etc/gdm /etc/gdm3 /etc/sddm.conf /etc/sddm.conf.d /etc/lightdm /etc/lxdm; do [ -e \"$p\" ] || continue; grep -rEn 'AutomaticLoginEnable|AutologinUser|autologin-user|\\[Autologin\\]|^[[:space:]]*User[[:space:]]*=' \"$p\" 2>/dev/null || { rc=$?; [ \"$rc\" -eq 1 ] || err=1; }; done; exit $((err * 2))";

export const autologin = defineCheck({
  id: "autologin",
  title: "Automatic login",
  category: "security",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [`cmd:${AUTOLOGIN_GREP}`],
  optionalSources: [],
  async run(ctx) {
    const findings = [];

    const res = await ctx.run(AUTOLOGIN_GREP);
    if (res.missing || res.timedOut || res.truncated) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(res)] });
    }
    // The wrapper exits 0 when the scan completed (including grep's no-match
    // exit 1 inside the loop) and 2 when any real error occurred. Treating
    // any non-zero code as clean meant a timed-out probe (code 1) became PASS.
    if (!res.ok) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(res)] });
    }
    const sections = new Map(); // file -> last section header seen
    const enabled = [];

    for (const line of lines(res.stdout)) {
      if (line.includes("Binary file")) continue;
      const parts = line.match(/^([^:]+):\d+:(.*)$/);
      if (!parts) continue;
      const [, file, raw] = parts;
      const content = raw.trim();
      if (content === "" || content.startsWith("#") || content.startsWith(";")) continue;

      const header = content.match(/^\[([^\]]+)\]/);
      if (header) {
        sections.set(file, header[1].toLowerCase());
        continue;
      }

      const truthy = /^AutomaticLoginEnable\s*=\s*(?:true|yes|1)\s*$/i.test(content);
      const username = /^(?:AutologinUser|autologin-user)\s*=\s*\S+/i.test(content);
      const sddmUser = /^User\s*=\s*\S+/i.test(content) && sections.get(file) === "autologin";
      if (truthy || username || sddmUser) enabled.push(line.trim());
    }

    if (enabled.length === 0) return checkOutcome("PASS", { requiredComplete: true });

    findings.push(finding({
      severity: "medium",
      code: "security/autologin",
      title: "Automatic login is enabled",
      detail: "A display-manager config enables automatic login, so a local session can start without a password. Anyone with physical access to this machine could get that logged-in session.",
      evidence: enabled[0],
      fix: "Turn it off in your display manager's settings (e.g. AutomaticLoginEnable=false in /etc/gdm/custom.conf, or the [Autologin] User= setting in /etc/sddm.conf).",
      confidence: "high",
    }));
    return checkOutcome("FINDINGS", { findings, requiredComplete: true });
  },
});