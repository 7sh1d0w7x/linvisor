// SPDX-License-Identifier: GPL-3.0-or-later
import { lines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Checks whether the system uses full-disk encryption. Reads `lsblk` output
 * looking for `crypto_LUKS` partitions or opened `crypt` mappers. Read-only.
 */

export const luks = defineCheck({
  id: "luks",
  title: "Disk encryption (LUKS)",
  category: "security",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: ["cmd:lsblk -o NAME,FSTYPE,TYPE -n 2>/dev/null"],
  optionalSources: [],
  async run(ctx) {
    const findings = [];

    const res = await ctx.run("lsblk -o NAME,FSTYPE,TYPE -n 2>/dev/null");
    if (res.missing) return checkOutcome("UNAVAILABLE", { reasons: ["MISSING_TOOL"] });
    if (!res.ok) return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(res)] });

    const devices = lines(res.stdout);
    if (devices.length === 0) return checkOutcome("UNAVAILABLE", { reasons: ["SOURCE_UNREADABLE"] });
    const encrypted = devices.filter((l) => /crypto_luks|crypt/i.test(l));

    if (encrypted.length > 0) {
      findings.push(finding({
        severity: "info",
        code: "luks/encrypted",
        title: "LUKS/dm-crypt encryption detected",
        detail: "At least one LUKS/dm-crypt device or mapper was detected; which filesystems or data are protected by it was not determined.",
        evidence: encrypted.slice(0, 3).join("\n"),
        fix: null,
        confidence: "high",
      }));
    } else {
      // Running unencrypted is a deliberate choice, not a detected fault —
      // informational so a healthy install is not penalized in the score.
      findings.push(finding({
        severity: "info",
        code: "luks/none",
        title: "No LUKS/dm-crypt encryption detected",
        detail: "No LUKS or crypt devices were detected, so full-disk encryption was not observed. Unless another encryption layer (e.g. fscrypt or a self-encrypting drive) is in use, data at rest could be read if the drive is removed.",
        evidence: "lsblk: no crypto_LUKS / crypt devices",
        fix: "Re-encrypting in place is risky; the clean path is to back up, then reinstall with disk encryption enabled (LUKS). For laptops this is strongly recommended.",
        confidence: "medium",
      }));
    }

    return checkOutcome("FINDINGS", { findings, requiredComplete: true });
  },
});
