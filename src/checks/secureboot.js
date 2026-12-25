// SPDX-License-Identifier: GPL-3.0-or-later
import { lines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Checks UEFI boot mode, Secure Boot state, and TPM presence. All reads are
 * from sysfs/efivars or mokutil — nothing is modified.
 */

export const secureboot = defineCheck({
  id: "secureboot",
  title: "Secure Boot and TPM",
  category: "security",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:ls /sys/firmware/efi 2>/dev/null | head -1",
    "cmd:od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null",
    "cmd:mokutil --sb-state 2>/dev/null",
    "cmd:ls /sys/class/tpm/tpm0 2>/dev/null",
    "cmd:test -d /sys/firmware/efi 2>/dev/null && echo present || echo absent (fallback when the listing probe is empty/failed)",
  ],
  optionalSources: [],
  async run(ctx) {
    const findings = [];

    const [efi, sbVar, mok, tpm] = await Promise.all([
      ctx.run("ls /sys/firmware/efi 2>/dev/null | head -1"),
      ctx.run("od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null"),
      ctx.run("mokutil --sb-state 2>/dev/null"),
      ctx.run("ls /sys/class/tpm/tpm0 2>/dev/null"),
    ]);

    if (efi.timedOut || efi.truncated || efi.missing) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(efi)] });
    }
    let efiListingUnreadable = false;
    let efiUnreadableReason = null;
    if (!efi.ok || efi.stdout.trim() === "") {
      // An empty/failed listing is not proof of legacy BIOS by itself: ls can
      // fail (permission/tooling) or the pipeline can hide a failure. Confirm
      // the firmware directory really is absent before claiming BIOS.
      const dir = await ctx.run("test -d /sys/firmware/efi 2>/dev/null && echo present || echo absent");
      if (dir.timedOut || dir.truncated || dir.missing) {
        return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(dir)] });
      }
      const state = dir.ok ? dir.stdout.trim() : "";
      if (state !== "present" && state !== "absent") {
        return checkOutcome("UNAVAILABLE", {
          reasons: [efi.ok ? "SOURCE_UNREADABLE" : probeFailureReason(efi)],
        });
      }
      if (state === "absent") {
        findings.push(finding({
          severity: "info",
          code: "secureboot/bios",
          title: "Legacy BIOS boot",
          detail: "This system boots in legacy BIOS mode, so Secure Boot (a UEFI feature) does not apply. Modern UEFI firmware is required for Secure Boot; a TPM is separate hardware and not provided by a firmware upgrade.",
          evidence: "/sys/firmware/efi: absent",
          fix: null,
          confidence: "high",
        }));
        return checkOutcome("FINDINGS", { findings, requiredComplete: true });
      }
      // The EFI directory exists; continue with SecureBoot state sources below
      // rather than misreporting UEFI as legacy BIOS. The listing source itself
      // is still unreadable, so this cannot become a complete claim.
      efiListingUnreadable = true;
      efiUnreadableReason = efi.ok ? "SOURCE_UNREADABLE" : probeFailureReason(efi);
    }

    // Prefer mokutil's readable output; fall back to the raw efivar (its last
    // byte is 1 when Secure Boot is enabled, 0 when disabled).
    const mokText = mok.stdout || "";
    let sbEnabled = null;
    if (/SecureBoot\s+enabled/i.test(mokText)) sbEnabled = true;
    else if (/SecureBoot\s+disabled/i.test(mokText)) sbEnabled = false;
    else {
      const tokens = lines(sbVar.stdout).join(" ").trim().split(/\s+/).filter(Boolean);
      const last = Number(tokens[tokens.length - 1]);
      if (tokens.length > 0 && (last === 0 || last === 1)) sbEnabled = last === 1;
    }

    if (sbEnabled === true) {
      findings.push(finding({
        severity: "info",
        code: "secureboot/enabled",
        title: "Secure Boot is enabled",
        detail: "Secure Boot verifies the boot chain, which helps protect against tampering before the OS loads.",
        evidence: "SecureBoot enabled",
        fix: null,
        confidence: "high",
      }));
    } else if (sbEnabled === false) {
      // Disabled Secure Boot is a hardware/config choice, not a detected
      // fault — informational so it does not drag down the health score.
      findings.push(finding({
        severity: "info",
        code: "secureboot/disabled",
        title: "Secure Boot is disabled",
        detail: "Secure Boot is off, so firmware signature verification of the boot chain is not active. On most systems this is a firmware setting, not a Linux setting.",
        evidence: "SecureBoot disabled",
        fix: "Enable it in your firmware (BIOS/UEFI) settings. On shim/MOK systems, `sudo mokutil --enable-validation` requests validation on next boot but does not change the firmware setting itself.",
        confidence: "medium",
      }));
    }

    const tpmUnreadable = tpm.timedOut || tpm.truncated || tpm.missing;
    if (tpmUnreadable) {
      // Unknown is not "no TPM": keep the check partial instead of claiming
      // absence from a failed/timed-out probe.
    } else if (tpm.ok && tpm.stdout.trim() !== "") {
      findings.push(finding({
        severity: "info",
        code: "secureboot/tpm",
        title: "TPM is present",
        detail: "A Trusted Platform Module is available. It can be used to seal keys (for example a TPM-backed LUKS unlock) and support measured boot where firmware/OS measure boot components; whether it is configured was not checked.",
        evidence: "/sys/class/tpm/tpm0",
        fix: null,
        confidence: "high",
      }));
    } else {
      // A missing TPM is a hardware limitation, not a fault — informational.
      findings.push(finding({
        severity: "info",
        code: "secureboot/no-tpm",
        title: "No TPM detected",
        detail: "No TPM was found. A TPM can strengthen disk encryption and measured boot; LUKS itself does not require one.",
        evidence: "no /sys/class/tpm/tpm0",
        fix: "Enable the TPM in your firmware (BIOS/UEFI) settings, or add a discrete TPM module.",
        confidence: "medium",
      }));
    }

    if (sbEnabled === null) {
      return checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"], findings });
    }
    if (tpmUnreadable) {
      return checkOutcome("PARTIAL", { reasons: [probeFailureReason(tpm)], findings });
    }
    if (efiListingUnreadable) {
      return checkOutcome("PARTIAL", { reasons: [efiUnreadableReason], findings });
    }
    return checkOutcome("FINDINGS", { findings, requiredComplete: true });
  },
});
