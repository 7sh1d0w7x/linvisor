// SPDX-License-Identifier: GPL-3.0-or-later
import { journalLines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { classifyHardwareLine, kernelLogSource, checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Checks the kernel log for hardware errors: machine check exceptions (MCE —
 * uncorrected, serious) and corrected ECC/memory errors (EDC — the hardware
 * caught and fixed a bit flip, which repeated often means a failing DIMM).
 * Read-only; same journalctl separator filtering as the other log checks.
 */

export const hardware = defineCheck({
  id: "hardware",
  title: "Hardware errors (MCE/ECC)",
  category: "hardware",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:journalctl -k -n0 >/dev/null 2>&1 || dmesg >/dev/null 2>&1 (kernel log readability)",
    "cmd:journalctl -k --since \"-7 days\" --no-pager -o short 2>/dev/null | grep -iE \"mce|machine check|hardware error|edac|corrected error|ecc error\"",
    "cmd:dmesg 2>/dev/null | grep -iE \"mce|machine check|hardware error|edac|corrected error|ecc error\" (dmesg fallback when journalctl is unreadable)",
  ],
  optionalSources: [],
  async run(ctx) {
    const findings = [];

    // Two different questions: "is there a kernel log I can read" and "does it
    // contain anything worth classifying". The content grep below exits 1 when
    // nothing matches, so its status means "found something", not "could read
    // the log" — and using it as the readability gate made the healthy case
    // silent on a machine with no MCE/EDAC line at all.
    const logSource = await kernelLogSource(ctx);
    if (!logSource) {
      findings.push(finding({
        severity: "info",
        code: "hardware/skipped",
        title: "Hardware error check skipped",
        detail: "Neither `journalctl` nor `dmesg` is readable (this is not a systemd system, or kernel logs are restricted), so the kernel log could not be read for MCE/ECC errors.",
        evidence: "journalctl: not readable · dmesg: not readable",
        fix: null,
        confidence: "high",
      }));
      return checkOutcome("UNAVAILABLE", { reasons: ["SOURCE_UNREADABLE"], findings });
    }

    // The shell grep is deliberately wide (it is one cheap read): the words
    // "mce" and "edac" are also carried by routine boot lines, so the
    // classification happens in JS where a benign line can be rejected instead
    // of becoming a finding. See classifyHardwareLine. Read from the source
    // that actually passed the readability probe: a dmesg-only host must not
    // skip journalctl content and still claim "no hardware errors".
    const contentCmd = logSource === "dmesg"
      ? 'dmesg 2>/dev/null | grep -iE "mce|machine check|hardware error|edac|corrected error|ecc error"'
      : 'journalctl -k --since "-7 days" --no-pager -o short 2>/dev/null | grep -iE "mce|machine check|hardware error|edac|corrected error|ecc error"';
    const ker = await ctx.run(contentCmd);
    if (ker.timedOut || ker.truncated || ker.missing || (!ker.ok && ker.code !== 1)) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(ker)] });
    }
    const all = journalLines(ker.stdout, { tail: 40 });
    const mceLines = all.filter((l) => classifyHardwareLine(l) === "mce").slice(-5);
    const edcAll = all.filter((l) => classifyHardwareLine(l) === "ecc");
    const edcLines = edcAll.slice(-5);

    if (mceLines.length > 0) {
      findings.push(finding({
        severity: "high",
        code: "hardware/mce",
        title: "Machine check exceptions detected",
        detail: "The kernel recorded machine check exceptions — uncorrected hardware errors. These are a strong sign of failing CPU, memory, or a motherboard issue, and they can corrupt data.",
        evidence: mceLines.join("\n"),
        fix: "Back up your data now, then test the hardware: run a memory test (e.g. Memtest86+ from your boot menu) and check the CPU temperature and cooling. If the errors persist, replace the suspect component.",
        confidence: "high",
      }));
    } else if (edcLines.length > 0) {
      // EDAC reports three very different situations with the same vocabulary.
      // A UE went uncorrected (data loss). Repeated CEs mean a DIMM is going.
      // One CE in a week is ECC doing its job, and our own detail said so
      // while the severity disagreed: it dropped 8 points for normal
      // operation, the kind of grading that teaches people to stop reading.
      const uncorrectedLines = edcAll.filter((l) => /\bUE\b|uncorrected|unrecoverable/i.test(l));
      const uncorrected = uncorrectedLines.length > 0;
      const repeated = edcAll.length >= 2;
      findings.push(finding({
        severity: uncorrected ? "high" : repeated ? "medium" : "info",
        code: "hardware/ecc",
        title: uncorrected
          ? "Uncorrected memory errors (ECC)"
          : repeated
            ? "Repeated corrected memory errors (ECC)"
            : "A corrected memory error (ECC)",
        detail: uncorrected
          ? "The memory controller reported an uncorrected error: a bit flip it could not fix. Whatever that memory held was wrong, and the module is the suspect. Treat this as data loss, not as a warning to watch."
          : repeated
            ? "The memory controller corrected several bit-flip errors in the recent log window. ECC handled them, but repeated errors can point to a memory module that is starting to fail, so a memory test is worth doing."
            : "The memory controller corrected one bit-flip error in the recent log window. A single one is ECC doing its job, not a fault. It is listed so you can see it if it starts repeating.",
        evidence: (uncorrected ? uncorrectedLines.slice(-5) : edcLines).join("\n"),
        fix: uncorrected
          ? "Back up your data now. Run a memory test (Memtest86+ from your boot menu), reseat the suspect DIMM, and replace it if the test fails."
          : repeated
            ? "Test the memory (Memtest86+), then reseat or replace the suspect DIMM."
            : null,
        confidence: uncorrected ? "high" : "medium",
      }));
    } else {
      findings.push(finding({
        severity: "info",
        code: "hardware/ok",
        title: "No hardware errors logged",
        detail: "No machine check exceptions or corrected memory errors were found in the recent kernel log (journal for 7 days, or dmesg fallback).",
        evidence: logSource === "dmesg"
          ? "dmesg: mce: none · edac/ecc: none"
          : "mce: none · edac/ecc: none",
        fix: null,
        confidence: "high",
      }));
    }

    return checkOutcome("FINDINGS", { findings, requiredComplete: true });
  },
});
