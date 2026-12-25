// SPDX-License-Identifier: GPL-3.0-or-later
import { lines } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { pkgInstall } from "../distro.js";
import { detectContainer, checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Audio state: is a sound server (PipeWire or PulseAudio) running, and is
 * there a real output device? Silent on servers — a headless box has no
 * audio by design, so this check only applies to desktops and laptops.
 * Everything is read-only (pgrep / pactl), with graceful degradation when
 * pactl is missing.
 */
export const audio = defineCheck({
  id: "audio",
  title: "Audio (PipeWire / PulseAudio)",
  category: "hardware",
  appliesTo: ["desktop", "laptop"],
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:systemd-detect-virt --container + /.dockerenv,/run/.containerenv container markers",
    "cmd:pgrep -x pipewire && echo up || echo down",
    "cmd:pgrep -x pipewire-pulse && echo up || echo down",
    "cmd:pgrep -x pulseaudio && echo up || echo down",
    "cmd:command -v pactl 2>/dev/null && echo yes || echo no",
    "cmd:pactl list sinks short 2>/dev/null",
  ],
  optionalSources: [],
  async run(ctx) {
    const findings = [];
    // A container has no desktop sound session of its own; probing the host's
    // user processes would produce a false "no sound server" warning.
    const { inContainer, virtType } = await detectContainer(ctx);
    if (inContainer) {
      return checkOutcome("SKIPPED", {
        reasons: ["POLICY_SKIP"],
        findings: [finding({
          severity: "info",
          code: "audio/skipped",
          title: "Audio check skipped (container)",
          detail: "A container has no desktop audio session of its own, so a missing PipeWire/PulseAudio user server here does not mean the host has no sound. Run this check on the host desktop.",
          evidence: `container detected: ${virtType && virtType !== "none" ? virtType : "container marker"}`,
          fix: null,
          confidence: "high",
        })],
      });
    }
    const up = (res) => /^up\s*$/.test(res.stdout);
    const pipewire = await ctx.run("pgrep -x pipewire >/dev/null 2>&1 && echo up || echo down");
    const pwPulse = await ctx.run("pgrep -x pipewire-pulse >/dev/null 2>&1 && echo up || echo down");
    const pulse = await ctx.run("pgrep -x pulseaudio >/dev/null 2>&1 && echo up || echo down");
    const failedProbe = [pipewire, pwPulse, pulse].find((r) => r.missing || r.timedOut || r.truncated);
    if (failedProbe) {
      return checkOutcome("UNAVAILABLE", { reasons: [probeFailureReason(failedProbe)] });
    }
    const serverUp = up(pipewire) || up(pwPulse) || up(pulse);

    if (!serverUp) {
      const install = pkgInstall(ctx.dist, "pipewire pipewire-pulse wireplumber");
      findings.push(finding({
        severity: "medium",
        code: "audio/no-server",
        title: "No sound server is running",
        detail: "Neither PipeWire nor PulseAudio is running for this user, so applications in this session cannot play or record audio. This is usually a missing or disabled audio stack.",
        evidence: `pipewire: ${pipewire.stdout.trim()}\npipewire-pulse: ${pwPulse.stdout.trim()}\npulseaudio: ${pulse.stdout.trim()}`,
        fix: (ctx.dist?.init || "systemd") === "systemd"
          ? `${install}, then start it with \`systemctl --user enable --now pipewire pipewire-pulse wireplumber\`.`
          : `${install}, then start the PipeWire services for the session (there is no per-user systemd instance on this init system).`,
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    // A sound server is up. Is there a real output device? (auto_null is the
    // dummy sink PipeWire creates when nothing else exists.)
    const pactl = await ctx.run("command -v pactl >/dev/null 2>&1 && echo yes || echo no");
    if (!/^yes\s*$/.test(pactl.stdout)) {
      findings.push(finding({
        severity: "info",
        code: "audio/sinks-skipped",
        title: "Audio output devices not checked",
        detail: "A sound server is running, but `pactl` is not installed, so we could not verify there is a real output device.",
        evidence: "pactl: not found",
        fix: "Install `pulseaudio-utils` (or the package that provides `pactl` on your distro) if you want this check to verify output devices.",
        confidence: "high",
      }));
      return checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"], findings });
    }

    const sinks = await ctx.run("pactl list sinks short 2>/dev/null");
    if (!sinks.ok) {
      findings.push(finding({
        severity: "info",
        code: "audio/sinks-skipped",
        title: "Audio output devices not checked",
        detail: "A sound server is running, but `pactl list sinks` failed (often because the audio-server socket or XDG_RUNTIME_DIR is not reachable, e.g. under sudo). This is not evidence that no output device exists.",
        evidence: "pactl list sinks: failed",
        fix: "Run this check as the desktop user (not root), or check `pactl info` in the same session.",
        confidence: "medium",
      }));
      return checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"], findings });
    }
    const real = lines(sinks.stdout).filter((l) => !/auto_null/.test(l));
    if (real.length === 0) {
      findings.push(finding({
        severity: "medium",
        code: "audio/no-output",
        title: "No audio output device detected",
        detail: "A sound server is running, but no non-dummy output sink was listed — either only the dummy auto_null sink exists or the sink list is empty. Audio playback may be broken or routed to a missing device even though the daemon is up.",
        evidence: `sinks:\n${sinks.stdout.trim() || "(none)"}`,
        fix: "Check that a sound card exists (`lspci | grep -i audio`) and that its driver is loaded (`lsmod | grep snd`). If it is a USB device, try unplugging and replugging it.",
        confidence: "medium",
      }));
    } else {
      findings.push(finding({
        severity: "info",
        code: "audio/ok",
        title: "Audio output is available",
        detail: "A sound server is running and at least one non-dummy output sink is listed (virtual sinks also count; this does not prove a physical speaker is connected).",
        evidence: `sinks:\n${real.join("\n")}`,
        fix: null,
        confidence: "high",
      }));
    }
    return checkOutcome("FINDINGS", { findings, requiredComplete: true });
  },
});
