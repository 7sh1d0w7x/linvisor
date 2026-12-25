// SPDX-License-Identifier: GPL-3.0-or-later
import { lines, shq } from "../utils.js";
import { defineCheck } from "./define.js";
import { finding } from "../findings.js";
import { pkgInstall, svcCmd } from "../distro.js";
import { checkOutcome, probeFailureReason } from "./shared.js";

/**
 * Container runtimes: is Podman or Docker installed, and is it usable?
 * Podman is daemonless, so "usable" means `podman info` succeeds; Docker
 * needs its daemon running. Read-only checks only (command -v / systemctl
 * is-active / podman info), and non-systemd hosts are never guessed about.
 */
export const containers = defineCheck({
  id: "containers",
  title: "Container runtimes",
  category: "software",
  contractVersion: 1,
  detectionVersion: 1,
  requiredSources: [
    "cmd:command -v podman 2>/dev/null",
    "cmd:command -v docker 2>/dev/null",
    "cmd:systemctl is-active docker 2>/dev/null (when docker is installed)",
    "cmd:podman info (when podman is installed)",
    "cmd:podman/docker ps -a --format '{{.Names}} {{.Status}}' (when a runtime is ready)",
    "cmd:podman/docker inspect --format '{{.State.OOMKilled}}' <container> (only for containers exited with 137)",
  ],
  optionalSources: [],
  async run(ctx) {
    const findings = [];
    const install = (tool) => pkgInstall(ctx.dist, tool);

    const podmanRes = await ctx.run("command -v podman 2>/dev/null");
    const dockerRes = await ctx.run("command -v docker 2>/dev/null");
    if ([podmanRes, dockerRes].some((r) => r.missing || r.timedOut || r.truncated)) {
      return checkOutcome("UNAVAILABLE", {
        reasons: [probeFailureReason([podmanRes, dockerRes].find((r) => r.missing || r.timedOut || r.truncated))],
      });
    }
    const podmanPath = podmanRes.stdout.trim();
    const dockerPath = dockerRes.stdout.trim();

    if (!podmanPath && !dockerPath) {
      findings.push(finding({
        severity: "info",
        code: "containers/none",
        title: "No container runtime installed",
        detail: "Neither Podman nor Docker is installed. Containers are optional — install one if you want to run containerized applications.",
        evidence: "podman: not found\ndocker: not found",
        fix: `${install("podman")}. Podman is daemonless and works with rootless containers out of the box.`,
        confidence: "high",
      }));
      return checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }

    let incomplete = false;
    const ready = [];
    if (dockerPath) {
      const act = await ctx.run("systemctl is-active docker 2>/dev/null");
      const st = act.stdout.trim();
      if (act.ok && st === "active") {
        ready.push("docker");
      } else if (act.ok && st === "inactive") {
        findings.push(finding({
          severity: "medium",
          code: "containers/docker-stopped",
          title: "Docker daemon is not running",
          detail: "Docker is installed but its daemon is stopped, so `docker` commands fail. This is usually just a service that is not enabled at boot.",
          evidence: `docker: ${dockerPath}\nsystemctl docker: ${st}`,
          fix: `Start it with \`${svcCmd(ctx.dist, "enable-now", "docker")}\`.`,
          confidence: "high",
        }));
      } else {
        // "unknown" (non-systemd) or "failed" → do not speculate.
        incomplete = true;
      }
    }

    if (podmanPath) {
      const info = await ctx.run("podman info >/dev/null 2>&1 && echo ok || echo fail");
      if (/^ok\s*$/.test(info.stdout)) {
        ready.push("podman");
      } else {
        if (info.timedOut || info.missing || info.truncated) incomplete = true;
        findings.push(finding({
          severity: "medium",
          code: "containers/podman-failed",
          title: "Podman cannot run containers",
          detail: "`podman info` failed, so Podman cannot manage containers right now. This is usually a storage or user-namespace problem.",
          evidence: `podman: ${podmanPath}\npodman info: ${info.stdout.trim()}`,
          fix: "Inspect `podman info` output and `journalctl --user -n 50`, and make sure user namespaces are enabled (`sysctl kernel.unprivileged_userns_clone` on some distros).",
          confidence: "medium",
        }));
      }
    }

    if (ready.length > 0) {
      // Scan every container for ones that died or are stuck restarting — the
      // classic "green dashboard, dead service" trap. `ps -a` is read-only.
      const oom = [];
      const oomCandidates = [];
      const dead = [];
      const restarting = [];
      for (const rt of ready) {
        const res = await ctx.run(
          rt === "podman"
            ? "podman ps -a --format '{{.Names}} {{.Status}}' 2>/dev/null"
            : "docker ps -a --format '{{.Names}} {{.Status}}' 2>/dev/null"
        );
        if (!res.ok) { incomplete = true; continue; }
        for (const l of lines(res.stdout)) {
          const [name, ...rest] = l.split(/\s+/);
          if (!name) continue;
          const status = rest.join(" ");
          const exited = status.match(/Exited \((\d+)\)/);
          if (/restarting|backoff/i.test(status)) {
            restarting.push({ rt, name });
          } else if (exited) {
            const code = parseInt(exited[1], 10);
            // 128 + signal: 143 is SIGTERM and 130 is SIGINT — exactly what
            // `podman stop`, `systemctl stop` and an orderly shutdown send. A
            // container that stopped when it was told to stopped cleanly, and
            // this check is not a monitor: flagging it put a medium finding on
            // every machine with a deliberately stopped container.
            const deliberateStop = code === 143 || code === 130;
            // 137 is SIGKILL (128 + 9), NOT proof of an OOM kill: `podman
            // stop` that times out, `docker kill`, and a manual `kill -9` all
            // produce it too. Confirm the runtime's own OOM flag before
            // making a high-severity out-of-memory claim.
            if (code === 137) oomCandidates.push({ rt, name });
            else if (code !== 0 && !deliberateStop) dead.push({ rt, name, why: `exit ${code}` });
          } else if (/^created\b/i.test(status)) {
            dead.push({ rt, name, why: "created, never started" });
          }
        }
      }

      for (const candidate of oomCandidates) {
        const inspect = await ctx.run(
          candidate.rt === "podman"
            ? `podman inspect --format '{{.State.OOMKilled}}' ${shq(candidate.name)} 2>/dev/null`
            : `docker inspect --format '{{.State.OOMKilled}}' ${shq(candidate.name)} 2>/dev/null`
        );
        if (!inspect.ok || inspect.missing || inspect.timedOut || inspect.truncated) {
          // Could not confirm whether SIGKILL came from OOM: report the
          // incomplete evidence instead of inventing an OOM verdict.
          incomplete = true;
          continue;
        }
        const flag = inspect.stdout.trim().toLowerCase();
        if (flag === "true") oom.push(candidate);
        else if (flag !== "false") incomplete = true;
        // OOMKilled=false: SIGKILL came from a stop timeout, manual kill or
        // another external signal, not the OOM killer. Do not claim OOM.
      }

      if (oom.length > 0) {
        const oomNames = oom.map((o) => o.name);
        const first = oom[0];
        findings.push(finding({
          severity: "high",
          code: "containers/oom",
          title: `${oom.length} container${oom.length > 1 ? "s" : ""} killed by out-of-memory`,
          detail: `The container runtime marked these containers as OOM-killed (exit 137, SIGKILL): ${oomNames.join(", ")}. A container dying this way usually hit its memory limit or the host ran out of memory — check the limit and memory use rather than assuming an application code bug.`,
          evidence: oom.map((o) => `${o.name}\texit 137 · runtime OOMKilled=true`).join("\n"),
          fix: `Check memory pressure with \`${first.rt} stats\` / the host's memory monitor, then raise the container's memory limit or fix the leak. Logs: \`${first.rt} logs ${first.name}\`.`,
          confidence: "high",
        }));
      } else if (dead.length > 0) {
        const firstDead = dead[0];
        const created = dead.filter((d) => d.why.includes("created"));
        const exitedBad = dead.filter((d) => !d.why.includes("created"));
        const parts = [];
        if (exitedBad.length) parts.push(`These containers exited non-zero: ${exitedBad.map((d) => `${d.name} (${d.why})`).join(", ")}. Something inside them failed — a bad config, a missing volume, or a crash.`);
        if (created.length) parts.push(`These containers were created but never started: ${created.map((d) => d.name).join(", ")}.`);
        findings.push(finding({
          severity: "medium",
          code: "containers/dead",
          title: `${dead.length} container${dead.length > 1 ? "s" : ""} not running${created.length ? " / never started" : ""}`,
          detail: parts.join(" "),
          evidence: dead.map((d) => `${d.name}\t${d.why}`).join("\n"),
          fix: `Inspect with \`${firstDead.rt} logs ${firstDead.name}\` (if it ran), then start it with \`${firstDead.rt} start ${firstDead.name}\` once the cause is fixed.`,
          confidence: "high",
        }));
      } else if (restarting.length > 0) {
        const firstRestart = restarting[0];
        findings.push(finding({
          severity: "medium",
          code: "containers/restarting",
          title: `${restarting.length} container${restarting.length > 1 ? "s" : ""} stuck restarting`,
          detail: `These containers are in a restart loop: ${restarting.map((r) => r.name).join(", ")}. They keep crashing and the runtime keeps bringing them back — they are never actually up.`,
          evidence: restarting.map((r) => r.name).join("\n"),
          fix: `Find the crash with \`${firstRestart.rt} logs ${firstRestart.name}\` and fix the root cause (bad config, missing dependency, OOM).`,
          confidence: "high",
        }));
      }
    }

    if (ready.length > 0 && findings.length === 0) {
      findings.push(finding({
        severity: "info",
        code: "containers/ok",
        title: "Container runtimes are ready",
        detail: `${ready.join(" and ")} can run containers.`,
        evidence: `${ready.join(", ")}: usable`,
        fix: null,
        confidence: "high",
      }));
    }

    if (findings.length > 0) {
      return incomplete
        ? checkOutcome("PARTIAL", { findings, reasons: ["PARTIAL_EVIDENCE"] })
        : checkOutcome("FINDINGS", { findings, requiredComplete: true });
    }
    return incomplete
      ? checkOutcome("PARTIAL", { reasons: ["PARTIAL_EVIDENCE"] })
      : checkOutcome("UNAVAILABLE", { reasons: ["SOURCE_UNREADABLE"] });
  },
});
