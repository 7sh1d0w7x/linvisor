// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Evidence-contract tests for the remaining 25 legacy checks (batches 3–6:
 * network, security, hardware/graphics and data/rest).
 *
 * Isolated: deterministic command maps only; no host probes run.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import { maxMapCount } from "../src/checks/max-map-count.js";
import { fds } from "../src/checks/fds.js";
import { secureboot } from "../src/checks/secureboot.js";
import { luks } from "../src/checks/luks.js";
import { autologin } from "../src/checks/autologin.js";
import { certs } from "../src/checks/certs.js";
import { ports } from "../src/checks/ports.js";
import { network } from "../src/checks/network.js";
import { ntp } from "../src/checks/ntp.js";
import { wifi } from "../src/checks/wifi.js";
import { battery } from "../src/checks/battery.js";
import { gpu } from "../src/checks/gpu.js";
import { gpuErrors } from "../src/checks/gpu-errors.js";
import { gpuUsage } from "../src/checks/gpu-usage.js";
import { bluetooth } from "../src/checks/bluetooth.js";
import { wayland } from "../src/checks/wayland.js";
import { smart } from "../src/checks/smart.js";
import { hardware } from "../src/checks/hardware.js";
import { bringup } from "../src/checks/bringup.js";
import { audio } from "../src/checks/audio.js";
import { backup } from "../src/checks/backup.js";
import { fstrim } from "../src/checks/fstrim.js";
import { orphans } from "../src/checks/orphans.js";
import { boot } from "../src/checks/boot.js";
import { cache } from "../src/checks/cache.js";
import { suspend } from "../src/checks/suspend.js";
import { checkFingerprint } from "../src/assessment.js";
import { collectReport } from "../src/cli.js";
import { detectDistro } from "../src/distro.js";
import { loadThresholds } from "../src/thresholds.js";
import { SESSION_PROBE } from "../src/profile.js";

const BATCH = {
  "max-map-count": maxMapCount, fds, secureboot, luks, autologin, certs, ports,
  network, ntp, wifi, battery, gpu, "gpu-errors": gpuErrors, "gpu-usage": gpuUsage,
  bluetooth, wayland, smart, hardware, bringup, audio, backup, fstrim, orphans, boot, cache,
};
const BATCH_CHECKS = Object.values(BATCH);
const SYSTEM = { osRelease: { id: "fedora", id_like: "fedora" }, immutable: false, kind: "desktop" };
const PROFILE = { kind: "desktop", hasBattery: true, hasSession: true };

const NO_FAIL = { ok: false, code: 1, stdout: "", stderr: "" };
const ok = (stdout = "") => ({ ok: true, code: 0, stdout, stderr: "" });
const fail = (overrides = {}) => ({ ...NO_FAIL, ...overrides });

function mapRun(handler) {
  return async (cmd) => {
    const entry = handler[cmd] ?? handler[cmd.replaceAll("'", "")];
    if (entry === undefined) return NO_FAIL;
    if (entry && typeof entry === "object") return entry;
    return ok(String(entry));
  };
}
const ctxFor = (handler) => ({
  osRelease: { id: "fedora", id_like: "fedora" },
  dist: detectDistro({ id: "fedora", id_like: "fedora" }),
  thresholds: loadThresholds({}),
  run: typeof handler === "function" ? handler : mapRun(handler),
});
function collect(checks, handler) {
  return collectReport({
    checkIds: [], excludeCheckIds: [], checks, ignorePatterns: [], ignoreCodes: [],
    thresholds: loadThresholds({}),
    run: typeof handler === "function" ? handler : mapRun(handler),
    system: SYSTEM, profile: PROFILE, skipStaleIgnoreWarning: true,
  });
}

const AUTOLOGIN_CMD = autologin.requiredSources[0].replace(/^cmd:/, "");
const AMD_VRAM_CMD =
  "for d in /sys/class/drm/card*/device; do u=$(cat $d/mem_info_vram_used 2>/dev/null); t=$(cat $d/mem_info_vram_total 2>/dev/null); [ -n \"$u\" ] && [ -n \"$t\" ] && echo \"amd $u $t\"; done 2>/dev/null";
const GPU_ERR_PAT =
  "'NVRM: Xid|amdgpu.*ring .*timeout|amdgpu.*GPU reset|GPU reset failed|VM_L2_PROTECTION_FAULT|GPU HANG|i915.*(GPU HANG|resetting)'";
const GPU_ERR_J = `journalctl -k --since "-7 days" --no-pager -o short 2>/dev/null | grep -iE ${GPU_ERR_PAT} | tail -n 60`;
const GPU_ERR_D = `dmesg 2>/dev/null | grep -iE ${GPU_ERR_PAT} | tail -n 60`;
const COMPOSITOR_CMD =
  "pgrep -a -f 'kwin_[w]ayland|gnome-[s]hell|[s]way|[h]yprland|[r]iver|[w]ayfire|[l]abwc|[n]iri|cosmic-[c]omp|[m]utter|[w]eston|[c]age' 2>/dev/null | head -1";
const KD_CMD = 'journalctl -k --since "24 hours ago" --no-pager 2>/dev/null | grep -icE "deauthenticat|disassociat"';
const WPA_DEAUTH_CMD = 'journalctl -u wpa_supplicant --since "24 hours ago" --no-pager 2>/dev/null | grep -icE "deauthenticat|disassociated|CTRL-EVENT-DISCONNECTED"';
const TOP_FD_HOLDERS =
  'for p in /proc/[0-9]*; do n=$(ls "$p/fd" 2>/dev/null | wc -l); [ "$n" -gt 0 ] && echo "$n ${p##*/}"; done | sort -rn | head -3';
const BACKUP_TOOLS =
  'for t in borg restic rclone duplicity timeshift pika-backup backintime deja-dup; do command -v "$t" 2>/dev/null; done';
const BACKUP_TIMERS =
  "systemctl list-timers --all --no-pager 2>/dev/null | grep -iE 'backup|borg|restic|timeshift|snapper|pika|deja' | grep -oE '[A-Za-z0-9_.@-]+\\.timer' | sort -u";
const BOOT_KERNEL_CMD_ROOT = `journalctl -k --since "-7 days" --no-pager -o short 2>/dev/null | grep -iE "mce|machine check|hardware error|edac|corrected error|ecc error"`;
const BRINGUP_LOG_CMD = `journalctl -k -b --no-pager -o short 2>/dev/null | grep -iE "failed to load firmware|firmware load for|direct firmware load|unable to enumerate usb|device descriptor read|device not accepting address|maybe the usb cable is bad|cannot enable port"`;

function cleanRun(cmd) {
  const direct = cleanRunExact(cmd);
  if (direct !== NO_FAIL) return direct;
  const stripped = cmd.replaceAll("'", "");
  return stripped === cmd ? NO_FAIL : cleanRunExact(stripped);
}

function cleanRunExact(cmd) {
  if (cmd === "ls /sys/firmware/efi 2>/dev/null | head -1") return ok("efi\n");
  if (cmd === "od -An -tu1 /sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c 2>/dev/null") return ok("1\n");
  if (cmd === "ls /sys/class/tpm/tpm0 2>/dev/null") return ok("tpm0\n");
  if (cmd === "lsblk -o NAME,FSTYPE,TYPE -n 2>/dev/null") return ok("sda1 crypto_LUKS part\n");
  if (cmd === AUTOLOGIN_CMD) return ok("");
  if (cmd === "command -v openssl 2>/dev/null") return ok("/usr/bin/openssl\n");
  if (cmd === 'for d in /etc/letsencrypt/live/*/cert.pem; do [ -f "$d" ] && echo "$d"; done 2>/dev/null') return ok("");
  if (cmd === "ss -tlnH 2>/dev/null") return ok("");
  if (cmd === "command -v ip 2>/dev/null") return ok("/usr/sbin/ip\n");
  if (cmd === "ip -brief addr show 2>/dev/null") return ok("eth0 UP 192.0.2.10/24\n");
  if (cmd === "ip route show default 2>/dev/null") return ok("default via 192.0.2.1 dev eth0\n");
  if (cmd === "getent ahostsv4 kernel.org 2>&1 | head -1") return ok("192.0.2.20 STREAM kernel.org\n");
  if (cmd === "timedatectl show -p NTPSynchronized 2>/dev/null") return ok("NTPSynchronized=yes\n");
  if (cmd === "rfkill list wifi 2>/dev/null; rfkill list wlan 2>/dev/null") return ok("");
  if (cmd === "nmcli radio wifi 2>/dev/null; nmcli device status 2>/dev/null | grep -i wifi") return ok("");
  if (cmd === "lspci -nn 2>/dev/null | grep -iE 'network|wireless|wlan'") return ok("");
  if (cmd === "cat /proc/sys/vm/max_map_count 2>/dev/null") return ok("1048576\n");
  if (cmd === "cat /proc/sys/fs/file-nr 2>/dev/null") return ok("1000 0 100000\n");
  if (cmd === TOP_FD_HOLDERS) return ok("");
  if (cmd === "ls /sys/class/power_supply/ 2>/dev/null") return ok("AC\nBAT0\n");
  if (cmd === "cat /sys/class/power_supply/BAT0/type 2>/dev/null") return ok("Battery\n");
  if (cmd === "cat /sys/class/power_supply/BAT0/capacity 2>/dev/null") return ok("80\n");
  if (cmd === "cat /sys/class/power_supply/BAT0/status 2>/dev/null") return ok("Charging\n");
  if (cmd === "cat /sys/class/power_supply/BAT0/charge_full 2>/dev/null") return ok("5000000\n");
  if (cmd === "cat /sys/class/power_supply/BAT0/charge_full_design 2>/dev/null") return ok("5000000\n");
  if (cmd === "command -v lspci 2>/dev/null") return ok("/usr/bin/lspci\n");
  if (cmd === "lspci -nn 2>/dev/null | grep -iE 'vga|3d|display'") return ok("00:02.0 VGA compatible controller: Intel Corporation UHD Graphics\n");
  if (cmd === "lsmod 2>/dev/null | awk '{print $1}' | grep -iE '^(nvidia|nouveau|amdgpu|i915|xe)$'") return ok("i915\n");
  if (cmd === "ls /dev/dri/ 2>/dev/null") return ok("card0\n");
  if (cmd === "glxinfo -B 2>/dev/null | grep -i 'renderer string'") return NO_FAIL;
  if (cmd === "journalctl -k -n0 >/dev/null 2>&1" || cmd === "dmesg >/dev/null 2>&1") return ok("");
  if (cmd === GPU_ERR_J || cmd === GPU_ERR_D) return ok("");
  if (cmd === "command -v nvidia-smi 2>/dev/null") return ok("");
  if (cmd === AMD_VRAM_CMD) return ok("");
  if (cmd === "ls /sys/class/bluetooth 2>/dev/null") return ok("");
  if (cmd === SESSION_PROBE) return ok("3\n");
  if (cmd === "loginctl show-session 3 -p Type -p Desktop 2>/dev/null") return ok("Type=wayland\nDesktop=gnome\n");
  if (cmd === COMPOSITOR_CMD) return ok("1234 gnome-shell\n");
  if (cmd === "smartctl --scan 2>/dev/null") return ok("");
  if (cmd === BOOT_KERNEL_CMD_ROOT) return ok("");
  if (cmd === BRINGUP_LOG_CMD) return ok("");
  if (cmd === "lspci -nnk 2>/dev/null") return ok("");
  if (cmd === "pgrep -x pipewire >/dev/null 2>&1 && echo up || echo down") return ok("up\n");
  if (cmd === "pgrep -x pipewire-pulse >/dev/null 2>&1 && echo up || echo down") return ok("down\n");
  if (cmd === "pgrep -x pulseaudio >/dev/null 2>&1 && echo up || echo down") return ok("down\n");
  if (cmd === "command -v pactl >/dev/null 2>&1 && echo yes || echo no") return ok("yes\n");
  if (cmd === "pactl list sinks short 2>/dev/null") return ok("0\talsa_output.default\tRUNNING\n");
  if (cmd === BACKUP_TOOLS) return ok("/usr/bin/borg\n");
  if (cmd === "ls /etc/snapper/configs 2>/dev/null") return ok("");
  if (cmd === "[ -f /etc/timeshift/timeshift.json ] && echo configured") return ok("");
  if (cmd === BACKUP_TIMERS) return ok("borg-backup.timer\n");
  if (cmd === "command -v systemctl 2>/dev/null") return ok("/usr/bin/systemctl\n");
  if (cmd === "systemctl show borg-backup.timer -p LastTriggerUSec --value 2>/dev/null") return ok(String(Date.now() * 1000) + "\n");
  if (cmd === "cat /proc/uptime 2>/dev/null") return ok("100000.00 0\n");
  if (cmd === "systemd-detect-virt --container 2>/dev/null") return ok("");
  if (cmd === "test -f /.dockerenv -o -f /run/.containerenv && echo container 2>/dev/null") return ok("");
  if (cmd === "lsblk -dno NAME,ROTA 2>/dev/null") return ok("nvme0n1 0\n");
  if (cmd === "systemctl is-enabled fstrim.timer 2>/dev/null") return ok("enabled\n");
  if (cmd === "systemctl is-enabled btrfs-trim.timer 2>/dev/null") return ok("disabled\n");
  if (cmd === "grep -rl fstrim /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/cron.hourly /etc/periodic/weekly 2>/dev/null") return ok("");
  if (cmd === "findmnt -no OPTIONS -t ext4,xfs,btrfs,f2fs 2>/dev/null") return ok("");
  if (cmd === "dnf repoquery --unneeded --qf '%{name}' 2>/dev/null") return ok("");
  if (cmd === "df -P /boot 2>/dev/null") return ok("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda2 1000000 200000 800000 20% /boot\n");
  if (cmd === "ls /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/loader/entries/*.conf 2>/dev/null | head -1") return ok("/boot/grub2/grub.cfg\n");
  if (cmd === "test -d /boot 2>/dev/null && echo yes") return ok("yes\n");
  if (cmd === 'du -sb "$HOME/.cache" 2>/dev/null | cut -f1') return ok("100000000\n");
  if (cmd === 'du -sb "$HOME/.local/share/Trash" 2>/dev/null | cut -f1') return ok("0\n");
  if (cmd === 'du -sb "$HOME/.var/app"/*/cache 2>/dev/null') return ok("");
  return NO_FAIL;
}

test("legacy evidence: all 25 checks publish contract metadata and fingerprints", () => {
  assert.equal(Object.keys(BATCH).length, 25);
  for (const [id, c] of Object.entries(BATCH)) {
    assert.equal(c.id, id);
    assert.equal(c.contractVersion, 1, `${id} contractVersion`);
    assert.equal(c.detectionVersion, 1, `${id} detectionVersion`);
    assert.ok(Array.isArray(c.requiredSources) && c.requiredSources.length > 0, `${id} requiredSources`);
    assert.ok(Array.isArray(c.optionalSources), `${id} optionalSources`);
    assert.match(checkFingerprint(c), /^[0-9a-f]{32}$/);
  }
});

test("legacy evidence: all 25 checks together yield a COMPLETE FULL authoritative report", async () => {
  // Exercise all 25 checks directly on the clean fixture so profile-filtered
  // checks (server-only certs/ports/fds and laptop battery) are covered too.
  for (const [id, c] of Object.entries(BATCH)) {
    const out = await c.run(ctxFor(cleanRun));
    assert.ok(["PASS", "FINDINGS"].includes(out.state), `${id} clean fixture should be complete, got ${out.state}`);
    assert.equal(out.evidence.requiredComplete, true, `${id} requiredComplete`);
  }
  const report = await collect(BATCH_CHECKS, cleanRun);
  assert.deepEqual(report.checkErrors, []);
  assert.equal(report.assessment.status, "COMPLETE");
  assert.equal(report.assessment.scopeKind, "FULL");
  assert.equal(report.assessment.coverage, "FULL");
  assert.equal(report.assessment.counts.selected, 25);
  assert.equal(report.assessment.counts.notApplicable, 4);
  assert.equal(report.assessment.counts.completed, report.assessment.counts.applicable);
  assert.equal(report.verdict.authoritative, true);
  assert.equal(report.verdict.score, 100);
  for (const o of report.checkOutcomes) {
    assert.ok(["PASS", "FINDINGS", "NOT_APPLICABLE"].includes(o.state), `${o.check} should be complete, got ${o.state}`);
    if (o.state !== "NOT_APPLICABLE") assert.equal(o.evidenceComplete, true, `${o.check} evidenceComplete`);
  }
  for (const f of report.findings) assert.equal(f.provenance, "VERIFIED", `${f.code} provenance`);
});

test("network/ports evidence: missing tools and unreadable sources are explicit, partial firewall stays partial", async () => {
  const noIp = await ports.run(ctxFor({
    "ss -tlnH 2>/dev/null": fail({ code: 127, missing: true }),
  }));
  assert.equal(noIp.state, "UNAVAILABLE");
  assert.deepEqual(noIp.reasons.map((r) => r.code), ["MISSING_TOOL"]);
  assert.ok(noIp.findings.some((f) => f.code === "ports/skipped"));

  const exposedUnknownFw = await ports.run(ctxFor({
    "ss -tlnH 2>/dev/null": "LISTEN 0 128 0.0.0.0:3306 0.0.0.0:*\n",
    "systemctl is-active firewalld 2>/dev/null": "inactive\n",
    "systemctl is-active ufw 2>/dev/null": "inactive\n",
    "systemctl is-active nftables 2>/dev/null": "inactive\n",
    "command -v nft 2>/dev/null": "/usr/sbin/nft\n",
    "nft list ruleset 2>/dev/null": fail({ code: 1, stderr: "Operation not permitted" }),
  }));
  assert.equal(exposedUnknownFw.state, "PARTIAL");
  assert.equal(exposedUnknownFw.findings[0].severity, "medium");

  const noIpNet = await network.run(ctxFor({}));
  assert.equal(noIpNet.state, "UNAVAILABLE");
  assert.ok(noIpNet.findings.some((f) => f.code === "network/skipped"));

  const dnsFails = await network.run(ctxFor({
    "command -v ip 2>/dev/null": "/usr/sbin/ip\n",
    "ip -brief addr show 2>/dev/null": "eth0 UP 192.0.2.10/24\n",
    "ip route show default 2>/dev/null": "default via 192.0.2.1 dev eth0\n",
    "getent ahostsv4 kernel.org 2>&1 | head -1": "",
  }));
  assert.equal(dnsFails.state, "FINDINGS");
  assert.equal(dnsFails.evidence.requiredComplete, true);
  assert.ok(dnsFails.findings.some((f) => f.code === "network/dns"));

  const noGetent = await network.run(ctxFor({
    "command -v ip 2>/dev/null": "/usr/sbin/ip\n",
    "ip -brief addr show 2>/dev/null": "eth0 UP 192.0.2.10/24\n",
    "ip route show default 2>/dev/null": "default via 192.0.2.1 dev eth0\n",
    "getent ahostsv4 kernel.org 2>&1 | head -1": "/bin/sh: 1: getent: not found\n",
  }));
  assert.equal(noGetent.state, "UNAVAILABLE");
  assert.ok(noGetent.findings.some((f) => f.code === "network/skipped"));

  const ntpMissing = await ntp.run(ctxFor({
    "timedatectl show -p NTPSynchronized 2>/dev/null": fail({ code: 127, missing: true }),
  }));
  assert.equal(ntpMissing.state, "UNAVAILABLE");
  assert.ok(ntpMissing.findings.some((f) => f.code === "ntp/skipped"));

  const wifiAbsent = await wifi.run(ctxFor({
    "rfkill list wifi 2>/dev/null; rfkill list wlan 2>/dev/null": "",
    "nmcli radio wifi 2>/dev/null; nmcli device status 2>/dev/null | grep -i wifi": "",
    "lspci -nn 2>/dev/null | grep -iE 'network|wireless|wlan'": "",
  }));
  assert.equal(wifiAbsent.state, "FINDINGS");
  assert.equal(wifiAbsent.evidence.requiredComplete, true);
  assert.equal(wifiAbsent.findings[0].code, "wifi/no-adapter");
});

test("security/hardening evidence: BIOS BIOS/UEFI partial state, LUKS, autologin errors and certs skip", async () => {
  const bios = await secureboot.run(ctxFor({
    "ls /sys/firmware/efi 2>/dev/null | head -1": "",
    "test -d /sys/firmware/efi 2>/dev/null && echo present || echo absent": "absent\n",
  }));
  assert.equal(bios.state, "FINDINGS");
  assert.equal(bios.evidence.requiredComplete, true);
  assert.ok(bios.findings.some((f) => f.code === "secureboot/bios"));

  const sbPartial = await secureboot.run(ctxFor({
    "ls /sys/firmware/efi 2>/dev/null | head -1": "efi\n",
    "ls /sys/class/tpm/tpm0 2>/dev/null": "",
  }));
  assert.equal(sbPartial.state, "PARTIAL");
  assert.ok(sbPartial.findings.some((f) => f.code === "secureboot/no-tpm"));

  const noLsblk = await luks.run(ctxFor({}));
  assert.equal(noLsblk.state, "UNAVAILABLE");
  const emptyLsblk = await luks.run(ctxFor({ "lsblk -o NAME,FSTYPE,TYPE -n 2>/dev/null": "" }));
  assert.equal(emptyLsblk.state, "UNAVAILABLE");

  const autoErr = await autologin.run(ctxFor({
    [AUTOLOGIN_CMD]: fail({ code: 2 }),
  }));
  assert.equal(autoErr.state, "UNAVAILABLE");
  const autoClean = await autologin.run(ctxFor({ [AUTOLOGIN_CMD]: "" }));
  assert.equal(autoClean.state, "PASS");

  const certsMissing = await certs.run(ctxFor({}));
  assert.equal(certsMissing.state, "UNAVAILABLE");
  assert.ok(certsMissing.findings.some((f) => f.code === "certs/skipped"));
  const certsPartial = await certs.run(ctxFor({
    "command -v openssl 2>/dev/null": "/usr/bin/openssl\n",
    'for d in /etc/letsencrypt/live/*/cert.pem; do [ -f "$d" ] && echo "$d"; done 2>/dev/null': "",
    "ss -tlnH 2>/dev/null": fail({ code: 1 }),
  }));
  assert.equal(certsPartial.state, "PARTIAL");
});

test("hardware evidence: optional hardware absence is a complete observation; unreadable hardware stays incomplete", async () => {
  const noGpu = await gpu.run(ctxFor({
    "command -v lspci 2>/dev/null": "/usr/bin/lspci\n",
    "lspci -nn 2>/dev/null | grep -iE 'vga|3d|display'": "",
    "ls /dev/dri/ 2>/dev/null": "",
  }));
  assert.equal(noGpu.state, "FINDINGS");
  assert.equal(noGpu.evidence.requiredComplete, true);
  assert.ok(noGpu.findings.some((f) => f.code === "gpu/none"));
  const gpuMissing = await gpu.run(ctxFor({}));
  assert.equal(gpuMissing.state, "UNAVAILABLE");
  assert.deepEqual(gpuMissing.reasons.map((r) => r.code), ["MISSING_TOOL"]);

  const gpuErrorsUnreadable = await gpuErrors.run(ctxFor({}));
  assert.equal(gpuErrorsUnreadable.state, "UNAVAILABLE");
  assert.ok(gpuErrorsUnreadable.findings.some((f) => f.code === "gpu-errors/skipped"));

  const gpuUsageQueryFail = await gpuUsage.run(ctxFor({
    "command -v nvidia-smi 2>/dev/null": "/usr/bin/nvidia-smi\n",
    "nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader,nounits 2>/dev/null": fail({ code: 1 }),
  }));
  assert.equal(gpuUsageQueryFail.state, "UNAVAILABLE");

  const btNone = await bluetooth.run(ctxFor({ "ls /sys/class/bluetooth 2>/dev/null": "" }));
  assert.equal(btNone.state, "FINDINGS");
  assert.equal(btNone.evidence.requiredComplete, true);

  const waylandMissing = await wayland.run(ctxFor(async (cmd) => {
    if (cmd === SESSION_PROBE) return fail({ code: 127, missing: true });
    return NO_FAIL;
  }));
  assert.equal(waylandMissing.state, "UNAVAILABLE");

  const smartMissing = await smart.run(ctxFor({}));
  assert.equal(smartMissing.state, "UNAVAILABLE");
  const smartRoot = await smart.run(ctxFor({
    "smartctl --scan 2>/dev/null": "/dev/sda -d scsi # /dev/sda\n",
    "smartctl -H -c /dev/sda": fail({ code: 2, stdout: "Smartctl open device: /dev/sda failed: Permission denied\n" }),
  }));
  assert.equal(smartRoot.state, "PARTIAL");
  assert.deepEqual(smartRoot.reasons.map((r) => r.code), ["PERMISSION_DENIED"]);
  assert.ok(smartRoot.findings.some((f) => f.code === "smart/needs-root"));

  const hwUnreadable = await hardware.run(ctxFor({}));
  assert.equal(hwUnreadable.state, "UNAVAILABLE");
  assert.ok(hwUnreadable.findings.some((f) => f.code === "hardware/skipped"));

  const bringupPartial = await bringup.run(ctxFor({
    "lspci -nnk 2>/dev/null": "",
  }));
  assert.equal(bringupPartial.state, "PARTIAL");
  assert.ok(bringupPartial.findings.some((f) => f.code === "bringup/skipped"));

  const audioPartial = await audio.run(ctxFor({
    "pgrep -x pipewire >/dev/null 2>&1 && echo up || echo down": "up\n",
    "command -v pactl >/dev/null 2>&1 && echo yes || echo no": "yes\n",
    "pactl list sinks short 2>/dev/null": fail({ code: 1 }),
  }));
  assert.equal(audioPartial.state, "PARTIAL");
  assert.ok(audioPartial.findings.some((f) => f.code === "audio/sinks-skipped"));
});

test("data/rest evidence: policy skips, stale backups, missing tools and cache thresholds stay truthful", async () => {
  const backupUnknown = await backup.run(ctxFor({
    [BACKUP_TOOLS]: "/usr/bin/borg\n",
    "systemctl list-timers --all --no-pager 2>/dev/null | grep -iE 'backup|borg|restic|timeshift|snapper|pika|deja' | grep -oE '[A-Za-z0-9_.@-]+\\.timer' | sort -u": "",
    "command -v systemctl 2>/dev/null": fail(),
  }));
  assert.equal(backupUnknown.state, "PARTIAL");
  assert.ok(backupUnknown.findings.some((f) => f.code === "backup/unknown"));

  const backupTimestamp = await backup.run(ctxFor({
    [BACKUP_TOOLS]: "/usr/bin/borg\n",
    [BACKUP_TIMERS]: "borg-backup.timer\n",
    "command -v systemctl 2>/dev/null": "/usr/bin/systemctl\n",
    "systemctl show borg-backup.timer -p LastTriggerUSec --value 2>/dev/null": "Fri 2026-12-18 00:00:06 EET\n",
    "cat /proc/uptime 2>/dev/null": "100000.00 0\n",
  }));
  assert.equal(backupTimestamp.state, "FINDINGS");
  assert.equal(backupTimestamp.evidence.requiredComplete, true);
  assert.ok(backupTimestamp.findings.some((f) => f.code === "backup/ok"));

  const containerTrim = await fstrim.run(ctxFor({
    "test -f /.dockerenv -o -f /run/.containerenv && echo container 2>/dev/null": "container\n",
  }));
  assert.equal(containerTrim.state, "SKIPPED");
  assert.deepEqual(containerTrim.reasons.map((r) => r.code), ["POLICY_SKIP"]);
  assert.ok(containerTrim.findings.some((f) => f.code === "fstrim/skipped"));

  const trimMissing = await fstrim.run(ctxFor({}));
  assert.equal(trimMissing.state, "UNAVAILABLE");
  assert.ok(trimMissing.findings.some((f) => f.code === "fstrim/skipped"));

  const orphansFailed = await orphans.run(ctxFor({}));
  assert.equal(orphansFailed.state, "UNAVAILABLE");
  assert.deepEqual(orphansFailed.findings, []);
  const alpineCtx = ctxFor({});
  alpineCtx.dist = detectDistro({ id: "alpine", id_like: "" });
  assert.equal((await orphans.run(alpineCtx)).state, "SKIPPED");

  const bootAtomicCtx = ctxFor({});
  bootAtomicCtx.dist = detectDistro({ id: "bazzite", id_like: "fedora", variant: "kinoite" });
  const bootAtomic = await boot.run(bootAtomicCtx);
  assert.equal(bootAtomic.state, "NOT_APPLICABLE");
  assert.deepEqual(bootAtomic.reasons.map((r) => r.code), ["NOT_APPLICABLE_ATOMIC"]);
  const bootNoBoot = await boot.run(ctxFor({}));
  assert.equal(bootNoBoot.state, "SKIPPED");

  const cacheFail = await cache.run(ctxFor({}));
  assert.equal(cacheFail.state, "UNAVAILABLE");
  const cacheLarge = await cache.run(ctxFor({
    'du -sb "$HOME/.cache" 2>/dev/null | cut -f1': "12000000000\n",
    'du -sb "$HOME/.local/share/Trash" 2>/dev/null | cut -f1': "0\n",
  }));
  assert.equal(cacheLarge.state, "FINDINGS");
  assert.equal(cacheLarge.evidence.requiredComplete, true);
  assert.equal(cacheLarge.findings.find((f) => f.code === "cache/large").severity, "medium");

  const mmcMissing = await maxMapCount.run(ctxFor({}));
  assert.equal(mmcMissing.state, "UNAVAILABLE");
  const fdsPartial = await fds.run(ctxFor({ [TOP_FD_HOLDERS]: "" }));
  assert.equal(fdsPartial.state, "PARTIAL");
});

test("regression: suspend treats journalctl -g no-match separators as clean, not unreadable", async () => {
  const ctx = ctxFor({
    'journalctl -g "system-sleep.*failed" --since "-7 days" --no-pager -o short 2>/dev/null': {
      ok: false, code: 1, stdout: "-- Boot abc --\n-- Boot def --\n-- No entries --\n", stderr: "",
    },
  });
  const out = await suspend.run(ctx);
  assert.equal(out.state, "PASS");
  assert.equal(out.evidence.requiredComplete, true);
});
