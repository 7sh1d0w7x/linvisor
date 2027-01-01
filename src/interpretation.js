// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Evidence-based finding interpretation.
 *
 * This module does not diagnose anything: it never probes the system and never
 * invents a cause. It turns the evidence a check already returned into a
 * stable, additive public shape: observed vs expected state, potential impact,
 * investigation guidance, verification steps, known limitations and a
 * traceable recommendation. Every field is either supported by the finding's
 * own code/evidence/outcome or explicitly marked unknown.
 */
import { planFixes } from "./fix.js";

export const INTERPRETATION_VERSION = 1;

const G = (expected, impact, investigate, verify, limits = []) => ({
  expected,
  impact,
  investigate,
  verify,
  limits,
});

/**
 * Curated interpretation for codes where the expected state or practical
 * consequence is defined by the check itself. Missing entries fall back to
 * conservative, evidence-bounded guidance below — never to an invented cause.
 */
export const FINDING_GUIDANCE = {
  "memory/low": G(
    "Available memory stays above the configured warning threshold.",
    "Low available RAM can cause swapping, latency spikes, or out-of-memory kills.",
    "Inspect the evidence and review the processes using the most memory before closing or restarting anything.",
    "Re-run `linvisor --check memory` and confirm MemAvailable is back above the threshold.",
    ["Memory pressure is a snapshot; a transient spike can look different on the next run."],
  ),
  "processes/warn": G(
    "No single application consumes a disproportionate share of available memory.",
    "A large memory consumer can crowd out other work and lead to swapping or OOM kills.",
    "Identify the application in the evidence and decide whether its memory use is expected for the workload.",
    "Re-run `linvisor --check processes` after closing or restarting the application or adjusting its limits.",
  ),
  "processes/high": G(
    "No single application consumes a disproportionate share of available memory.",
    "A large memory consumer can crowd out other work and lead to swapping or OOM kills.",
    "Identify the application in the evidence and inspect its memory use before stopping it.",
    "Re-run `linvisor --check processes` after the application is closed or its memory use is reduced.",
  ),
  "zram/full": G(
    "Compressed swap usage stays within healthy limits.",
    "Full swap/zram can leave the system with no room for anonymous memory and cause stalls or OOM kills.",
    "Review memory consumers and swap pressure before resizing zram or adding RAM.",
    "Re-run `linvisor --check zram` and confirm compressed swap usage is below the threshold.",
  ),
  "load/overloaded": G(
    "System load and pressure stay within the configured thresholds.",
    "Sustained load can make interactive work slow and delay services that need CPU time.",
    "Check which processes are running and whether the load is CPU, memory or I/O related using the evidence and PSI values.",
    "Re-run `linvisor --check load` after the workload settles and confirm load and pressure return below threshold.",
  ),
  "disk/full": G(
    "Filesystems stay below the configured usage threshold with free space remaining.",
    "A full filesystem can make writes fail, interrupt services and prevent logins or updates.",
    "Identify the filesystem in the evidence, then inspect the largest consumers with read-only commands before deleting anything.",
    "Re-run `linvisor --check disk` and confirm usage is below the threshold and writes succeed.",
    ["Usage is point-in-time; check whether growth is temporary or a persistent trend."],
  ),
  "inodes/full": G(
    "Filesystems keep free inodes as well as free space.",
    "Running out of inodes prevents new files from being created even when disk space remains.",
    "Identify the filesystem in the evidence and look for directories with large numbers of small files before removing anything.",
    "Re-run `linvisor --check inodes` and confirm inode usage is below the threshold with free inodes remaining.",
  ),
  "fs/io-errors": G(
    "The kernel log reports no filesystem I/O errors.",
    "Filesystem I/O errors can precede data loss or indicate failing storage.",
    "Read the kernel log evidence, check SMART/storage health and make sure important data is backed up before further writes.",
    "Re-run `linvisor --check fs` and confirm the kernel log no longer records the I/O error.",
    ["Evidence is limited to the kernel-log window the check can read."],
  ),
  "fs/btrfs-errors": G(
    "The kernel log reports no Btrfs errors.",
    "Btrfs errors can indicate filesystem corruption or failing storage.",
    "Read the kernel evidence, check the filesystem and device health, and ensure backups are current.",
    "Re-run `linvisor --check fs` and confirm new Btrfs errors are no longer logged.",
  ),
  "fs/readonly-remount": G(
    "Filesystems remain writable and are not remounted read-only.",
    "A read-only remount usually means the kernel detected a serious filesystem fault and protected data by stopping writes.",
    "Back up important data first, then inspect kernel logs and filesystem/device health before rebooting or repairing.",
    "Re-run `linvisor --check fs` after addressing the cause and confirm no read-only remount is reported.",
  ),
  "raid/degraded": G(
    "RAID arrays and storage pools report healthy/online members with redundancy intact.",
    "A degraded array has lost redundancy; another device failure can cause data loss.",
    "Identify the array or pool in the evidence, inspect its status with the storage tool, and verify backups before replacing hardware.",
    "Re-run `linvisor --check raid` and confirm the array or pool is healthy with all members online.",
  ),
  "raid/rebuilding": G(
    "Arrays and pools are not rebuilding or resilvering.",
    "A rebuild increases I/O load and leaves redundancy at risk until it completes.",
    "Monitor rebuild progress and avoid unnecessary disk stress; check device health in the evidence.",
    "Re-run `linvisor --check raid` and confirm the rebuild has completed and the array is healthy.",
  ),
  "smart/failing": G(
    "SMART health assessment reports PASSED for every inspected device.",
    "A drive reporting failing health can lose data without warning.",
    "Identify the device in the evidence, copy important data now, and inspect SMART attributes or vendor diagnostics.",
    "Re-run `linvisor --check smart` and confirm the device no longer reports failing health.",
    ["SMART is predictive, not a guarantee; a drive can still fail after a PASSED result."],
  ),
  "hardware/mce": G(
    "The kernel log contains no machine-check exceptions.",
    "Uncorrected machine-check exceptions indicate hardware faults that can corrupt data or crash the system.",
    "Review the MCE evidence, preserve logs, and check cooling, memory and CPU hardware diagnostics.",
    "Re-run `linvisor --check hardware` and confirm no new MCE records appear.",
    ["Logged events are limited to the kernel-log window and firmware behavior."],
  ),
  "hardware/ecc": G(
    "No uncorrected ECC memory errors are reported; corrected errors are monitored separately.",
    "Uncorrected ECC errors indicate memory corruption and risk data loss.",
    "Identify whether the evidence reports corrected or uncorrected errors, then check memory diagnostics and hardware support.",
    "Re-run `linvisor --check hardware` and confirm no new uncorrected ECC events appear.",
  ),
  "thermal/hot": G(
    "Temperatures stay below the configured hot threshold.",
    "Sustained high temperatures can throttle performance, shut down the machine or shorten hardware life.",
    "Check the reported sensor evidence, airflow and cooling hardware before running heavy work.",
    "Re-run `linvisor --check thermal` after cooling is restored and confirm temperatures are below the threshold.",
  ),
  "thermal/warm": G(
    "Temperatures stay below the configured warm threshold.",
    "Elevated temperatures can lead to throttling and reduced performance.",
    "Check the reported sensor evidence, dust/airflow and whether the workload is sustained.",
    "Re-run `linvisor --check thermal` and confirm temperatures return below the threshold.",
  ),
  "thermal/throttle": G(
    "The kernel log reports no CPU throttling events in the inspected window.",
    "Throttling protects hardware by reducing performance and can indicate cooling or power limits.",
    "Review the throttling evidence and check cooling, workload and firmware power settings.",
    "Re-run `linvisor --check thermal` and confirm new throttling events are not logged.",
  ),
  "journald/large": G(
    "The system journal stays within the configured size threshold.",
    "An oversized journal consumes disk space and can make log queries slower.",
    "Review journal retention settings and the evidence before vacuuming old entries.",
    "Re-run `linvisor --check journald` and confirm the journal is below the threshold.",
    ["Vacuuming removes older entries; preserve any logs you still need first."],
  ),
  "services/failed": G(
    "No systemd units are in a failed state.",
    "Failed units can leave services, timers or login helpers unavailable.",
    "Identify the failed units in the evidence, read their logs and status before resetting or restarting them.",
    "Re-run `linvisor --check services` and confirm the units are no longer failed.",
    ["Resetting a failed mark does not fix the underlying service failure."],
  ),
  "services/restart-loop": G(
    "No systemd units are stuck in an automatic restart loop.",
    "A restart loop can consume CPU and keep a service unavailable.",
    "Identify the looping unit, read its recent logs and fix the underlying cause before restarting it.",
    "Re-run `linvisor --check services` and confirm the unit is running without further restarts.",
  ),
  "timers/broken": G(
    "Enabled systemd timers have valid schedules and are not broken.",
    "A broken timer can silently stop scheduled maintenance, backups or updates.",
    "Inspect the timer's last/next run, conditions and unit logs before re-enabling or starting it.",
    "Re-run `linvisor --check timers` and confirm the timer has a valid next run.",
  ),
  "suspend/failed": G(
    "No system-sleep hooks failed in the inspected window.",
    "A failing suspend hook can leave the machine unable to sleep or resume cleanly.",
    "Read the hook failure evidence and inspect the responsible script/service before retrying suspend.",
    "Re-run `linvisor --check suspend` after the hook is fixed and confirm no new failures appear.",
  ),
  "journal/errors": G(
    "Recent system logs contain no unexpected error-level entries.",
    "Repeated errors can indicate a failing service or hardware problem.",
    "Read the logged units/messages in the evidence and inspect the relevant service or device.",
    "Re-run `linvisor --check journal` and confirm the error entries stop appearing.",
  ),
  "containers/oom": G(
    "Containers are not being killed by the kernel out-of-memory killer.",
    "OOM-killed containers stop unexpectedly and may indicate a memory limit or leak.",
    "Inspect the container logs, memory limit and workload usage before raising the limit or restarting it.",
    "Re-run `linvisor --check containers` and confirm the container runs without new OOM kills.",
  ),
  "containers/dead": G(
    "Container runtime is running and containers are not unexpectedly dead or restarting.",
    "Dead containers may mean the runtime stopped or the workload failed.",
    "Read the container logs and runtime status in the evidence before restarting anything.",
    "Re-run `linvisor --check containers` and confirm the affected container is running normally.",
  ),
  "containers/restarting": G(
    "Containers are not stuck in a restart loop.",
    "A restart loop keeps a workload unavailable and can consume resources.",
    "Read the container logs and inspect its configuration/health check before restarting it.",
    "Re-run `linvisor --check containers` and confirm the restart count stays stable.",
  ),
  "containerdisk/high": G(
    "Container image and build-cache storage stays within healthy limits.",
    "Large container storage consumes disk space and can crowd out other data.",
    "Inspect which images, containers or build caches use the space before pruning anything.",
    "Re-run `linvisor --check containerdisk` and confirm storage drops below the threshold.",
    ["Pruning removes unused images and caches; confirm nothing needed will be deleted first."],
  ),
  "crash/coredumps": G(
    "No crash coredumps were recorded in the inspected window.",
    "Repeated crashes can point to a failing application, driver or hardware.",
    "Identify the crashing executable in the evidence and inspect its logs or crash details.",
    "Re-run `linvisor --check crash` and confirm no new coredumps appear.",
  ),
  "crash/panic": G(
    "The kernel log contains no panic or oops events.",
    "A kernel panic or oops indicates a serious kernel, driver or hardware fault.",
    "Review the panic/oops evidence, recently changed hardware or drivers, and preserve logs.",
    "Re-run `linvisor --check crash` after the cause is addressed and confirm no new panic events appear.",
  ),
  "crash/reboots": G(
    "The machine is not experiencing unexplained frequent reboots.",
    "Frequent unexplained reboots can indicate crashes, power problems or failing hardware.",
    "Compare the reboot evidence with maintenance windows and inspect crash/power logs.",
    "Re-run `linvisor --check crash` and confirm the reboot count returns to the expected pattern.",
  ),
  "packages/broken": G(
    "The package database is consistent and package-manager checks report no errors.",
    "A broken package database can block installs, updates and repairs.",
    "Review the package-manager error evidence and inspect the affected packages before running a repair command.",
    "Re-run `linvisor --check packages` and confirm the package manager reports no errors.",
  ),
  "packages/locked": G(
    "No package-manager lock is held by a stuck process.",
    "A lingering package-manager process can block updates or installs.",
    "Inspect the PID and command in the evidence before deciding whether the process is still doing legitimate work.",
    "Re-run `linvisor --check packages` and confirm the lock is released.",
    ["Do not kill a package process while it is still updating packages."],
  ),
  "updates/pending": G(
    "Installed packages are current with the available updates for the configured repositories.",
    "Pending updates can include security fixes and stability improvements.",
    "Review the pending package count and release notes, then schedule the update when convenient.",
    "Re-run `linvisor --check updates` and confirm the pending count is zero.",
    ["The count depends on the last package-index refresh and may be stale until metadata is refreshed."],
  ),
  "firmware/pending": G(
    "Firmware is current according to fwupd.",
    "Pending firmware updates can fix hardware security or stability issues, though some updates need a reboot.",
    "Review the device list and release notes in the evidence before updating firmware.",
    "Re-run `linvisor --check firmware` and confirm no pending updates remain.",
    ["Firmware updates can require a reboot and carry device-specific risks; do not interrupt them."],
  ),
  "flatpak/pending": G(
    "Flatpak applications and runtimes have no pending updates.",
    "Pending Flatpak updates can include bug and security fixes for sandboxed apps.",
    "Review the pending applications in the evidence before updating.",
    "Re-run `linvisor --check flatpak` and confirm pending updates are cleared.",
  ),
  "snap/pending": G(
    "Snap packages have no pending refreshes.",
    "Pending Snap updates can include security and stability fixes.",
    "Review the pending snaps in the evidence before refreshing.",
    "Re-run `linvisor --check snap` and confirm pending refresh counts are cleared.",
  ),
  "snap/no-timer": G(
    "Snap refresh scheduling is enabled and healthy.",
    "Without a refresh timer, installed snaps may not receive updates automatically.",
    "Check the snap refresh timer state and snapd logs before enabling or restarting the timer.",
    "Re-run `linvisor --check snap` and confirm the refresh timer is active.",
  ),
  "reboot/required": G(
    "No reboot is pending due to a newer kernel or update markers.",
    "A pending reboot may mean security updates are not active yet.",
    "Save open work and choose a safe time to reboot; on servers verify console or remote access first.",
    "Re-run `linvisor --check reboot` after rebooting and confirm no reboot is required.",
    ["Rebooting interrupts sessions and services; LinVisor never schedules or performs it automatically."],
  ),
  "ssh/root-login": G(
    "SSH does not permit direct root login.",
    "Direct root SSH access makes credential attacks and accidental lockouts more damaging.",
    "Review the effective sshd configuration in the evidence and confirm console access before changing it.",
    "Re-run `linvisor --check ssh` and confirm the effective setting no longer permits root login.",
    ["The reported config may be on-disk; a running sshd may need a safe reload to apply changes."],
  ),
  "ssh/root-password": G(
    "SSH does not permit password authentication for root.",
    "Password-based root SSH access is a high-risk remote exposure.",
    "Review the effective sshd configuration in the evidence and confirm you have key-based or console access before changing it.",
    "Re-run `linvisor --check ssh` and confirm effective root password login is disabled.",
    ["The reported config may be on-disk; a running sshd may need a safe reload to apply changes."],
  ),
  "security/autologin": G(
    "Automatic graphical login is disabled.",
    "Automatic login gives anyone with physical access the signed-in desktop session.",
    "Identify the display manager/configuration in the evidence and confirm the change will not lock out the account.",
    "Re-run `linvisor --check autologin` and confirm automatic login is disabled.",
  ),
  "security/no-firewall": G(
    "A host firewall is active and verified where the platform provides one.",
    "Without a firewall, locally listening services may be reachable from the network.",
    "Review the listening services and the network this machine uses; enabling a firewall is a system-specific decision.",
    "Re-run `linvisor --check security` and confirm the firewall is active if one is intended to be enabled.",
    ["This observation does not prove the machine is reachable from the internet and does not scan remote ports."],
  ),
  "ports/exposed-risky": G(
    "No risky network service is listening on a non-loopback address without a verified firewall.",
    "A reachable service can expose an attack surface on the local network or internet.",
    "Review the service, bind address and listening evidence; restrict or firewall it if not intended.",
    "Re-run `linvisor --check ports` and confirm the service is no longer exposed.",
  ),
  "certs/critical": G(
    "TLS certificates are valid and not near expiry.",
    "An expiring or expired certificate can break HTTPS access for users.",
    "Identify the certificate and service in the evidence, then check the renewal mechanism.",
    "Re-run `linvisor --check certs` and confirm the certificate is valid with a healthy expiry window.",
  ),
  "certs/expiring": G(
    "TLS certificates remain valid beyond the renewal warning window.",
    "An expiring certificate can break HTTPS access if renewal fails.",
    "Inspect the certificate expiry and renewal logs in the evidence before renewing.",
    "Re-run `linvisor --check certs` and confirm the certificate expiry moves beyond the warning window.",
  ),
  "network/no-route": G(
    "At least one default route is present and reachable.",
    "Without a default route the machine cannot reach other networks or the internet.",
    "Review the interface and route evidence, then check link and network configuration.",
    "Re-run `linvisor --check network` and confirm a default route is present.",
    ["Changing network settings can interrupt remote sessions."],
  ),
  "network/dns": G(
    "DNS resolution succeeds for the probe target.",
    "DNS failures make hostnames and many online services unreachable.",
    "Review `/etc/resolv.conf` and the resolver/connection evidence before changing DNS settings.",
    "Re-run `linvisor --check network` and confirm DNS resolution succeeds.",
  ),
  "network/dns-slow": G(
    "DNS queries resolve within the warning threshold.",
    "Slow DNS adds latency to network connections.",
    "Review the DNS servers and resolver configuration in the evidence.",
    "Re-run `linvisor --check network` and confirm query latency returns below the threshold.",
  ),
  "network/conntrack": G(
    "Netfilter connection tracking stays below the configured threshold.",
    "A full conntrack table drops new connections.",
    "Review the count/limit evidence and investigate high-connection workloads before raising limits.",
    "Re-run `linvisor --check network` and confirm conntrack usage is below the threshold.",
  ),
  "ntp/unsynced": G(
    "The system clock is synchronized by an NTP service.",
    "An unsynchronized clock can break authentication, certificates and logs.",
    "Inspect the time-sync service state in the evidence and check whether an NTP daemon is available.",
    "Re-run `linvisor --check ntp` and confirm time synchronization is active.",
  ),
  "ntp/pending": G(
    "The system clock is synchronized with an NTP source.",
    "A pending time sync can leave the clock inaccurate for authentication and logs.",
    "Check the NTP service status and network reachability in the evidence.",
    "Re-run `linvisor --check ntp` and confirm sync completes.",
  ),
  "wifi/blocked": G(
    "WiFi radio is not blocked by rfkill.",
    "A blocked WiFi radio prevents wireless connectivity.",
    "Check the rfkill state in the evidence and confirm unblocking WiFi is intended.",
    "Re-run `linvisor --check wifi` and confirm the radio is no longer blocked.",
  ),
  "wifi/disabled": G(
    "NetworkManager WiFi radio is enabled.",
    "Disabled WiFi leaves wireless networks unavailable.",
    "Confirm WiFi is intended to be enabled on this machine before turning the radio on.",
    "Re-run `linvisor --check wifi` and confirm WiFi is enabled and connected.",
  ),
  "wifi/deauth": G(
    "The WiFi link is stable without repeated deauthentication events.",
    "Repeated disconnects make the network unusable and can indicate signal or driver issues.",
    "Check the deauth counts and signal/driver evidence before changing AP or driver settings.",
    "Re-run `linvisor --check wifi` after the link stabilizes and confirm new deauth events stop.",
  ),
  "battery/low": G(
    "The battery has sufficient charge for normal use.",
    "A low battery can cause an unexpected shutdown and data loss.",
    "Connect power and check whether the low charge is expected for the current workload.",
    "Re-run `linvisor --check battery` and confirm capacity is above the threshold.",
  ),
  "battery/wear": G(
    "Battery wear remains within the healthy range.",
    "High wear reduces runtime and can indicate an aging battery.",
    "Review the capacity and wear evidence before replacing the battery or changing charging habits.",
    "Re-run `linvisor --check battery` and confirm wear is stable or below the threshold.",
  ),
  "gpu/nvidia-missing": G(
    "The expected NVIDIA driver module is loaded.",
    "Without the driver the GPU may not render or accelerate correctly.",
    "Identify the GPU in the evidence and check the installed driver/kernel module status before changing packages.",
    "Re-run `linvisor --check gpu` and confirm the driver is loaded.",
  ),
  "gpu/amd-missing": G(
    "The expected AMD GPU driver module is loaded.",
    "Without the driver the GPU may not render or accelerate correctly.",
    "Identify the GPU in the evidence and inspect driver/firmware state before changing packages.",
    "Re-run `linvisor --check gpu` and confirm the driver is loaded.",
  ),
  "gpu/nouveau": G(
    "A supported GPU driver is active for the detected hardware.",
    "The Nouveau driver may lack performance or features expected by some workloads.",
    "Confirm the GPU model and whether Nouveau is intentional before installing vendor drivers.",
    "Re-run `linvisor --check gpu` and confirm the intended driver is active.",
  ),
  "gpu/software-rendering": G(
    "Hardware-accelerated rendering is active.",
    "Software rendering uses CPU and can make the desktop slower and less responsive.",
    "Review the renderer/GPU evidence and check driver installation before changing configuration.",
    "Re-run `linvisor --check gpu` and confirm a hardware renderer is active.",
  ),
  "gpu-errors/xid": G(
    "No NVIDIA Xid errors are logged in the inspected window.",
    "Xid errors can indicate GPU driver, memory or hardware faults.",
    "Review the Xid evidence and recent driver/hardware changes before rebooting or updating.",
    "Re-run `linvisor --check gpu-errors` and confirm no new Xid errors appear.",
  ),
  "gpu-errors/ring": G(
    "No GPU ring-reset errors are logged in the inspected window.",
    "Ring resets can freeze or crash graphics workloads.",
    "Review the GPU error evidence and recent driver/kernel changes before rebooting.",
    "Re-run `linvisor --check gpu-errors` and confirm no new ring-reset errors appear.",
  ),
  "gpu-usage/vram-full": G(
    "GPU memory usage stays below the configured threshold.",
    "Exhausted VRAM can cause stutters, allocation failures or GPU resets.",
    "Identify the GPU workload using VRAM in the evidence before closing applications or changing limits.",
    "Re-run `linvisor --check gpu-usage` and confirm VRAM usage is below the threshold.",
  ),
  "bluetooth/failed": G(
    "The Bluetooth service is running without failure.",
    "A failed Bluetooth service leaves Bluetooth devices unavailable.",
    "Inspect the service state and logs in the evidence before restarting it.",
    "Re-run `linvisor --check bluetooth` and confirm the service is running.",
  ),
  "bluetooth/stopped": G(
    "The Bluetooth service is running when Bluetooth is expected.",
    "A stopped service prevents Bluetooth devices from connecting.",
    "Confirm Bluetooth is needed on this machine before starting the service.",
    "Re-run `linvisor --check bluetooth` and confirm the service is active.",
  ),
  "wayland/no-compositor": G(
    "A Wayland compositor is running for the graphical session.",
    "Without a compositor the graphical session may not function correctly.",
    "Review the session/compositor evidence and check whether the session is Wayland or X11.",
    "Re-run `linvisor --check wayland` after login and confirm the compositor is running.",
  ),
  "wayland/software-rendering": G(
    "The Wayland session uses hardware-accelerated rendering.",
    "Software rendering makes the desktop slower and uses more CPU.",
    "Review the renderer/GPU evidence and check driver state before changing session settings.",
    "Re-run `linvisor --check wayland` and confirm hardware rendering is active.",
  ),
  "audio/no-server": G(
    "A supported audio server is running.",
    "Without an audio server applications cannot play or capture sound.",
    "Review the PipeWire/PulseAudio process evidence and service logs before starting a server.",
    "Re-run `linvisor --check audio` and confirm the audio server is running.",
  ),
  "audio/no-output": G(
    "At least one audio output sink is available.",
    "Without an output sink no sound can be played.",
    "Review the audio server and sink evidence, check connections and mixer settings.",
    "Re-run `linvisor --check audio` and confirm an output sink is available.",
  ),
  "bringup/driver": G(
    "No driver/firmware bring-up failures are logged during boot.",
    "A failed driver or firmware bring-up can leave hardware partially unusable.",
    "Review the device and log evidence, then check kernel/firmware packages for that hardware.",
    "Re-run `linvisor --check bringup` after the next boot and confirm the failure is gone.",
  ),
  "bringup/firmware": G(
    "Firmware loads without bring-up failures during boot.",
    "Missing or failing firmware can disable hardware features.",
    "Identify the firmware file/device in the evidence and check whether the package is installed.",
    "Re-run `linvisor --check bringup` after the next boot and confirm the firmware failure is gone.",
  ),
  "bringup/usb": G(
    "No USB device enumeration errors are logged during boot.",
    "USB bring-up failures can leave connected devices unusable.",
    "Review the device/port evidence and test the device and cable before changing kernel options.",
    "Re-run `linvisor --check bringup` after reconnecting or rebooting and confirm the error is gone.",
  ),
  "backup/stale": G(
    "The configured backup timer ran within the expected interval.",
    "A stale backup schedule may mean recent work is not protected.",
    "Inspect the backup timer and recent run logs in the evidence, then check the backup destination.",
    "Re-run `linvisor --check backup` after a successful run and confirm the last-run time is current.",
  ),
  "backup/none": G(
    "A backup tool or snapshot mechanism is configured and scheduled.",
    "Without backups, data loss from disk failure, mistakes or ransomware is permanent.",
    "Review the evidence to confirm which backup tools or timers are present, then choose a backup approach for important data.",
    "Re-run `linvisor --check backup` and confirm a backup mechanism is detected and current.",
    ["Detection is based on installed tools and schedules; it cannot verify that backups are restorable."],
  ),
  "fstrim/disabled": G(
    "A periodic TRIM/discard schedule is active for supported storage.",
    "Without periodic TRIM, SSDs may keep unused blocks longer and lose write performance.",
    "Confirm the storage is SSD and whether filesystems use discard; then decide whether to enable the timer.",
    "Re-run `linvisor --check fstrim` and confirm the timer is enabled or discard is configured.",
  ),
  "fds/exhausted": G(
    "System and per-process file-descriptor usage stays below the configured thresholds.",
    "Exhausted file descriptors prevent processes from opening files or sockets.",
    "Identify the processes or file-nr values in the evidence and check for leaked descriptors before raising limits.",
    "Re-run `linvisor --check fds` and confirm usage is below the threshold.",
  ),
  "inotify/watches-low": G(
    "Inotify watch usage stays below the configured limit.",
    "Exhausted inotify watches make file watchers and editors fail.",
    "Review the watch/limit evidence and identify applications that create many watches before raising the limit.",
    "Re-run `linvisor --check inotify` and confirm watch usage is below the threshold.",
    ["Inotify counts in this check are an observed estimate from /proc and may over- or under-count."],
  ),
  "inotify/instances-low": G(
    "Inotify instance usage stays below the configured limit.",
    "Exhausted inotify instances prevent programs from starting file watchers.",
    "Review the instance/limit evidence and identify apps holding watchers before raising the limit.",
    "Re-run `linvisor --check inotify` and confirm instance usage is below the threshold.",
    ["Inotify counts in this check are an observed estimate from /proc and may over- or under-count."],
  ),
  "max-map-count/low": G(
    "`vm.max_map_count` is sufficient for the installed gaming workloads.",
    "A low map limit can cause memory-allocation failures in games and Wine/Proton applications.",
    "Confirm gaming workloads are present and review the current limit in the evidence before raising it.",
    "Re-run `linvisor --check max-map-count` and confirm the value is above the threshold.",
  ),
  "locales/broken": G(
    "The configured system locale is available and resolves without warnings.",
    "Broken locale settings can cause garbled output and application warnings.",
    "Review the locale error evidence and available locales before generating or changing them.",
    "Re-run `linvisor --check locales` and confirm locale resolution succeeds.",
  ),
  "oom/kills": G(
    "The kernel OOM killer has not terminated processes in the inspected window.",
    "OOM kills indicate the system ran out of memory and abruptly stopped processes.",
    "Review the killed process and memory evidence, then investigate memory pressure or limits.",
    "Re-run `linvisor --check oom` and confirm no new OOM kills appear.",
  ),
  "boot/full": G(
    "The boot filesystem stays below the configured usage threshold with free space remaining.",
    "A full /boot can prevent kernel and bootloader updates from installing.",
    "Identify the boot filesystem and installed kernels in the evidence, then remove only unneeded kernels using the distro's tool.",
    "Re-run `linvisor --check boot` and confirm usage is below the threshold.",
  ),
  "boot/no-config": G(
    "The bootloader configuration is present and readable.",
    "A missing bootloader configuration can leave the system unable to boot after changes.",
    "Review the bootloader paths in the evidence and verify the bootloader setup before regenerating configuration.",
    "Re-run `linvisor --check boot` and confirm the bootloader configuration is detected.",
  ),
  "cache/large": G(
    "User cache usage stays within the configured threshold.",
    "Large caches consume disk space that may be needed for other files.",
    "Inspect the largest cache directories in the evidence before deleting anything.",
    "Re-run `linvisor --check cache` and confirm cache usage is below the threshold.",
  ),
  "cache/trash": G(
    "The trash directory stays within the configured threshold.",
    "A large trash directory consumes disk space.",
    "Review the trash size and contents before emptying it, because emptying is irreversible.",
    "Re-run `linvisor --check cache` and confirm trash usage is below the threshold.",
  ),
  "orphans/many": G(
    "No large set of orphaned packages remains installed.",
    "Orphaned packages consume disk space and may be unused dependencies.",
    "Review the orphan list in the evidence before removing packages.",
    "Re-run `linvisor --check orphans` and confirm the orphan count is reduced.",
  ),
  "containerdisk/warn": G(
    "Container storage stays within healthy limits.",
    "Growing container storage consumes disk space.",
    "Review container images and caches before pruning anything.",
    "Re-run `linvisor --check containerdisk` and confirm usage is below the threshold.",
  ),
  "containers/docker-stopped": G(
    "The Docker service is running when Docker is installed.",
    "A stopped Docker daemon prevents containers from starting.",
    "Confirm containers are needed before starting the service, then check its logs.",
    "Re-run `linvisor --check containers` and confirm the Docker service is active.",
  ),
  "containers/podman-failed": G(
    "Podman operates correctly for the current user.",
    "A failing rootless Podman setup prevents containers from running.",
    "Review the Podman evidence and check rootless prerequisites in the logs.",
    "Re-run `linvisor --check containers` and confirm Podman works.",
  ),
  "kernel/tainted": G(
    "The kernel reports no unexpected taint flags.",
    "A tainted kernel may indicate proprietary drivers, out-of-tree modules or a prior fault.",
    "Review the taint flags in the evidence and identify which module or event set them.",
    "Re-run `linvisor --check kernel` after a reboot or module change and confirm the flags are expected.",
  ),
  "updates/none": G(
    "No package updates are pending.",
    "No action is required while the system is current.",
    "No action needed; re-check periodically so new updates are not missed.",
    "Re-run `linvisor --check updates` to confirm the system remains current.",
  ),
  "backup/ok": G(
    "A backup mechanism is detected and current.",
    "No action is required from this finding; backup restorability is not verified by this check.",
    "Confirm restores periodically using the backup tool you configured.",
    "Re-run `linvisor --check backup` to confirm the backup remains detected and current.",
    ["Detection cannot prove that the latest backup is restorable."],
  ),
  "audio/sinks-skipped": G(
    "At least one audio output sink is verified when the audio server is reachable.",
    "Output devices could not be verified, so this observation does not establish whether audio playback is available.",
    "Run the audio check as the desktop user in the active session and confirm `pactl list sinks short` works.",
    "Re-run `linvisor --check audio` in the desktop session and confirm the sink check completes.",
    ["This is an informational gap in verification, not proof that no audio output exists."],
  ),
  "backup/unknown": G(
    "Backup scheduling is verified through an available scheduler.",
    "Backup tools are installed, but whether they run cannot be verified without a supported scheduler.",
    "Inspect how the installed backup tool is scheduled (systemd timer, cron, or the tool's own scheduler).",
    "Confirm the scheduler has a recent successful run before relying on the backup.",
    ["This is not proof that no backup runs; scheduling was not observable."],
  ),
  "backup/unscheduled": G(
    "Installed backup tools are paired with a recurring schedule that actually runs.",
    "A backup that never runs provides no protection.",
    "Inspect the installed tool and create or enable a schedule, or use its built-in snapshot schedule.",
    "Confirm a scheduled run completes and produces a recent backup.",
  ),
  "battery/status": G(
    "Battery charge and charging state are reported when a battery is present.",
    "This is an informational battery reading and does not by itself indicate a fault.",
    "Review the capacity and status in the evidence if runtime or charging behavior seems unexpected.",
    "Re-run `linvisor --check battery` and compare the capacity and status.",
  ),
  "battery/none": G(
    "A battery is present when this machine is used as a laptop.",
    "No battery was detected; this is expected on desktops and servers.",
    "No action is needed on a desktop or server. On a laptop, check whether the battery is recognized by the firmware/kernel.",
    "Re-run `linvisor --check battery` if a battery is expected and confirm capacity readings appear.",
  ),
  "bluetooth/none": G(
    "Bluetooth hardware is present when Bluetooth is needed.",
    "No Bluetooth controller was detected; Bluetooth is unavailable on this machine.",
    "No action is needed unless Bluetooth is expected; on a machine with an adapter, check firmware or USB/PCI detection.",
    "Re-run `linvisor --check bluetooth` after hardware or firmware changes and confirm a controller is detected.",
  ),
  "containers/none": G(
    "A container runtime is installed when containers are needed.",
    "Neither Podman nor Docker is installed, so container workloads cannot run.",
    "Install a container runtime only if you need one; this is informational on machines that do not run containers.",
    "Re-run `linvisor --check containers` and confirm the installed runtime works.",
  ),
  "firmware/not-checked": G(
    "fwupd is active so firmware updates can be checked.",
    "Firmware updates could not be checked, so the system may be missing firmware fixes.",
    "Check whether the fwupd service should run on this machine and inspect its service state.",
    "Re-run `linvisor --check firmware` after fwupd is active and confirm updates can be queried.",
    ["No claim is made that firmware is current or that updates exist."],
  ),
  "firmware/none": G(
    "No pending firmware updates are available through fwupd.",
    "No firmware action is indicated for the devices fwupd supports.",
    "No action needed; re-check occasionally after firmware or device changes.",
    "Re-run `linvisor --check firmware` to confirm no updates are reported.",
  ),
  "flatpak/none": G(
    "Flatpak applications and runtimes have no pending updates.",
    "No Flatpak update action is indicated.",
    "No action needed; re-check after installing or changing Flatpak applications.",
    "Re-run `linvisor --check flatpak` and confirm no pending updates are reported.",
  ),
  "gpu-errors/reset": G(
    "GPU resets succeed and no reset-failure events are logged.",
    "A failed GPU reset can leave the graphics driver unusable until reboot.",
    "Capture kernel GPU logs from the event and inspect power, thermals and driver/kernel versions.",
    "Reboot, then re-run `linvisor --check gpu-errors` and confirm the failure does not recur.",
    ["A reboot clears the immediate state but may not fix an underlying hardware or driver problem."],
  ),
  "gpu-errors/fault": G(
    "GPU workloads run without memory protection faults.",
    "A GPU memory protection fault can terminate the application that owned the buffer.",
    "Note the application and API in the evidence, then check Mesa/driver versions.",
    "Re-run `linvisor --check gpu-errors` after updating or changing the workload and confirm no new faults appear.",
  ),
  "gpu-errors/hang": G(
    "Intel GPU workloads complete without GPU hangs.",
    "A GPU hang can freeze graphics applications until the kernel resets the GPU.",
    "Capture the kernel log around the hang and review kernel/Mesa versions.",
    "Re-run `linvisor --check gpu-errors` after updating and confirm no new hangs appear.",
  ),
  "gpu-usage/active": G(
    "GPU memory use stays below the configured warning threshold.",
    "Substantial VRAM allocation is informational and does not by itself prove active compute or a fault.",
    "Review the listed processes in the evidence if allocation seems unexpected for the current workload.",
    "Re-run `linvisor --check gpu-usage` and compare VRAM usage after the workload changes.",
  ),
  "gpu/none": G(
    "A GPU is detected when graphics acceleration is expected.",
    "No GPU was detected by the probes; graphics may use software rendering.",
    "No action is needed on headless systems. On a desktop, check whether the GPU is visible to the kernel.",
    "Re-run `linvisor --check gpu` and confirm the detected GPU and driver.",
  ),
  "gpu/nvidia": G(
    "The NVIDIA GPU and driver are detected and usable.",
    "This observation confirms the GPU/driver combination was detected; it does not test every workload.",
    "No action needed unless rendering or compute fails; review the evidence for the loaded driver.",
    "Re-run `linvisor --check gpu` and confirm the driver remains loaded.",
  ),
  "gpu/amd": G(
    "The AMD GPU and driver are detected and usable.",
    "This observation confirms the GPU/driver combination was detected; it does not test every workload.",
    "No action needed unless rendering or compute fails; review the evidence for the loaded driver.",
    "Re-run `linvisor --check gpu` and confirm the driver remains loaded.",
  ),
  "gpu/driver": G(
    "A GPU and its kernel driver are active.",
    "An active GPU driver supports hardware acceleration; this finding records what was detected.",
    "No action needed unless graphics acceleration is failing; review the driver name in the evidence.",
    "Re-run `linvisor --check gpu` and confirm the driver remains active.",
  ),
  "inotify/partial": G(
    "Inotify usage can be measured across the current user's processes.",
    "The measured inotify usage is a lower bound, so no pressure conclusion is drawn.",
    "Run the check as the user whose processes hold the watches, or inspect `/proc/*/fdinfo` with sufficient permissions.",
    "Re-run `linvisor --check inotify` as the affected user and confirm a complete scan.",
    ["Unreadable /proc entries and races can hide active watches or instances."],
  ),
  "journal/unknown": G(
    "Recent error-level log entries are recognized as either routine noise or a known problem.",
    "Unrecognized error entries may be benign or may warrant a look; this check cannot classify them.",
    "Review the listed messages with `journalctl -p err --since \"-24 hours\"` and check the affected service.",
    "Re-run `linvisor --check journal` and confirm unknown entries no longer appear or are understood.",
    ["Classification is heuristic; this finding does not assert a fault."],
  ),
  "journal/no-noise": G(
    "No significant error-level log entries appear in the last 24 hours.",
    "Only routine noise was present; no action is indicated by this check.",
    "No action needed; re-check after a suspected incident.",
    "Re-run `linvisor --check journal` and confirm no new significant entries appear.",
  ),
  "load/busy": G(
    "System load remains within the configured warning threshold.",
    "Elevated load can make interactive work slower even when it is not critical.",
    "Identify whether CPU, memory or I/O is busiest using the evidence and PSI values if present.",
    "Re-run `linvisor --check load` after the workload settles and confirm load drops below the threshold.",
  ),
  "luks/encrypted": G(
    "Disk encryption is in use for the storage devices that need protection.",
    "LUKS/dm-crypt devices were detected; this observation does not verify which data is covered.",
    "Confirm the encrypted mappings cover the filesystems holding important data.",
    "Re-run `linvisor --check luks` and review the detected mappings.",
  ),
  "luks/none": G(
    "Full-disk encryption is enabled when data-at-rest protection is expected.",
    "Without encryption, data on the drive can be read if the device is removed or accessed offline.",
    "Review the evidence and, if encryption is desired, plan a backup and reinstall with LUKS; changing it in place is risky.",
    "Re-run `linvisor --check luks` and confirm encryption is detected after a reinstall.",
    ["This check detects LUKS/dm-crypt only; other encryption layers are not assessed."],
  ),
  "memory/swap": G(
    "Swap usage remains low and is not causing sustained pressure.",
    "Some swap use can be normal; sustained swap activity can slow the system.",
    "Review the swap evidence and whether memory pressure is also reported before changing memory or swap settings.",
    "Re-run `linvisor --check memory` when memory use changes and confirm swap usage is no longer a concern.",
  ),
  "orphans/none": G(
    "No orphaned packages remain installed.",
    "No cleanup action is needed for orphaned packages.",
    "No action needed; re-check after removing packages.",
    "Re-run `linvisor --check orphans` to confirm the count remains zero.",
  ),
  "orphans/some": G(
    "No packages remain installed that are no longer required by any package.",
    "A small number of orphaned packages consume some disk space and may be unnecessary.",
    "Review the orphan list before removing packages; confirm nothing you need depends on them.",
    "Re-run `linvisor --check orphans` after cleanup and confirm the count is reduced.",
  ),
  "ostree/staged": G(
    "The running deployment matches the latest staged deployment.",
    "A staged update is not active until the machine reboots.",
    "Save work and choose a safe time to reboot; confirm remote/console access before rebooting a server.",
    "After rebooting, re-run `linvisor --check ostree` and confirm the booted deployment is current.",
  ),
  "ostree/stale": G(
    "The booted image deployment is recent and within the update age threshold.",
    "An old booted image leaves kernel, driver and security updates inactive until an update is staged and rebooted.",
    "Check whether an update is available, then stage it and reboot at a safe time.",
    "Re-run `linvisor --check ostree` after updating and rebooting and confirm the booted image is current.",
  ),
  "secureboot/bios": G(
    "The system boots through UEFI so Secure Boot can be used if intended.",
    "Legacy BIOS boot means Secure Boot does not apply on this installation.",
    "No action is needed for this observation; changing boot mode requires a deliberate reinstall or boot configuration change.",
    "Review firmware boot mode if Secure Boot is required.",
  ),
  "secureboot/enabled": G(
    "Secure Boot is enabled in firmware when boot-chain verification is desired.",
    "Boot-chain signature verification is active; this does not guarantee every boot component is trusted.",
    "No action needed unless boot-chain changes are planned.",
    "Re-run `linvisor --check secureboot` to confirm Secure Boot remains enabled.",
  ),
  "secureboot/disabled": G(
    "Secure Boot is enabled in firmware when boot-chain verification is desired.",
    "Without Secure Boot, firmware does not verify signatures in the boot chain.",
    "If enabling it is appropriate for this machine, review firmware and MOK/shim setup before changing it.",
    "Re-run `linvisor --check secureboot` after the firmware change and confirm Secure Boot is enabled.",
  ),
  "secureboot/tpm": G(
    "A TPM is available if measured boot or TPM-backed key sealing is intended.",
    "A TPM was detected; whether it is configured for sealing or measured boot was not checked.",
    "No action needed unless you plan to use TPM-backed features; review firmware and OS configuration first.",
    "Re-run `linvisor --check secureboot` to confirm the TPM remains detected.",
  ),
  "secureboot/no-tpm": G(
    "A TPM is available if measured boot or TPM-backed key sealing is intended.",
    "No TPM was detected; LUKS does not require one, but TPM-backed features are unavailable.",
    "Enable the TPM in firmware if your hardware provides one, or add a discrete TPM module.",
    "Re-run `linvisor --check secureboot` after a firmware change and confirm a TPM is detected.",
  ),
  "security/firewall": G(
    "Active filtering is verified when firewall protection is expected.",
    "Firewall manager or rule activity was observed, but the check did not verify complete input filtering.",
    "Inspect the firewall manager and active policy separately; do not treat manager activity alone as protection.",
    "Re-run the security check after verifying the effective firewall rules.",
  ),
  "security/firewall-unknown": G(
    "Firewall status can be determined from readable active rules or service state.",
    "Firewall status is unknown, so this check makes no claim that a firewall is active or absent.",
    "Run the check with enough privileges to read the firewall state, or inspect the firewall manager directly.",
    "Re-run `linvisor --check security` with readable firewall evidence and confirm the status is determined.",
    ["Unknown firewall status is not proof that no firewall is active."],
  ),
  "security/selinux": G(
    "SELinux enforcing mode is intended for this system when mandatory access control is used.",
    "SELinux is enforcing; occasional policy denials may appear in logs and are not by themselves proof of a fault.",
    "No action needed unless applications are blocked; inspect denials with the SELinux audit tools if so.",
    "Re-run `linvisor --check security` and confirm enforcing mode remains intended.",
  ),
  "security/apparmor": G(
    "AppArmor profiles are loaded in enforcing mode when confinement is intended.",
    "Loaded profiles provide confinement; complain or unconfined profiles do not enforce it.",
    "Review any complain/unconfined profiles before relying on AppArmor for confinement.",
    "Re-run `linvisor --check security` and confirm the intended profiles are enforcing.",
  ),
  "security/auto-update": G(
    "Automatic security updates are verified as installed and active when automatic updates are intended.",
    "A package service or metadata cache is active, but this does not prove security updates are installed automatically.",
    "Review the update timer/service configuration and confirm the automatic update behavior you expect.",
    "Re-run `linvisor --check security` and verify the update service completes successfully.",
    ["Service or cache activity alone is not proof of automatic update coverage."],
  ),
  "smart/good": G(
    "SMART reports healthy status for the inspected disks.",
    "No SMART failure was reported for the inspected devices; SMART is predictive, not a guarantee.",
    "No action needed; keep backups and re-check periodically.",
    "Re-run `linvisor --check smart` and confirm devices still report healthy status.",
  ),
  "smart/needs-root": G(
    "SMART health can be read for the installed disks.",
    "SMART status could not be read without elevated privileges, so disk health is unknown.",
    "Re-run the check with the privileges needed to read SMART, or inspect the disks with smartctl.",
    "Re-run `linvisor --check smart` with sufficient privileges and confirm disk health is reported.",
  ),
  "updates/stale": G(
    "Package metadata is available so pending updates can be determined.",
    "Without package index metadata, update status is unknown rather than up to date.",
    "Refresh the package index and re-run the updates check.",
    "Re-run `linvisor --check updates` after refreshing metadata and confirm update status is reported.",
  ),
  "wayland/loginctl-missing": G(
    "The session type can be inspected through loginctl.",
    "Without loginctl the display session cannot be inspected, so this check cannot tell whether Wayland is in use.",
    "Install/use a system with logind or inspect the session environment directly.",
    "Re-run `linvisor --check wayland` after loginctl is available and confirm the session is inspected.",
  ),
  "wayland/no-session": G(
    "A graphical session is present when desktop graphics are in use.",
    "No graphical session was detected; this is normal on headless servers.",
    "No action needed on a server/headless host. On a desktop, confirm you are logged into a local graphical session.",
    "Re-run `linvisor --check wayland` from an active graphical session.",
  ),
  "wayland/x11": G(
    "Wayland session is active when that session type is desired.",
    "The active local session uses X11; this is informational and not a fault.",
    "No action needed unless you want to test a Wayland session from the login screen.",
    "Re-run `linvisor --check wayland` after switching sessions if desired.",
  ),
  "wayland/not-graphical": G(
    "A graphical session is present when desktop graphics are in use.",
    "The selected session is not graphical; this is normal on servers.",
    "No action needed on a server/headless host; on a desktop, start a local graphical session.",
    "Re-run `linvisor --check wayland` from a graphical session.",
  ),
  "wayland/healthy": G(
    "A Wayland compositor is running in the graphical session.",
    "No compositor problem was detected; this observation does not verify every session detail.",
    "No action needed; re-check after a session or display change.",
    "Re-run `linvisor --check wayland` and confirm the compositor remains running.",
  ),
  "wifi/no-adapter": G(
    "A WiFi adapter is present when wireless networking is expected.",
    "No wireless adapter was detected; this is normal on machines without WiFi hardware.",
    "No action needed unless WiFi is expected; check hardware/firmware detection in that case.",
    "Re-run `linvisor --check wifi` after hardware/firmware changes.",
  ),
  "zram/swappiness": G(
    "Swap swappiness is within the intended range for the configured swap setup.",
    "A high swappiness can cause more aggressive swapping, especially without zram.",
    "Confirm whether the high value was intentional and review the swap setup in the evidence.",
    "Re-run `linvisor --check zram` after changing swappiness and confirm the value is within range.",
  ),
};

const ACTION_OVERRIDES = {
  "services/failed": {
    stateChange: "changes-state",
    consequences: "Restarting or resetting a unit changes service state; read the unit logs first and do not interrupt a service that is actively needed.",
  },
  "services/restart-loop": {
    stateChange: "changes-state",
    consequences: "Restarting or changing a looping unit can interrupt its service; fix the cause shown in its logs first.",
  },
  "updates/pending": {
    stateChange: "changes-state",
    consequences: "Applying updates can restart services or require a reboot; schedule a safe window and keep a fallback session available.",
  },
  "reboot/required": {
    stateChange: "changes-state",
    privileges: "may-be-required",
    consequences: "Rebooting ends all sessions and interrupts services; save work and confirm remote/console access first.",
  },
  "network/no-route": {
    stateChange: "changes-state",
    privileges: "may-be-required",
    consequences: "Cycling networking can disconnect remote sessions, including SSH; check local console access first.",
  },
  "network/dns": {
    stateChange: "changes-state",
    privileges: "may-be-required",
    consequences: "Restarting resolver services changes system networking behavior and can interrupt active name resolution.",
  },
  "ssh/root-login": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Editing SSH configuration and reloading sshd can lock out remote access; keep a console session open and validate with `sshd -t` first.",
  },
  "ssh/root-password": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Editing SSH configuration and reloading sshd can lock out remote access; confirm key-based access before disabling password login.",
  },
  "security/autologin": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Disabling automatic login changes who can enter the desktop at boot; ensure account credentials work before changing display-manager files.",
  },
  "security/no-firewall": {
    stateChange: "changes-state",
    privileges: "may-be-required",
    consequences: "Enabling or tightening a firewall changes network reachability and can cut off remote services; configure it only with local/console recovery access.",
  },
  "disk/full": {
    stateChange: "changes-state",
    consequences: "Deleting logs, caches or snapshots frees space but can remove diagnostic history or data needed for rollback; inspect the target first.",
  },
  "journald/large": {
    stateChange: "changes-state",
    consequences: "Vacuuming the journal permanently removes older log entries; export any logs still needed for an investigation.",
  },
  "containerdisk/high": {
    stateChange: "changes-state",
    consequences: "Pruning container images and caches deletes unused local data; check that no image or build cache is still required.",
  },
  "packages/broken": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Repairing package databases changes installed package state; review the error and avoid interrupting the package manager.",
  },
  "orphans/many": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Removing packages changes installed software; review the orphan list and make sure nothing you use depends on them.",
  },
  "boot/full": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Removing old kernels can make a fallback boot option disappear; keep at least one known-good kernel and verify the bootloader.",
  },
  "cache/trash": {
    stateChange: "changes-state",
    consequences: "Emptying the trash permanently deletes its contents; review the trash before emptying it.",
  },
  "firmware/pending": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Firmware updates can require a reboot and carry device-specific risk; do not power off during the update.",
  },
  "fstrim/disabled": {
    stateChange: "changes-state",
    consequences: "Enabling a timer changes scheduled system behavior; confirm the storage benefits from TRIM and that a timer is not already managed elsewhere.",
  },
  "timers/broken": {
    stateChange: "changes-state",
    consequences: "Starting or repairing a timer resumes scheduled work; check its service logs and conditions first.",
  },
  "network/conntrack": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Raising conntrack limits changes kernel networking thresholds; review connection leaks before increasing limits.",
  },
  "max-map-count/low": {
    stateChange: "changes-state",
    privileges: "yes",
    consequences: "Changing vm.max_map_count alters memory-map limits for all processes; apply it narrowly and persist it deliberately.",
  },
  "gpu-errors/reset": {
    stateChange: "changes-state",
    privileges: "may-be-required",
    consequences: "Rebooting clears the current graphics state but interrupts sessions and services; confirm access and save work first.",
  },
  "backup/unscheduled": {
    stateChange: "changes-state",
    privileges: "may-be-required",
    consequences: "Creating or enabling a backup schedule changes recurring system behavior; verify it writes to a destination you control and that runs succeed.",
  },
  "ostree/staged": {
    stateChange: "changes-state",
    privileges: "may-be-required",
    consequences: "Rebooting activates the staged deployment and interrupts sessions and services; verify remote/console access first.",
  },
};

const MUTATING_RE = /(?:^|[;&|]\s*)\s*(?:rm|mv|cp|ln|touch|mkdir|rmdir|chmod|chown|truncate|dd|tee|sysctl\s+-w|systemctl\s+(?:start|stop|restart|reload|enable|disable|mask|reset-failed)|service\s+\S+\s+(?:start|stop|restart)|apt(?:-get)?\s+(?:install|remove|purge|upgrade|dist-upgrade|autoremove|clean|--fix-broken)|dnf\s+(?:install|remove|upgrade|autoremove|clean|distro-sync)|zypper\s+(?:in|rm|up|dup|verify|clean)|pacman\s+-(?:S|R|Syu)|apk\s+(?:add|del|upgrade|fix|cache\s+clean)|rpm-ostree\s+upgrade|xbps-(?:install|remove))\b|journalctl\s+--vacuum|systemctl\s+enable-native|grub(?:2)?-mkconfig|bootctl\s+install|update-grub|mkdir\s+-p|echo\b.*(?:>|\btee\b)|sed\s+-i|gio\s+trash\s+--empty|nmcli\s+networking\s+(?:off|on)|rfkill\s+unblock|flatpak\s+update|snap\s+refresh|podman\s+system\s+prune|docker\s+system\s+prune|certbot\s+renew|fwupdmgr\s+(?:refresh|update)|locale-gen|localectl\s+set-locale|timedatectl\s+set-ntp|mksquashfs|patchelf/i;

const MUTATING_ANYWHERE_RE = /\b(?:rm|mv|cp|ln|touch|mkdir|rmdir|chmod|chown|truncate|dd|tee|sed\s+-i|journalctl\s+--vacuum|systemctl\s+(?:start|stop|restart|reload|enable|disable|mask|reset-failed)|service\s+\S+\s+(?:start|stop|restart)|apt(?:-get)?\s+(?:install|remove|purge|upgrade|dist-upgrade|autoremove|clean|--fix-broken)|dnf\s+(?:install|remove|upgrade|autoremove|clean|distro-sync)|zypper\s+(?:in|rm|up|dup|verify|clean)|pacman\s+-(?:S|R|Syu)|apk\s+(?:add|del|upgrade|fix|cache\s+clean)|rpm-ostree\s+upgrade|xbps-(?:install|remove)|grub(?:2)?-mkconfig|bootctl\s+install|update-grub|mkdir\s+-p|echo\b[^\n]*(?:>|\btee\b)|gio\s+trash\s+--empty|nmcli\s+networking\s+(?:off|on)|rfkill\s+unblock|flatpak\s+update|snap\s+refresh|podman\s+system\s+prune|docker\s+system\s+prune|certbot\s+renew|fwupdmgr\s+(?:refresh|update)|locale-gen|localectl\s+set-locale|timedatectl\s+set-ntp|mksquashfs|patchelf)\b/i;

const MUTATING_FLAG_RE = /\bfind\b[^\n]*\s-(?:delete|exec(?:dir)?|ok(?:dir)?|fprint0?|fprintf|fls)\b|\bjournalctl\b[^\n]*--(?:vacuum(?:-[a-z]+)?|rotate|flush|sync|relinquish-var|smart-relinquish-var|setup-keys|update-catalog|cursor-file)\b|\bdmesg\b[^\n]*\s(?:-C|--clear|-c|--read-clear)\b|\bip\s+(?:addr|address|route|link)\s+(?:set|add|del|delete|change|replace|flush|append|prepend|save|restore|up|down)\b|\bsmartctl\b[^\n]*\s(?:-t|--test)\b/i;

const READ_ONLY_RE = /(?:^|[;&|]\s*)\s*(?:journalctl|dmesg|sensors|ps|ss|grep|du|df|ls|cat|stat|smartctl\s+(?:status\b|-a\b|-x\b|-H\b|-i\b|-I\b|--health\b|--all\b)|systemctl\s+(?:status|show|list-|is-)|ip\s+(?:addr|address|route|link)\b(?!\s+(?:set|add|del|delete|change|replace|flush|append|prepend|save|restore|up|down))|ss\s|rfkill\s+list|nmcli\s+(?:device\s+status|radio\s+wifi)|time(?:datectl)?\s+show|zpool\s+status|mdadm\s+--detail|dpkg\s+--audit|apt-get\s+check|dnf\s+check|pacman\s+-Dk|zypper\s+verify|apk\s+fix\s+--simulate|fwupdmgr\s+get-updates|openssl\s+x509|find\s+)/i;

function sanitizeText(value, max = 500) {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  return trimmed.length > max ? `${trimmed.slice(0, max - 1)}…` : trimmed;
}

function clause(value) {
  const s = sanitizeText(value, 260);
  if (!s) return "";
  return /[.!?]$/.test(s) ? s : `${s}.`;
}

function mergeUnique(parts) {
  const out = [];
  const seen = new Set();
  for (const part of parts) {
    const text = sanitizeText(part, 420);
    if (!text) continue;
    const key = text.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(text);
  }
  return out;
}

function outcomeFor(finding, ctx = {}) {
  const map = ctx.outcomesByCheck;
  if (!finding || typeof finding.check !== "string") return null;
  if (map && typeof map.get === "function") return map.get(finding.check) || null;
  return null;
}

const EVIDENCE_STATUSES = new Set([
  "VERIFIED", "UNVERIFIED", "INCOMPLETE", "SKIPPED", "FAILED_TO_EXECUTE", "NOT_APPLICABLE",
]);

/** Aggregate status of already-interpreted story children, fail-closed. */
function childEvidenceStatus(finding) {
  if (!finding || !Array.isArray(finding.children) || finding.children.length === 0) return null;
  const statuses = finding.children
    .map((c) => c && c.interpretation && c.interpretation.evidenceStatus)
    .filter((s) => typeof s === "string" && EVIDENCE_STATUSES.has(s));
  if (statuses.length === 0) return null;
  const unique = new Set(statuses);
  if (unique.size === 1) return statuses[0];
  if (unique.has("FAILED_TO_EXECUTE") || unique.has("INCOMPLETE")) return "INCOMPLETE";
  return "UNVERIFIED";
}

/** Derive the public evidence-status vocabulary from provenance + outcome. */
export function deriveEvidenceStatus(finding, outcome = null) {
  const prov = finding && finding.provenance === "VERIFIED" ? "VERIFIED" : "UNVERIFIED";
  // Without a producing outcome there is no completeness or execution record:
  // provenance alone cannot promote a finding to VERIFIED.
  if (!outcome || typeof outcome !== "object") return "UNVERIFIED";
  const state = String(outcome.state || "UNKNOWN");
  if (state === "SKIPPED") return "SKIPPED";
  if (state === "NOT_APPLICABLE") return "NOT_APPLICABLE";
  if (["ERROR", "TIMEOUT", "INVALID_RESULT", "ABORTED"].includes(state)) return "FAILED_TO_EXECUTE";
  if (state === "PARTIAL" || (state === "UNAVAILABLE" && finding)) return "INCOMPLETE";
  if (state === "UNKNOWN") return "UNVERIFIED";
  // Story aggregates take the conservative combined status of their members.
  const childStatus = childEvidenceStatus(finding);
  if (childStatus) return childStatus;
  if (state === "PASS") return outcome.evidenceComplete === false ? "INCOMPLETE" : "UNVERIFIED";
  if (state === "FINDINGS") {
    if (outcome.evidenceComplete !== true) return "INCOMPLETE";
    return prov === "VERIFIED" ? "VERIFIED" : "UNVERIFIED";
  }
  return "UNVERIFIED";
}

function classifyFixAction(finding, ctx, override) {
  const plan = finding?.provenance === "VERIFIED"
    ? planFixes([finding], { system: ctx.system || {} })
    : [];
  const commands = plan.flatMap((entry) => entry.commands || []);
  const fix = sanitizeText(finding?.fix, 1200) || "";
  if (!commands.length && !fix) {
    return {
      stateChange: "none",
      privileges: "not-applicable",
      consequences: "No recommendation is made by this finding.",
      safeFixAvailable: false,
    };
  }
  const text = commands.length ? commands.map((c) => c.cmd).join(" ; ") : fix;
  const hasCatalyst = commands.some((c) => c.tier === "apply");
  const hasPriv = commands.length
    ? commands.some((c) => /\bsudo\b|\bdoas\b|\bpkexec\b/.test(c.cmd))
    : /\bsudo\b|\bdoas\b|\bpkexec\b/.test(fix);
  const hasUserOnly = commands.length > 0 && commands.every((c) =>
    /--user\b/.test(c.cmd) || /^flatpak\b/.test(c.cmd) || /^systemctl --user\b/.test(c.cmd));
  // Privilege wrappers change how a command runs, not what it does; strip
  // them before classifying the command itself, while keeping privileges=yes.
  const commandText = text.replace(/\b(?:sudo|doas|pkexec)\s+/gi, "");
  const mutating = MUTATING_RE.test(commandText) || MUTATING_ANYWHERE_RE.test(commandText) || MUTATING_FLAG_RE.test(commandText);
  let stateChange;
  if (hasCatalyst) stateChange = "changes-state";
  else if (mutating) stateChange = "changes-state";
  else if (READ_ONLY_RE.test(commandText)) stateChange = "read-only";
  else stateChange = "unknown";
  let privileges;
  if (hasPriv) privileges = "yes";
  else if (hasUserOnly) privileges = "no";
  else if (stateChange === "read-only") privileges = "no";
  else if (commands.length && commands.every((c) => /^(?:journalctl|dmesg|sensors|ps|ss|grep|du|ls|cat|stat)\b/.test(c.cmd.replace(/^sudo\s+/, "")))) privileges = "no";
  else privileges = "may-be-required";
  let consequences;
  if (stateChange === "read-only") consequences = "This step only inspects or reports state; it does not change the system.";
  else if (stateChange === "changes-state") consequences = "This step can change system state; review it and confirm you have a recovery path before running it. LinVisor never executes suggestions automatically.";
  else consequences = "Review the command and its effects before running it. LinVisor never executes suggestions automatically.";
  return {
    stateChange: override?.stateChange || stateChange,
    privileges: override?.privileges || privileges,
    consequences: override?.consequences || consequences,
    safeFixAvailable: commands.length > 0,
  };
}

function genericVerification(finding) {
  const check = sanitizeText(finding?.check, 80);
  if (check && /^[a-z0-9-]+$/.test(check)) {
    return `Re-run \`linvisor --check ${check}\` and compare the new outcome and evidence with this finding.`;
  }
  return "Re-run LinVisor and compare the updated report and evidence with this finding.";
}

function genericInvestigation(finding) {
  const fix = sanitizeText(finding?.fix, 600);
  if (fix) return "Review the evidence above and the suggested next step before making any change.";
  return "Review the evidence above and inspect the check's related sources before making a change.";
}

function fallbackImpact(finding) {
  if (finding?.severity === "info") {
    return "Informational observation only; this finding does not by itself assert a fault.";
  }
  return "Impact is not documented for this finding code; assess the observed evidence before acting.";
}

export function interpretFinding(finding, ctx = {}) {
  const f = finding && typeof finding === "object" ? finding : {};
  const code = typeof f.code === "string" ? f.code : "";
  const baseGuidance = Object.prototype.hasOwnProperty.call(FINDING_GUIDANCE, code)
    ? FINDING_GUIDANCE[code] : null;
  const childWithGuidance = !baseGuidance && Array.isArray(f.children) && f.children.length
    ? f.children.map((c) => c && c.interpretation).find(Boolean) : null;
  const guidance = baseGuidance || (childWithGuidance ? {
    expected: null,
    impact: childWithGuidance.impact,
    investigate: "Review each member finding and its individual evidence before deciding whether they share a cause.",
    verify: "Re-run each related check and compare the member outcomes and evidence with this grouped finding.",
    limits: ["This is a correlation group; the member findings remain the authoritative individual observations."],
  } : null);
  const outcome = outcomeFor(f, ctx);
  const evidenceStatus = deriveEvidenceStatus(f, outcome);
  const override = Object.prototype.hasOwnProperty.call(ACTION_OVERRIDES, code)
    ? ACTION_OVERRIDES[code] : null;
  const fix = sanitizeText(f.fix, 1200);
  const recommendationMeta = classifyFixAction({ ...f, fix }, ctx, override);
  const safeCodeLabel = sanitizeText(code, 120) || "this finding";
  const safeTitle = sanitizeText(f.title, 120);
  const recommendationWhy = guidance?.impact
    ? clause(guidance.impact)
    : `Suggested because the check reported ${safeCodeLabel}${safeTitle ? ` (${safeTitle})` : ""}.`;
  const verification = guidance?.verify || genericVerification(f);
  const investigation = guidance?.investigate || genericInvestigation(f);
  const limitations = mergeUnique([
    ...(guidance?.limits || []),
    ...(evidenceStatus === "INCOMPLETE" ? ["Check outcome is incomplete; the supporting evidence is not verified and may be missing."] : []),
    ...(evidenceStatus === "SKIPPED" ? ["The check was skipped; no current observation of this condition is available."] : []),
    ...(evidenceStatus === "NOT_APPLICABLE" ? ["The check does not apply to this system profile or immutable system class."] : []),
    ...(evidenceStatus === "FAILED_TO_EXECUTE" ? ["The check failed to execute; this record does not establish an observed system state."] : []),
    ...(evidenceStatus === "UNVERIFIED" ? ["Evidence is UNVERIFIED: the finding is not backed by a complete audited check outcome."] : []),
    ...(f.confidence === "low" ? ["The check reports low confidence; it may be a false positive."] : []),
    ...(!f.evidence ? ["No raw evidence text was supplied with this finding."] : []),
    ...(!outcome ? ["Check outcome metadata was not supplied; completeness is unknown."] : []),
    ...(Array.isArray(f.children) && f.children.length > 0 ? ["This is a correlation group; individual findings remain listed as children with their own evidence."] : []),
    ...(evidenceStatus === "VERIFIED" ? ["This finding reflects a single read-only observation at the time of the run; re-run verification after a change."] : []),
    ...(code && !code.startsWith("story/") && !guidance ? ["No built-in interpretation is registered for this finding code; only supplied evidence and outcome metadata are used."] : []),
  ]);
  const unverifiedCaveat = evidenceStatus !== "VERIFIED"
    ? " Evidence is not verified; confirm the observation before acting."
    : "";
  const recommendation = {
    findingCode: code || null,
    available: !!(fix || recommendationMeta.safeFixAvailable),
    summary: fix || (recommendationMeta.safeFixAvailable
      ? "Review the built-in safe-fix plan with `linvisor --fix` (dry run)."
      : null),
    why: recommendationWhy,
    investigate: investigation,
    privileges: recommendationMeta.privileges,
    stateChange: recommendationMeta.stateChange,
    consequences: `${recommendationMeta.consequences}${unverifiedCaveat}`,
    verification,
    priority: "Ordered by severity (high, medium, info) then report order; urgency is recorded separately and confidence or provenance do not re-rank findings.",
    safeFixAvailable: recommendationMeta.safeFixAvailable,
  };
  return {
    ...f,
    interpretation: {
      version: INTERPRETATION_VERSION,
      evidenceStatus,
      expected: guidance?.expected || null,
      impact: guidance?.impact || fallbackImpact(f),
      investigation,
      verification,
      limitations,
      recommendation,
    },
  };
}

/** Recursively enrich findings (story children retain their own interpretation). */
export function interpretFindings(findings, ctx = {}) {
  if (!Array.isArray(findings)) return [];
  const outcomesByCheck = ctx.outcomesByCheck || ctx.outcomes || null;
  const map = outcomesByCheck && typeof outcomesByCheck.get === "function"
    ? outcomesByCheck
    : new Map((Array.isArray(outcomesByCheck) ? outcomesByCheck : []).filter((o) => o && o.check).map((o) => [o.check, o]));
  const richCtx = { ...ctx, outcomesByCheck: map };
  return findings.map((f) => {
    if (!f || typeof f !== "object") return f;
    const rawChildren = Array.isArray(f.children) ? f.children : null;
    const children = rawChildren ? interpretFindings(rawChildren, richCtx) : undefined;
    const { interpretation: _ignored, children: _children, ...clean } = f;
    const base = children ? { ...clean, children } : clean;
    return interpretFinding(base, richCtx);
  });
}
