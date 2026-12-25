// SPDX-License-Identifier: GPL-3.0-or-later
/* === Browser desktop notifications === */
function maybeNotify(data) {
  try {
    if (!("Notification" in window)) return;
    if (Notification.permission !== "granted") return;
    const hasHigh = (data.findings || []).some(f => f.severity === "high");
    const newHigh = ((data.diffSinceLast && data.diffSinceLast.added) || []).some(f => f.severity === "high" || f.severity === "medium");
    const degraded = (typeof data.scoreDelta === "number" && data.scoreDelta < 0 && data.score < 80) || (hasHigh && newHigh);
    if (!degraded) return;
    const key = "ld-notify-" + data.score + "-" + (data.generatedAt || "");
    const last = localStorage.getItem(key);
    if (last) return;
    localStorage.setItem(key, "1");
    setTimeout(() => localStorage.removeItem(key), 10 * 60 * 1000);
    const title = hasHigh ? "LinVisor: health degraded (" + data.score + "/100)" : "LinVisor: new findings";
    const body = (data.changeMessage || (data.newCount ? data.newCount + " new \u00b7 " + data.fixedCount + " fixed" : "")) + " \u2014 open dashboard for details";
    new Notification(title, { body, icon: "data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>\u{1fa7a}</text></svg>" });
  } catch {}
}

const BELL_ICON = '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M12 3a6 6 0 0 0-6 6v3.5L4.5 16h15L18 12.5V9a6 6 0 0 0-6-6Zm-2 15a2 2 0 0 0 4 0" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg><span class="fb">🔔</span>';

/* Normalized states for Settings: on | off | denied | unavailable. */
function notificationSettingsState() {
  try {
    if (!("Notification" in window)) return "unavailable";
    if (Notification.permission === "granted") return "on";
    if (Notification.permission === "denied") return "denied";
    return "off";
  } catch {
    return "unavailable";
  }
}

function syncNotifyButton() {
  const notifyBtn = $("#notifybtn");
  if (!notifyBtn) return;
  const state = notificationSettingsState();
  if (state === "unavailable") { notifyBtn.style.display = "none"; return; }
  notifyBtn.style.display = "";
  const on = state === "on";
  notifyBtn.innerHTML = '<span class="ico" aria-hidden="true">' + BELL_ICON + "</span>" +
    (on ? '<span style="font-size:10px;font-weight:800">\u2713</span>' : "");
  notifyBtn.title = on ? "Desktop notifications are enabled" : "Enable desktop notifications when health degrades";
  notifyBtn.classList.toggle("on", on);
  if (typeof settingsSyncFromShell === "function") settingsSyncFromShell();
}

async function requestNotifications() {
  const state = notificationSettingsState();
  if (state === "unavailable") {
    showToast("Notifications not supported in this browser");
    return "unavailable";
  }
  if (state === "on") {
    showToast("Notifications already enabled");
    return "granted";
  }
  if (state === "denied") {
    showToast("Notifications are blocked in browser settings");
    return "denied";
  }
  let perm = "denied";
  try {
    perm = await Notification.requestPermission();
  } catch {
    perm = "denied";
  }
  syncNotifyButton();
  showToast(perm === "granted" ? "Notifications enabled" : "Notifications not granted");
  if (perm === "granted" && lastData) maybeNotify(lastData);
  return perm;
}

function setupNotifyButton() {
  const notifyBtn = $("#notifybtn");
  if (!notifyBtn) return;
  syncNotifyButton();
  notifyBtn.addEventListener("click", () => { requestNotifications(); });
}
