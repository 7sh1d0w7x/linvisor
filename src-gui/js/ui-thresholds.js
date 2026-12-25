// SPDX-License-Identifier: GPL-3.0-or-later
/* === Threshold editor panel + shared threshold form helpers ===
   The Overview panel and the Settings Configuration Center edit the same
   backend thresholds through the same endpoints. Existing ids in Overview
   stay `th-<key>`; Settings uses an `st-<key>` prefix. */

const THRESHOLD_FIELDS = [
  ["diskFullPct", "Disk full %", "90"], ["diskWarnPct", "Disk warn %", "80"],
  ["memLowRatio", "Mem low ratio", "0.15"], ["memWarnRatio", "Mem warn ratio", "0.25"],
  ["loadWarnRatio", "Load warn", "0.7"], ["loadHighRatio", "Load high", "1.0"], ["loadCriticalRatio", "Load crit", "1.5"],
  ["tempWarnC", "Temp warn \u00b0C", "85"], ["tempHotC", "Temp hot \u00b0C", "95"],
  ["procWarnRatio", "Proc warn", "0.2"], ["procHighRatio", "Proc high", "0.4"],
  ["journalWarnBytes", "Journal bytes", "2147483648"], ["containerWarnGB", "Cont. warn GB", "20"], ["containerHighGB", "Cont. high GB", "50"],
  ["dnsSlowMs", "DNS slow ms", "500"],
  ["certWarnDays", "Cert warn days", "30"], ["certCritDays", "Cert crit days", "7"],
  ["backupStaleDays", "Backup stale days", "30"],
];
let threshData = null;

function thresholdFieldsHtml(data, defaults, idPrefix) {
  const prefix = idPrefix || "th";
  const values = data && typeof data === "object" ? data : {};
  const defs = defaults && typeof defaults === "object" ? defaults : {};
  return THRESHOLD_FIELDS.map(([k, label, def]) => {
    const v = values[k] ?? defs[k] ?? def;
    return '<div class="thresh-field"><label for="' + esc(prefix + "-" + k) + '">' + label +
      ' <span class="thresh-key">(' + k + ')</span></label>' +
      '<input id="' + esc(prefix + "-" + k) + '" data-k="' + k + '" type="number" step="any" value="' + esc(String(v)) + '"></div>';
  }).join("");
}

function readThresholdInputs(root) {
  const data = {};
  if (!root || typeof root.querySelectorAll !== "function") return data;
  root.querySelectorAll("input[data-k]").forEach((inp) => {
    const k = inp.dataset.k;
    const v = Number(inp.value);
    if (Number.isFinite(v)) data[k] = v;
  });
  return data;
}

async function fetchThresholdsJson() {
  try {
    const r = await fetch("/api/thresholds", { cache: "no-store" });
    if (r.ok) return await r.json();
  } catch {}
  try {
    const r2 = await fetch("http://127.0.0.1:17321/thresholds", { cache: "no-store" });
    if (r2.ok) return await r2.json();
  } catch {}
  return null;
}

async function postThresholdsJson(data) {
  const payload = JSON.stringify({ thresholds: data });
  try {
    const r = await fetch("/api/thresholds", { method: "POST", headers: { "Content-Type": "application/json" }, body: payload });
    if (r.ok) return true;
  } catch {}
  try {
    const r2 = await fetch("http://127.0.0.1:17321/thresholds", { method: "POST", headers: { "Content-Type": "application/json" }, body: payload });
    return r2.ok;
  } catch {}
  return false;
}

async function loadThresh() {
  try {
    const j = await fetchThresholdsJson();
    if (!j) throw new Error("Thresholds are unavailable (static export or unreachable service).");
    threshData = j.thresholds || j.defaults || {};
    const defs = j.defaults || {};
    $("#threshbody").innerHTML = thresholdFieldsHtml(threshData, defs, "th");
  } catch (e) {
    const body = $("#threshbody");
    if (body) body.innerHTML = '<div class="thresh-unavailable">Could not load thresholds: ' + esc(e.message) + "</div>";
  }
}

function setupThresholds() {
  const threshBtn = $("#threshbtn");
  const threshPanel = $("#threshpanel");
  const threshBody = $("#threshbody");
  const threshMsg = $("#threshmsg");
  if (!threshBtn || !threshPanel) return;

  threshBtn.addEventListener("click", async () => {
    const hidden = threshPanel.hidden;
    threshPanel.hidden = !hidden;
    if (!hidden) return;
    await loadThresh();
  });

  $("#threshclose")?.addEventListener("click", () => threshPanel.hidden = true);

  $("#threshcopy")?.addEventListener("click", async () => {
    const data = readThresholdInputs(threshBody);
    await copyText(JSON.stringify({ thresholds: data }, null, 2));
    if (threshMsg) threshMsg.textContent = "\u2713 Copied JSON";
    showToast("\u2713 Thresholds JSON copied \u2014 paste into ~/.config/linvisor/config.json");
    setTimeout(() => { if (threshMsg) threshMsg.textContent = ""; }, 1500);
  });

  $("#threshsave")?.addEventListener("click", async () => {
    const data = readThresholdInputs(threshBody);
    if (threshMsg) threshMsg.textContent = "Saving\u2026";
    const ok = await postThresholdsJson(data);
    if (threshMsg) threshMsg.textContent = ok ? "\u2713 Saved \u2014 re-run checks to apply" : "\u2717 Save failed";
    showToast(ok ? "\u2713 Thresholds saved" : "\u2717 Could not save thresholds");
    if (ok) setTimeout(() => threshPanel.hidden = true, 900);
  });
}
