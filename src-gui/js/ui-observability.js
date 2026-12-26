// SPDX-License-Identifier: GPL-3.0-or-later
/* === Performance & Network observability workspaces ===
   Two distinct reading models on the report that already exists:
   - Performance: snapshot resource metrics (CPU/memory/swap/storage/thermal/GPU)
     extracted only when the report or check evidence actually carries them.
   - Network: structure-first connectivity, interface, DNS, routing and
     listening-service view. No inferred exposure, topology, or fake metrics. */

const OBS_CAP_LABELS = {
  available: "Available",
  partial: "Partially available",
  unavailable: "Implemented · unavailable here",
  unsupported: "Unsupported by report",
  "permission-denied": "Permission denied",
  stale: "Stale",
  planned: "Planned / not implemented",
};

const OBS_TEL_STATUS_LABELS = {
  available: "Available",
  partial: "Partial",
  unavailable: "Unavailable",
  unsupported: "Unsupported",
  "permission-denied": "Permission denied",
  stale: "Stale",
};


function obsAllFindings(data) {
  const out = [];
  const seen = new Set();
  const walk = (f) => {
    if (!f || typeof f !== "object" || seen.has(f)) return;
    seen.add(f);
    out.push(f);
    if (Array.isArray(f.children)) for (const child of f.children) walk(child);
  };
  for (const f of (data && Array.isArray(data.findings) ? data.findings : [])) walk(f);
  return out;
}

function obsFindByCode(findings, code) {
  return (findings || []).find((f) => f && f.code === code) || null;
}

function obsParseBytesText(text) {
  const m = /([0-9]+(?:\.[0-9]+)?)\s*(TB|GB|MB|KB|TiB|GiB|MiB|KiB|B)\b/i.exec(String(text || ""));
  if (!m) return null;
  const unit = m[2].toLowerCase();
  const mult = unit === "tb" || unit === "tib" ? 1024 ** 4
    : unit === "gb" || unit === "gib" ? 1024 ** 3
      : unit === "mb" || unit === "mib" ? 1024 ** 2
        : unit === "kb" || unit === "kib" ? 1024 : 1;
  const n = Number(m[1]);
  return Number.isFinite(n) ? n * mult : null;
}

function obsFormatBytes(bytes) {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes < 0) return null;
  if (bytes >= 1024 ** 4) return (bytes / 1024 ** 4).toFixed(1) + " TB";
  if (bytes >= 1024 ** 3) return (bytes / 1024 ** 3).toFixed(1) + " GB";
  if (bytes >= 1024 ** 2) return (bytes / 1024 ** 2).toFixed(1) + " MB";
  if (bytes >= 1024) return (bytes / 1024).toFixed(1) + " KB";
  return Math.round(bytes) + " B";
}

function obsTelemetry(data) {
  const t = data && data.telemetry;
  if (!t || typeof t !== "object" || t.version !== 1) return null;
  return t;
}

function obsStatusLabel(status) {
  return OBS_TEL_STATUS_LABELS[status] || (status ? String(status) : "Not reported");
}

function obsStatusTone(status) {
  if (status === "available") return "ok";
  if (status === "partial" || status === "stale") return "warn";
  if (status === "permission-denied" || status === "unavailable") return "bad";
  return "muted";
}

function obsFormatPct(value, digits = 1) {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  const fixed = digits === 0 ? String(Math.round(value)) : value.toFixed(digits).replace(/\.0$/, "");
  return fixed + "%";
}

function obsFormatRate(bytesPerSec) {
  if (typeof bytesPerSec !== "number" || !Number.isFinite(bytesPerSec) || bytesPerSec < 0) return null;
  const formatted = obsFormatBytes(bytesPerSec);
  return formatted ? formatted + "/s" : null;
}

function obsFormatIsoShort(iso) {
  if (!iso || typeof iso !== "string") return null;
  const d = new Date(iso);
  if (isNaN(d.getTime())) return null;
  const p = (n) => String(n).padStart(2, "0");
  return d.getUTCFullYear() + "-" + p(d.getUTCMonth() + 1) + "-" + p(d.getUTCDate()) + " " +
    p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + ":" + p(d.getUTCSeconds()) + " UTC";
}

function obsTelemetryEffectiveStatus(telemetry) {
  if (!telemetry) return "unavailable";
  const sample = telemetry.sample && typeof telemetry.sample === "object" ? telemetry.sample : null;
  if ((sample && sample.status === "stale") || telemetry.status === "stale") return "stale";
  return telemetry.status || "unavailable";
}

function obsTelemetryMetaHtml(telemetry, kind, data) {
  if (!telemetry) return "";
  const sample = telemetry.sample && typeof telemetry.sample === "object" ? telemetry.sample : {};
  const effective = obsTelemetryEffectiveStatus(telemetry);
  const reason = effective === "stale"
    ? (sample.reason || telemetry.reason || "SAMPLE_STALE")
    : (telemetry.reason || null);
  const start = obsFormatIsoShort(sample.startedAt);
  const end = obsFormatIsoShort(sample.endedAt);
  const interval = typeof sample.intervalMs === "number" && Number.isFinite(sample.intervalMs)
    ? sample.intervalMs + " ms"
    : "not measured";
  const collected = obsFormatIsoShort(telemetry.collectedAt);
  const notes = [];
  if (effective === "stale") {
    notes.push('<div class="obs-telemetry-note warn">Telemetry snapshot is stale' +
      (reason ? " (" + esc(reason) + ")" : "") + " — rate values are not presented as current.</div>");
  }
  if (telemetry.redacted) {
    notes.push('<div class="obs-telemetry-note">Shared redaction is active: network identifiers, routes and socket bindings are redacted in this artifact. Numeric snapshots remain.</div>');
  }
  return '<div class="obs-telemetry-meta ' + esc(kind || "") + '" data-telemetry-status="' + esc(effective) + '">' +
    '<div class="obs-telemetry-line">' +
      '<span class="obs-telemetry-pill">Telemetry v' + esc(String(telemetry.version)) + "</span>" +
      '<span class="obs-tel-status status-' + esc(effective) + '">' + esc(obsStatusLabel(effective)) + "</span>" +
      (reason ? '<span class="obs-telemetry-reason">' + esc(reason) + "</span>" : "") +
      '<span class="obs-telemetry-window">Snapshot ' + esc(start || "time not reported") +
        (end ? " → " + esc(end) : "") + " · interval " + esc(interval) +
        (collected ? " · collected " + esc(collected) : "") + "</span>" +
    "</div>" +
    notes.join("") +
  "</div>";
}

function obsStatusSummaryText(status, reason) {
  if (status === "available") return "";
  const label = obsStatusLabel(status);
  return label + (reason ? " (" + reason + ")" : "");
}

function obsCapability(id, label, status, detail, source) {
  return { id, label, status, detail, source: source || "" };
}

function obsCapabilitiesHtml(capabilities) {
  if (!Array.isArray(capabilities) || capabilities.length === 0) return "";
  const rows = capabilities.map((c) =>
    '<div class="obs-cap-row" data-capability="' + esc(c.id) + '" data-cap-status="' + esc(c.status) + '">' +
      '<span class="obs-cap-label">' + esc(c.label) + "</span>" +
      '<span class="obs-cap-status status-' + esc(c.status) + '">' + esc(OBS_CAP_LABELS[c.status] || c.status) + "</span>" +
      '<span class="obs-cap-detail">' + esc(c.detail || "") + "</span>" +
    "</div>").join("");
  return '<details class="obs-capabilities"><summary>Capability matrix <span class="obs-cap-note">what this report can and cannot observe</span></summary>' +
    '<div class="obs-cap-list">' + rows + "</div></details>";
}

/* === Findings / coverage shared blocks === */

function obsFindingRowsHtml(findings, kind) {
  return (findings || []).map((f, i) => {
    const sev = f.severity in SEV ? f.severity : "info";
    const evidence = f.evidence ? evidenceDisclosureHtml(f, { idPrefix: kind + "-" + (f.check || "check") + "-" + i }) : "";
    return '<article class="obs-finding-row sev-' + esc(sev) + '" data-severity="' + esc(sev) + '">' +
      '<div class="obs-finding-main">' +
        '<div class="obs-finding-head">' +
          '<span class="sevicon" aria-hidden="true">' + (SEV_ICONS[sev] || "") + "</span>" +
          '<span class="obs-sev">' + esc(SEV_NAMES[sev] || sev) + "</span>" +
          provenanceBadge(f) +
          '<span class="co-id">' + esc(f.check || "unknown") + "</span>" +
          (f.code ? '<span class="obs-code">' + esc(f.code) + "</span>" : "") +
        "</div>" +
        '<div class="obs-finding-title">' + esc(f.title || f.code || "Finding") + "</div>" +
        (f.detail ? '<div class="obs-finding-detail">' + esc(f.detail) + "</div>" : "") +
        evidence +
      "</div>" +
      '<button type="button" class="obs-inspect" data-obs-detail-check="' + esc(f.check || "") + '" data-obs-detail-code="' + esc(f.code || "") + '">Inspect</button>' +
    "</article>";
  }).join("");
}

function obsFindingsEmptyText(checks, findings) {
  if (findings && findings.length > 0) return "";
  if (!Array.isArray(checks) || checks.length === 0) return "No check outcomes are available in this report.";
  const incomplete = checks.filter((c) => c.outcome && outcomeNeedsAttention(c.outcome));
  const notApplicable = checks.filter((c) => c.outcome && (c.outcome.state === "SKIPPED" || c.outcome.state === "NOT_APPLICABLE"));
  const reported = checks.some((c) => c.outcome && c.outcome.state === "FINDINGS");
  if (reported) return "Check outcomes report findings, but no finding detail is attached in this report view.";
  if (incomplete.length > 0) {
    return "No findings attached, but " + incomplete.length + " check" + (incomplete.length === 1 ? "" : "s") +
      " have incomplete or unavailable evidence — this is not a clean result.";
  }
  if (notApplicable.length === checks.length) return "No findings attached — the checks are not applicable or skipped on this profile.";
  if (checks.every((c) => c.outcome && c.outcome.state === "PASS" && c.outcome.evidenceComplete === true)) {
    return "No findings reported by the completed checks.";
  }
  return "No findings attached, but check completeness is not confirmed — not a clean result.";
}

function obsFindingsSectionHtml(title, findings, checks, kind, opts = {}) {
  const body = findings && findings.length
    ? obsFindingRowsHtml(findings, kind)
    : '<div class="obs-empty warn">' + esc(obsFindingsEmptyText(checks, findings)) + "</div>";
  return '<section class="obs-panel obs-findings-section"' + (opts.id ? ' id="' + esc(opts.id) + '"' : "") + ' aria-label="' + esc(title) + '">' +
    '<div class="obs-sec-head"><h2>' + esc(title) + '</h2><span class="obs-sec-count">' + esc(String((findings || []).length)) +
    " finding" + ((findings || []).length === 1 ? "" : "s") + "</span></div>" + body + "</section>";
}

function obsCheckCoverageHtml(checks, kind, id) {
  if (!Array.isArray(checks) || checks.length === 0) return "";
  const rows = checks.map((c) => {
    const state = c.outcome && c.outcome.state ? c.outcome.state : "UNKNOWN";
    const reasons = [...new Set(outcomeReasonCodes(c.outcome))].map(outcomeReasonLabel).join("; ");
    return '<button type="button" class="obs-check-row" data-obs-detail-check="' + esc(c.id) + '" data-obs-detail-code="">' +
      outcomeBadge(state) +
      '<span class="obs-check-title">' + esc(c.title) + '</span><span class="co-id">' + esc(c.id) + "</span>" +
      '<span class="obs-check-count">' + esc(String((c.findings || []).length)) + " finding" + ((c.findings || []).length === 1 ? "" : "s") + "</span>" +
      (reasons ? '<span class="obs-check-reasons">' + esc(reasons) + "</span>" : "") +
    "</button>";
  }).join("");
  return '<details class="obs-coverage"' + (id ? ' id="' + esc(id) + '"' : "") + '><summary>Check coverage <span class="obs-cap-note">· ' + esc(String(checks.length)) + " checks</span></summary>" +
    '<div class="obs-check-list">' + rows + "</div></details>";
}

function obsProvenanceSummary(data) {
  const d = data || {};
  const a = d.assessment && typeof d.assessment === "object" ? d.assessment : null;
  const status = a && a.status ? String(a.status) : "Not reported";
  const coverage = a && a.coverage ? String(a.coverage) : "Not reported";
  const scope = a && a.scopeKind ? String(a.scopeKind) : "Not reported";
  const score = d.scoreStatus === "AUTHORITATIVE" && typeof d.score === "number" && Number.isFinite(d.score) && a && a.status === "COMPLETE"
    ? String(d.score) + "/100"
    : (d.scoreStatus ? String(d.scoreStatus) : "Not reported");
  return { status, coverage, scope, score };
}

function obsSnapshotHtml(data, kind) {
  const d = data || {};
  const when = fmtOverviewWhen(d.generatedAt || "");
  const prov = obsProvenanceSummary(d);
  return '<div class="obs-snapshot ' + esc(kind) + '">' +
    '<span class="obs-snapshot-pill">Snapshot</span>' +
    "<span>" + (when ? esc(when) : "Time not reported") + " · not continuous monitoring</span>" +
    '<span class="obs-snapshot-sep" aria-hidden="true">·</span>' +
    "<span>Assessment " + esc(prov.status) + " · coverage " + esc(prov.coverage) + " · score " + esc(prov.score) + "</span>" +
    (d.system && d.system.kind ? '<span class="obs-snapshot-sep" aria-hidden="true">·</span><span>Profile ' + esc(String(d.system.kind)) + "</span>" : "") +
  "</div>";
}

/* === Performance — Resource Observatory === */

function extractLoadModel(perfFindings) {
  const f = (perfFindings || []).find((x) => x.code === "load/overloaded" || x.code === "load/busy");
  if (!f) return { available: false, finding: null, load: null, cores: null, psi: null, severity: null };
  const ev = String(f.evidence || "");
  const lm = /load average:\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)/i.exec(ev);
  const cm = /(?:^|\n)cores:\s*([0-9]+)/i.exec(ev);
  let psi = null;
  const pm = /PSI some avg10:\s*([^\n]+)/i.exec(ev);
  if (pm) {
    const out = {};
    const re = /([a-z]+)\s+([0-9.]+)%/gi;
    let m;
    while ((m = re.exec(pm[1]))) out[m[1]] = Number(m[2]);
    if (Object.keys(out).length) psi = out;
  }
  return {
    available: true,
    finding: f,
    load: lm ? { one: Number(lm[1]), five: Number(lm[2]), fifteen: Number(lm[3]) } : null,
    cores: cm ? Number(cm[1]) : null,
    psi,
    severity: f.severity || null,
  };
}

function extractMemoryModel(perfFindings, system) {
  let totalBytes = typeof system.memTotalBytes === "number" && Number.isFinite(system.memTotalBytes) && system.memTotalBytes > 0
    ? system.memTotalBytes : null;
  let usedBytes = null;
  let availableBytes = null;
  const lowFinding = (perfFindings || []).find((f) => f.code === "memory/low");
  if (lowFinding) {
    const evLines = String(lowFinding.evidence || "").split("\n");
    const header = (evLines[0] || "").toLowerCase();
    const memLine = evLines.find((l) => /^Mem:/i.test(l));
    if (memLine && /\bavailable\b/.test(header)) {
      const p = memLine.trim().split(/\s+/);
      const total = Number(p[1]);
      const used = Number(p[2]);
      const avail = Number(p[6]);
      if (Number.isFinite(total) && total > 0) totalBytes = total;
      if (Number.isFinite(used) && used >= 0) usedBytes = used;
      if (Number.isFinite(avail) && avail >= 0) availableBytes = avail;
    }
    if (availableBytes == null) {
      const dm = /has ([0-9.]+ [KMGT]?B) of RAM, but only ([0-9.]+ [KMGT]?B) is usable/i.exec(String(lowFinding.detail || ""));
      if (dm) {
        const t = obsParseBytesText(dm[1]);
        const av = obsParseBytesText(dm[2]);
        if (t != null) totalBytes = t;
        if (av != null) {
          availableBytes = av;
          if (t != null) usedBytes = Math.max(0, t - av);
        }
      }
    }
  }

  let swap = null;
  const zramFinding = (perfFindings || []).find((f) => f.check === "zram" && /^zram\/(ok|full)$/.test(f.code || ""));
  if (zramFinding) {
    const ev = String(zramFinding.evidence || "");
    const zm = /([0-9.]+)MiB used of ([0-9.]+)MiB zram(?: \(([0-9.]+)%\))?(?:, swappiness ([0-9]+))?/i.exec(ev);
    if (zm) {
      const used = Number(zm[1]) * 1024 ** 2;
      const total = Number(zm[2]) * 1024 ** 2;
      const pct = zm[3] ? Number(zm[3]) : (total > 0 ? Math.round((used / total) * 100) : null);
      swap = { usedBytes: used, totalBytes: total, pct, swappiness: zm[4] ? Number(zm[4]) : null, kind: "zram", source: zramFinding.code, finding: zramFinding };
    } else {
      const sm = /vm\.swappiness\s*=\s*([0-9]+)/i.exec(ev) || /([0-9]+)/.exec(ev);
      swap = { usedBytes: null, totalBytes: null, pct: null, swappiness: sm ? Number(sm[1]) : null, kind: "swap", source: zramFinding.code, finding: zramFinding };
    }
  }
  if (!swap) {
    const memSwap = (perfFindings || []).find((f) => f.code === "memory/swap");
    if (memSwap) {
      const evLines = String(memSwap.evidence || "").split("\n");
      let used = 0;
      let total = 0;
      let any = false;
      for (const l of evLines.slice(1)) {
        const p = l.trim().split(/\s+/);
        if (p.length >= 4) {
          const t = Number(p[2]);
          const u = Number(p[3]);
          if (Number.isFinite(t) && t > 0 && Number.isFinite(u) && u >= 0) {
            total += t;
            used += u;
            any = true;
          }
        }
      }
      if (any) {
        swap = { usedBytes: used, totalBytes: total, pct: total > 0 ? Math.round((used / total) * 100) : null, swappiness: null, kind: /zram/i.test(memSwap.evidence || "") ? "zram" : "swap", source: "memory/swap", finding: memSwap };
      } else {
        const dm = /([0-9.]+ [KMGT]?B) of ([0-9.]+ [KMGT]?B) (?:compressed )?zram swap is in use/i.exec(String(memSwap.detail || ""));
        if (dm) {
          const u = obsParseBytesText(dm[1]);
          const t = obsParseBytesText(dm[2]);
          if (u != null && t != null) {
            swap = { usedBytes: u, totalBytes: t, pct: t > 0 ? Math.round((u / t) * 100) : null, swappiness: null, kind: "zram", source: "memory/swap", finding: memSwap };
          }
        }
      }
    }
  }

  const topConsumers = [];
  const seenConsumers = new Map();
  for (const f of (perfFindings || []).filter((x) => x.check === "processes")) {
    for (const line of String(f.evidence || "").split("\n")) {
      const m = /^(.+?)\t([0-9.]+ [KMGT]?B)$/i.exec(line.trim());
      if (!m) continue;
      const bytes = obsParseBytesText(m[2]);
      if (bytes == null) continue;
      const name = m[1].trim();
      if (!seenConsumers.has(name) || seenConsumers.get(name).bytes < bytes) {
        seenConsumers.set(name, { name, bytes, display: obsFormatBytes(bytes) || m[2].trim() });
      }
    }
  }
  for (const row of seenConsumers.values()) topConsumers.push(row);
  topConsumers.sort((a, b) => b.bytes - a.bytes);

  return {
    totalBytes, usedBytes, availableBytes,
    pct: totalBytes && usedBytes != null ? Math.round((usedBytes / totalBytes) * 100) : null,
    swap, topConsumers: topConsumers.slice(0, 5),
    lowFinding: lowFinding || null,
  };
}

function extractOomModel(perfFindings, allFindings) {
  const killFindings = (perfFindings || []).filter((f) => f.code === "oom/kills");
  const okFinding = (perfFindings || []).find((f) => f.code === "oom/ok");
  const skippedFinding = (perfFindings || []).find((f) => f.code === "oom/skipped");
  let status = "unavailable";
  let finding = null;
  const events = [];
  let declaredCount = null;
  if (killFindings.length) {
    status = "events";
    for (const f of killFindings) {
      if (!finding) finding = f;
      const cm = /^([0-9]+)/.exec(String(f.title || ""));
      if (cm) declaredCount = (declaredCount || 0) + Number(cm[1]);
      for (const line of String(f.evidence || "").split("\n")) {
        if (!line.trim()) continue;
        const tm = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(.*)$/.exec(line.trim()) ||
          /^([0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)\s+(.*)$/.exec(line.trim());
        if (tm) events.push({ time: tm[1], text: tm[2] || line.trim(), timed: true });
        else events.push({ time: null, text: line.trim(), timed: false });
      }
    }
  } else if (okFinding) {
    status = "none";
    finding = okFinding;
  } else if (skippedFinding) {
    status = "skipped";
    finding = skippedFinding;
  }
  const related = (allFindings || []).filter((f) =>
    f && (f.code === "containers/oom" ||
      (f.check === "services" && /oom|out[- ]of[- ]memory|exit 137/i.test(String(f.detail || "") + " " + String(f.title || "")))));
  const serviceFindings = (allFindings || []).filter((f) => f && f.check === "services" && /oom|out[- ]of[- ]memory|exit 137/i.test(String(f.detail || "") + " " + String(f.title || "")));
  const containerFindings = (allFindings || []).filter((f) => f && f.code === "containers/oom");
  return { status, finding, events, declaredCount, related, serviceFindings, containerFindings };
}

function extractThermalModel(perfFindings) {
  const all = (perfFindings || []).filter((f) => f.check === "thermal");
  const skipped = all.find((f) => f.code === "thermal/skipped");
  const candidates = all.filter((f) => /^thermal\/(ok|warm|hot|throttle)$/.test(f.code || ""));
  for (const f of candidates) {
    const ev = String(f.evidence || "");
    const em = /([^:\n]+):\s*(-?[0-9.]+)\s*°C/i.exec(ev);
    const dm = /\(([^)]+)\) is at ([0-9.]+)°C/i.exec(String(f.detail || ""));
    const celsius = em ? Number(em[2]) : dm ? Number(dm[2]) : null;
    if (Number.isFinite(celsius)) return { available: true, celsius, zone: em ? em[1].trim() : dm ? dm[1].trim() : null, code: f.code, severity: f.severity, finding: f };
  }
  return { available: false, celsius: null, zone: null, code: null, severity: null, finding: candidates[0] || skipped || null, skipped: !!skipped };
}

function extractGpuModel(perfFindings) {
  const relevant = (perfFindings || []).filter((f) => ["gpu", "gpu-errors", "gpu-usage"].includes(f.check));
  const usageFinding = relevant.find((f) => f.code === "gpu-usage/vram-full" || f.code === "gpu-usage/active");
  const usage = [];
  if (usageFinding) {
    for (const line of String(usageFinding.evidence || "").split("\n")) {
      const m = /^(.+?):\s*([0-9]+)\/([0-9]+) MiB \(([0-9]+)%\)$/.exec(line.trim());
      if (m) usage.push({ label: m[1], usedMiB: Number(m[2]), totalMiB: Number(m[3]), pct: Number(m[4]) });
    }
  }
  const driver = relevant.find((f) => f.check === "gpu" && f.code !== "gpu/skipped");
  const errors = relevant.find((f) => f.check === "gpu-errors" && f.code !== "gpu-errors/skipped");
  return { available: !!usageFinding, usageFinding, usage, driver, errors, findings: relevant };
}

function extractStorageModel(perfFindings) {
  const diskRows = [];
  const seenMounts = new Set();
  for (const f of (perfFindings || []).filter((x) => x.code === "disk/full")) {
    const ev = String(f.evidence || "");
    const m = /(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$/m.exec(ev);
    if (m) {
      const mount = m[6].trim();
      if (seenMounts.has(mount)) continue;
      seenMounts.add(mount);
      diskRows.push({
        filesystem: m[1], mount, sizeBytes: Number(m[2]), usedBytes: Number(m[3]),
        availableBytes: Number(m[4]), pct: Number(m[5]), severity: f.severity, finding: f,
      });
      continue;
    }
    const pctM = /is ([0-9]+)% full/i.exec(String(f.detail || "")) || /is ([0-9]+)% full/i.exec(String(f.title || ""));
    const mountM = /mounted at ([^ ]+)/i.exec(String(f.detail || ""));
    const mount = mountM ? mountM[1] : (/root partition/i.test(String(f.title || f.detail || "")) ? "/" : "Not reported");
    if (seenMounts.has(mount)) continue;
    seenMounts.add(mount);
    const freeM = /only ([0-9.]+ [KMGT]?B free)/i.exec(String(f.detail || "")) || /\(([0-9.]+ [KMGT]?B free)\)/i.exec(String(f.detail || ""));
    diskRows.push({
      filesystem: "Not reported", mount, sizeBytes: null, usedBytes: null,
      availableBytes: freeM ? obsParseBytesText(freeM[1]) : null,
      pct: pctM ? Number(pctM[1]) : null, severity: f.severity, finding: f,
    });
  }
  const inodeRows = [];
  for (const f of (perfFindings || []).filter((x) => x.code === "inodes/full")) {
    const ev = String(f.evidence || "");
    const m = /(\S+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)%\s+(.+)$/m.exec(ev);
    const pct = m ? Number(m[5]) : Number((/is ([0-9]+)% full/i.exec(String(f.title || f.detail || "")) || [])[1]);
    if (Number.isFinite(pct)) {
      inodeRows.push({ filesystem: m ? m[1] : "Not reported", mount: m ? m[6].trim() : "Not reported", pct, finding: f });
    }
  }
  const cacheFinding = (perfFindings || []).find((f) => f.code === "cache/large");
  let cache = null;
  if (cacheFinding) {
    const cm = /Caches are using ([0-9.]+ [KMGT]?B)/i.exec(String(cacheFinding.detail || ""));
    if (cm) cache = { bytes: obsParseBytesText(cm[1]), finding: cacheFinding };
  }
  const fsFinding = (perfFindings || []).find((f) => f.check === "fs");
  const raidFinding = (perfFindings || []).find((f) => f.check === "raid");
  const containerdiskFinding = (perfFindings || []).find((f) => f.check === "containerdisk");
  return { diskRows, inodeRows, cache, fsFinding, raidFinding, containerdiskFinding };
}

function obsAggregateStatuses(statuses) {
  const list = (statuses || []).filter(Boolean);
  if (!list.length) return "unavailable";
  if (list.every((s) => s === "available")) return "available";
  if (list.every((s) => s === "unsupported")) return "unsupported";
  if (list.every((s) => s === "permission-denied")) return "permission-denied";
  if (list.every((s) => s === "stale")) return "stale";
  if (list.every((s) => s === "unavailable")) return "unavailable";
  if (list.some((s) => s === "available" || s === "partial")) return "partial";
  if (list.some((s) => s === "stale")) return "stale";
  if (list.some((s) => s === "permission-denied")) return "permission-denied";
  return list[0];
}

function obsPressureCapDetail(res) {
  if (!res || typeof res !== "object") return "Not reported";
  if (res.status !== "available" || !res.some || typeof res.some.avg10 !== "number") return obsStatusSummaryText(res.status, res.reason) || "Not reported";
  return "some avg10 " + res.some.avg10.toFixed(2) + "%" + (res.full && typeof res.full.avg10 === "number" ? " · full " + res.full.avg10.toFixed(2) + "%" : "");
}

function performanceTelemetryCapabilities(model, telemetry) {
  const tp = telemetry.performance;
  const sample = telemetry.sample && typeof telemetry.sample === "object" ? telemetry.sample : {};
  const caps = [];
  const tc = tp.cpu || {};
  const tm = tp.memory || {};
  const ts = tp.memory && tp.memory.swap ? tp.memory.swap : {};
  const st = tp.storage || {};
  const cap = st.capacity || {};
  const io = st.io || {};
  const tt = tp.temperatures || {};
  const tg = tp.gpu || {};
  const p = tp.pressure || {};

  const cpuKnown = tc.logicalCores != null || model.cpu.model;
  caps.push(obsCapability("cpu-identity", "CPU model and logical cores",
    cpuKnown ? "available" : "unavailable",
    [model.cpu.model, tc.logicalCores != null ? tc.logicalCores + " logical cores" : "logical cores not reported"].filter(Boolean).join(" · "),
    tc.source || "proc:/proc/stat"));
  caps.push(obsCapability("cpu-utilization", "CPU utilization percentage",
    tc.utilizationStatus || "unavailable",
    tc.utilizationStatus === "available" && typeof tc.utilizationPct === "number"
      ? obsFormatPct(tc.utilizationPct) + " over " + (typeof sample.intervalMs === "number" ? sample.intervalMs + " ms" : "a valid sample interval") + " · " + (tc.utilizationSource || "proc:/proc/stat")
      : obsStatusSummaryText(tc.utilizationStatus || "unavailable", tc.utilizationReason),
    tc.utilizationSource || "proc:/proc/stat"));
  const loadValuesOk = !!(tc.loadAverage && ["one", "five", "fifteen"].every((k) => typeof tc.loadAverage[k] === "number" && Number.isFinite(tc.loadAverage[k])));
  caps.push(obsCapability("cpu-load", "CPU load average",
    tc.loadStatus || (loadValuesOk ? "available" : "unavailable"),
    tc.loadStatus === "available" && loadValuesOk
      ? "1m " + tc.loadAverage.one.toFixed(2) + " · 5m " + tc.loadAverage.five.toFixed(2) + " · 15m " + tc.loadAverage.fifteen.toFixed(2) + " · " + (tc.loadSource || "proc:/proc/loadavg")
      : obsStatusSummaryText(tc.loadStatus || "unavailable", tc.loadReason),
    tc.loadSource || "proc:/proc/loadavg"));
  caps.push(obsCapability("cpu-pressure", "CPU pressure (PSI)",
    (p.cpu && p.cpu.status) || "unavailable", obsPressureCapDetail(p.cpu), p.source || "proc:/proc/pressure"));
  caps.push(obsCapability("memory-pressure", "Memory pressure (PSI)",
    (p.memory && p.memory.status) || "unavailable", obsPressureCapDetail(p.memory), p.source || "proc:/proc/pressure"));
  caps.push(obsCapability("io-pressure", "I/O pressure (PSI)",
    (p.io && p.io.status) || "unavailable", obsPressureCapDetail(p.io), p.source || "proc:/proc/pressure"));
  caps.push(obsCapability("memory-total", "Total RAM",
    tm.totalBytes != null ? "available" : (tm.status || "unavailable"),
    tm.totalBytes != null ? obsFormatBytes(tm.totalBytes) : obsStatusSummaryText(tm.status || "unavailable", tm.reason),
    tm.source || "—"));
  caps.push(obsCapability("memory-usage", "RAM used and available",
    tm.availableBytes != null && tm.usedBytes != null ? "available" : (tm.status || "unavailable"),
    tm.availableBytes != null && tm.usedBytes != null
      ? "Used " + obsFormatBytes(tm.usedBytes) + " · Available " + obsFormatBytes(tm.availableBytes) + (tm.utilizationPct != null ? " · " + obsFormatPct(tm.utilizationPct) : "")
      : obsStatusSummaryText(tm.status || "unavailable", tm.reason),
    tm.source || "—"));
  caps.push(obsCapability("swap-usage", "Swap / zram capacity and utilization",
    ts.status || "unavailable",
    ts.status === "available"
      ? (ts.kind === "none" || ts.totalBytes === 0
        ? "No swap configured"
        : (obsFormatBytes(ts.usedBytes) + " of " + obsFormatBytes(ts.totalBytes) + " (" + (ts.utilizationPct != null ? obsFormatPct(ts.utilizationPct) : "usage not reported") + ") · " + (ts.kind || "unknown")))
      : obsStatusSummaryText(ts.status || "unavailable", ts.reason),
    ts.source || "—"));
  caps.push(obsCapability("memory-consumers", "Top memory consumers",
    model.memory.topConsumers.length ? "available" : "unavailable",
    model.memory.topConsumers.length ? "Top processes from the processes check" : "No consumer table in this report",
    "processes check evidence"));
  caps.push(obsCapability("oom", "OOM kill evidence",
    model.oom.status === "events" || model.oom.status === "none" ? "available" : "unavailable",
    model.oom.status === "events" ? "OOM kill finding present"
      : model.oom.status === "none" ? "OOM check reports no kills in the kernel log window"
        : model.oom.status === "skipped" ? "OOM log not readable" : "No OOM result in this report",
    "oom check"));
  caps.push(obsCapability("oom-timeline", "OOM event timeline with timestamps",
    model.oom.events.some((e) => e.timed) ? "available" : "unavailable",
    model.oom.status === "events"
      ? (model.oom.events.some((e) => e.timed) ? "Timestamps present in OOM evidence" : "OOM findings report no timestamps in the evidence excerpt")
      : "No timed OOM events reported",
    "oom check evidence"));
  caps.push(obsCapability("systemd-oom-services", "Systemd OOM-related service results",
    model.oom.serviceFindings.length ? "available" : "unavailable",
    model.oom.serviceFindings.length ? "Service finding mentions OOM/exit 137" : "No service finding mentions OOM in this snapshot",
    "services check findings"));
  caps.push(obsCapability("cgroup-limits", "Cgroup memory limits",
    "unsupported", "No check or report field exposes cgroup memory limits.", "—"));
  caps.push(obsCapability("filesystem-capacity", "Filesystem capacity / utilization",
    cap.status || "unavailable",
    cap.status === "available" && Array.isArray(cap.filesystems)
      ? cap.filesystems.length + " real filesystem" + (cap.filesystems.length === 1 ? "" : "s") + " · " + (cap.source || "cmd:df -P -B1")
      : obsStatusSummaryText(cap.status || "unavailable", cap.reason),
    cap.source || "cmd:df -P -B1"));
  caps.push(obsCapability("disk-io", "Disk I/O throughput, IOPS and busy time",
    io.status || "unavailable",
    io.status === "available" || io.status === "partial"
      ? "Read " + (obsFormatRate(io.readBytesPerSec) || "not reported") + " · Write " + (obsFormatRate(io.writeBytesPerSec) || "not reported") +
        " · busy " + (io.utilizationPct != null ? obsFormatPct(io.utilizationPct) : "not reported") + " · " + (io.deviceCount != null ? io.deviceCount + " device" + (io.deviceCount === 1 ? "" : "s") : "devices not reported") +
        (io.reason ? " (" + io.reason + ")" : "") + " · " + (io.source || "proc:/proc/diskstats")
      : obsStatusSummaryText(io.status || "unavailable", io.reason),
    io.source || "proc:/proc/diskstats"));
  caps.push(obsCapability("thermal", "CPU / board temperatures",
    tt.status || "unavailable",
    tt.status === "available" && typeof tt.maxCelsius === "number"
      ? tt.maxCelsius.toFixed(1) + "°C max · " + (Array.isArray(tt.sensors) ? tt.sensors.length : 0) + " sensor" + (Array.isArray(tt.sensors) && tt.sensors.length === 1 ? "" : "s") + " · " + (tt.source || "sysfs:/sys/class/thermal")
      : obsStatusSummaryText(tt.status || "unavailable", tt.reason),
    tt.source || "sysfs:/sys/class/thermal"));
  const gpuDevices = Array.isArray(tg.devices) ? tg.devices.filter((d) => d && typeof d === "object") : [];
  const gpuVramStatuses = gpuDevices.map((d) => d.vramStatus);
  const gpuUtilStatuses = gpuDevices.map((d) => d.utilizationStatus);
  caps.push(obsCapability("gpu-vram", "GPU VRAM usage",
    gpuDevices.length ? obsAggregateStatuses(gpuVramStatuses) : (tg.status || "unsupported"),
    gpuDevices.length
      ? gpuDevices.map((d) => d.label + ": " + (d.vramStatus === "available" && d.vramTotalBytes ? obsFormatBytes(d.vramUsedBytes) + " / " + obsFormatBytes(d.vramTotalBytes) : obsStatusLabel(d.vramStatus))).join(" · ")
      : obsStatusSummaryText(tg.status || "unsupported", tg.reason),
    tg.source || "—"));
  caps.push(obsCapability("gpu-utilization", "GPU utilization",
    gpuDevices.length ? obsAggregateStatuses(gpuUtilStatuses) : (tg.status || "unsupported"),
    gpuDevices.length
      ? gpuDevices.map((d) => d.label + ": " + (d.utilizationStatus === "available" && d.utilizationPct != null ? obsFormatPct(d.utilizationPct) : obsStatusLabel(d.utilizationStatus))).join(" · ")
      : obsStatusSummaryText(tg.status || "unsupported", tg.reason),
    tg.source || "—"));
  caps.push(obsCapability("gpu-diagnostics", "GPU driver and error diagnostics",
    model.gpu.driver || model.gpu.errors ? "available" : "unavailable",
    model.gpu.driver || model.gpu.errors ? "GPU checks reported in this snapshot" : "No GPU diagnostic findings reported",
    "gpu / gpu-errors checks"));
  caps.push(obsCapability("time-series", "Continuous resource time-series and charts",
    "planned", "Telemetry uses one bounded snapshot interval per run; no historical time series or continuous polling is added.", "—"));
  return caps;
}

function performanceCapabilities(model) {
  if (model.telemetry && model.telemetry.performance) return performanceTelemetryCapabilities(model, model.telemetry);
  const caps = [];
  caps.push(obsCapability("cpu-identity", "CPU model and core count",
    model.cpu.cores != null || model.cpu.model ? "available" : "unavailable",
    model.cpu.model || model.cpu.cores ? [model.cpu.model, model.cpu.cores != null ? model.cpu.cores + " cores" : null].filter(Boolean).join(" · ") : "Not reported in this payload",
    "report.system"));
  caps.push(obsCapability("cpu-load", "CPU load average / PSI",
    model.cpu.loadFinding ? "available" : "unavailable",
    model.cpu.loadFinding ? "Reported by the load check when elevated" : "Load check emits a finding only above threshold; no current load value is in this snapshot",
    "load check finding evidence"));
  caps.push(obsCapability("cpu-utilization", "CPU utilization percentage",
    "unsupported", "The report schema does not expose sampled CPU utilization; no value is invented.", "—"));
  caps.push(obsCapability("memory-total", "Total RAM",
    model.memory.totalBytes != null ? "available" : "unavailable",
    model.memory.totalBytes != null ? obsFormatBytes(model.memory.totalBytes) : "Not reported", "report.system.memTotalBytes"));
  caps.push(obsCapability("memory-usage", "RAM used and available",
    model.memory.usedBytes != null && model.memory.availableBytes != null ? "available" : "unavailable",
    model.memory.usedBytes != null && model.memory.availableBytes != null
      ? "Reported by a memory-pressure finding"
      : "No memory-pressure finding with free bytes in this snapshot; unavailable, not zero.",
    "memory check evidence"));
  caps.push(obsCapability("swap-usage", "Swap / zram usage",
    model.memory.swap && model.memory.swap.usedBytes != null && model.memory.swap.totalBytes != null ? "available" : "unavailable",
    model.memory.swap ? (model.memory.swap.source || "swap evidence") : "No swap usage finding in this report",
    "zram / memory check evidence"));
  caps.push(obsCapability("memory-consumers", "Top memory consumers",
    model.memory.topConsumers.length ? "available" : "unavailable",
    model.memory.topConsumers.length ? "Top processes from the processes check" : "No consumer table in this report",
    "processes check evidence"));
  caps.push(obsCapability("oom", "OOM kill evidence",
    model.oom.status === "events" || model.oom.status === "none" ? "available" : "unavailable",
    model.oom.status === "events" ? "OOM kill finding present"
      : model.oom.status === "none" ? "OOM check reports no kills in the kernel log window"
        : model.oom.status === "skipped" ? "OOM log not readable" : "No OOM result in this report",
    "oom check"));
  caps.push(obsCapability("oom-timeline", "OOM event timeline with timestamps",
    model.oom.events.some((e) => e.timed) ? "available" :
      (model.oom.status === "events" ? "unavailable" : "unavailable"),
    model.oom.status === "events"
      ? (model.oom.events.some((e) => e.timed) ? "Timestamps present in OOM evidence" : "OOM findings report no timestamps in the evidence excerpt")
      : "No timed OOM events reported",
    "oom check evidence"));
  caps.push(obsCapability("systemd-oom-services", "Systemd OOM-related service results",
    model.oom.serviceFindings.length ? "available" : "unavailable",
    model.oom.serviceFindings.length ? "Service finding mentions OOM/exit 137" : "No service finding mentions OOM in this snapshot",
    "services check findings"));
  caps.push(obsCapability("cgroup-limits", "Cgroup memory limits",
    "unsupported", "No check or report field exposes cgroup memory limits.", "—"));
  caps.push(obsCapability("filesystem-capacity", "Filesystem capacity / utilization",
    model.storage.diskRows.length ? "available" : "unavailable",
    model.storage.diskRows.length ? "Partitions above the reporting threshold from the disk check"
      : "The disk check only emits findings for partitions above threshold; no capacity rows are in this snapshot.",
    "disk check evidence"));
  caps.push(obsCapability("disk-io", "Disk I/O throughput / latency",
    "unsupported", "The report schema has no disk I/O throughput or latency field; PSI I/O appears only inside an elevated-load finding.", "—"));
  caps.push(obsCapability("thermal", "CPU temperature",
    model.thermal.available ? "available" : "unavailable",
    model.thermal.available ? model.thermal.celsius + "°C" + (model.thermal.zone ? " (" + model.thermal.zone + ")" : "")
      : model.thermal.skipped ? "Thermal check skipped / no readable sensor" : "Not reported",
    "thermal check evidence"));
  caps.push(obsCapability("gpu-vram", "GPU VRAM usage",
    model.gpu.available ? "available" : "unavailable",
    model.gpu.available ? model.gpu.usage.map((u) => u.label + " " + u.pct + "%").join(" · ") : "No active/high VRAM usage finding in this snapshot",
    "gpu-usage check evidence"));
  caps.push(obsCapability("gpu-diagnostics", "GPU driver and error diagnostics",
    model.gpu.driver || model.gpu.errors ? "available" : "unavailable",
    model.gpu.driver || model.gpu.errors ? "GPU checks reported in this snapshot" : "No GPU diagnostic findings reported",
    "gpu / gpu-errors checks"));
  caps.push(obsCapability("time-series", "Continuous resource time-series and charts",
    "planned", "Requires sampled time-series data; LinVisor reports snapshots, so no historical graphs are drawn.", "—"));
  return caps;
}

function buildPerformanceModel(data) {
  const d = data || {};
  const moduleModel = buildModuleModel("performance", d) || { checks: [], findings: [], summary: {} };
  const checks = moduleModel.checks || [];
  const findings = sortFindingsBySeverity(moduleModel.findings || []);
  const system = d.system && typeof d.system === "object" ? d.system : {};
  const cpuCore = extractLoadModel(findings);
  const coresRaw = Number(system.cores);
  const telemetry = obsTelemetry(d);
  const tp = telemetry && telemetry.performance && typeof telemetry.performance === "object" ? telemetry.performance : null;

  const cpu = {
    model: typeof system.cpuModel === "string" && system.cpuModel.trim() ? system.cpuModel.trim() : null,
    cores: Number.isFinite(coresRaw) && coresRaw > 0 ? coresRaw : (cpuCore.cores || null),
    loadFinding: cpuCore.finding,
    load: cpuCore.load,
    psi: cpuCore.psi,
    severity: cpuCore.severity,
    utilization: null,
    utilizationStatus: null,
    utilizationReason: null,
    utilizationSource: null,
    loadStatus: null,
    loadReason: null,
    coreStatus: "available",
    status: null,
    reason: null,
    source: null,
    pressure: null,
  };
  if (tp && tp.cpu) {
    const tc = tp.cpu;
    if (typeof tc.logicalCores === "number" && Number.isFinite(tc.logicalCores) && tc.logicalCores > 0) cpu.cores = tc.logicalCores;
    if (tc.loadAverage && typeof tc.loadAverage === "object"
      && ["one", "five", "fifteen"].every((k) => typeof tc.loadAverage[k] === "number" && Number.isFinite(tc.loadAverage[k]))) {
      cpu.load = { one: tc.loadAverage.one, five: tc.loadAverage.five, fifteen: tc.loadAverage.fifteen };
    } else if (tc.loadStatus && tc.loadStatus !== "available") {
      cpu.load = null;
    }
    cpu.loadStatus = tc.loadStatus || (cpu.load ? "available" : "unavailable");
    cpu.loadReason = tc.loadReason ?? null;
    cpu.loadSource = tc.loadSource || "proc:/proc/loadavg";
    cpu.utilization = tc.utilizationStatus === "available" && typeof tc.utilizationPct === "number" && Number.isFinite(tc.utilizationPct)
      ? tc.utilizationPct : null;
    cpu.utilizationStatus = tc.utilizationStatus || "unavailable";
    cpu.utilizationReason = tc.utilizationReason ?? null;
    cpu.utilizationSource = tc.utilizationSource || "proc:/proc/stat";
    cpu.status = tc.status || null;
    cpu.reason = tc.reason ?? null;
    cpu.source = tc.source || null;
    cpu.pressure = tp.pressure && typeof tp.pressure === "object" ? tp.pressure : null;
  }

  const memory = extractMemoryModel(findings, system);
  if (tp && tp.memory) {
    const tm = tp.memory;
    memory.status = tm.status || "unavailable";
    memory.reason = tm.reason ?? null;
    memory.source = tm.source ?? null;
    if (typeof tm.totalBytes === "number" && Number.isFinite(tm.totalBytes)) {
      memory.totalBytes = tm.totalBytes;
      memory.memTotalTelemetry = tm.totalBytes;
    }
    const memAvail = typeof tm.availableBytes === "number" ? tm.availableBytes : null;
    const memUsed = typeof tm.usedBytes === "number" ? tm.usedBytes : null;
    memory.availableBytes = tm.status === "available" || memAvail != null ? memAvail : null;
    memory.usedBytes = tm.status === "available" || memUsed != null ? memUsed : null;
    memory.pct = typeof tm.utilizationPct === "number" && Number.isFinite(tm.utilizationPct) ? Math.round(tm.utilizationPct) : null;
    memory.utilizationPct = typeof tm.utilizationPct === "number" ? tm.utilizationPct : null;
    memory.telemetry = tm;
    if (tm.swap && typeof tm.swap === "object") {
      const ts = tm.swap;
      const swapAvailable = ts.status === "available";
      const kindRaw = ts.kind || null;
      const kind = kindRaw === "none" ? "none" : kindRaw === "zram" ? "zram" : kindRaw === "disk" ? "swap" : kindRaw;
      memory.swap = {
        status: ts.status || "unavailable",
        reason: ts.reason ?? null,
        source: ts.source || null,
        usedBytes: swapAvailable ? (typeof ts.usedBytes === "number" ? ts.usedBytes : null) : null,
        totalBytes: swapAvailable ? (typeof ts.totalBytes === "number" ? ts.totalBytes : null) : null,
        freeBytes: swapAvailable ? (typeof ts.freeBytes === "number" ? ts.freeBytes : null) : null,
        pct: swapAvailable && typeof ts.utilizationPct === "number" ? Math.round(ts.utilizationPct) : null,
        utilizationPct: swapAvailable && typeof ts.utilizationPct === "number" ? ts.utilizationPct : null,
        swappiness: memory.swap && memory.swap.swappiness != null ? memory.swap.swappiness : null,
        kind,
        rawKind: kindRaw,
        telemetry: ts,
      };
    }
  }

  const thermal = extractThermalModel(findings);
  if (tp && tp.temperatures) {
    const tt = tp.temperatures;
    thermal.telemetry = tt;
    thermal.status = tt.status || "unavailable";
    thermal.reason = tt.reason ?? null;
    thermal.source = tt.source ?? null;
    thermal.sensors = Array.isArray(tt.sensors) ? tt.sensors.filter((x) => x && typeof x.celsius === "number") : [];
    if (thermal.status === "available" && typeof tt.maxCelsius === "number" && Number.isFinite(tt.maxCelsius)) {
      thermal.available = true;
      thermal.celsius = tt.maxCelsius;
      const hottest = thermal.sensors.slice().sort((a, b) => b.celsius - a.celsius)[0];
      thermal.zone = hottest && hottest.label ? hottest.label : null;
    } else {
      thermal.available = false;
      thermal.celsius = null;
      thermal.zone = null;
      thermal.skipped = thermal.status === "unsupported";
    }
  }

  const gpu = extractGpuModel(findings);
  if (tp && tp.gpu) {
    const tg = tp.gpu;
    gpu.telemetry = tg;
    gpu.status = tg.status || "unavailable";
    gpu.reason = tg.reason ?? null;
    gpu.source = tg.source ?? null;
    gpu.devices = Array.isArray(tg.devices) ? tg.devices.filter((d) => d && typeof d === "object") : [];
    gpu.available = gpu.devices.some((dev) => dev && (dev.utilizationStatus === "available" || dev.vramStatus === "available"));
  }

  const storage = extractStorageModel(findings);
  if (tp && tp.storage) {
    const ts = tp.storage;
    storage.telemetry = ts;
    storage.status = ts.status || "unavailable";
    storage.reason = ts.reason ?? null;
    if (ts.capacity && typeof ts.capacity === "object") {
      storage.capacity = ts.capacity;
      if (ts.capacity.status === "available" && Array.isArray(ts.capacity.filesystems)) {
        storage.diskRows = ts.capacity.filesystems.map((r) => ({
          filesystem: r.device || "Not reported",
          mount: r.mount || "Not reported",
          sizeBytes: r.sizeBytes != null ? r.sizeBytes : null,
          usedBytes: r.usedBytes != null ? r.usedBytes : null,
          availableBytes: r.availableBytes != null ? r.availableBytes : null,
          pct: typeof r.utilizationPct === "number" ? Math.round(r.utilizationPct) : null,
          utilizationPct: typeof r.utilizationPct === "number" ? r.utilizationPct : null,
          severity: null,
        }));
      } else {
        storage.diskRows = [];
      }
    }
    storage.io = ts.io && typeof ts.io === "object" ? ts.io : null;
  }

  const model = {
    moduleId: "performance",
    kind: "performance",
    summary: moduleModel.summary,
    checks,
    findings,
    snapshot: obsSnapshotHtml(d, "performance"),
    telemetry,
    telemetryPerformance: tp,
    cpu,
    memory,
    oom: extractOomModel(findings, obsAllFindings(d)),
    thermal,
    gpu,
    storage,
    provenance: obsProvenanceSummary(d),
  };
  model.capabilities = performanceCapabilities(model);
  return model;
}

function perfMetricCard(id, label, primary, secondary, extras, tone) {
  const missing = String(primary || "") === "Not reported" ? " is-missing" : "";
  return '<article class="perf-metric ' + (tone ? "tone-" + esc(tone) : "") + missing + '" data-metric="' + esc(id) + '">' +
    '<div class="perf-metric-label">' + esc(label) + "</div>" +
    '<div class="perf-metric-value">' + esc(primary) + "</div>" +
    (secondary ? '<div class="perf-metric-sub">' + esc(secondary) + "</div>" : "") +
    (extras ? '<div class="perf-metric-extra">' + extras + "</div>" : "") +
  "</article>";
}

function perfBarHtml(pct, tone) {
  if (typeof pct !== "number" || !Number.isFinite(pct)) return "";
  const p = Math.max(0, Math.min(100, Math.round(pct)));
  return '<div class="perf-bar" role="img" aria-label="' + p + '%"><div class="perf-bar-fill ' + esc(tone || "") + '" style="width:' + p + '%"></div></div>';
}

function perfFindingsHtml(model) {
  return obsFindingsSectionHtml("Performance findings", model.findings, model.checks, "perf", { id: "perf-sec-findings" });
}

function perfPressureResourceHtml(label, res) {
  const ok = res && res.status === "available" && res.some;
  const some = ok ? res.some : null;
  const full = ok && res.full ? res.full : null;
  const statusText = !res ? "Unavailable" : res.status === "available" ? "Available" : obsStatusSummaryText(res.status, res.reason);
  const fmt = (v) => typeof v === "number" && Number.isFinite(v) ? v.toFixed(2) + "%" : "—";
  return "<tr>" +
    "<td>" + esc(label) + "</td>" +
    '<td><span class="obs-tel-status status-' + esc((res && res.status) || "unavailable") + '">' + esc(statusText) + "</span></td>" +
    '<td class="mono">' + esc(some ? fmt(some.avg10) : "—") + "</td>" +
    '<td class="mono">' + esc(some ? fmt(some.avg60) : "—") + "</td>" +
    '<td class="mono">' + esc(some ? fmt(some.avg300) : "—") + "</td>" +
    '<td class="mono">' + esc(full ? fmt(full.avg10) : "—") + "</td>" +
    '<td class="mono">' + esc(some && typeof some.totalUs === "number" ? Math.round(some.totalUs).toLocaleString("en-US") + " µs" : "—") + "</td>" +
  "</tr>";
}

function perfPressurePanelHtml(pressure) {
  if (!pressure || typeof pressure !== "object") return "";
  const body = perfPressureResourceHtml("CPU", pressure.cpu) +
    perfPressureResourceHtml("Memory", pressure.memory) +
    perfPressureResourceHtml("I/O", pressure.io);
  return '<section class="obs-panel perf-pressure" id="perf-sec-pressure" aria-label="Pressure stall information">' +
    '<div class="obs-sec-head"><h2>Pressure (PSI)</h2><span class="obs-sec-sub">' +
      esc(pressure.status === "available" ? "available" : obsStatusSummaryText(pressure.status, pressure.reason)) +
      " · " + esc(pressure.source || "proc:/proc/pressure") + "</span></div>" +
    '<div class="obs-table-wrap" tabindex="0" role="region" aria-label="Pressure stall table"><table class="obs-table perf-pressure-table"><thead><tr>' +
      "<th>Resource</th><th>Status</th><th>Some avg10</th><th>Some avg60</th><th>Some avg300</th><th>Full avg10</th><th>Total stall</th>" +
    "</tr></thead><tbody>" + body + "</tbody></table></div>" +
    '<div class="obs-muted net-footnote">PSI percentages and cumulative stall microseconds come from <code>/proc/pressure/*</code>; missing resources are shown as unavailable, never as zero.</div>' +
  "</section>";
}

function perfStorageIoHtml(io) {
  if (!io || typeof io !== "object") return "";
  if (io.status !== "available" && io.status !== "partial") {
    return '<div class="perf-meta-line muted">Disk I/O ' + esc(obsStatusSummaryText(io.status, io.reason)) +
      (io.source ? ' · ' + esc(io.source) : "") + "</div>";
  }
  const dim = (v) => v != null ? esc(String(v)) : "Not reported";
  const interval = typeof io.intervalMs === "number" ? io.intervalMs + " ms" : "not reported";
  return '<div class="perf-storage-io" data-io-status="' + esc(io.status) + '">' +
    '<div class="perf-breakdown-label">Disk I/O</div>' +
    '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Read</span><span class="perf-breakdown-val">' + esc(obsFormatRate(io.readBytesPerSec) || "Not reported") + " · " + esc(dim(io.readOpsPerSec)) + " ops/s</span></div>" +
    '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Write</span><span class="perf-breakdown-val">' + esc(obsFormatRate(io.writeBytesPerSec) || "Not reported") + " · " + esc(dim(io.writeOpsPerSec)) + " ops/s</span></div>" +
    '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Busy time</span><span class="perf-breakdown-val">' + esc(io.utilizationPct != null ? obsFormatPct(io.utilizationPct) : "Not reported") + "</span></div>" +
    '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Interval / devices</span><span class="perf-breakdown-val">' + esc(interval) + " · " + esc(io.deviceCount != null ? io.deviceCount : "Not reported") + "</span></div>" +
    '<div class="perf-meta-line muted">Source: ' + esc(io.source || "proc:/proc/diskstats + sysfs:/sys/block") + (io.status === "partial" && io.reason ? " · " + esc(io.reason) : "") + "</div>" +
  "</div>";
}

function perfGpuTelemetryHtml(gpu) {
  if (!gpu || typeof gpu !== "object") return "";
  const devices = Array.isArray(gpu.devices) ? gpu.devices.filter((d) => d && typeof d === "object") : [];
  if (!devices.length) {
    return '<div class="perf-gpu-list"><div class="perf-meta-line muted">GPU utilization/VRAM: ' + esc(obsStatusSummaryText(gpu.status, gpu.reason)) +
      (gpu.source ? " · " + esc(gpu.source) : "") + "</div></div>";
  }
  const rows = devices.map((d) =>
    '<div class="perf-gpu-row">' +
      '<div class="perf-gpu-name">' + esc(d.label) + '<span class="perf-gpu-vendor">' + esc(d.vendor || "unknown") + "</span></div>" +
      '<div class="perf-gpu-metric"><span>Utilization</span><b>' + esc(d.utilizationStatus === "available" && d.utilizationPct != null ? obsFormatPct(d.utilizationPct) : obsStatusSummaryText(d.utilizationStatus, d.utilizationReason)) + "</b></div>" +
      '<div class="perf-gpu-metric"><span>VRAM</span><b>' + esc(d.vramStatus === "available" && d.vramTotalBytes ? (obsFormatBytes(d.vramUsedBytes) + " / " + obsFormatBytes(d.vramTotalBytes)) : obsStatusSummaryText(d.vramStatus, d.vramReason)) + "</b></div>" +
    "</div>").join("");
  return '<div class="perf-gpu-list"><div class="perf-breakdown-label">GPU telemetry</div>' + rows +
    '<div class="perf-meta-line muted">Source: ' + esc(gpu.source || "—") + (gpu.status !== "available" ? " · " + esc(obsStatusSummaryText(gpu.status, gpu.reason)) : "") + "</div></div>";
}

function buildPerformanceHtml(model) {
  const cpu = model.cpu;
  const mem = model.memory;
  const storage = model.storage;
  const thermal = model.thermal;
  const gpu = model.gpu;
  const oom = model.oom;
  const telemetry = model.telemetry && model.telemetry.version === 1 ? model.telemetry : null;
  const tp = telemetry && telemetry.performance && typeof telemetry.performance === "object" ? telemetry.performance : null;
  const sample = telemetry && telemetry.sample && typeof telemetry.sample === "object" ? telemetry.sample : {};

  let cpuCard;
  if (tp && tp.cpu && typeof tp.cpu === "object") {
    const tc = tp.cpu;
    const hasUtil = tc.utilizationStatus === "available" && typeof cpu.utilization === "number";
    const cpuPrimary = hasUtil ? obsFormatPct(cpu.utilization) : "Not reported";
    const coreText = cpu.cores != null ? cpu.cores + " logical cores" : "Logical cores not reported";
    const cpuSecondary = coreText + (hasUtil && typeof sample.intervalMs === "number" ? " · sampled over " + sample.intervalMs + " ms" : "");
    const cpuExtraParts = [];
    if (cpu.model) cpuExtraParts.push('<div class="perf-meta-line">' + esc(cpu.model) + "</div>");
    if (!hasUtil) {
      cpuExtraParts.push('<div class="perf-meta-line muted">CPU utilization ' + esc(obsStatusSummaryText(tc.utilizationStatus || "unavailable", tc.utilizationReason)) + "</div>");
    }
    if (cpu.load) {
      cpuExtraParts.push('<div class="perf-load-line">Load 1m <b>' + esc(cpu.load.one.toFixed(2)) + "</b> · 5m " + esc(cpu.load.five.toFixed(2)) + " · 15m " + esc(cpu.load.fifteen.toFixed(2)) + "</div>");
    } else {
      cpuExtraParts.push('<div class="perf-meta-line muted">Load average ' + esc(obsStatusSummaryText(tc.loadStatus || "unavailable", tc.loadReason)) + "</div>");
    }
    const pressure = tp.pressure && typeof tp.pressure === "object" ? tp.pressure : null;
    if (pressure) {
      const bits = [];
      for (const [key, label] of [["cpu", "cpu"], ["memory", "memory"], ["io", "io"]]) {
        const res = pressure[key];
        if (res && res.status === "available" && res.some && typeof res.some.avg10 === "number") {
          bits.push(label + " " + res.some.avg10.toFixed(2) + "%");
        }
      }
      if (bits.length) cpuExtraParts.push('<div class="perf-meta-line">PSI ' + esc(bits.join(" · ")) + "</div>");
    }
    cpuExtraParts.push('<div class="perf-meta-line muted">Source: ' + esc(tc.source || "proc:/proc/stat + proc:/proc/loadavg") + "</div>");
    const cpuTone = cpu.severity === "high" ? "bad" : cpu.severity === "medium" ? "warn" : null;
    cpuCard = perfMetricCard("cpu", "CPU", cpuPrimary, cpuSecondary, cpuExtraParts.join(""), cpuTone);
  } else {
    const cpuPrimary = cpu.cores != null ? String(cpu.cores) : "Not reported";
    const cpuSecondary = cpu.cores != null ? "CPU cores" : "Core count not reported";
    const cpuExtraParts = [];
    if (cpu.model) cpuExtraParts.push('<div class="perf-meta-line">' + esc(cpu.model) + "</div>");
    if (cpu.load) {
      cpuExtraParts.push('<div class="perf-load-line">Load 1m <b>' + esc(cpu.load.one.toFixed(2)) + "</b> · 5m " + esc(cpu.load.five.toFixed(2)) + " · 15m " + esc(cpu.load.fifteen.toFixed(2)) + "</div>");
      if (cpu.psi) cpuExtraParts.push('<div class="perf-meta-line">PSI ' + esc(Object.entries(cpu.psi).map(([k, v]) => k + " " + v + "%").join(" · ")) + "</div>");
    } else {
      cpuExtraParts.push('<div class="perf-meta-line muted">Load average not reported in this snapshot</div>');
    }
    cpuExtraParts.push('<div class="perf-meta-line muted">CPU utilization % not reported by the report schema</div>');
    const cpuTone = cpu.severity === "high" ? "bad" : cpu.severity === "medium" ? "warn" : null;
    cpuCard = perfMetricCard("cpu", "CPU", cpuPrimary, cpuSecondary, cpuExtraParts.join(""), cpuTone);
  }

  let memPrimary = mem.totalBytes != null ? obsFormatBytes(mem.totalBytes) : "Not reported";
  let memSecondary = mem.totalBytes != null ? "Total RAM" : "Total RAM not reported";
  const memExtras = [];
  if (mem.availableBytes != null) {
    memExtras.push('<div class="perf-meta-line">Used <b>' + esc(obsFormatBytes(mem.usedBytes) || "Not reported") + "</b> · Available <b>" + esc(obsFormatBytes(mem.availableBytes) || "Not reported") + "</b></div>");
    if (mem.pct != null) memExtras.push(perfBarHtml(mem.pct, mem.pct >= 90 ? "bad" : mem.pct >= 80 ? "warn" : ""));
  } else if (tp && tp.memory) {
    memSecondary = mem.totalBytes != null ? "Total RAM" : "RAM " + obsStatusSummaryText(tp.memory.status, tp.memory.reason);
    memExtras.push('<div class="perf-meta-line muted">Used / available RAM ' + esc(obsStatusSummaryText(tp.memory.status, tp.memory.reason)) + "</div>");
  } else {
    memExtras.push('<div class="perf-meta-line muted">Used / available RAM not reported (no memory-pressure finding)</div>');
  }
  if (tp && tp.memory) {
    if (tp.memory.source) memExtras.push('<div class="perf-meta-line muted">Source: ' + esc(tp.memory.source) + "</div>");
    if (tp.memory.status !== "available" && mem.availableBytes == null) {
      memSecondary = "RAM " + obsStatusSummaryText(tp.memory.status, tp.memory.reason);
    }
  }
  const memTone = mem.lowFinding ? (mem.lowFinding.severity === "high" ? "bad" : "warn") : null;
  const memCard = perfMetricCard("memory", "Memory", memPrimary, memSecondary, memExtras.join(""), memTone);

  let swapCard;
  if (tp && tp.memory && tp.memory.swap) {
    const sw = mem.swap || {};
    let swapPrimary = "Not reported";
    let swapSecondary = "Swap " + obsStatusSummaryText(sw.status, sw.reason);
    const swapExtras = [];
    if (sw.status === "available") {
      if (sw.kind === "none" || sw.totalBytes === 0) {
        swapPrimary = "None";
        swapSecondary = "No swap configured";
      } else if (sw.usedBytes != null && sw.totalBytes != null) {
        swapPrimary = sw.pct != null ? sw.pct + "%" : (obsFormatBytes(sw.usedBytes) || "Not reported");
        const swapKind = sw.kind === "zram" ? "zram compressed swap" : sw.kind === "swap" || sw.kind === "disk" ? "Disk swap" : (sw.kind ? sw.kind + " swap" : "Swap");
        swapSecondary = swapKind + " · " + obsFormatBytes(sw.usedBytes) + " of " + obsFormatBytes(sw.totalBytes);
        swapExtras.push(perfBarHtml(sw.pct, sw.pct != null && sw.pct >= 90 ? "bad" : sw.pct != null && sw.pct >= 80 ? "warn" : ""));
      }
      if (sw.swappiness != null) swapExtras.push('<div class="perf-meta-line">Swappiness <b>' + esc(String(sw.swappiness)) + "</b></div>");
    }
    swapExtras.push('<div class="perf-meta-line muted">Source: ' + esc(sw.source || "cmd:swapon --show --bytes") + "</div>");
    const swapTone = sw.pct != null && sw.pct >= 90 ? "bad" : sw.pct != null && sw.pct >= 80 ? "warn" : null;
    swapCard = perfMetricCard("swap", "Swap", swapPrimary, swapSecondary, swapExtras.join(""), swapTone);
  } else {
    let swapPrimary = "Not reported";
    let swapSecondary = "Swap usage not reported";
    const swapExtras = [];
    if (mem.swap && mem.swap.usedBytes != null && mem.swap.totalBytes != null) {
      swapPrimary = mem.swap.pct != null ? mem.swap.pct + "%" : (obsFormatBytes(mem.swap.usedBytes) || "Not reported");
      swapSecondary = (mem.swap.kind === "zram" ? "zram compressed swap" : "Swap") + " · " + obsFormatBytes(mem.swap.usedBytes) + " of " + obsFormatBytes(mem.swap.totalBytes);
      swapExtras.push(perfBarHtml(mem.swap.pct, mem.swap.pct != null && mem.swap.pct >= 90 ? "bad" : mem.swap.pct != null && mem.swap.pct >= 80 ? "warn" : ""));
    } else if (mem.swap && mem.swap.swappiness != null) {
      swapSecondary = "Swappiness " + mem.swap.swappiness + " · usage not reported";
    }
    if (mem.swap && mem.swap.swappiness != null && mem.swap.usedBytes != null) {
      swapExtras.push('<div class="perf-meta-line">Swappiness <b>' + esc(String(mem.swap.swappiness)) + "</b></div>");
    }
    swapCard = perfMetricCard("swap", "Swap", swapPrimary, swapSecondary, swapExtras.join(""),
      mem.swap && mem.swap.pct != null && mem.swap.pct >= 90 ? "bad" : mem.swap && mem.swap.pct != null && mem.swap.pct >= 80 ? "warn" : null);
  }

  const thermalFinding = (model.findings || []).find((f) => f.check === "thermal");
  const tempTone = thermalFinding && thermalFinding.severity === "high" ? "bad" : thermalFinding && thermalFinding.severity === "medium" ? "warn" : null;
  let tempCard;
  if (tp && tp.temperatures) {
    const tt = tp.temperatures;
    const hasTemp = tt.status === "available" && typeof thermal.celsius === "number";
    const tempPrimary = hasTemp ? thermal.celsius.toFixed(0) + "°C" : "Not reported";
    const tempSecondary = hasTemp
      ? (thermal.zone ? "Hottest sensor · " + thermal.zone : "Hottest sensor") + (thermal.sensors && thermal.sensors.length > 1 ? " · " + thermal.sensors.length + " sensors" : "")
      : "Temperature " + obsStatusSummaryText(tt.status || "unavailable", tt.reason);
    const tempExtras = '<div class="perf-meta-line muted">Source: ' + esc(tt.source || "sysfs:/sys/class/thermal") + "</div>";
    tempCard = perfMetricCard("thermal", "Temperature", tempPrimary, tempSecondary, tempExtras, tempTone);
  } else {
    const tempPrimary = thermal.available ? thermal.celsius.toFixed(0) + "°C" : "Not reported";
    const tempSecondary = thermal.available
      ? (thermal.zone ? "Hottest sensor · " + thermal.zone : "Hottest sensor")
      : thermal.skipped ? "Thermal check skipped / no readable sensor" : "Temperature not reported";
    tempCard = perfMetricCard("thermal", "Temperature", tempPrimary, tempSecondary, "", tempTone);
  }

  const maxDisk = storage.diskRows.slice().sort((a, b) => (b.pct || 0) - (a.pct || 0))[0] || null;
  let diskCard;
  if (tp && tp.storage) {
    const cap = tp.storage.capacity || {};
    const io = tp.storage.io || null;
    let diskPrimary = "Not reported";
    let diskSecondary = "Storage capacity " + obsStatusSummaryText(cap.status || "unavailable", cap.reason);
    const diskExtras = [];
    let diskTone = null;
    if (cap.status === "available" && maxDisk && maxDisk.pct != null) {
      diskPrimary = maxDisk.pct + "%";
      diskSecondary = (maxDisk.mount === "/" ? "Root filesystem" : "Mount " + maxDisk.mount) + (maxDisk.severity === "high" ? " · nearly full" : " · capacity snapshot");
      diskExtras.push(perfBarHtml(maxDisk.pct, maxDisk.severity === "high" ? "bad" : ""));
      diskTone = maxDisk.severity === "high" ? "bad" : null;
    }
    if (io) {
      if (io.status === "available" || io.status === "partial") {
        diskExtras.push('<div class="perf-meta-line">I/O ' + esc(obsFormatRate(io.readBytesPerSec) || "Not reported") + " read · " + esc(obsFormatRate(io.writeBytesPerSec) || "Not reported") + " write</div>");
      } else {
        diskExtras.push('<div class="perf-meta-line muted">Disk I/O ' + esc(obsStatusSummaryText(io.status, io.reason)) + "</div>");
      }
    }
    diskExtras.push('<div class="perf-meta-line muted">Source: ' + esc(cap.source || "cmd:df -P -B1") + "</div>");
    diskCard = perfMetricCard("storage", "Storage", diskPrimary, diskSecondary, diskExtras.join(""), diskTone);
  } else {
    const diskPrimary = maxDisk && maxDisk.pct != null ? maxDisk.pct + "%" : "Not reported";
    const diskSecondary = maxDisk
      ? (maxDisk.mount === "/" ? "Root filesystem" : "Mount " + maxDisk.mount) + (maxDisk.severity === "high" ? " · nearly full" : " · above warning threshold")
      : "No capacity finding in this snapshot";
    diskCard = perfMetricCard("storage", "Storage", diskPrimary, diskSecondary, maxDisk ? perfBarHtml(maxDisk.pct, maxDisk.severity === "high" ? "bad" : "warn") : "",
      maxDisk ? (maxDisk.severity === "high" ? "bad" : "warn") : null);
  }

  let gpuCard;
  if (tp && tp.gpu) {
    const tg = tp.gpu;
    const devices = Array.isArray(gpu.devices) ? gpu.devices.filter((d) => d && typeof d === "object") : [];
    const utilDev = devices
      .filter((d) => d.utilizationStatus === "available" && typeof d.utilizationPct === "number")
      .sort((a, b) => b.utilizationPct - a.utilizationPct)[0] || null;
    const vramDev = devices
      .filter((d) => d.vramStatus === "available" && typeof d.vramUsedBytes === "number" && typeof d.vramTotalBytes === "number" && d.vramTotalBytes > 0)
      .sort((a, b) => (b.vramUsedBytes / b.vramTotalBytes) - (a.vramUsedBytes / a.vramTotalBytes))[0] || null;
    let gpuPrimary = "Not reported";
    let gpuSecondary = "GPU metrics " + obsStatusSummaryText(tg.status || "unavailable", tg.reason);
    let gpuExtras = "";
    let gpuTone = null;
    if (utilDev) {
      gpuPrimary = obsFormatPct(utilDev.utilizationPct);
      gpuSecondary = utilDev.label + " · GPU utilization";
      const vramLine = vramDev
        ? "VRAM " + obsFormatBytes(vramDev.vramUsedBytes) + " / " + obsFormatBytes(vramDev.vramTotalBytes)
        : "VRAM " + obsStatusSummaryText(utilDev.vramStatus, utilDev.vramReason);
      gpuExtras = perfBarHtml(utilDev.utilizationPct, "") + '<div class="perf-meta-line">' + esc(vramLine) + '</div><div class="perf-meta-line muted">Source: ' + esc(tg.source || "—") + "</div>";
    } else if (vramDev) {
      const pct = Math.round((vramDev.vramUsedBytes / vramDev.vramTotalBytes) * 100);
      gpuPrimary = pct + "%";
      gpuSecondary = vramDev.label + " · VRAM";
      gpuExtras = perfBarHtml(pct, pct >= 90 ? "warn" : "") + '<div class="perf-meta-line">Utilization ' + esc(obsStatusSummaryText(vramDev.utilizationStatus, vramDev.utilizationReason)) + '</div><div class="perf-meta-line muted">Source: ' + esc(tg.source || "—") + "</div>";
      gpuTone = pct >= 90 ? "warn" : null;
    } else {
      gpuExtras = '<div class="perf-meta-line muted">Source: ' + esc(tg.source || "—") + "</div>";
    }
    gpuCard = perfMetricCard("gpu", "GPU", gpuPrimary, gpuSecondary, gpuExtras, gpuTone);
  } else {
    const maxGpu = gpu.usage.slice().sort((a, b) => b.pct - a.pct)[0] || null;
    const gpuPrimary = maxGpu ? maxGpu.pct + "%" : "Not reported";
    const gpuSecondary = maxGpu
      ? maxGpu.label + " · " + maxGpu.usedMiB + " / " + maxGpu.totalMiB + " MiB VRAM"
      : (gpu.usageFinding ? "VRAM rows not parseable" : "No GPU VRAM usage finding");
    gpuCard = perfMetricCard("gpu", "GPU VRAM", gpuPrimary, gpuSecondary, maxGpu ? perfBarHtml(maxGpu.pct, maxGpu.pct >= 90 ? "bad" : "") : "",
      maxGpu && maxGpu.pct >= 90 ? "warn" : null);
  }

  const metricCards = '<section class="perf-metrics" id="perf-sec-metrics" aria-label="Resource snapshot">' + cpuCard + memCard + swapCard + tempCard + diskCard + gpuCard + "</section>";

  /* Memory & OOM panel */
  const consumerRows = mem.topConsumers.length
    ? mem.topConsumers.map((c) => '<div class="perf-breakdown-row"><span class="perf-breakdown-name">' + esc(c.name) + '</span><span class="perf-breakdown-val">' + esc(c.display) + "</span></div>").join("")
    : '<div class="obs-empty">No top memory-consumer table in this snapshot.</div>';
  let oomPanel;
  if (oom.status === "events") {
    const count = oom.declaredCount != null ? String(oom.declaredCount) : String(oom.events.length);
    const timed = oom.events.filter((e) => e.timed);
    const untimed = oom.events.filter((e) => !e.timed);
    oomPanel = '<div class="perf-oom-status warn">' + esc(count) + " OOM kill" + (count === "1" ? "" : "s") + " reported in the recent kernel log</div>" +
      (timed.length
        ? '<ol class="perf-timeline">' + timed.map((e) => '<li><time>' + esc(e.time) + "</time><span>" + esc(e.text) + "</span></li>").join("") + "</ol>"
        : "") +
      (untimed.length
        ? '<div class="perf-oom-lines">' + (timed.length ? '<div class="obs-muted">Lines without timestamps:</div>' : '<div class="obs-muted">Timestamps were not included in the evidence excerpt:</div>') +
          untimed.slice(0, 5).map((e) => '<code>' + esc(e.text) + "</code>").join("") + "</div>"
        : "");
  } else if (oom.status === "none") {
    oomPanel = '<div class="perf-oom-status ok">No OOM kills detected in the recent kernel log window.</div>' +
      '<div class="obs-muted">Snapshot only — this does not monitor memory continuously.</div>';
  } else if (oom.status === "skipped") {
    oomPanel = '<div class="perf-oom-status">OOM evidence unavailable: ' + esc((oom.finding && (oom.finding.detail || oom.finding.title)) || "kernel log not readable") + "</div>";
  } else {
    oomPanel = '<div class="obs-empty">No OOM check result in this report.</div>';
  }
  if (oom.containerFindings.length) {
    oomPanel += '<div class="obs-muted">Container OOM evidence: ' + esc(oom.containerFindings.map((f) => f.title).join("; ")) + "</div>";
  }
  if (oom.serviceFindings.length) {
    oomPanel += '<div class="obs-muted">Service OOM-related findings: ' + esc(oom.serviceFindings.map((f) => f.title).join("; ")) + "</div>";
  }
  let memPsiText = cpu.psi && Number.isFinite(cpu.psi.memory) ? cpu.psi.memory + "%" : "Not reported";
  if (tp && tp.pressure && tp.pressure.memory && tp.pressure.memory.status === "available" && tp.pressure.memory.some) {
    memPsiText = tp.pressure.memory.some.avg10.toFixed(2) + "%";
  }
  const memTelemetryRows = tp && tp.memory
    ? '<div class="perf-meta-line muted">RAM source: ' + esc(tp.memory.source || "—") +
      (tp.memory.status !== "available" ? " · " + esc(obsStatusSummaryText(tp.memory.status, tp.memory.reason)) : "") +
      "</div>" +
      (tp.memory.swap ? '<div class="perf-meta-line muted">Swap source: ' + esc(tp.memory.swap.source || "—") +
        (tp.memory.swap.status !== "available" ? " · " + esc(obsStatusSummaryText(tp.memory.swap.status, tp.memory.swap.reason)) : "") +
        "</div>" : "")
    : "";
  const memoryPanel = '<section class="obs-panel perf-memory" id="perf-sec-memory" aria-label="Memory and OOM">' +
    '<div class="obs-sec-head"><h2>Memory &amp; OOM</h2><span class="obs-sec-sub">snapshot · kernel log evidence is bounded to the check window</span></div>' +
    '<div class="perf-two-col">' +
      '<div class="perf-breakdown">' +
        '<div class="perf-breakdown-label">RAM</div>' +
        '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Total</span><span class="perf-breakdown-val">' + esc(mem.totalBytes != null ? obsFormatBytes(mem.totalBytes) : "Not reported") + "</span></div>" +
        '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Used</span><span class="perf-breakdown-val">' + esc(mem.usedBytes != null ? obsFormatBytes(mem.usedBytes) : "Not reported") + "</span></div>" +
        '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Available</span><span class="perf-breakdown-val">' + esc(mem.availableBytes != null ? obsFormatBytes(mem.availableBytes) : "Not reported") + "</span></div>" +
        '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Memory PSI (some avg10)</span><span class="perf-breakdown-val">' + esc(memPsiText) + "</span></div>" +
        memTelemetryRows +
        '<div class="perf-breakdown-label">Top memory consumers</div>' + consumerRows +
      "</div>" +
      '<div class="perf-breakdown">' +
        '<div class="perf-breakdown-label">Out-of-memory events</div>' + oomPanel +
        '<div class="perf-breakdown-label">Cgroup limits &amp; service scope</div>' +
        '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Cgroup memory limits</span><span class="perf-breakdown-val muted">Not supported by report</span></div>' +
        '<div class="perf-breakdown-row"><span class="perf-breakdown-name">Systemd OOM services</span><span class="perf-breakdown-val">' + esc(oom.serviceFindings.length ? oom.serviceFindings.length + " finding(s)" : "None reported") + "</span></div>" +
      "</div>" +
    "</div></section>";

  /* Storage panel */
  let storageBody;
  if (storage.diskRows.length) {
    storageBody = '<div class="obs-table-wrap" tabindex="0" role="region" aria-label="Filesystem capacity table"><table class="obs-table"><thead><tr><th>Filesystem</th><th>Mount</th><th>Used of size</th><th>Available</th><th>Capacity</th></tr></thead><tbody>' +
      storage.diskRows.map((r) => "<tr>" +
        "<td>" + esc(r.filesystem) + "</td>" +
        "<td>" + esc(r.mount) + "</td>" +
        "<td>" + esc(obsFormatBytes(r.usedBytes) || "Not reported") + (r.sizeBytes != null ? " of " + esc(obsFormatBytes(r.sizeBytes) || "Not reported") : "") + "</td>" +
        "<td>" + esc(obsFormatBytes(r.availableBytes) || "Not reported") + "</td>" +
        '<td><span class="obs-pct ' + (r.severity === "high" ? "bad" : r.severity === "medium" ? "warn" : "") + '">' + esc(r.pct != null ? r.pct + "%" : "Not reported") + "</span></td>" +
      "</tr>").join("") + "</tbody></table></div>";
  } else {
    storageBody = tp && tp.storage
      ? '<div class="obs-empty">Storage capacity ' + esc(obsStatusSummaryText(tp.storage.capacity && tp.storage.capacity.status || "unavailable", tp.storage.capacity && tp.storage.capacity.reason)) + ".</div>"
      : '<div class="obs-empty">No filesystem capacity rows in this snapshot. The disk check only emits findings for partitions above its threshold; this is not confirmation that storage is clean.</div>';
  }
  const inodeHtml = storage.inodeRows.length
    ? '<div class="perf-meta-line">Inode pressure: ' + esc(storage.inodeRows.map((r) => r.mount + " " + r.pct + "%").join(" · ")) + "</div>"
    : '<div class="perf-meta-line muted">Inode pressure: no findings in this snapshot</div>';
  const cacheHtml = storage.cache && storage.cache.bytes != null
    ? '<div class="perf-breakdown-row"><span class="perf-breakdown-name">User caches (reported finding)</span><span class="perf-breakdown-val">' + esc(obsFormatBytes(storage.cache.bytes) || "Not reported") + "</span></div>"
    : "";
  const storageIoHtml = tp && tp.storage
    ? (tp.storage.io ? perfStorageIoHtml(tp.storage.io) : "")
    : '<div class="perf-meta-line muted">Disk I/O throughput/latency: not reported by the report schema.</div>';
  const storageSub = tp && tp.storage
    ? "capacity & I/O snapshot · sources shown below"
    : "capacity findings · no disk I/O telemetry in report";
  const storageSource = tp && tp.storage && tp.storage.capacity
    ? '<div class="perf-meta-line muted">Capacity source: ' + esc(tp.storage.capacity.source || "cmd:df -P -B1") +
      (tp.storage.capacity.status !== "available" ? " · " + esc(obsStatusSummaryText(tp.storage.capacity.status, tp.storage.capacity.reason)) : "") + "</div>"
    : "";
  const storagePanel = '<section class="obs-panel perf-storage" id="perf-sec-storage" aria-label="Storage and filesystems">' +
    '<div class="obs-sec-head"><h2>Storage &amp; filesystems</h2><span class="obs-sec-sub">' + esc(storageSub) + "</span></div>" +
    storageBody + storageSource +
    '<div class="perf-storage-meta">' + inodeHtml + cacheHtml + storageIoHtml +
      (storage.fsFinding ? '<div class="perf-meta-line">Filesystem log: ' + esc(storage.fsFinding.title) + "</div>" : "") +
      (storage.raidFinding ? '<div class="perf-meta-line">RAID: ' + esc(storage.raidFinding.title) + "</div>" : "") +
    "</div></section>";

  /* Additional diagnostics panel */
  const diagChecks = model.checks.filter((c) => ["thermal", "gpu", "gpu-errors", "gpu-usage", "max-map-count", "fds", "raid", "containerdisk", "fs"].includes(c.id));
  const diagCards = diagChecks.map((c) => {
    const state = c.outcome && c.outcome.state ? c.outcome.state : "UNKNOWN";
    const first = c.findings && c.findings[0];
    return '<button type="button" class="perf-diag-card" data-obs-detail-check="' + esc(c.id) + '" data-obs-detail-code="' + esc(first && first.code ? first.code : "") + '">' +
      '<div class="perf-diag-head">' + outcomeBadge(state) + '<span class="co-id">' + esc(c.id) + "</span></div>" +
      '<div class="perf-diag-title">' + esc(c.title) + "</div>" +
      '<div class="perf-diag-sub">' + esc(first ? first.title : (c.findings && c.findings.length ? c.findings.length + " findings" : "No finding attached")) + "</div>" +
    "</button>";
  }).join("");
  const thermalSensorHtml = tp && tp.temperatures && Array.isArray(thermal.sensors) && thermal.sensors.length
    ? '<div class="perf-sensor-list"><div class="perf-breakdown-label">Thermal sensors</div>' +
      thermal.sensors.map((s) => '<span class="perf-sensor">' + esc(s.label) + " · <b>" + esc(Number(s.celsius).toFixed(1)) + "°C</b></span>").join("") + "</div>"
    : "";
  const gpuTelemetryHtml = tp && tp.gpu ? perfGpuTelemetryHtml(tp.gpu) : "";
  const diagnosticsPanel = '<section class="obs-panel perf-diagnostics" id="perf-sec-diagnostics" aria-label="Additional performance diagnostics">' +
    '<div class="obs-sec-head"><h2>Thermal, GPU &amp; supporting checks</h2><span class="obs-sec-sub">observed outcomes</span></div>' +
    '<div class="perf-diag-grid">' + diagCards + "</div>" +
    thermalSensorHtml + gpuTelemetryHtml + "</section>";

  const telemetryMeta = telemetry ? obsTelemetryMetaHtml(telemetry, "performance") : "";
  const pressurePanel = tp && tp.pressure ? perfPressurePanelHtml(tp.pressure) : "";
  const jumpItems = [
    { id: "perf-sec-metrics", label: "Metrics" },
    ...(pressurePanel ? [{ id: "perf-sec-pressure", label: "Pressure" }] : []),
    { id: "perf-sec-memory", label: "Memory & OOM" },
    { id: "perf-sec-storage", label: "Storage" },
    { id: "perf-sec-diagnostics", label: "Diagnostics" },
    { id: "perf-sec-findings", label: "Findings" },
    { id: "perf-sec-coverage", label: "Coverage" },
  ];

  return '<div class="obs-layout kind-performance" id="perf-layout">' +
    '<div class="obs-main">' +
      model.snapshot +
      telemetryMeta +
      viewJumpNavHtml(jumpItems, "Performance sections") +
      metricCards +
      '<div class="perf-notice">Snapshot diagnostics are point-in-time readings from this report — not continuous monitoring. Missing values are shown as <b>Not reported</b>, never zero.</div>' +
      pressurePanel +
      memoryPanel +
      '<div class="perf-lower-grid">' + storagePanel + diagnosticsPanel + "</div>" +
      perfFindingsHtml(model) +
      obsCheckCoverageHtml(model.checks, "performance", "perf-sec-coverage") +
      obsCapabilitiesHtml(model.capabilities) +
    "</div>" +
    '<aside id="perfdetail" class="obs-detail" hidden aria-live="polite" aria-label="Performance detail" tabindex="-1"></aside>' +
  "</div>";
}

function performanceWorkspaceHtml(data) {
  return buildPerformanceHtml(buildPerformanceModel(data || {}));
}

/* === Network — Infrastructure Observatory === */

function parseDefaultRouteLine(text) {
  const line = String(text || "").split("\n").map((l) => l.trim()).find((l) => /^default\b/.test(l));
  if (!line) return null;
  const tokens = line.split(/\s+/);
  const after = (key) => {
    const i = tokens.indexOf(key);
    return i >= 0 && tokens[i + 1] ? tokens[i + 1] : null;
  };
  const gateway = tokens[1] === "via" ? tokens[2] : after("via");
  const iface = after("dev");
  const src = after("src");
  const proto = after("proto");
  const metricRaw = after("metric");
  if (!iface && !gateway) return null;
  return {
    raw: line, destination: "default", gateway, iface, src, proto,
    metric: metricRaw && /^[0-9]+$/.test(metricRaw) ? Number(metricRaw) : metricRaw,
  };
}

function parseNoRouteInterfaces(finding) {
  const ev = String((finding && finding.evidence) || "");
  const m = /^interfaces:\s*(.+)$/im.exec(ev);
  if (m && !/^none$/i.test(m[1].trim())) {
    return m[1].split(",").map((s) => s.trim()).filter(Boolean);
  }
  const dm = /Active (?:interfaces|interface):\s*([^.]+)\./i.exec(String((finding && finding.detail) || ""));
  if (dm) return dm[1].split(/,\s*/).map((s) => s.trim()).filter(Boolean);
  return [];
}

function parsePortsRows(finding) {
  const rows = [];
  for (const line of String((finding && finding.evidence) || "").split("\n")) {
    const p = line.split("\t");
    if (p.length >= 3) {
      const service = p[0].trim();
      const port = p[1].trim().replace(/^:/, "");
      const addr = p[2].trim();
      if (service && /^[0-9]+$/.test(port)) rows.push({ service, port: Number(port), addr });
    }
  }
  return rows;
}

function extractNetworkModel(data) {
  const d = data || {};
  const moduleModel = buildModuleModel("network", d) || { checks: [], findings: [], summary: {} };
  const checks = moduleModel.checks || [];
  const findings = sortFindingsBySeverity(moduleModel.findings || []);
  const networkFinding = findings.find((f) => f.check === "network") || null;
  const code = networkFinding ? networkFinding.code : null;

  let routeStatus = "not-reported";
  let route = null;
  let routeInterfaces = [];
  let routeNote = "";
  let conntrackFinding = null;
  if (networkFinding) {
    if (code === "network/ok") {
      route = parseDefaultRouteLine(networkFinding.evidence);
      routeStatus = route ? "available" : "not-reported";
      if (!route) routeNote = "The network check passed but the route line was not included in the evidence excerpt.";
    } else if (code === "network/no-route") {
      routeStatus = "no-route";
      routeInterfaces = parseNoRouteInterfaces(networkFinding);
      routeNote = "The network check reports no default route.";
    } else if (code === "network/skipped") {
      routeStatus = "unavailable";
      routeNote = networkFinding.detail || "Network check skipped.";
    } else if (code === "network/dns" || code === "network/dns-slow") {
      routeStatus = "not-reported";
      routeNote = "A default route was present for the DNS test, but the route details were not included in this finding's evidence.";
    } else if (code === "network/conntrack") {
      conntrackFinding = networkFinding;
      routeStatus = "not-reported";
      routeNote = "The network check stopped at a conntrack-table warning; route and DNS results were not included.";
    }
  } else {
    routeNote = "No network check finding in this report.";
  }

  let dns = { status: "not-reported", ms: null, target: null, detail: "", finding: null };
  if (networkFinding) {
    if (code === "network/ok") {
      const dm = /([a-z0-9.-]+\.[a-z]{2,})\s+resolved in\s+([0-9]+)ms/i.exec(String(networkFinding.detail || ""));
      dns = {
        status: "working",
        ms: dm ? Number(dm[2]) : null,
        target: dm ? dm[1] : null,
        detail: networkFinding.detail || "",
        finding: networkFinding,
      };
    } else if (code === "network/dns") {
      dns = { status: "failing", ms: null, target: null, detail: networkFinding.detail || "", finding: networkFinding };
    } else if (code === "network/dns-slow") {
      const tm = /\(([0-9]+)ms\)/i.exec(String(networkFinding.title || ""));
      const dm = /resolved in ([0-9]+)ms/i.exec(String(networkFinding.detail || ""));
      dns = {
        status: "slow", ms: tm ? Number(tm[1]) : dm ? Number(dm[1]) : null,
        target: "kernel.org", detail: networkFinding.detail || "", finding: networkFinding,
      };
    } else if (code === "network/skipped" && /DNS/i.test(String(networkFinding.title || ""))) {
      dns = { status: "unavailable", ms: null, target: null, detail: networkFinding.detail || "", finding: networkFinding };
    }
  }

  let ntp = { status: "not-reported", label: "Not reported", tone: "muted", detail: "", finding: null };
  const ntpFinding = findings.find((f) => f.check === "ntp");
  if (ntpFinding) {
    if (ntpFinding.code === "ntp/ok") ntp = { status: "synchronized", label: "Synchronized", tone: "ok", detail: ntpFinding.detail || "", finding: ntpFinding };
    else if (ntpFinding.code === "ntp/unsynced") ntp = { status: "unsynced", label: "Not synchronized", tone: "warn", detail: ntpFinding.detail || "", finding: ntpFinding };
    else if (ntpFinding.code === "ntp/pending") ntp = { status: "pending", label: "Running, not yet synchronized", tone: "warn", detail: ntpFinding.detail || "", finding: ntpFinding };
    else if (ntpFinding.code === "ntp/skipped") ntp = { status: "unavailable", label: "Not checked", tone: "muted", detail: ntpFinding.detail || "", finding: ntpFinding };
  }
  const ntpCheck = checks.find((c) => c.id === "ntp");
  if (ntp.status === "not-reported" && ntpCheck && ntpCheck.outcome && ntpCheck.outcome.state === "NOT_APPLICABLE") {
    ntp = { status: "unavailable", label: "Not applicable on this profile", tone: "muted", detail: "", finding: null };
  }

  let wifi = { status: "not-reported", label: "Not reported", tone: "muted", detail: "", finding: null };
  const wifiFinding = findings.find((f) => f.check === "wifi");
  if (wifiFinding) {
    if (wifiFinding.code === "wifi/ok") wifi = { status: "enabled", label: "WiFi enabled", tone: "ok", detail: wifiFinding.detail || "", finding: wifiFinding };
    else if (wifiFinding.code === "wifi/no-adapter") wifi = { status: "no-adapter", label: "No WiFi adapter detected", tone: "muted", detail: wifiFinding.detail || "", finding: wifiFinding };
    else if (wifiFinding.code === "wifi/blocked") wifi = { status: "blocked", label: "Blocked", tone: "warn", detail: wifiFinding.detail || "", finding: wifiFinding };
    else if (wifiFinding.code === "wifi/disabled") wifi = { status: "disabled", label: "Disabled in NetworkManager", tone: "warn", detail: wifiFinding.detail || "", finding: wifiFinding };
    else if (wifiFinding.code === "wifi/deauth") wifi = { status: "disconnects", label: "Repeated disconnects", tone: "warn", detail: wifiFinding.detail || "", finding: wifiFinding };
  }
  const wifiCheck = checks.find((c) => c.id === "wifi");
  if (wifi.status === "not-reported" && wifiCheck && wifiCheck.outcome && (wifiCheck.outcome.state === "NOT_APPLICABLE" || wifiCheck.outcome.state === "SKIPPED")) {
    wifi = { status: "unavailable", label: "Not applicable on this profile", tone: "muted", detail: "", finding: null };
  }

  const portsCheck = checks.find((c) => c.id === "ports");
  const portsOutcome = portsCheck ? portsCheck.outcome : null;
  const portsFinding = findings.find((f) => f.check === "ports") || null;
  let ports = {
    status: "not-reported",
    label: "Not reported",
    tone: "muted",
    listeningCount: null,
    riskyRows: [],
    firewallReported: false,
    note: "No listening-port result in this report.",
    finding: null,
  };
  if (portsOutcome && portsOutcome.state === "NOT_APPLICABLE") {
    ports = { ...ports, status: "not-applicable", label: "Not evaluated on this profile", note: "The exposed-services check applies to server profiles only." };
  } else if (portsOutcome && (portsOutcome.state === "SKIPPED")) {
    ports = { ...ports, status: "unavailable", label: "Not checked", note: "Listening sockets were skipped by policy." };
  } else if (!portsFinding && portsOutcome && portsOutcome.state === "PASS" && portsOutcome.evidenceComplete === true) {
    ports = {
      ...ports, status: "ok", label: "Completed · no listening-service findings", tone: "ok",
      note: "The check completed with complete evidence and attached no listening-service finding. The report does not list individual sockets.",
    };
  } else if (portsFinding) {
    const detail = String(portsFinding.detail || "");
    const ev = String(portsFinding.evidence || "");
    const countMatch = /([0-9,]+)\s+listening TCP sockets? checked/i.exec(detail) || /([0-9,]+)\s+listening sockets?,?/i.exec(ev);
    const listeningCount = countMatch ? Number(countMatch[1].replace(/,/g, "")) : null;
    const rows = parsePortsRows(portsFinding);
    if (portsFinding.code === "ports/skipped") {
      ports = { ...ports, status: "unavailable", label: "Not checked", note: detail || "Port check skipped.", finding: portsFinding };
    } else if (portsFinding.code === "ports/ok" && /firewall/i.test(detail)) {
      ports = {
        status: "firewalled", label: "Risky listener present · firewall reported active", tone: "warn",
        listeningCount, riskyRows: rows, firewallReported: true,
        note: "Reported non-loopback listeners; the report says a firewall is active. External reachability is not tested.",
        finding: portsFinding,
      };
    } else if (portsFinding.code === "ports/ok") {
      ports = {
        status: "ok", label: "No risky service ports reported", tone: "ok",
        listeningCount, riskyRows: [], firewallReported: false,
        note: "The report says no commonly-abused risky service ports were found among the checked listening sockets.",
        finding: portsFinding,
      };
    } else if (portsFinding.code === "ports/exposed-risky") {
      ports = {
        status: "risky-listener", label: "Risky listener on non-loopback address", tone: "warn",
        listeningCount, riskyRows: rows, firewallReported: false,
        note: /no firewall/i.test(detail)
          ? "Reported non-loopback listener while no active firewall was detected."
          : "Reported non-loopback listener; firewall state was unknown. External reachability is not tested.",
        finding: portsFinding,
      };
    }
  }

  const interfaces = [];
  if (route) {
    interfaces.push({
      name: route.iface || "Default interface",
      role: "Default route interface",
      state: "Carries the default route",
      type: null,
      sourceIp: route.src,
      gateway: route.gateway,
      proto: route.proto,
      metric: route.metric,
    });
  }
  for (const name of routeInterfaces) {
    interfaces.push({ name, role: "Active interface", state: "No default route", type: null, sourceIp: null, gateway: null, proto: null, metric: null });
  }

  const telemetry = obsTelemetry(d);
  const tn = telemetry && telemetry.network && typeof telemetry.network === "object" ? telemetry.network : null;
  if (tn) {
    if (tn.routes) {
      const defs = Array.isArray(tn.routes.defaultGateways) ? tn.routes.defaultGateways.filter((g) => g && typeof g === "object") : [];
      const gw = defs[0] || null;
      if (gw && (gw.gateway || gw.interface)) {
        route = {
          raw: null, destination: "default",
          gateway: gw.gateway || null, iface: gw.interface || null,
          src: gw.sourceAddress || null, proto: gw.protocol || null,
          metric: gw.metric != null ? gw.metric : null, family: gw.family || null, telemetry: true,
        };
        routeStatus = "available";
        routeNote = defs.length > 1 ? defs.length + " default gateways reported by telemetry" : "";
      } else if (tn.routes.status === "available") {
        route = null;
        routeStatus = "no-route";
        routeNote = "No default route in the telemetry routing table.";
      } else {
        route = null;
        routeStatus = "unavailable";
        routeNote = "Routing " + obsStatusSummaryText(tn.routes.status, tn.routes.reason) + ".";
      }
    }
    if (tn.interfaces) {
      const items = Array.isArray(tn.interfaces.items) ? tn.interfaces.items : [];
      interfaces.length = 0;
      for (const it of items) {
        if (!it || typeof it !== "object") continue;
        const isDefault = route && route.iface === it.name;
        interfaces.push({
          name: it.name || "Unnamed interface",
          role: isDefault ? "Default route interface" : "Interface",
          state: it.operstate ? (String(it.operstate) === "up" ? "Up" : String(it.operstate) === "down" ? "Down" : String(it.operstate)) : "Unknown",
          type: null,
          sourceIp: isDefault ? route.src : ((it.addresses && it.addresses.ipv4 && it.addresses.ipv4[0]) || null),
          gateway: isDefault ? route.gateway : null,
          proto: isDefault ? route.proto : null,
          metric: isDefault ? route.metric : null,
          telemetry: it,
          operstate: it.operstate,
          carrier: it.carrier,
          mtu: it.mtu,
          speedMbps: it.speedMbps,
          duplex: it.duplex,
          addresses: it.addresses || { ipv4: [], ipv6: [] },
          addressStatus: it.addressStatus,
          addressReason: it.addressReason,
          rxBytes: it.rxBytes,
          txBytes: it.txBytes,
          rxPackets: it.rxPackets,
          txPackets: it.txPackets,
          rxBytesPerSec: it.rxBytesPerSec,
          txBytesPerSec: it.txBytesPerSec,
          trafficStatus: it.trafficStatus,
          trafficReason: it.trafficReason,
        });
      }
    }
  }

  const model = {
    moduleId: "network", kind: "network",
    summary: moduleModel.summary,
    checks, findings,
    snapshot: obsSnapshotHtml(d, "network"),
    provenance: obsProvenanceSummary(d),
    telemetry,
    telemetryNetwork: tn,
    telemetryRoutes: tn && tn.routes ? tn.routes : null,
    telemetryDns: tn && tn.dns ? tn.dns : null,
    telemetryListening: tn && tn.listening ? tn.listening : null,
    route, routeStatus, routeNote, conntrackFinding,
    interfaces,
    dns, ntp, wifi, ports,
    capabilities: [],
  };
  model.capabilities = networkCapabilities(model, d);
  return model;
}

function networkTelemetryCapabilities(model, data) {
  const telemetry = model.telemetry;
  const tn = telemetry.network || {};
  const sample = telemetry.sample && typeof telemetry.sample === "object" ? telemetry.sample : {};
  const caps = [];
  const ties = tn.interfaces && Array.isArray(tn.interfaces.items) ? tn.interfaces.items.filter((i) => i && typeof i === "object") : [];
  const addrStatuses = ties.map((i) => i.addressStatus);
  const trafficStatuses = ties.map((i) => i.trafficStatus);
  const speedCaps = ties.filter((i) => typeof i.speedMbps === "number" && Number.isFinite(i.speedMbps));
  const listening = tn.listening || {};
  const dns = tn.dns || {};
  const routes = tn.routes || {};
  const addressesCount = ties.reduce((n, i) => n + ((i.addresses && Array.isArray(i.addresses.ipv4) ? i.addresses.ipv4.length : 0) + (i.addresses && Array.isArray(i.addresses.ipv6) ? i.addresses.ipv6.length : 0)), 0);

  caps.push(obsCapability("default-route", "Default route and gateway",
    model.routeStatus === "available" ? "available" : model.routeStatus === "no-route" ? "available" : (routes.status || "unavailable"),
    model.routeStatus === "available"
      ? (model.route.gateway ? "Gateway " + model.route.gateway + (model.route.iface ? " via " + model.route.iface : "") : "Route present (gateway not reported)") + " · " + (routes.source || "cmd:ip route show")
      : model.routeStatus === "no-route" ? "No default route reported · " + (routes.source || "cmd:ip route show")
        : obsStatusSummaryText(routes.status || "unavailable", routes.reason),
    routes.source || "cmd:ip route show"));
  caps.push(obsCapability("interfaces", "Interface cards and operational state",
    (tn.interfaces && tn.interfaces.status) || "unavailable",
    tn.interfaces && tn.interfaces.status === "available"
      ? ties.length + " interface" + (ties.length === 1 ? "" : "s") + " · " + (tn.interfaces.source || "sysfs:/sys/class/net")
      : obsStatusSummaryText(tn.interfaces && tn.interfaces.status || "unavailable", tn.interfaces && tn.interfaces.reason),
    tn.interfaces && tn.interfaces.source));
  caps.push(obsCapability("interface-type", "Interface type (ethernet, WiFi, bridge…)",
    "unsupported", "Telemetry does not infer interface type from names; no driver classification is collected.", "—"));
  caps.push(obsCapability("ip-configuration", "IPv4 and IPv6 addresses",
    ties.length ? obsAggregateStatuses(addrStatuses) : "unavailable",
    ties.length
      ? (obsAggregateStatuses(addrStatuses) === "available"
        ? addressesCount + " address" + (addressesCount === 1 ? "" : "es") + " from ip -o addr show"
        : ties.map((i) => obsStatusSummaryText(i.addressStatus, i.addressReason)).filter((x) => x).find(Boolean) || "Addresses unavailable")
      : "No interfaces available for address collection",
    "cmd:ip -o addr show"));
  caps.push(obsCapability("dns-resolution", "DNS resolution result",
    model.dns.status !== "not-reported" ? "available" : "unavailable",
    model.dns.status === "working" ? "Resolver working" + (model.dns.ms != null ? " · " + model.dns.ms + "ms" : "")
      : model.dns.status === "slow" ? "Resolver slow" + (model.dns.ms != null ? " · " + model.dns.ms + "ms" : "")
        : model.dns.status === "failing" ? "Resolution failing"
          : model.dns.status === "unavailable" ? "DNS check skipped/unavailable"
            : "No DNS result in this report",
    "network check evidence"));
  caps.push(obsCapability("dns-config", "DNS resolver configuration (/etc/resolv.conf)",
    dns.status || "unavailable",
    dns.status === "available"
      ? (dns.servers && dns.servers.length ? dns.servers.length + " nameserver" + (dns.servers.length === 1 ? "" : "s") + " · " + dns.servers.join(", ")
        : "No nameservers configured") +
        (dns.searchDomains && dns.searchDomains.length ? " · search " + dns.searchDomains.join(" ") : "")
      : obsStatusSummaryText(dns.status || "unavailable", dns.reason),
    dns.source || "file:/etc/resolv.conf"));
  caps.push(obsCapability("traffic-rates", "RX/TX counters and interval-based rates",
    ties.length ? obsAggregateStatuses(trafficStatuses) : "unavailable",
    ties.length && obsAggregateStatuses(trafficStatuses) === "available"
      ? "RX/TX rates over " + (typeof sample.intervalMs === "number" ? sample.intervalMs + " ms" : "a valid interval") + " · " + ties.length + " interfaces from /proc/net/dev"
      : (ties.map((i) => obsStatusSummaryText(i.trafficStatus, i.trafficReason)).filter((x) => x).find(Boolean) || "No interface counters available"),
    "proc:/proc/net/dev"));
  caps.push(obsCapability("link-speed", "Link speed and duplex",
    speedCaps.length ? "available" : (tn.interfaces && tn.interfaces.status === "available" ? "unsupported" : (tn.interfaces && tn.interfaces.status) || "unavailable"),
    speedCaps.length
      ? speedCaps.map((i) => i.name + " " + i.speedMbps + " Mb/s" + (i.duplex ? " " + i.duplex : "")).join(" · ")
      : "No numeric link speed exposed by sysfs for these interfaces",
    "sysfs:/sys/class/net"));
  caps.push(obsCapability("time-sync", "Time synchronization",
    model.ntp.status !== "not-reported" ? "available" : "unavailable",
    model.ntp.label, "ntp check"));
  caps.push(obsCapability("wifi", "WiFi adapter/status",
    model.wifi.status !== "not-reported" ? "available" : "unavailable",
    model.wifi.label, "wifi check"));
  caps.push(obsCapability("ports", "Listening sockets (scope classified)",
    listening.status || "unavailable",
    listening.status === "available"
      ? listening.counts.total + " listening socket" + (listening.counts.total === 1 ? "" : "s") + " · " + listening.counts.loopback + " loopback · " + listening.counts.interfaceBound + " interface-bound · " + listening.counts.allInterfaces + " all-interfaces"
      : obsStatusSummaryText(listening.status || "unavailable", listening.reason),
    listening.source || "cmd:ss -tlnH + cmd:ss -ulnH"));
  caps.push(obsCapability("socket-table", "Complete TCP/UDP listening socket table",
    listening.status || "unavailable",
    listening.status === "available"
      ? "TCP and UDP sockets from ss (process metadata is not collected)"
      : obsStatusSummaryText(listening.status || "unavailable", listening.reason),
    listening.source || "cmd:ss -tlnH + cmd:ss -ulnH"));
  caps.push(obsCapability("topology", "Network topology / flow diagram",
    "planned", "Only a default-route chain is drawn; no topology, firewall, or reachability probing is added.", "—"));
  return caps;
}

function networkCapabilities(model, data) {
  if (model.telemetry && model.telemetry.network) return networkTelemetryCapabilities(model, data);
  const caps = [];
  const d = data || {};
  caps.push(obsCapability("default-route", "Default route and gateway",
    model.routeStatus === "available" ? "available" : "unavailable",
    model.routeStatus === "available" ? (model.route.gateway ? "Gateway " + model.route.gateway : "Route present (gateway not reported)")
      : model.routeStatus === "no-route" ? "No default route reported"
        : model.routeNote || "Not reported",
    "network check evidence"));
  caps.push(obsCapability("interfaces", "Interface cards (reported interfaces)",
    model.interfaces.length ? "available" : "unavailable",
    model.interfaces.length ? model.interfaces.map((i) => i.name).join(", ")
      : "No interface details in this report",
    "route / no-route check evidence"));
  caps.push(obsCapability("interface-type", "Interface type (ethernet, WiFi, bridge…)",
    "unsupported", "The report does not expose interface type; names are never used to infer type.", "—"));
  caps.push(obsCapability("ip-configuration", "IP configuration (source address)",
    model.route && model.route.src ? "available" : "unsupported",
    model.route && model.route.src ? "Source address from default route: " + model.route.src
      : "Full address list is not in the report schema; route source is the only address exposed when present.",
    "default route evidence"));
  caps.push(obsCapability("dns-resolution", "DNS resolution result",
    model.dns.status !== "not-reported" ? "available" : "unavailable",
    model.dns.status === "working" ? "Resolver working" + (model.dns.ms != null ? " · " + model.dns.ms + "ms" : "")
      : model.dns.status === "slow" ? "Resolver slow" + (model.dns.ms != null ? " · " + model.dns.ms + "ms" : "")
        : model.dns.status === "failing" ? "Resolution failing"
          : model.dns.status === "unavailable" ? "DNS check skipped/unavailable"
            : "No DNS result in this report",
    "network check evidence"));
  caps.push(obsCapability("dns-config", "DNS resolver configuration (nameservers)",
    "unsupported", "The report exposes the resolution test result, not /etc/resolv.conf nameservers.", "—"));
  caps.push(obsCapability("time-sync", "Time synchronization",
    model.ntp.status !== "not-reported" ? "available" : "unavailable",
    model.ntp.label, "ntp check"));
  caps.push(obsCapability("wifi", "WiFi adapter/status",
    model.wifi.status !== "not-reported" ? "available" : "unavailable",
    model.wifi.label, "wifi check"));
  caps.push(obsCapability("ports", "Listening services / risky ports",
    model.ports.status === "ok" || model.ports.status === "firewalled" || model.ports.status === "risky-listener" ? "available"
      : model.ports.status === "not-applicable" ? "unavailable"
        : "unavailable",
    model.ports.status === "not-applicable" ? "Server-only check not evaluated on " + String((d.system && d.system.kind) || "this profile")
      : model.ports.note,
    "ports check"));
  caps.push(obsCapability("socket-table", "Complete listening socket table",
    "unsupported", "The ports check reports a count and risky non-loopback listeners, not every socket.", "—"));
  caps.push(obsCapability("topology", "Network topology / flow diagram",
    "planned", "A full topology requires interface/link data not present in the report; only a default-route chain is drawn when reported.", "—"));
  return caps;
}

function netAddrListHtml(label, values, status, reason) {
  if (status !== "available") {
    return '<div class="net-addr-line"><span class="net-addr-family">' + esc(label) + '</span><span class="net-addr-none">' + esc(obsStatusSummaryText(status, reason)) + "</span></div>";
  }
  const arr = Array.isArray(values) ? values : [];
  if (!arr.length) return '<div class="net-addr-line"><span class="net-addr-family">' + esc(label) + '</span><span class="net-addr-none">None reported</span></div>';
  return '<div class="net-addr-line"><span class="net-addr-family">' + esc(label) + '</span><span class="net-addr-values">' +
    arr.map((v) => '<code class="net-addr-tag">' + esc(v) + "</code>").join("") + "</span></div>";
}

function netTelemetryInterfaceCards(tn) {
  const section = tn.interfaces && typeof tn.interfaces === "object" ? tn.interfaces : {};
  const items = Array.isArray(section.items) ? section.items.filter((it) => it && typeof it === "object") : [];
  if (!items.length) {
    return '<div class="obs-empty">Interfaces ' + esc(obsStatusSummaryText(section.status || "unavailable", section.reason)) + ".</div>";
  }
  return items.map((it) => {
    const carrierText = it.carrier === true ? "Present" : it.carrier === false ? "Absent" : "Not reported";
    const speedText = typeof it.speedMbps === "number" && Number.isFinite(it.speedMbps)
      ? it.speedMbps + " Mb/s" + (it.duplex ? " · " + it.duplex : "")
      : "Not reported";
    const stateText = it.operstate ? String(it.operstate) : "Not reported";
    return '<article class="net-iface" data-interface="' + esc(it.name || "") + '">' +
      '<div class="net-iface-head"><span class="net-iface-icon" aria-hidden="true"></span><h3>' + esc(it.name || "Unnamed interface") + '</h3>' +
        '<span class="net-iface-role">' + esc(stateText) + "</span></div>" +
      '<div class="net-iface-grid">' +
        '<div class="net-kv"><span>Operational state</span><b>' + esc(stateText) + "</b></div>" +
        '<div class="net-kv"><span>Carrier</span><b>' + esc(carrierText) + "</b></div>" +
        '<div class="net-kv"><span>MTU</span><b class="mono">' + esc(it.mtu != null ? String(it.mtu) : "Not reported") + "</b></div>" +
        '<div class="net-kv"><span>Link speed</span><b class="mono">' + esc(speedText) + "</b></div>" +
      "</div>" +
      '<div class="net-addr-lists">' +
        netAddrListHtml("IPv4", it.addresses && it.addresses.ipv4, it.addressStatus, it.addressReason) +
        netAddrListHtml("IPv6", it.addresses && it.addresses.ipv6, it.addressStatus, it.addressReason) +
      "</div>" +
    "</article>";
  }).join("");
}

function netReachabilityLabel(socket) {
  if (socket.reachability === "local-only") return "Local only";
  if (socket.reachability === "interface-bound-not-tested") return "Interface-bound · reachability not tested";
  if (socket.reachability === "address-bound-not-tested") return "Address-bound · reachability not tested";
  if (socket.reachability === "all-interfaces-not-tested") return "All interfaces · reachability not tested";
  return "Reachability not tested";
}

function netSocketBindingLabel(socket) {
  if (socket.scope === "loopback") return "Loopback";
  if (socket.scope === "all-interfaces") return socket.interface ? "All interfaces · " + socket.interface : "All interfaces";
  return socket.interface ? "Interface " + socket.interface : "Bound address";
}

function netTelemetryTrafficPanel(tn) {
  const section = tn.interfaces && typeof tn.interfaces === "object" ? tn.interfaces : {};
  const items = Array.isArray(section.items) ? section.items.filter((it) => it && typeof it === "object") : [];
  if (!items.length) return "";
  const rows = items.map((it) => {
    const state = it.operstate || "Not reported";
    const link = typeof it.speedMbps === "number" && Number.isFinite(it.speedMbps)
      ? it.speedMbps + " Mb/s" + (it.duplex ? " · " + it.duplex : "")
      : "Not reported";
    const rx = obsFormatBytes(it.rxBytes);
    const tx = obsFormatBytes(it.txBytes);
    const rxRate = obsFormatRate(it.rxBytesPerSec);
    const txRate = obsFormatRate(it.txBytesPerSec);
    const trafficStatus = it.trafficStatus || "unavailable";
    const statusText = trafficStatus === "available" ? "Available" : obsStatusSummaryText(trafficStatus, it.trafficReason);
    return "<tr>" +
      "<td>" + esc(it.name || "Not reported") + "</td>" +
      "<td>" + esc(state) + "</td>" +
      "<td>" + esc(link) + "</td>" +
      '<td class="mono">' + esc(rx != null ? "↓ " + rx : "Not reported") + " · " + esc(tx != null ? "↑ " + tx : "Not reported") + "</td>" +
      '<td class="mono">' + esc(rxRate || "Not reported") + "</td>" +
      '<td class="mono">' + esc(txRate || "Not reported") + "</td>" +
      '<td><span class="obs-tel-status status-' + esc(trafficStatus) + '">' + esc(statusText) + "</span></td>" +
    "</tr>";
  }).join("");
  return '<section class="obs-panel net-traffic" id="net-sec-traffic" aria-label="Network traffic and link">' +
    '<div class="obs-sec-head"><h2>Traffic &amp; link</h2><span class="obs-sec-sub">RX/TX counters and interval rates · ' +
      esc(obsStatusSummaryText(section.status || "unavailable", section.reason) || (items.length + " interfaces")) + "</span></div>" +
    '<div class="obs-table-wrap" tabindex="0" role="region" aria-label="Network traffic and link table"><table class="obs-table net-traffic-table"><thead><tr>' +
      "<th>Interface</th><th>State</th><th>Link</th><th>Counters (RX · TX)</th><th>RX rate</th><th>TX rate</th><th>Rate status</th>" +
    "</tr></thead><tbody>" + rows + "</tbody></table></div>" +
    '<div class="obs-muted net-footnote">Counters are cumulative from /proc/net/dev. Rates are computed only when two valid samples are separated by a valid interval; counter resets or stale intervals show Not reported rather than zero.</div>' +
    '<div class="perf-meta-line muted">Source: ' + esc(section.source || "sysfs:/sys/class/net + proc:/proc/net/dev + cmd:ip -o addr show") + "</div>" +
  "</section>";
}

function netTelemetryDnsConfigHtml(dns) {
  if (!dns || typeof dns !== "object") return "";
  const status = dns.status || "unavailable";
  if (status !== "available") {
    return '<div class="net-dns-config"><div class="perf-breakdown-label">Configured resolvers</div>' +
      '<div class="obs-empty">Resolver configuration ' + esc(obsStatusSummaryText(status, dns.reason)) + ".</div>" +
      '<div class="obs-muted">Source: ' + esc(dns.source || "file:/etc/resolv.conf") + "</div></div>";
  }
  const servers = Array.isArray(dns.servers) ? dns.servers : [];
  const search = Array.isArray(dns.searchDomains) ? dns.searchDomains : [];
  const options = Array.isArray(dns.options) ? dns.options : [];
  return '<div class="net-dns-config">' +
    '<div class="perf-breakdown-label">Configured resolvers</div>' +
    '<div class="net-info-list">' +
      '<div class="net-kv"><span>Nameservers</span><b class="mono">' + esc(servers.length ? servers.join(", ") : "None configured") + "</b></div>" +
      '<div class="net-kv"><span>Search domains</span><b class="mono">' + esc(search.length ? search.join(" ") : "None configured") + "</b></div>" +
      '<div class="net-kv"><span>Domain</span><b class="mono">' + esc(dns.domain || "Not set") + "</b></div>" +
      '<div class="net-kv"><span>Options</span><b class="mono">' + esc(options.length ? options.join(" ") : "None configured") + "</b></div>" +
    "</div>" +
    '<div class="perf-meta-line muted">Source: ' + esc(dns.source || "file:/etc/resolv.conf") + "</div>" +
  "</div>";
}

function netTelemetryRoutingPanelHtml(routes) {
  const status = routes.status || "unavailable";
  if (status !== "available" && status !== "partial") {
    return '<div class="obs-empty">Routing table ' + esc(obsStatusSummaryText(status, routes.reason)) + ".</div>" +
      '<div class="obs-muted">Source: ' + esc(routes.source || "cmd:ip route show + cmd:ip -6 route show") + "</div>";
  }
  const items = Array.isArray(routes.items) ? routes.items.filter((r) => r && typeof r === "object") : [];
  const table = items.length
    ? '<div class="obs-table-wrap" tabindex="0" role="region" aria-label="Routing table entries"><table class="obs-table net-route-table"><thead><tr>' +
        "<th>Family</th><th>Destination</th><th>Gateway</th><th>Interface</th><th>Metric</th><th>Protocol</th><th>Scope</th><th>Source</th>" +
      "</tr></thead><tbody>" +
      items.map((r) => "<tr>" +
        "<td>" + esc(r.family || "Not reported") + "</td>" +
        '<td class="mono">' + esc(r.destination || "Not reported") + "</td>" +
        '<td class="mono">' + esc(r.gateway || "Not reported") + "</td>" +
        '<td class="mono">' + esc(r.interface || "Not reported") + "</td>" +
        '<td class="mono">' + esc(r.metric != null ? String(r.metric) : "Not reported") + "</td>" +
        "<td>" + esc(r.protocol || "Not reported") + "</td>" +
        "<td>" + esc(r.scope || "Not reported") + "</td>" +
        '<td class="mono">' + esc(r.sourceAddress || "Not reported") + "</td>" +
      "</tr>").join("") +
      "</tbody></table></div>"
    : '<div class="obs-empty">No routes reported by ip route.</div>';
  const partialNote = status === "partial"
    ? '<div class="obs-muted">Partial routing source: ' + esc(obsStatusSummaryText(status, routes.reason)) + "</div>"
    : "";
  return table + partialNote +
    '<div class="obs-muted net-footnote">Routing table from ip route / ip -6 route. External reachability and firewall filtering are not tested by LinVisor.</div>' +
    '<div class="perf-meta-line muted">Source: ' + esc(routes.source || "cmd:ip route show + cmd:ip -6 route show") + "</div>";
}

function netTelemetryListeningPanelHtml(listening) {
  const status = listening.status || "unavailable";
  if (status !== "available" && status !== "partial") {
    return '<div class="obs-empty">Listening sockets ' + esc(obsStatusSummaryText(status, listening.reason)) + ".</div>" +
      '<div class="obs-muted">Source: ' + esc(listening.source || "cmd:ss -tlnH + cmd:ss -ulnH") + "</div>";
  }
  const items = Array.isArray(listening.items) ? listening.items.filter((s) => s && typeof s === "object") : [];
  const c = listening.counts && typeof listening.counts === "object" ? listening.counts : { total: items.length, loopback: 0, address: 0, allInterfaces: 0, interfaceBound: 0 };
  if (typeof c.total !== "number") c.total = items.length;
  if (typeof c.loopback !== "number") c.loopback = 0;
  if (typeof c.interfaceBound !== "number") c.interfaceBound = 0;
  if (typeof c.allInterfaces !== "number") c.allInterfaces = 0;
  const summary = '<div class="net-listening-summary">' +
    esc((c.total ?? items.length) + " listening socket" + ((c.total ?? items.length) === 1 ? "" : "s")) +
    " · " + esc((c.loopback ?? 0) + " loopback") +
    " · " + esc((c.interfaceBound ?? 0) + " interface-bound") +
    " · " + esc((c.allInterfaces ?? 0) + " all-interfaces") +
    (c.address != null ? " · " + esc(c.address + " address-bound") : "") +
    "</div>";
  const table = items.length
    ? '<div class="obs-table-wrap" tabindex="0" role="region" aria-label="Listening sockets table"><table class="obs-table net-ports-table"><thead><tr>' +
        "<th>Protocol</th><th>Bind address</th><th>Port</th><th>Binding</th><th>Reachability</th>" +
      "</tr></thead><tbody>" +
      items.map((s) => "<tr>" +
        "<td>" + esc(String(s.protocol || "").toUpperCase()) + "</td>" +
        '<td class="mono">' + esc(s.bindAddress || "Not reported") + "</td>" +
        '<td class="mono">' + esc(s.port != null ? ":" + s.port : "Not reported") + "</td>" +
        "<td>" + esc(netSocketBindingLabel(s)) + "</td>" +
        "<td>" + esc(netReachabilityLabel(s)) + "</td>" +
      "</tr>").join("") +
      "</tbody></table></div>"
    : (c.total > 0
      ? '<div class="obs-empty">Listening socket rows were redacted in this shared artifact (' + esc(c.total + " socket" + (c.total === 1 ? "" : "s") + " counted).") + "</div>"
      : '<div class="obs-empty">No listening TCP/UDP sockets reported.</div>');
  const partialNote = status === "partial"
    ? '<div class="obs-muted">Partial socket source: ' + esc(obsStatusSummaryText(status, listening.reason)) + "</div>"
    : "";
  return summary + table + partialNote +
    '<div class="obs-muted net-footnote">Listening sockets are local bindings. They do not prove public reachability, and firewall or end-to-end network reachability is not tested here. Process ownership is not collected.</div>' +
    '<div class="perf-meta-line muted">Source: ' + esc(listening.source || "cmd:ss -tlnH + cmd:ss -ulnH") + "</div>";
}

function buildNetworkHtml(model) {
  const route = model.route;
  const telemetry = model.telemetry && model.telemetry.version === 1 ? model.telemetry : null;
  const tn = model.telemetryNetwork || null;
  const tr = model.telemetryRoutes || null;
  const td = model.telemetryDns || null;
  const tl = model.telemetryListening || null;
  const statusClass = (tone) => tone ? " tone-" + esc(tone) : "";
  const summaryTiles = [
    {
      id: "route", label: "Default route",
      value: route && (route.gateway || route.iface) ? [route.gateway, route.iface ? "via " + route.iface : null].filter(Boolean).join(" ") : (model.routeStatus === "no-route" ? "No default route" : "Not reported"),
      sub: model.routeStatus === "available" ? "Gateway and interface reported" : model.routeNote,
      tone: model.routeStatus === "available" ? "ok" : model.routeStatus === "no-route" ? "warn" : "muted",
    },
    {
      id: "dns", label: "DNS resolution",
      value: model.dns.status === "working" ? ("Working" + (model.dns.ms != null ? " · " + model.dns.ms + "ms" : ""))
        : model.dns.status === "slow" ? ("Slow" + (model.dns.ms != null ? " · " + model.dns.ms + "ms" : ""))
          : model.dns.status === "failing" ? "Failing"
            : model.dns.status === "unavailable" ? "Not checked" : "Not reported",
      sub: model.dns.finding ? (model.dns.finding.title || "") : "No DNS result",
      tone: model.dns.status === "working" ? "ok" : (model.dns.status === "slow" || model.dns.status === "failing") ? "warn" : "muted",
    },
    { id: "ntp", label: "Time sync", value: model.ntp.label, sub: model.ntp.finding ? model.ntp.finding.title : "No NTP result", tone: model.ntp.tone },
    { id: "wifi", label: "WiFi", value: model.wifi.label, sub: model.wifi.finding ? model.wifi.finding.title : "No WiFi result", tone: model.wifi.tone },
    {
      id: "ports", label: "Listening services", value: model.ports.label,
      sub: model.ports.listeningCount != null ? model.ports.listeningCount + " listening TCP socket" + (model.ports.listeningCount === 1 ? "" : "s") + " checked" : "Server-only check / not reported",
      tone: model.ports.tone,
    },
  ];
  if (tl) {
    const lc = tl.counts && typeof tl.counts === "object" ? tl.counts : { total: 0, loopback: 0, interfaceBound: 0, allInterfaces: 0 };
    summaryTiles[4] = {
      id: "ports", label: "Listening sockets",
      value: tl.status === "available" ? lc.total + " socket" + (lc.total === 1 ? "" : "s") : obsStatusLabel(tl.status),
      sub: tl.status === "available" ? lc.loopback + " loopback · " + lc.interfaceBound + " interface-bound · " + lc.allInterfaces + " all-interfaces" : obsStatusSummaryText(tl.status, tl.reason),
      tone: obsStatusTone(tl.status),
    };
  }
  const summaryHtml = '<section class="net-summary" id="net-sec-summary" aria-label="Connectivity summary">' +
    summaryTiles.map((t) =>
      '<article class="net-summary-tile' + (t.tone ? " tone-" + esc(t.tone) : "") + '" data-net-summary="' + esc(t.id) + '">' +
        '<div class="net-summary-k"><span class="net-dot" aria-hidden="true"></span>' + esc(t.label) + "</div>" +
        '<div class="net-summary-v">' + esc(t.value) + "</div>" +
        (t.sub ? '<div class="net-summary-sub">' + esc(t.sub) + "</div>" : "") +
      "</article>").join("") + "</section>";

  const flowHtml = route
    ? '<section class="obs-panel net-flow-panel" id="net-sec-route" aria-label="Default route path">' +
      '<div class="obs-sec-head"><h2>Route path</h2><span class="obs-sec-sub">derived from the reported default route · not a live topology</span></div>' +
      '<div class="net-flow">' +
        '<div class="net-node"><span class="net-node-k">This host</span><span class="net-node-v">' + esc(route.src || "source address not reported") + "</span></div>" +
        '<span class="net-arrow" aria-hidden="true">→</span>' +
        '<div class="net-node"><span class="net-node-k">Interface</span><span class="net-node-v">' + esc(route.iface || "not reported") + "</span></div>" +
        (route.gateway ? '<span class="net-arrow" aria-hidden="true">→</span><div class="net-node"><span class="net-node-k">Default gateway</span><span class="net-node-v">' + esc(route.gateway) + "</span></div>" : "") +
      "</div></section>"
    : "";

  let interfacesPanel;
  if (tn && tn.interfaces) {
    const ifHead = tn.interfaces.status === "available"
      ? String(model.interfaces.length) + " reported · " + (tn.interfaces.source || "sysfs:/sys/class/net")
      : obsStatusSummaryText(tn.interfaces.status || "unavailable", tn.interfaces.reason) + (tn.interfaces.source ? " · " + tn.interfaces.source : "");
    interfacesPanel = '<section class="obs-panel net-interfaces" id="net-sec-interfaces" aria-label="Network interfaces">' +
      '<div class="obs-sec-head"><h2>Interfaces</h2><span class="obs-sec-sub">' + esc(ifHead) + "</span></div>" +
      '<div class="net-iface-gridwrap">' + netTelemetryInterfaceCards(tn) + "</div></section>";
  } else {
    let ifaceCards;
    if (model.interfaces.length) {
      ifaceCards = model.interfaces.map((i) =>
        '<article class="net-iface">' +
          '<div class="net-iface-head"><span class="net-iface-icon" aria-hidden="true"></span><h3>' + esc(i.name) + '</h3><span class="net-iface-role">' + esc(i.role) + "</span></div>" +
          '<div class="net-iface-grid">' +
            '<div class="net-kv"><span>State</span><b>' + esc(i.state) + "</b></div>" +
            '<div class="net-kv"><span>Interface type</span><b>' + esc(i.type || "Not reported") + "</b></div>" +
            '<div class="net-kv"><span>Source IP (route)</span><b class="mono">' + esc(i.sourceIp || "Not reported") + "</b></div>" +
            '<div class="net-kv"><span>Default gateway</span><b class="mono">' + esc(i.gateway || "Not reported") + "</b></div>" +
            '<div class="net-kv"><span>Protocol</span><b>' + esc(i.proto || "Not reported") + "</b></div>" +
            '<div class="net-kv"><span>Route metric</span><b class="mono">' + esc(i.metric != null ? String(i.metric) : "Not reported") + "</b></div>" +
          "</div>" +
        "</article>").join("");
    } else {
      ifaceCards = '<div class="obs-empty">No interface details are present in this report. ' + esc(model.routeNote || "") + "</div>";
    }
    interfacesPanel = '<section class="obs-panel net-interfaces" id="net-sec-interfaces" aria-label="Network interfaces">' +
      '<div class="obs-sec-head"><h2>Interfaces</h2><span class="obs-sec-sub">' + esc(String(model.interfaces.length)) + ' reported</span></div>' +
      '<div class="net-iface-gridwrap">' + ifaceCards + "</div></section>";
  }
  const trafficPanel = tn ? netTelemetryTrafficPanel(tn) : "";

  const dnsPanel = '<section class="obs-panel net-dns" id="net-sec-dns" aria-label="DNS resolver">' +
    '<div class="obs-sec-head"><h2>DNS</h2><span class="obs-sec-sub">' +
      esc(td ? "resolution result · configured resolvers from /etc/resolv.conf" : "resolution result · resolver config not in report") +
    "</span></div>" +
    '<div class="net-info-list">' +
      '<div class="net-kv"><span>Resolution</span><b>' + esc(model.dns.status === "working" ? "Working" : model.dns.status === "slow" ? "Slow" : model.dns.status === "failing" ? "Failing" : model.dns.status === "unavailable" ? "Not checked" : "Not reported") + "</b></div>" +
      '<div class="net-kv"><span>Test target</span><b class="mono">' + esc(model.dns.target || "Not reported") + "</b></div>" +
      '<div class="net-kv"><span>Lookup latency</span><b class="mono">' + esc(model.dns.ms != null ? model.dns.ms + " ms" : "Not reported") + "</b></div>" +
      (td ? "" : '<div class="net-kv"><span>Resolver nameservers</span><b>Not reported</b></div>') +
    "</div>" +
    (model.dns.detail ? '<div class="net-panel-detail">' + esc(model.dns.detail) + "</div>" : "") +
    (model.conntrackFinding ? '<div class="net-panel-detail">' + esc(model.conntrackFinding.title) + "</div>" : "") +
    (td ? netTelemetryDnsConfigHtml(td) : "") +
  "</section>";

  let routingPanel;
  if (tr) {
    routingPanel = '<section class="obs-panel net-routing" id="net-sec-routing" aria-label="Routing table">' +
      '<div class="obs-sec-head"><h2>Routing</h2><span class="obs-sec-sub">' +
        esc("telemetry routing table · " + (tr.status === "available" ? "from ip route" : obsStatusSummaryText(tr.status, tr.reason))) +
      "</span></div>" +
      netTelemetryRoutingPanelHtml(tr) +
    "</section>";
  } else {
    let routeBody;
    if (route) {
      routeBody = '<div class="obs-table-wrap" tabindex="0" role="region" aria-label="Default route table"><table class="obs-table net-route-table"><thead><tr><th>Destination</th><th>Gateway</th><th>Interface</th><th>Source</th><th>Protocol</th><th>Metric</th></tr></thead><tbody><tr>' +
        "<td>" + esc(route.destination) + "</td>" +
        "<td class=\"mono\">" + esc(route.gateway || "Not reported") + "</td>" +
        "<td class=\"mono\">" + esc(route.iface || "Not reported") + "</td>" +
        "<td class=\"mono\">" + esc(route.src || "Not reported") + "</td>" +
        "<td>" + esc(route.proto || "Not reported") + "</td>" +
        "<td class=\"mono\">" + esc(route.metric != null ? String(route.metric) : "Not reported") + "</td>" +
        "</tr></tbody></table></div>";
    } else if (model.routeStatus === "no-route") {
      routeBody = '<div class="obs-empty warn">No default route reported by the network check.</div>';
    } else if (model.routeStatus === "unavailable") {
      routeBody = '<div class="obs-empty">Route unavailable: ' + esc(model.routeNote) + "</div>";
    } else {
      routeBody = '<div class="obs-empty">Routing table is not included in this report' + (model.routeNote ? " — " + esc(model.routeNote) : ".") + "</div>";
    }
    routingPanel = '<section class="obs-panel net-routing" id="net-sec-routing" aria-label="Routing table">' +
      '<div class="obs-sec-head"><h2>Routing</h2><span class="obs-sec-sub">reported default route only</span></div>' +
      routeBody +
      '<div class="obs-muted net-footnote">The report exposes the default route, not the full routing table.</div>' +
    "</section>";
  }

  let portsPanel;
  if (tl) {
    portsPanel = '<section class="obs-panel net-ports" id="net-sec-ports" aria-label="Listening sockets">' +
      '<div class="obs-sec-head"><h2>Listening sockets</h2><span class="obs-sec-sub">' +
        esc(tl.status === "available" ? "TCP & UDP · scope classified" : obsStatusSummaryText(tl.status || "unavailable", tl.reason)) +
      "</span></div>" +
      netTelemetryListeningPanelHtml(tl) +
    "</section>";
  } else {
    let portsBody;
    if (model.ports.status === "not-applicable") {
      portsBody = '<div class="obs-empty">' + esc(model.ports.note) + "</div>";
    } else if (model.ports.status === "not-reported" || model.ports.status === "unavailable") {
      portsBody = '<div class="obs-empty">' + esc(model.ports.note || "No listening-service data in this report.") + "</div>";
    } else {
      const summaryBits = [];
      if (model.ports.listeningCount != null) summaryBits.push(model.ports.listeningCount + " listening TCP socket" + (model.ports.listeningCount === 1 ? "" : "s") + " checked");
      if (model.ports.firewallReported) summaryBits.push("firewall reported active");
      portsBody = (summaryBits.length ? '<div class="net-listening-summary">' + esc(summaryBits.join(" · ")) + "</div>" : "");
      if (model.ports.riskyRows.length) {
        portsBody += '<div class="obs-table-wrap" tabindex="0" role="region" aria-label="Listening services table"><table class="obs-table net-ports-table"><thead><tr><th>Service</th><th>Port</th><th>Bind address</th><th>Scope</th></tr></thead><tbody>' +
          model.ports.riskyRows.map((r) => '<tr><td>' + esc(r.service) + '</td><td class="mono">' + esc(":" + r.port) + '</td><td class="mono">' + esc(r.addr) + "</td><td>Reported non-loopback listener</td></tr>").join("") +
          "</tbody></table></div>";
      } else {
        portsBody += '<div class="obs-muted">No risky non-loopback service rows are listed in the report; only the listening count is exposed.</div>';
      }
      portsBody += '<div class="net-panel-detail">' + esc(model.ports.note || "") + "</div>";
      portsBody += '<div class="obs-muted net-footnote">A non-loopback listener is not proof of public reachability; external reachability is not tested by LinVisor.</div>';
    }
    portsPanel = '<section class="obs-panel net-ports" id="net-sec-ports" aria-label="Listening services">' +
      '<div class="obs-sec-head"><h2>Listening services</h2><span class="obs-sec-sub">' + esc(model.ports.label) + "</span></div>" +
      portsBody +
    "</section>";
  }

  const miscPanel = '<section class="obs-panel net-misc" id="net-sec-misc" aria-label="Time and WiFi diagnostics">' +
    '<div class="obs-sec-head"><h2>Time &amp; wireless</h2><span class="obs-sec-sub">observed check results</span></div>' +
    '<div class="net-diag-grid">' +
      '<article class="net-diag"><div class="net-diag-k">Time synchronization</div><div class="net-diag-v">' + esc(model.ntp.label) + "</div>" +
        (model.ntp.detail ? '<div class="net-diag-sub">' + esc(model.ntp.detail) + "</div>" : "") +
        (model.ntp.finding ? '<button type="button" class="obs-inspect" data-obs-detail-check="ntp" data-obs-detail-code="' + esc(model.ntp.finding.code || "") + '">Inspect</button>' : "") +
      "</article>" +
      '<article class="net-diag"><div class="net-diag-k">WiFi</div><div class="net-diag-v">' + esc(model.wifi.label) + "</div>" +
        (model.wifi.detail ? '<div class="net-diag-sub">' + esc(model.wifi.detail) + "</div>" : "") +
        (model.wifi.finding ? '<button type="button" class="obs-inspect" data-obs-detail-check="wifi" data-obs-detail-code="' + esc(model.wifi.finding.code || "") + '">Inspect</button>' : "") +
      "</article>" +
    "</div></section>";

  const telemetryMeta = telemetry ? obsTelemetryMetaHtml(telemetry, "network") : "";
  const jumpItems = [
    { id: "net-sec-summary", label: "Summary" },
    ...(flowHtml ? [{ id: "net-sec-route", label: "Route" }] : []),
    { id: "net-sec-interfaces", label: "Interfaces" },
    ...(trafficPanel ? [{ id: "net-sec-traffic", label: "Traffic" }] : []),
    { id: "net-sec-dns", label: "DNS" },
    { id: "net-sec-routing", label: "Routing" },
    { id: "net-sec-ports", label: "Sockets" },
    { id: "net-sec-misc", label: "Time & WiFi" },
    { id: "net-sec-findings", label: "Findings" },
    { id: "net-sec-coverage", label: "Coverage" },
  ];
  return '<div class="obs-layout kind-network" id="net-layout">' +
    '<div class="obs-main">' +
      model.snapshot +
      telemetryMeta +
      viewJumpNavHtml(jumpItems, "Network sections") +
      summaryHtml +
      flowHtml +
      interfacesPanel +
      trafficPanel +
      '<div class="net-two-col">' + dnsPanel + routingPanel + "</div>" +
      portsPanel +
      miscPanel +
      obsFindingsSectionHtml("Network findings", model.findings, model.checks, "net", { id: "net-sec-findings" }) +
      obsCheckCoverageHtml(model.checks, "network", "net-sec-coverage") +
      obsCapabilitiesHtml(model.capabilities) +
    "</div>" +
    '<aside id="netdetail" class="obs-detail" hidden aria-live="polite" aria-label="Network detail" tabindex="-1"></aside>' +
  "</div>";
}

function networkWorkspaceHtml(data) {
  return buildNetworkHtml(extractNetworkModel(data || {}));
}

/* === Workspace dispatch and shared detail-pane wiring === */

function moduleWorkspaceHtml(moduleId, data) {
  if (moduleId === "performance") return performanceWorkspaceHtml(data);
  if (moduleId === "network") return networkWorkspaceHtml(data);
  return moduleViewHtml(moduleId, data);
}

function obsDetailElements(kind) {
  return kind === "network"
    ? { paneId: "#netdetail", layoutId: "#net-layout" }
    : { paneId: "#perfdetail", layoutId: "#perf-layout" };
}

function openObservabilityDetail(kind, checkId, findingCode) {
  const data = (typeof lastReportData !== "undefined" && lastReportData) || {};
  const { paneId, layoutId } = obsDetailElements(kind);
  const pane = $(paneId);
  const layout = $(layoutId);
  if (!pane || !checkId) return false;
  const html = typeof diagnosticDetailHtml === "function"
    ? diagnosticDetailHtml(data, checkId, findingCode || "", diagnosticCatalog())
    : '<div class="diag-detail-empty">No detail is available for this check.</div>';
  pane.innerHTML = html;
  pane.hidden = false;
  if (layout) layout.classList.toggle("has-detail", true);
  return true;
}

function closeObservabilityDetail(kind) {
  const { paneId, layoutId } = obsDetailElements(kind);
  const pane = $(paneId);
  const layout = $(layoutId);
  if (pane) { pane.innerHTML = ""; pane.hidden = true; }
  if (layout) layout.classList.toggle("has-detail", false);
}

function bindObservabilityView(kind) {
  const view = document.getElementById(kind === "network" ? "view-network" : "view-performance");
  if (!view || view.dataset.obsBound) return;
  view.dataset.obsBound = "1";
  view.addEventListener("click", (e) => {
    const close = e.target.closest("[data-obs-close], [data-diag-detail-close]");
    if (close) {
      closeObservabilityDetail(kind);
      return;
    }
    const innerFinding = e.target.closest("[data-diag-finding]");
    if (innerFinding) {
      const ok = openObservabilityDetail(kind, innerFinding.dataset.diagCheck || "", innerFinding.dataset.diagFinding || "");
      if (ok) {
        view.querySelectorAll("[data-obs-detail-check].selected").forEach((el) => el.classList.remove("selected"));
      }
      return;
    }
    const innerCheck = e.target.closest("[data-diag-check]");
    if (innerCheck && innerCheck !== view && !innerCheck.hasAttribute("data-obs-detail-check") && !innerCheck.closest(".obs-main")) {
      openObservabilityDetail(kind, innerCheck.dataset.diagCheck || "", "");
      return;
    }
    const detailBtn = e.target.closest("[data-obs-detail-check]");
    if (detailBtn) {
      const ok = openObservabilityDetail(kind, detailBtn.dataset.obsDetailCheck || "", detailBtn.dataset.obsDetailCode || "");
      if (ok) {
        view.querySelectorAll("[data-obs-detail-check].selected").forEach((el) => el.classList.remove("selected"));
        detailBtn.classList.add("selected");
      }
    }
  });
  view.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const detailBtn = e.target.closest("[data-obs-detail-check]");
    if (!detailBtn) return;
    e.preventDefault();
    detailBtn.click();
  });
}

function setupObservabilityWorkspaces() {
  bindObservabilityView("performance");
  bindObservabilityView("network");
}
