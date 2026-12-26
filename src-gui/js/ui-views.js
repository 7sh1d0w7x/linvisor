// SPDX-License-Identifier: GPL-3.0-or-later
/* === App views: Overview / History / Checks ===
   One page was growing into a long scroll (hero, findings, fixed, skipped,
   history…). Views give every area a home without rewriting any renderer:
   Overview keeps today's report exactly as-is (the default, zero
   retraining); History hosts the trend section; Checks renders the
   all-checks matrix inline. Choice persists across sessions. */

const VIEWS = ["overview", ...MODULE_VIEW_IDS, "history", "reports", "checks", "system", "schedule", "settings"];
let activeView = "overview";
// Set when the URL supplied ?view= — setupViews() must then not clobber the
// deep link with the remembered view.
let urlViewApplied = false;

/* === URL state (deep-linkable desktop state) ===
   view / severity filter / group / theme / density travel in the query
   string, so a refresh or a bookmark restores the workbench. replaceState
   only — no history spam while typing.

   The free-text search is deliberately NOT written here: #search holds
   system-derived strings (hostnames, unit/container names, paths), and
   baking those into the browser history conflicts with the tool's
   local-only promise. ?q= is still READ (an explicitly crafted link can
   pre-filter), it is just never produced automatically. */
function syncUrlState() {
  try {
    if (typeof history === "undefined" || !history.replaceState) return;
    const p = new URLSearchParams();
    if (activeView !== "overview") p.set("view", activeView);
    if (typeof activeFilter !== "undefined" && activeFilter && activeFilter !== "all") p.set("sev", activeFilter);
    if (groupBy === "category") p.set("group", "category");
    const th = typeof currentTheme === "function" ? currentTheme() : "auto";
    if (th && th !== "auto") p.set("theme", th);
    if (document.body && !document.body.classList.contains("compact")) p.set("d", "cozy");
    const s = p.toString();
    history.replaceState(null, "", s ? "?" + s : location.pathname);
  } catch {}
}

function readUrlState() {
  try {
    if (typeof location === "undefined" || !location.search) return null;
    const p = new URLSearchParams(location.search);
    const out = {};
    let view = p.get("view");
    // "diagnostics" is an alias for the legacy "checks" view id.
    if (view === "diagnostics") view = "checks";
    if (view && VIEWS.includes(view)) out.view = view;
    const sev = p.get("sev");
    if (sev && ["all", "high", "medium", "info"].includes(sev)) out.sev = sev;
    const q = p.get("q");
    if (q) out.q = q.slice(0, 200);
    const group = p.get("group");
    if (group === "severity" || group === "category") out.group = group;
    const theme = p.get("theme");
    if (theme && typeof THEME_ORDER !== "undefined" && THEME_ORDER.includes(theme)) out.theme = theme;
    const d = p.get("d");
    if (d === "cozy" || d === "compact") out.d = d;
    return out;
  } catch { return null; }
}

function applyUrlState() {
  const st = readUrlState();
  if (!st) return;
  if (st.view) {
    activeView = st.view;
    urlViewApplied = true;
    // Persist so the next plain load lands on the same view (URL wins and
    // sticks, matching how group/theme already behave).
    try { localStorage.setItem("ld-view", st.view); } catch {}
  }
  if (st.sev !== undefined && typeof activeFilter !== "undefined") activeFilter = st.sev;
  // Read-only: an explicit ?q= link pre-filters. syncUrlState never writes it.
  if (st.q) { const s = $("#search"); if (s) s.value = st.q; }
  if (st.group) {
    groupBy = st.group;
    try { localStorage.setItem("ld-groupby", st.group); } catch {}
    document.querySelectorAll(".segbtn").forEach((b) => {
      const on = b.dataset.groupby === st.group;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", String(on));
    });
  }
  if (st.theme) {
    try { localStorage.setItem("ld-theme", st.theme); } catch {}
    if (typeof applyTheme === "function") applyTheme();
  }
  if (st.d) {
    try { localStorage.setItem("ld-density", st.d === "cozy" ? "comfortable" : "compact"); } catch {}
    if (document.body) document.body.classList.toggle("compact", st.d === "compact");
  }
}

function setupUrlSync() {
  applyUrlState();
  try {
    if (typeof window !== "undefined" && window.addEventListener) {
      window.addEventListener("popstate", () => {
        const st = readUrlState();
        applyUrlState();
        switchView(activeView);
        document.querySelectorAll(".fpill").forEach((b) =>
          b.classList.toggle("active", b.dataset.sev === (activeFilter || "all")));
        if (typeof applyFilters === "function") applyFilters();
        // applyUrlState set groupBy directly (no re-render) — repaint here.
        if (st && st.group && typeof lastData !== "undefined" && lastData) render(lastData);
      });
    }
  } catch {}
}

const VIEW_LABELS = { overview: "Overview", security: "Security", infrastructure: "Infrastructure", performance: "Performance", network: "Network", history: "History", reports: "Reports", checks: "Diagnostics", system: "System", schedule: "Schedule", settings: "Settings" };

let __viewEnterTimer = null;
/* Scoped to a view switch (never to periodic polling renders): a short
   class window lets the CSS reveal real instruments — meters, bars, timeline
   rails — from their true values without replaying on every 5s refresh. */
function markViewEntering(pane) {
  if (!pane || !pane.classList || typeof pane.classList.add !== "function") return;
  try { pane.classList.remove("is-entering"); } catch {}
  try {
    if (typeof requestAnimationFrame === "function") {
      requestAnimationFrame(() => { try { pane.classList.add("is-entering"); } catch {} });
    } else {
      pane.classList.add("is-entering");
    }
  } catch {
    try { pane.classList.add("is-entering"); } catch {}
  }
  try { clearTimeout(__viewEnterTimer); } catch {}
  try {
    __viewEnterTimer = setTimeout(() => {
      try { pane.classList.remove("is-entering"); } catch {}
    }, 700);
  } catch {}
}

function viewTabs() {
  return [...document.querySelectorAll("#viewtabs .viewtab")];
}

function switchView(name, { focusTab = false } = {}) {
  if (name === "diagnostics") name = "checks";
  if (!VIEWS.includes(name)) return;
  activeView = name;
  try { localStorage.setItem("ld-view", name); } catch {}
  for (const id of VIEWS) {
    const pane = document.getElementById("view-" + id);
    if (pane) pane.hidden = id !== name;
  }
  markViewEntering(document.getElementById("view-" + name));
  // The sidebar itself is persistent, but the report sections inside it
  // (breakdown, severity, categories) only make sense on Overview. The
  // Health block is global — it stays on every view.
  document.querySelectorAll("#sidebar .sb-block:not(.sb-views):not(.sb-health)").forEach((b) => {
    b.hidden = name !== "overview";
  });
  viewTabs().forEach((b) => {
    const on = b.dataset.view === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", String(on));
    b.tabIndex = on ? 0 : -1;
    if (on && focusTab) b.focus();
    if (on) {
      // The mobile tab strip scrolls horizontally; keep the active view visible.
      const strip = b.parentElement;
      if (strip && typeof strip.scrollTo === "function" && strip.scrollWidth > strip.clientWidth) {
        const left = b.offsetLeft - (strip.clientWidth - b.offsetWidth) / 2;
        try { strip.scrollTo({ left: Math.max(0, left), behavior: scrollBehavior() }); } catch {}
      }
    }
  });
  // Status bar (wide desktop chrome) mirrors the active view.
  const sbarView = document.getElementById("sbar-view");
  if (sbarView) sbarView.textContent = VIEW_LABELS[name] || name;
  if (name === "checks") renderDiagnosticsView();
  if (name === "schedule") renderScheduleView();
  if (name === "reports") renderReportsView();
  if (name === "settings") renderSettingsView();
  if (MODULE_VIEW_IDS.includes(name)) renderModuleView(name);
  if (name === "overview") {
    // Coming back: keep the report exactly where the filters left it.
    syncGroupsOpen();
    applyFilters();
  }
  try {
    if (typeof window !== "undefined" && typeof window.scrollTo === "function") {
      window.scrollTo({ top: 0, behavior: scrollBehavior() });
    }
  } catch {}
  syncUrlState();
  syncAutoPausedUI();
}

/* The two notice rows (schedule strip, security posture) share a 2-column
   grid under the full-width START HERE card; when only one is visible it
   spans the full width instead of leaving a half-empty column. Called from
   both renderers (async schedule fetch and sync posture/next-step). */
function syncNoticeGrid() {
  const grid = $("#notices");
  if (!grid || !grid.children) return;
  const visible = [...grid.children].filter((k) => !k.hidden);
  grid.classList.toggle("single", visible.length < 2);
}

/* Brand home-link: logo + title go to Overview and back to top. The
   sidebar stays exactly where it is — only the main view switches. */
function setupBrand() {
  const brand = document.getElementById("brand");
  if (!brand || brand.dataset.bound) return;
  brand.dataset.bound = "1";
  brand.addEventListener("click", (e) => {
    e.preventDefault();
    switchView("overview");
    window.scrollTo({ top: 0, behavior: scrollBehavior() });
  });
}

let __viewJumpBound = false;

/* In-view section jump navigation for long workspaces. Buttons scroll to
   local section IDs without touching the URL or browser history. */
function viewJumpNavHtml(items, label) {
  const list = (Array.isArray(items) ? items : []).filter((it) => it && it.id && it.label);
  if (!list.length) return "";
  return '<nav class="view-jump" aria-label="' + esc(label || "Jump to section") + '">' +
    '<span class="view-jump-label">Jump to</span>' +
    list.map((it) =>
      '<button type="button" class="view-jump-btn" data-jump-target="' + esc(it.id) + '">' + esc(it.label) + "</button>"
    ).join("") +
  "</nav>";
}

function bindViewJumps() {
  if (__viewJumpBound || typeof document === "undefined" || typeof document.addEventListener !== "function") return;
  __viewJumpBound = true;
  document.addEventListener("click", (e) => {
    const btn = e.target && typeof e.target.closest === "function" ? e.target.closest("[data-jump-target]") : null;
    if (!btn) return;
    const target = typeof document.getElementById === "function" ? document.getElementById(btn.getAttribute("data-jump-target") || "") : null;
    if (!target) return;
    e.preventDefault();
    try {
      target.scrollIntoView({ behavior: typeof scrollBehavior === "function" ? scrollBehavior() : "auto", block: "start" });
    } catch {}
  });
}

function setupViews() {
  bindViewJumps();
  // Restore the last view before first paint settles — unless the URL
  // already named one (?view= wins over the remembered preference).
  if (!urlViewApplied) {
    try {
      const saved = localStorage.getItem("ld-view");
      const normalized = saved === "diagnostics" ? "checks" : saved;
      if (VIEWS.includes(normalized)) activeView = normalized;
    } catch {}
  }
  const bar = document.getElementById("viewtabs");
  if (!bar) return;
  bar.addEventListener("click", (e) => {
    const btn = e.target.closest(".viewtab");
    if (btn) switchView(btn.dataset.view);
  });
  // Roving tabindex: arrows move between tabs, like a native tablist.
  bar.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    const tabs = viewTabs();
    let i = tabs.indexOf(document.activeElement);
    if (i < 0) return;
    e.preventDefault();
    e.stopPropagation();
    i = (i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length;
    tabs[i].focus();
    switchView(tabs[i].dataset.view);
  });
  if (activeView !== "overview") switchView(activeView);
}
