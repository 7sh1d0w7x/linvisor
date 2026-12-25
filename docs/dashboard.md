# Dashboard & desktop app

The same report, visualized. For downloads and the CLI, see the
[README](../README.md).

## Visual dashboard (`--web`)

```bash
linvisor --web
```

Opens the dashboard in your browser at `127.0.0.1:43901` (a stable, predictable
URL — a second instance falls back to a free port instead of crashing).

`--web` requires an interactive terminal. It prints the dashboard URL and a
terminal-only pairing code; on first load (and again after a refresh) the
dashboard asks for that code. The code is exchanged over loopback via
`POST /api/pair`, and the issued session capability is kept only in memory —
never in URLs, public HTML, logs, reports, support bundles or `localStorage`.
Non-interactive `--web` runs (pipes, cron, redirected stdout) fail closed with
exit code 2; use the CLI, `--json`, `--html`, or the desktop app for
automation.

Loopback API endpoints require that per-launch session capability (unpaired
clients receive `401`). `GET`/`HEAD` reads are read-only; re-runs, history
saves and configuration edits use authorized `POST` requests. The pairing
code and session capability are reusable bearer credentials for the lifetime
of the process; they are not an OS sandbox and do not provide replay
prevention against a compromised same-user environment.

The frontend is a single self-contained `src-gui/index.html` built from
`src-gui/` via `npm run build:gui`; `--web`, the desktop app and `--html`
exports all consume the same file. No frameworks; Inter and JetBrains Mono are
bundled as subsetted WOFF (SIL OFL 1.1) so the interface is identical across
machines and offline.

The shell has three zones:

- **Headerbar** — brand lockup (`LinVisor` + the descriptor *System health,
  explained*), a one-line system summary (distro · kernel · cores · uptime ·
  version), and actions: desktop notifications, theme cycle, **Export** menu
  (Copy as Markdown, Save as Markdown file, Copy raw JSON, Save as PDF), help,
  and one primary **Re-run checks** button.
- **Rail** (desktop, ≥1100px) — the persistent **Health** block (score or
  `withheld`, vital-sign pulse trace, headline, counts, checks chip) and the
  **Views** navigation. On narrow screens the rail collapses to a scrollable
  tab strip above the view; the Health block stays at the top of the flow.
  The status bar mirrors the active view, freshness, the read-only promise and
  the keyboard map.
- **Workspaces** — the 11 views below. Each rendered surface derives from the
  report payload's own fields: assessment status, check outcomes, findings,
  evidence and provenance. Nothing is invented; missing data is shown as *Not
  reported* or an explicit `UNKNOWN`/`UNAVAILABLE`/`PARTIAL` state.

### The 11 views

1. **Overview** — the operational dashboard. The verdict hero answers whether
   the machine needs attention, with real severity and evidence-coverage
   meters; if the assessment is incomplete or has partial evidence, the score
   is shown as **WITHHELD / not authoritative** instead of a misleading number.
   Below it: **Priority findings** (editorial list with Inspect/Open
   Diagnostics), **System** summary, **Assessment** details (status, coverage,
   scope, score reasons, identity & provenance), **Modules** (Security,
   Infrastructure, Performance, Network, Diagnostics summaries derived from
   check outcomes), **System activity** (checks needing attention and history
   changes), and a collapsible **Full findings report** with the classic
   grouping (Severity/Category), severity pills with live counts, search,
   Auto-refresh, Expand all, Density, Checks matrix, Clear and thresholds
   controls. Auto-refresh polls every 5s and pauses while you are searching,
   filtering, or reading an open card; background polls never record history —
   pressing **Re-run checks** does.
2. **Security** — security command center over `ssh` and `security`: module
   outcome hero, assessment banner, scope/domain strip, risk profile (severity
   tiles, severity and provenance meters, checks in scope), per-domain evidence
   cards with verified/unverified provenance and remediation rules.
3. **Infrastructure** — service intelligence over `services`: outcome hero,
   risk card (failure count, severity/provenance meters, evidence state),
   Service explorer with failed-service evidence, and a *Scope & limits* note.
4. **Performance** — resource observatory: structured telemetry snapshot
   (CPU utilization sampled over a valid interval, logical cores and load
   average, RAM/swap, filesystem capacity and disk I/O, CPU/memory/I/O PSI,
   thermal sensors and supported GPU utilization/VRAM) plus memory/OOM,
   storage and supporting diagnostic panels. Point-in-time readings only;
   unsupported, unavailable, permission-denied and stale values are labelled
   truthfully and never shown as zero or replaced with load average.
5. **Network** — connectivity intelligence: summary tiles (default route, DNS,
   time sync, WiFi, listening sockets), route-path instrument, interface cards
   with operational state, IPv4/IPv6 addresses, link speed and interval-based
   RX/TX rates, routing table, configured DNS resolvers and a listening socket
   table that distinguishes loopback, interface-bound and all-interface
   bindings without inferring Internet reachability. Legacy payloads without
   telemetry fall back to the report's check evidence.
6. **History** — system timeline: comparability summary (comparable /
   incomplete / withheld / incompatible), comparable-only score trend and run
   ledger, and the chronological timeline of stored runs with per-run
   assessment metadata. Incomplete or differently-scoped runs stay visible but
   are never used to infer improvement or score deltas. With no comparable
   runs it explains what will appear and how to establish a baseline.
7. **Reports** — reporting studio: a document-style preview of the current
   report (masthead, system line, assessment pills, score reasons, findings,
   provenance/evidence, supported proof counts) beside the export rail with
   clear privacy boundaries — **Markdown** (redacted, copy or save file),
   **JSON** (raw, unredacted clipboard), **PDF** (raw print dialog), **HTML**
   (redacted standalone report, CLI-only).
8. **Diagnostics** (`checks` route alias) — investigation console for every
   registered check: compact coverage banner with outcome distribution and
   reasons, search and severity/outcome/sort filters, context links, a
   two-column Findings + Check outcomes explorer, and a detail pane on wide
   screens with evidence, provenance, remediation and raw outcome reasons.
9. **System** — machine identity: a passport hero (hostname, OS, kernel, arch,
   profile, tags, health and resource tiles) plus grouped facts — *Read once*
   vs *Read when something's wrong* — with copyable mono identifiers.
10. **Schedule** — automation: serialized timer state (last run, next run,
    timer state) with a last→next rail (`every 24h`), idle/off/needs-attention
    states, copy-paste `--install-timer` / `--uninstall-timer` recipes and
    Pro remote-delivery commands. Read-only: installing/removing stays a CLI
    decision.
11. **Settings** — configuration center: appearance and workspace (theme
    swatches, density, finding grouping), runtime and updates (desktop alerts,
    background polling, opt-in release check), diagnostics and data
    (thresholds, ignored findings, schedule state), environment/version/support
    information. Existing preference keys and backend endpoints are preserved;
    unavailable states say why.

### Report semantics in the UI

- **Assessment/score:** only a COMPLETE, FULL assessment with authoritative
  score shows a numeric health score. Otherwise the score is `WITHHELD` (or
  `UNAVAILABLE`) and the reasons are shown (`PARTIAL_EVIDENCE`,
  `CHECK_UNAVAILABLE`, `CHECK_SKIPPED`, etc.).
- **Outcomes:** each check reports `PASS`, `FINDINGS`, `PARTIAL`,
  `UNAVAILABLE`, `SKIPPED`, `NOT_APPLICABLE`, or an error state. Legacy
  unknown format is no longer produced by built-in checks; positive absence
  (e.g. no snap/ostree/no WiFi adapter) is an explicit observation.
- **Provenance:** findings from a complete evidence-check are `VERIFIED`;
  incomplete or legacy findings remain `UNVERIFIED`. Unverified remediation is
  labelled *Suggested next step* rather than a verified fix.
- **Privacy:** raw JSON/PDF are unredacted; Markdown/HTML exports scrub IPs,
  MACs, UUIDs, serials, home paths and common secret shapes (pattern-based —
  review before sharing). Search text is never written into the URL.

### Themes, layout and accessibility

**Themes:** the theme button cycles light → dark → terminal → auto. Light and
Dark use the logo-derived brand palette on layered surfaces; **Terminal** is a
restrained mono console for sysadmins. All themes consume the same semantic
tokens in `src-gui/css/tokens.css` and share the same layout and contrast
budget. The theme and density choices persist in `localStorage`; `?view=`,
`?theme=`, `?sev=`, `?group=` and `?d=` deep-link state.

**Responsive:** breakpoints cover 1920×1080 down to 390×844. The sidebar rail
appears from 1100px; at ≥1200px the workspace uncaps (`html.wide`) and opens
the master-detail pane for findings; below 700px the header wraps, the rail
becomes a tab strip and tables/toolbars reflow. A compact density is the
default for technical users and is remembered.

**Keyboard:** `1`–`9` open Overview, History, Diagnostics, System, Schedule,
Security, Infrastructure, Performance and Network; Reports/Settings are in the
sidebar, tab strip or command palette. `Ctrl`/`Cmd`+`K` opens the command
palette; `/` focuses search (and opens the full report on Overview);
`↑`/`↓` navigate findings in the full report; `Enter`/`Space` opens/closes a
finding (on wide screens `Enter` selects the detail pane); `?` opens shortcut
help; `Esc` closes dialogs/menus or clears search and filters; `F11` toggles
fullscreen in the desktop app.

**Accessibility:** every severity has an icon plus a text label, never colour
alone; status changes and confirmations are announced through live regions;
focus is visible via `:focus-visible`; all motion honours
`prefers-reduced-motion`; custom icons are inline SVG with `currentColor`
(emoji fallbacks are kept for SVG-less environments). Contrast is verified by
`scripts/check-contrast.mjs` (0 failures in all three themes).

**Daily-check strip:** answers whether the machine checks itself tomorrow. It
reads the user timer state from `GET /api/schedule` (read-only, using the
paired session capability) and shows **on**, **off** (with a copy of
`linvisor --install-timer`) or **needs attention**, plus the browser-alert
state. It stays hidden in static `--html` exports.

**Static exports (`--html`):** embed the report payload and the full dashboard;
re-run, server-backed settings, schedule and stored history are unavailable
and say so rather than pretending. The embedded report carries the same
assessment/provenance semantics as the live dashboard.

## Desktop app (GUI)

The same dashboard as a native desktop window — launch it, and one click on
**Re-run checks** gives you a fresh report. Built with Tauri v2: the window is
a thin Rust shell that runs the exact same Node checks (`bin/linvisor.js
--json`), so there is **zero duplication** between the CLI and the GUI — the
checks are the single source of truth.

**Prerequisites:** Node.js ≥ 20 (the checks run through Node), Rust, and the
Tauri system libraries:

```bash
# Fedora / Bazzite (immutable) — layering applies live, no reboot needed
sudo rpm-ostree install --apply-live webkit2gtk4.1-devel dbus-devel librsvg2-devel libxdo-devel
# Debian / Ubuntu
sudo apt install libwebkit2gtk-4.1-dev build-essential libssl-dev libxdo-dev librsvg2-dev
```

**Run in development:**

```bash
npm install
npm run gui:dev
```

**Build installers (.deb / .rpm / AppImage):**

```bash
npm run gui:build
```

The bundled app ships its own Node.js runtime (nothing to install on PATH).
Set `LINVISOR_ROOT` to point at a LinVisor checkout if the bundled resources
are unavailable, or `LINVISOR_NODE` to override the interpreter.

To put the app in your desktop menu, install the launcher (the deb/rpm bundles
ship one automatically; this is for the AppImage or manual setups):

```bash
install -Dm644 packaging/linvisor.desktop ~/.local/share/applications/
install -Dm644 src-tauri/icons/128x128.png ~/.local/share/icons/hicolor/128x128/apps/linvisor.png
```
