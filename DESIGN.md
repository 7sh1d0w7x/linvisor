# LinVisor — design system

The desktop app and the dashboard it exports are **one product with two
faces**: the same single-file frontend (`src-gui/`, built by
`scripts/build-gui.mjs` into `src-gui/index.html`) serves the Tauri window, the
`--web` dashboard and the `--html` report. Both faces share every token and
component below, and the same 11 workspaces.

This document describes what the interface is made of and the rules that keep
it coherent. It is written for whoever touches `src-gui/` next.

---

## 1. The world

A **professional Linux desktop tool**. The craft bar is three applications the
user named when pinning the direction:

| Product | What it sets the bar for |
|---|---|
| **Linear** | density with air, one accent, keyboard-first, restraint |
| **JetBrains Toolbox** | the list-of-tools-with-actions model, a dark professional chrome |
| **GNOME Settings / libadwaita** | the sidebar + rows grammar — what "recognizable as a Linux app" means |

The product direction after the SIGNATURE passes is **a product with
personality and visual hierarchy**, not a generic admin dashboard: a strong
brand lockup, custom iconography, real data instruments, bold display numbers
where they carry meaning, and honest empty/withheld states. Earlier candidate
directions live on record under `internal/redesign/`; they are not part of
this system.

### Rules that decide most arguments

1. **The brand accent has a few explicit jobs**: primary action, active
   navigation, selection/focus and brand chrome. It never stands in for a
   semantic state.
2. **Severity, category and provenance are independent inks.** Red, amber,
   blue, green and purple carry status only when paired with text/shape — never
   colour alone. Category inks appear on category icons; provenance has its
   own verified/unverified badges and meters.
3. **Truth is a design constraint.** Missing values say *Not reported*, never
   zero; incomplete evidence withholds the score; unverified remediation is
   labelled as a suggestion, not a fix.

---

## 2. Tokens

All colour, surface, geometry, typography and motion tokens live in
**`src-gui/css/tokens.css`**. Component stylesheets consume the semantic
variables (or derive shades with `color-mix()` from them); a hard-coded hex/rgb
outside `tokens.css` is a bug. The only exceptions are `print.css`, where
paper is always white/navy via `--print-*` tokens, and CSS **mask** data URIs
whose black stroke is alpha-only and recoloured by `currentColor`.

### Brand palette (BRAND-001, logo-derived)

Reference swatches come from the real logo SVGs: `--lv-navy`,
`--lv-diagnostic-blue`, `--lv-scan-azure`, `--lv-signal-amber`,
`--lv-snow`, `--lv-dark-surface`, `--lv-dark-outline`, `--lv-dark-mascot`,
`--lv-dark-blue`, `--lv-dark-azure`. Semantic roles map them per theme:
`--brand-primary`, `--brand-primary-hover`, `--brand-primary-active`,
`--brand-secondary`, `--brand-accent`, `--brand-signal`, `--brand-gradient`,
`--brand-subtle`, `--brand-border`, `--brand-mark-bg`. Brand gradients have no
invented stops — only reference logo colours.

### Surfaces and ink

- Surfaces: `--bg` (window), `--bg2` (chrome/rail), `--card`, `--card2`
  (controls/tracks), `--border`, `--hover`, `--evidence-bg`, `--panel-bg`.
- Ink: `--text`, `--muted`, `--muted2`.
- Semantic inks: `--red` (high/error), `--yellow` (medium/partial), `--blue`
  (info), `--green` (positive/verified), `--purple` (software/NEW), plus
  category inks `--cat-*` (iconography only).
- On-fill inks: `--on-accent`, `--on-ok` are per-theme (light theme uses white
  ink on its darker accent; Dark/Terminal use dark ink on brighter fills).
  Never hard-code white on a fill.

### Geometry, typography, motion

- Dark/Light: `--radius: 12px`, `--radius-sm: 9px`, `--radius-lg: 16px`.
  Terminal: `4px / 2px / 6px` with flat `--shadow: none`.
- Shadows: `--shadow`, `--shadow-sm`, `--shadow-lg`, `--shadow-header`,
  `--shadow-control`; Terminal disables depth.
- Type: `--sans` is **Inter** (bundled subset, weights 100–900), `--mono` is
  **JetBrains Mono** (bundled subset, 100–800). Both are SIL OFL 1.1 and ship
  inside the single-file dashboard (the full licence texts travel in
  `<template id="third-party-font-licenses">`). Terminal sets `--sans` to the
  mono family. `--ease` is the shared easing curve.

Type scale in use: `10` labels · `11` meta/codes · `12.5` body/rows · `16`
brand wordmark · `16–18` section headings · `22–29` view titles · `25–36`
verdict display · `44` peak observability metric · mono for identifiers and
tabular numbers (`font-variant-numeric: tabular-nums`). The report preview
masthead uses a serif document face for editorial contrast.

---

## 3. Shell & components

**Headerbar** (56px, full-bleed, sticky). Brand lockup: logo tile (38px light/
dark mark, one visible per theme) + wordmark `LinVisor` with the micro-tagline
*System health, explained*; below it the one-line system summary (distro ·
kernel · cores · uptime · version). Actions on the right: 34px icon buttons
(notifications, theme cycle, help), an **Export** button with download icon +
animated caret opening a menu with icons (Copy as Markdown, Save as Markdown
file, Copy raw JSON, Save as PDF), and the primary gradient **Re-run checks**
button with refresh icon (spins while running). Below 700px the header wraps;
action buttons keep ≥36px height and the tagline hides.

**Rail** (desktop ≥1100px; 218px wide, sticky). Two blocks separated by a
hairline: **Health** (score or `withheld`, vital-sign pulse trace, headline,
counts, checks chip, freshness) and **Views** (11 tabs with custom 24px-grid
icons, active rail + wash). Below 1100px the rail becomes a scrollable tab
strip above the content; the Health block stays at the top of the flow. The
status bar is sticky desktop chrome: current view, freshness, the read-only
promise, shortcut hints and the footer monogram.

**View headers** open every non-Overview workspace with consistent hierarchy:
uppercase brand kicker (e.g. *Security command center*, *Investigation
console*), 22–25px title, one-line subtitle and a short brand-gradient rail.
Overview uses its verdict hero as its header instead.

**Overview dashboard** is an asymmetric bento (`1.58fr / 1fr`):
- **Verdict hero** — tone-coloured left rail/glow, plain-language title and
  evidence sentence, real severity and outcome-coverage meters, and a score
  tile (`/100` only when authoritative; otherwise WITHHELD + *Not
  authoritative*) with the primary action.
- **Priority findings** — an open editorial list with severity icon, title,
  provenance badge, check/category/severity meta, one-sentence explanation and
  *Inspect* deep-link into Diagnostics.
- **System** and **Assessment** context panels — factual rows; assessment
  shows status/coverage/scope, score reasons, identity/provenance in a
  disclosure.
- **Modules** strip (`data-status` per module, severity counts, state badges),
  **System activity** (checks needing attention + history line) and the
  collapsible **Full findings report** (classic filter/group toolbar, finding
  rows/cards, fixed/skipped/errors/diff disclosures).

**Workspaces**:
- **Security / Infrastructure** — module outcome hero + assessment banner +
  horizontal scope/domain strip in the main column, risk card on the right
  (severity tiles, severity/provenance meters, checks/evidence rows, aligned
  to the same height via stretch), domain cards with merged outcome headers,
  and a *Scope & limits* callout footnote.
- **Performance / Network** — observatory layouts: 6-metric bento with large
  values (missing metrics muted as *Not reported*), lower diagnostic panels;
  network summary tiles, route-path instrument, interface cards, DNS/routing/
  listeners panels and time/WiFi diagnostics.
- **History** — editorial empty state (baseline/incompatible/unavailable/
  empty), comparability instrument with segmented bar, comparable-only trend
  and run cards with assessment metadata; incompatible runs stay visible but
  never feed deltas.
- **Reports** — document-style preview card (paper masthead, serif report
  title, rule, metric row, findings with provenance/evidence) beside the
  export rail with privacy badges (redacted vs raw).
- **Diagnostics** — compact toolbar (search, three selects, clear), related
  workspace links, coverage banner with meter and assessment reasons, two-
  column Findings + Check outcomes explorer, and a detail pane on wide
  screens. Selected rows show a brand wash; informational findings collapse
  behind a disclosure.
- **System** — Machine Identity passport (large mono hostname, OS line, tags,
  4 metric tiles) over grouped fact sections (*Read once* vs *Read when
  something's wrong*) with copyable mono values.
- **Schedule** — hero instrument with last run / next run / timer state, a
  last→next cadence rail (no invented progress percentage), idle/non-active
  state band, and two framed command panels (Manage / Remote delivery) with
  copyable mono recipes.
- **Settings** — grouped configuration center with theme swatch pickers
  (mini-preview from `--lv-*` tokens), density/grouping choices, runtime
  controls, thresholds, ignored findings, schedule state and environment
  facts; all existing preference keys/endpoints preserved.

**Finding rows/cards** remain the finding unit inside the Full findings report
and Diagnostics: severity indicator, title, quiet mono code, provenance/NEW/
FIXED badges, expandable detail/evidence with copy button and run duration,
and recommended next step with **Copy fix** / **Copy suggestion**,
**Dismiss** and **Report**. Severity is carried by icon + text + ink, not a
lone border. **Command palette** (`Ctrl`/`Cmd`+`K`) groups views, actions and
in-memory findings; ↑↓ move, ↵ runs, Esc closes. **Skeletons** show the shape
of loading content; **empty states** pair a sentence with a way out.

**Responsive and motion:** breakpoints at 1340/1300/1200/1100/900/700px.
`html.wide` (≥1200px) uncaps the shell and opens the master-detail pane; the
rail starts at 1100px; ≤700px wraps the header, keeps 36px action targets,
stacks tables/toolbars and reflows schedule/module cards. View switches fade
and rise (`.view` `lv-view-in`) and instruments reveal on switch via
`.view.is-entering` (scoped to view changes, never every poll); hover lifts
are subtle; all of it is disabled under `prefers-reduced-motion: reduce`.

---

## 4. Themes

Tokens define `dark` (`:root`), `light` (`:root[data-theme="light"]`) and
`terminal` (`:root[data-theme="terminal"]`). The header button cycles
light → dark → terminal → auto (auto follows system light/dark). Components
consume tokens; small theme-specific polarity/geometry overrides are allowed
where tokens cannot express them (e.g. terminal's flat surfaces, mono
fallback text, print tokens), but there are no separate layouts or hard-coded
theme palettes. Light uses refined white surfaces with navy ink and ~2× darker
semantic inks; Terminal is a restrained blue-black console with flat shadows
and sharp radii.

---

## 5. Accessibility

- **Contrast is verified, not assumed.** `scripts/check-contrast.mjs` reads
  `src-gui/css/tokens.css`, computes WCAG ratios for body/muted/status/on-fill
  pairs in all three themes and currently reports **0 failures** (body ≥4.5:1,
  labels/non-text ≥3:1, on-fill ≥4.5:1). Re-run after any palette change.
- **Focus** uses `:focus-visible` with a 2px accent outline and offset; rows
  inside scroll areas keep it visible.
- **Motion** honours `prefers-reduced-motion`: view animation, instrument
  reveal, hover transforms, theme icon rotation and rerun spin are disabled.
- **Keyboard:** `1`–`9` (Overview, History, Diagnostics, System, Schedule,
  Security, Infrastructure, Performance, Network) · `Ctrl/Cmd K` palette ·
  `/` search (opens the full report on Overview) · `↑/↓` findings in the full
  report · `Enter`/`Space` open (wide: select detail pane) · `?` help · `Esc`
  close/clear · `F11` fullscreen in the desktop app. Roving tabindex on the
  view tabs; aria-selected/tab roles; menus expose `aria-expanded` and restore
  focus on Escape.
- **Status is never colour-only:** severity/provenance/outcome always carry a
  text label and shape/icon. Live regions announce status and toasts.
- **Icons:** inline SVG (24px grid, 1.8 stroke, `currentColor`, `aria-hidden`)
  with emoji `.fb` fallbacks behind the `.no-svg` probe for SVG-less
  environments. No fragile glyph icons.

---

## 6. Do / Don't

| Do | Don't |
|---|---|
| Use the token ladders in `tokens.css` | Hard-code a hex/rgb outside `tokens.css` |
| Derive shades with `color-mix()` from tokens | Add a palette in component CSS |
| Carry severity in icon + text + ink | Make colour the only signal |
| Keep `Not reported` / `WITHHELD` honest | Invent zeroes, scores or metrics |
| Pair an empty state with an action | Leave a dead end |
| Keep keyboard/focus/aria contracts | Ship icon-only controls without labels |
| Use motion scoped to state changes | Replay animations on every poll |

---

## 7. Provenance

- Source: `src-gui/css/*.css`, `src-gui/js/*.js`, markup template in
  `scripts/build-gui.mjs`; fonts and licence texts in `src-gui/fonts/`; build
  with `npm run build:gui`.
- Screenshots in `docs/screenshots/` are regenerated from the real dashboard
  (`node scripts/screenshot.mjs`, which discovers the cached Chromium version)
  — never hand-edited.
- The direction, rejected candidates and review pages live under
  `internal/redesign/` (local only, not shipped). Working reports for the
  evidence-contract batches and visual passes live beside the workspace.
- Development is AI-assisted; see `README.md`.
