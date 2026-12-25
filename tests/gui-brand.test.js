// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Brand design-system gates (LD-UI-002-BRAND-001).
 *
 * Verifies the real logo-derived palette, semantic theme architecture,
 * accessibility contrast, theme switching, logo asset integrity, build
 * integration and responsive/component CSS hygiene. No backend/network.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync, statSync } from "node:fs";
import vm from "node:vm";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const HTML = readFileSync(join(ROOT, "src-gui", "index.html"), "utf8");
const SCRIPT = (HTML.match(/<script>([\s\S]*?)<\/script>/) || [])[1];
assert.ok(SCRIPT && SCRIPT.length > 10000, "built dashboard script must exist");
const TOKENS = readFileSync(join(ROOT, "src-gui", "css", "tokens.css"), "utf8");
const read = (rel) => readFileSync(join(ROOT, rel), "utf8");

/* ---------- colour helpers ---------- */
function hexToRgb(hex) {
  const m = /^#([0-9a-fA-F]{6})$/.exec(hex.trim());
  assert.ok(m, `expected 6-digit hex colour, got ${hex}`);
  return [0, 2, 4].map((i) => parseInt(m[1].slice(i, i + 2), 16));
}
function luminance(hex) {
  const c = hexToRgb(hex).map((v) => v / 255).map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function contrast(a, b) {
  const l1 = luminance(a), l2 = luminance(b);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}
function themeBlock(selector) {
  const start = TOKENS.indexOf(selector);
  assert.ok(start >= 0, `tokens.css must define ${selector}`);
  const open = TOKENS.indexOf("{", start);
  const close = TOKENS.indexOf("}", open);
  return TOKENS.slice(open + 1, close);
}
function vars(block) {
  const out = {};
  const re = /(--[a-z0-9-]+)\s*:\s*([^;]+);/gi;
  let m;
  while ((m = re.exec(block))) out[m[1]] = m[2].trim();
  return out;
}
function resolveVar(value, map, depth = 0) {
  assert.ok(depth < 8, "token var() cycle");
  return String(value).replace(/var\((--[a-z0-9-]+)\)/g, (_m, name) => {
    assert.ok(name in map, `token ${name} resolves`);
    return resolveVar(map[name], map, depth + 1);
  });
}
const BASE = vars(themeBlock(":root {"));
const THEMES = {
  dark: { ...BASE },
  light: { ...BASE, ...vars(themeBlock(':root[data-theme="light"]')) },
  terminal: { ...BASE, ...vars(themeBlock(':root[data-theme="terminal"]')) },
};
const colorToken = (map, name) => resolveVar(map[`--${name}`], map).trim().toLowerCase();

/* ---------- logo assets / reference palette ---------- */
const LOGO_FILES = [
  "src-gui/brand/linvisor-micro-light.svg",
  "src-gui/brand/linvisor-micro-dark.svg",
  "src-gui/brand/linvisor-icon-light.svg",
  "src-gui/brand/linvisor-icon-dark.svg",
  "src-gui/brand/monogram.png",
  "src-tauri/icons/icon.png",
  "docs/branding/linvisor-primary-light.svg",
  "docs/branding/linvisor-primary-dark.svg",
];
const SVG_LOGO_FILES = LOGO_FILES.filter((f) => f.endsWith(".svg"));

test("brand assets: real logo variants exist and carry the extracted palette (no gradients)", () => {
  for (const f of LOGO_FILES) {
    const p = join(ROOT, f);
    assert.ok(existsSync(p), `logo asset exists: ${f}`);
    assert.ok(statSync(p).size > 500, `logo asset is non-empty: ${f}`);
  }
  const expected = {
    "src-gui/brand/linvisor-micro-light.svg": ["#08233E", "#006BD1", "#FFB20B", "#F8FAFC"],
    "src-gui/brand/linvisor-micro-dark.svg": ["#A8C6E5", "#41698E", "#55B5FF", "#FFB20B", "#F8FAFC"],
    "src-gui/brand/linvisor-icon-light.svg": ["#0089EF", "#08233E", "#006BD1", "#FFB20B", "#F8FAFC"],
    "src-gui/brand/linvisor-icon-dark.svg": ["#39ACFF", "#55B5FF", "#A8C6E5", "#41698E", "#FFB20B", "#F8FAFC"],
  };
  for (const f of SVG_LOGO_FILES) {
    const svg = read(f);
    assert.doesNotMatch(svg, /<(linearGradient|radialGradient)\b/i, `${f}: logo artwork has no invented gradient`);
    if (expected[f]) for (const hex of expected[f]) assert.ok(svg.includes(hex), `${f}: carries ${hex}`);
  }
  // Documentation token JSON mirrors the exact reference swatches.
  const doc = JSON.parse(read("docs/branding/brand-tokens.json"));
  const docMap = {
    "--lv-navy": doc.colors.navy,
    "--lv-diagnostic-blue": doc.colors.diagnosticBlue,
    "--lv-scan-azure": doc.colors.scanAzure,
    "--lv-signal-amber": doc.colors.signalAmber,
    "--lv-snow": doc.colors.snow,
    "--lv-dark-surface": doc.colors.darkSurface,
    "--lv-dark-outline": doc.colors.darkOutline,
    "--lv-dark-mascot": doc.colors.darkMascot,
    "--lv-dark-blue": doc.colors.darkDiagnosticBlue,
    "--lv-dark-azure": doc.colors.darkScanAzure,
  };
  for (const [name, value] of Object.entries(docMap)) {
    assert.equal(BASE[name]?.toUpperCase(), value.toUpperCase(), `reference swatch ${name} matches brand-tokens.json`);
  }
});

test("brand assets: built dashboard preserves logo integrity, variants and favicon", () => {
  // The header inlines the real micro light/dark SVGs unchanged apart from the title hooks.
  const inline = (rel) => read(rel)
    .replace(/<title[^>]*>[\s\S]*?<\/title>/g, "")
    .replace(/\saria-labelledby="title"/g, "");
  const lightSvg = inline("src-gui/brand/linvisor-micro-light.svg");
  const darkSvg = inline("src-gui/brand/linvisor-micro-dark.svg");
  assert.ok(HTML.includes(lightSvg), "built header embeds the original micro-light SVG");
  assert.ok(HTML.includes(darkSvg), "built header embeds the original micro-dark SVG");
  assert.match(HTML, /<span class="logo brand-logo brand-logo-light"[^>]*><svg[^>]*viewBox="58 20 256 304"/);
  assert.match(HTML, /<span class="logo brand-logo brand-logo-dark"[^>]*><svg[^>]*viewBox="58 20 256 304"/);
  assert.match(HTML, /<link rel="icon" href="data:image\/svg\+xml,[^"]+"/, "favicon uses the micro mark");
  assert.match(HTML, /<img class="sbar-mark" src="data:image\/png;base64,[A-Za-z0-9+/=]{100,}"/, "footer monogram stays inline");
  // Theme-appropriate variant, no recolouring of logo paths.
  const layout = read("src-gui/css/layout.css");
  assert.match(layout, /\.brand-logo-dark\s*\{\s*display:\s*none/);
  assert.match(layout, /:root:not\(\[data-theme="light"\]\) \.brand-logo-light\s*\{\s*display:\s*none/);
  assert.match(layout, /:root:not\(\[data-theme="light"\]\) \.brand-logo-dark\s*\{\s*display:\s*grid/);
  assert.doesNotMatch(layout, /\.brand-logo[^{}]*\{[^}]*(fill|filter|hue-rotate)/, "logo is never recoloured by CSS");
});

/* ---------- token architecture ---------- */
test("tokens: all brand roles, themes, surfaces, semantics and print tokens exist", () => {
  const requiredBrand = [
    "brand-primary", "brand-primary-hover", "brand-primary-active",
    "brand-secondary", "brand-accent", "brand-signal",
    "brand-gradient", "brand-subtle", "brand-border",
  ];
  const requiredEachTheme = [
    ...requiredBrand,
    "bg", "bg2", "card", "card2", "border", "text", "muted", "muted2", "hover", "evidence-bg",
    "accent", "accent2", "on-accent", "on-ok",
    "red", "yellow", "green", "blue", "purple",
    "panel-bg", "panel-line", "panel-shadow", "field-bg", "field-focus", "overlay",
    "header-bg", "sidebar-bg", "footer-bg", "page-glow", "selection-bg",
  ];
  for (const name of requiredEachTheme) {
    for (const [theme, map] of Object.entries(THEMES)) {
      assert.ok(map[`--${name}`], `${theme}: defines --${name}`);
    }
  }
  for (const name of ["--radius", "--radius-sm", "--radius-lg", "--mono", "--sans", "--shadow", "--shadow-sm", "--shadow-lg"]) {
    assert.ok(BASE[name], `tokens.css defines ${name}`);
  }
  for (const theme of ["dark", "light", "terminal"]) {
    const blockSelector = theme === "dark" ? ":root {" : `:root[data-theme="${theme}"]`;
    assert.match(TOKENS.slice(TOKENS.indexOf(blockSelector)), /color-scheme:/, `${theme} declares color-scheme`);
  }
  assert.match(TOKENS, /@media print \{[\s\S]*--print-bg: #FFFFFF[\s\S]*--print-navy: #08233E/);
  // Component CSS consumes tokens; raw colours live only in tokens.css.
  const print = read("src-gui/css/print.css");
  assert.match(print, /var\(--print-bg\)/);
  assert.match(print, /var\(--print-navy\)/);
  assert.doesNotMatch(print, /#[0-9a-fA-F]{3,8}\b/);
});

test("brand roles: official logo colours drive primary roles in every theme", () => {
  const expected = {
    dark: { "brand-primary": "#55b5ff", "brand-primary-hover": "#7dc8ff", "brand-primary-active": "#39acff", "brand-secondary": "#a8c6e5", "brand-accent": "#39acff", "brand-signal": "#ffb20b", accent: "#55b5ff" },
    light: { "brand-primary": "#006bd1", "brand-primary-hover": "#005bb5", "brand-primary-active": "#08233e", "brand-secondary": "#08233e", "brand-accent": "#0089ef", "brand-signal": "#ffb20b", accent: "#006bd1" },
    terminal: { "brand-primary": "#55b5ff", "brand-primary-hover": "#7dc8ff", "brand-primary-active": "#39acff", "brand-secondary": "#a8c6e5", "brand-accent": "#39acff", "brand-signal": "#ffb20b", accent: "#55b5ff" },
  };
  const logoPalette = new Set(["#08233e", "#006bd1", "#0089ef", "#ffb20b", "#f8fafc", "#0b1728", "#a8c6e5", "#41698e", "#55b5ff", "#39acff"]);
  for (const [theme, map] of Object.entries(THEMES)) {
    for (const [name, value] of Object.entries(expected[theme])) {
      assert.equal(colorToken(map, name), value, `${theme}: --${name} is a brand colour`);
    }
    assert.equal(colorToken(map, "accent"), colorToken(map, "brand-primary"), `${theme}: legacy --accent maps to brand-primary`);
    const gradient = map["--brand-gradient"];
    assert.match(gradient, /linear-gradient\(/, `${theme}: brand gradient is declared`);
    for (const hex of gradient.match(/#[0-9a-fA-F]{6}/g) || []) {
      assert.ok(logoPalette.has(hex.toLowerCase()), `${theme}: gradient stops (${hex}) come from the logo palette`);
    }
    assert.match(map["--brand-subtle"], /color-mix\(/, `${theme}: brand subtle is derived from tokens`);
    assert.match(map["--brand-border"], /color-mix\(/, `${theme}: brand border is derived from tokens`);
  }
  // Accent aliases remain compatible with existing interactive components.
  for (const [theme, map] of Object.entries(THEMES)) {
    assert.equal(colorToken(map, "accent"), colorToken(map, "brand-primary"), `${theme}: accent alias`);
    assert.match(map["--accent2"], /^#[0-9a-fA-F]{6}$/, `${theme}: accent2 is concrete`);
  }
});

/* ---------- accessibility / contrast ---------- */
test("contrast: text, links, button ink and semantic statuses meet WCAG AA in all themes", () => {
  for (const [theme, map] of Object.entries(THEMES)) {
    const c = (a, b) => contrast(colorToken(map, a), colorToken(map, b));
    for (const surface of ["bg", "bg2", "card"]) {
      assert.ok(c("text", surface) >= 4.5, `${theme}: text on ${surface} (${c("text", surface).toFixed(2)})`);
      assert.ok(c("muted", surface) >= 4.5, `${theme}: muted on ${surface} (${c("muted", surface).toFixed(2)})`);
      assert.ok(c("accent", surface) >= 4.5, `${theme}: accent on ${surface} (${c("accent", surface).toFixed(2)})`);
    }
    assert.ok(c("muted2", "card2") >= 4.5, `${theme}: muted2 on card2 (${c("muted2", "card2").toFixed(2)})`);
    assert.ok(c("on-accent", "accent") >= 4.5, `${theme}: on-accent on accent`);
    assert.ok(c("on-accent", "accent2") >= 4.5, `${theme}: on-accent on accent2`);
    assert.ok(c("on-ok", "green") >= 4.5, `${theme}: on-ok on green`);
    for (const status of ["red", "yellow", "green", "blue", "purple"]) {
      assert.ok(c(status, "card") >= 4.5, `${theme}: ${status} on card (${c(status, "card").toFixed(2)})`);
      assert.ok(c(status, "bg") >= 4.5, `${theme}: ${status} on bg (${c(status, "bg").toFixed(2)})`);
      assert.notEqual(colorToken(map, status), colorToken(map, "brand-primary"), `${theme}: ${status} stays distinct from brand primary`);
    }
    for (const cat of ["system", "software", "security", "network", "updates", "hardware", "data", "other"]) {
      const hex = colorToken(map, `cat-${cat}`);
      assert.match(hex, /^#[0-9a-f]{6}$/, `${theme}: category ink --cat-${cat} resolves`);
      assert.ok(contrast(hex, colorToken(map, "card")) >= 4.5, `${theme}: category ${cat} on card`);
    }
  }
  // All semantic inks stay distinct from each other and from brand identity.
  for (const [theme, map] of Object.entries(THEMES)) {
    const statuses = ["red", "yellow", "green", "blue", "purple"].map((n) => colorToken(map, n));
    assert.equal(new Set(statuses).size, statuses.length, `${theme}: status inks are unique`);
  }
});

/* ---------- CSS hygiene / build integration ---------- */
test("build: tokens.css loads first and no component stylesheet hardcodes colours", () => {
  const build = read("scripts/build-gui.mjs");
  const order = build.slice(build.indexOf("const CSS_ORDER"), build.indexOf("const JS_ORDER"));
  assert.match(order, /const CSS_ORDER = \[\s*"tokens\.css"/, "tokens.css is first in CSS_ORDER");
  assert.ok(order.indexOf('"tokens.css"') < order.indexOf('"base.css"'), "tokens load before base");
  assert.ok(order.indexOf('"tokens.css"') < order.indexOf('"modern.css"'), "tokens load before skin");
  assert.match(HTML, /--lv-navy: #08233E/);
  assert.match(HTML, /--brand-primary: #55B5FF/);
  assert.match(HTML, /--brand-primary: #006BD1/);
  assert.match(HTML, /:root\[data-theme="light"\]/);
  assert.match(HTML, /:root\[data-theme="terminal"\]/);
  assert.match(HTML, /<meta name="theme-color" content="#080F1C">/);
  assert.ok(HTML.indexOf("--lv-navy: #08233E") < HTML.indexOf("* { box-sizing: border-box"), "token block is compiled before reset");

  const cssFiles = ["base.css", "layout.css", "cards.css", "components.css", "responsive.css", "wide.css", "modules.css", "workspaces.css", "observability.css", "studio.css", "modern.css", "redesign.css", "print.css"];
  for (const f of cssFiles) {
    const css = read(`src-gui/css/${f}`);
    assert.ok(!/#[0-9a-fA-F]{3,8}\b/.test(css), `${f} must not hardcode hex colours (use tokens.css)`);
    assert.ok(!/\brgba?\(/.test(css), `${f} must not hardcode rgb/rgb colours (use tokens.css)`);
  }
  // State icons use currentColor + category token classes instead of inline hex.
  const state = read("src-gui/js/state.js");
  assert.doesNotMatch(state, /#[0-9a-fA-F]{3,8}\b/, "state.js has no inline hex colours");
  assert.match(state, /stroke="currentColor"/);
  assert.match(read("src-gui/css/layout.css"), /svg\.cat-ic\.cat-system\s*\{\s*color: var\(--cat-system\)/);
  assert.match(read("src-gui/css/layout.css"), /svg\.cat-ic\.cat-network\s*\{\s*color: var\(--cat-network\)/);
});

test("theme switching: applyTheme/cycleTheme set all three themes and sync browser chrome", () => {
  function makeEl() {
    return {
      hidden: false, disabled: false, value: "", textContent: "", innerHTML: "", open: false,
      className: "", dataset: {}, style: {}, attrs: {},
      classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
      addEventListener() {}, removeEventListener() {},
      setAttribute(k, v) { this.attrs[k] = String(v); },
      removeAttribute(k) { delete this.attrs[k]; },
      getAttribute(k) { return this.attrs[k] ?? null; },
      focus() {}, scrollIntoView() {}, querySelector() { return null; }, querySelectorAll() { return []; },
      children: [], appendChild() {}, remove() {}, closest() { return null; }, matches() { return false; },
    };
  }
  const els = new Map();
  const el = (sel) => { if (!els.has(sel)) els.set(sel, makeEl()); return els.get(sel); };
  const document = {
    hidden: false, querySelector: (sel) => el(sel), querySelectorAll: () => [],
    getElementById: (id) => el("#" + id), addEventListener: () => {},
    createElement: () => makeEl(), createDocumentFragment: () => makeEl(),
    createTreeWalker: () => ({ nextNode: () => false }), documentElement: makeEl(), body: makeEl(), activeElement: null,
  };
  const store = new Map();
  const sandbox = {
    document,
    window: { matchMedia: () => ({ matches: false, addEventListener: () => {} }), addEventListener: () => {} },
    matchMedia: () => ({ matches: false, addEventListener: () => {} }),
    localStorage: { getItem: (k) => (store.has(k) ? store.get(k) : null), setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) },
    navigator: {}, performance: { now: () => Date.now() }, requestAnimationFrame: () => 0,
    setInterval: () => 0, clearInterval: () => {}, setTimeout: () => 0, clearTimeout: () => {},
    console, fetch: () => Promise.resolve({ ok: false }), location: { search: "", pathname: "/" }, URLSearchParams,
  };
  sandbox.window.location = sandbox.location;
  const ctx = vm.createContext(sandbox);
  vm.runInContext(SCRIPT, ctx, { filename: "gui-bundle.js" });
  const meta = el('meta[name="theme-color"]');
  const themeBg = (name) => colorToken(THEMES[name], "bg").toUpperCase();
  for (const theme of ["dark", "light", "terminal"]) {
    vm.runInContext(`localStorage.setItem("ld-theme", ${JSON.stringify(theme)}); applyTheme();`, ctx);
    assert.equal(document.documentElement.attrs["data-theme"], theme);
    assert.equal(meta.attrs.content, themeBg(theme), `${theme}: meta theme-color mirrors --bg`);
    assert.match(el("#theme").innerHTML, /<svg/, "theme toggle keeps SVG icon");
  }
  // Cycling from dark reaches terminal and updates the themed attributes.
  vm.runInContext('localStorage.setItem("ld-theme", "dark"); applyTheme(); cycleTheme();', ctx);
  assert.equal(store.get("ld-theme"), "terminal");
  assert.equal(document.documentElement.attrs["data-theme"], "terminal");
  assert.equal(meta.attrs.content, themeBg("terminal"));
});

/* ---------- responsive / accessibility / preserved wiring ---------- */
test("responsive and accessibility: theme tokens respect shell breakpoints and focus/motion rules", () => {
  const layout = read("src-gui/css/layout.css");
  const base = read("src-gui/css/base.css");
  const modern = read("src-gui/css/modern.css");
  const workspaces = read("src-gui/css/workspaces.css");
  const obs = read("src-gui/css/observability.css");
  const responsive = read("src-gui/css/responsive.css");
  assert.match(base, /:focus-visible\s*\{\s*outline:\s*2px solid var\(--accent\)/);
  assert.match(base, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(base, /::selection\s*\{\s*background:\s*var\(--selection-bg\)/);
  assert.match(HTML, /<meta name="viewport" content="width=device-width, initial-scale=1">/);
  assert.match(responsive, /@media \(max-width: 700px\)/);
  assert.match(modern, /@media \(max-width: 1100px\)/);
  assert.match(modern, /@media \(max-width: 900px\)/);
  assert.match(modern, /@media \(max-width: 700px\)/);
  assert.match(workspaces, /@media \(max-width: 700px\)/);
  assert.match(obs, /@media \(max-width: 1100px\)/);
  assert.match(obs, /@media \(max-width: 700px\)/);
  // Terminal geometry stays technical (sharp radii, flat shadows, mono typography).
  assert.equal(THEMES.terminal["--radius"], "4px");
  assert.equal(THEMES.terminal["--shadow"], "none");
  assert.match(THEMES.terminal["--sans"], /ui-monospace/);
  // Light theme keeps readable white surfaces and neutral ladder.
  assert.equal(THEMES.light["--card"].toUpperCase(), "#FFFFFF");
  // Dark theme anchors its chrome on the documented logo dark surface.
  assert.equal(THEMES.dark["--bg2"].toUpperCase(), "#0B1728");
  // Navigation / workspace wiring from earlier LD-UI-002 work is untouched.
  for (const view of ["overview", "checks", "history", "reports", "settings", "system", "schedule", "security", "infrastructure", "performance", "network"]) {
    assert.match(HTML, new RegExp(`id="view-${view}"`), `view ${view} preserved`);
  }
});
