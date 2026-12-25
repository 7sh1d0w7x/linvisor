// SPDX-License-Identifier: GPL-3.0-or-later
/* === Theme toggle === */
function currentTheme() { try { return localStorage.getItem("ld-theme") || "auto"; } catch { return "auto"; } }
/* Theme button icon: crescent for dark, sun for light — each wrapped in the
   .ico pattern so the emoji shows only if inline SVG ever fails to render. */
const THEME_ICON_MOON = '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5Z" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/></svg><span class="fb">🌙</span>';
const THEME_ICON_SUN  = '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><circle cx="12" cy="12" r="4.3" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M12 2.6v2.8M12 18.6v2.8M2.6 12h2.8M18.6 12h2.8M5.3 5.3l2 2M16.7 16.7l2 2M18.7 5.3l-2 2M7.3 16.7l-2 2" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg><span class="fb">☀️</span>';

const THEME_ICON_TERM = '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M4.5 5.2l6.8 6.8-6.8 6.8M12.4 18.8h7.1" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg><span class="fb">&gt;_</span>';

/* Browser chrome (mobile address bar, PWA titlebar) follows the theme.
   Values mirror --bg in tokens.css for dark, light and terminal. */
const THEME_BG = { dark: "#080F1C", light: "#F3F6FA", terminal: "#060B12" };

function applyTheme() {
  const t = currentTheme();
  const theme = t === "terminal" ? "terminal"
    : t === "dark" || (t === "auto" && window.matchMedia("(prefers-color-scheme: dark)").matches) ? "dark"
    : "light";
  document.documentElement.setAttribute("data-theme", theme);
  const meta = document.querySelector('meta[name="theme-color"]');
  if (meta) meta.setAttribute("content", THEME_BG[theme] || THEME_BG.dark);
  const btn = $("#theme");
  if (btn) {
    btn.innerHTML = '<span class="ico" aria-hidden="true">' + (theme === "terminal" ? THEME_ICON_TERM : theme === "dark" ? THEME_ICON_MOON : THEME_ICON_SUN) + "</span>";
    btn.title = "Theme: " + t + " \u2014 click to change";
  }
  if (typeof settingsSyncFromShell === "function") settingsSyncFromShell();
}
function setThemePreference(pref) {
  if (!THEME_ORDER.includes(pref)) return false;
  try { localStorage.setItem("ld-theme", pref); } catch {}
  applyTheme();
  if (typeof syncUrlState === "function") syncUrlState();
  return true;
}
function cycleTheme() {
  const next = THEME_ORDER[(THEME_ORDER.indexOf(currentTheme()) + 1) % THEME_ORDER.length];
  try { localStorage.setItem("ld-theme", next); } catch {}
  applyTheme();
}
