// SPDX-License-Identifier: GPL-3.0-or-later
/**
 * Regenerate the README dashboard screenshots (light + dark).
 *
 * Usage:
 *   node bin/linvisor.js --web &   # live dashboard with real data
 *   node scripts/screenshot.mjs [url]
 *
 * Writes docs/screenshots/dashboard-light.png + dashboard-dark.png.
 * Uses the cached Chromium, no download (playwright-core must resolve).
 * Override the browser with CHROME_PATH=/path/to/chrome if needed.
 */
import { chromium } from "playwright-core";
import { existsSync, readdirSync } from "node:fs";

const url = process.argv[2] || "http://127.0.0.1:43901/";

function findChromium() {
  if (process.env.CHROME_PATH) return process.env.CHROME_PATH;
  const base = `${process.env.HOME}/.cache/ms-playwright`;
  try {
    const dirs = readdirSync(base).filter((d) => d.startsWith("chromium-")).sort().reverse();
    for (const dir of dirs) {
      for (const rel of ["chrome-linux64/chrome", "chrome-linux/chrome"]) {
        const p = `${base}/${dir}/${rel}`;
        if (existsSync(p)) return p;
      }
    }
  } catch { /* no cache */ }
  return null;
}

const exe = findChromium();
if (!exe) {
  console.error("no cached Chromium found — set CHROME_PATH or run `npx playwright install chromium`");
  process.exit(2);
}

const browser = await chromium.launch({ executablePath: exe, headless: true, args: ["--no-sandbox"] });
try {
  for (const scheme of ["dark", "light"]) {
    // Viewport framing (not full-page): the README shows hero + the start
    // of the findings — the money shot — at identical sizes in both themes.
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 1250 }, colorScheme: scheme });
    const page = await ctx.newPage();
    // Not networkidle (the dashboard polls) and not `#report .card` (that
    // container does not exist in the current markup). The score number is
    // filled once the report has rendered, so it is the honest signal.
    await page.goto(url, { waitUntil: "domcontentloaded" });
    await page.waitForFunction(
      () => {
        const el = document.querySelector("#scorenum");
        return el && el.textContent.trim() !== "";
      },
      { timeout: 60000 }
    );
    await page.waitForTimeout(800);
    await page.screenshot({ path: `docs/screenshots/dashboard-${scheme}.png` });
    console.log(`Saved docs/screenshots/dashboard-${scheme}.png`);
    await ctx.close();
  }
} finally {
  await browser.close();
}
