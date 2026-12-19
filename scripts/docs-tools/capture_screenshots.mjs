// Captures the README screenshots of the running console into docs/screenshots/.
//
//   docker compose up --build            (the demo data loads on first start)
//   cd scripts/docs-tools && npm install && npm run screenshots
//
// Read-only: it only navigates. CONSOLE_URL overrides http://localhost:5173.

import { mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { chromium } from "playwright-core";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(here, "..", "..", "docs", "screenshots");
const BASE = process.env.CONSOLE_URL ?? "http://localhost:5173";

const SHOTS = [
  ["dashboard.png", "/"],
  ["alerts.png", "/alerts"],
  ["alert-detail.png", "/alerts/ALT-0002"],
  ["hunting.png", "/hunting?hq=" + encodeURIComponent("session:session-100"), "tbody tr:nth-child(2)"],
  ["settings-response.png", "/settings?section=response"],
  ["reports.png", "/reports"],
];

mkdirSync(outDir, { recursive: true });
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? "msedge" });
const page = await browser.newPage({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 });
try {
  for (const [file, path, click] of SHOTS) {
    await page.goto(`${BASE}${path}`, { waitUntil: "networkidle" });
    if (click) await page.click(click); // e.g. open an event in the inspector
    await page.waitForTimeout(1200); // let charts finish animating
    await page.screenshot({ path: join(outDir, file) });
    console.log(`wrote docs/screenshots/${file}`);
  }
} finally {
  await browser.close();
}
