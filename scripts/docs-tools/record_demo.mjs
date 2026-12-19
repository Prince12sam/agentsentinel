// Records a captioned walkthrough of the running console to docs/demo/agentsentinel-demo.webm.
//
//   docker compose up --build            (the demo data loads on first start)
//   cd scripts/docs-tools && npm install && npx playwright-core install ffmpeg && npm run demo
//
// Read-only: it navigates and scrolls but changes no alert, setting or agent. Captions are drawn into the
// page so the video explains itself without narration. CONSOLE_URL overrides http://localhost:5173.

import { mkdirSync, readdirSync, renameSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { chromium } from "playwright-core";

const here = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(here, "..", "..", "docs", "demo");
const tmpDir = join(here, "build", "video");
const BASE = process.env.CONSOLE_URL ?? "http://localhost:5173";
const SIZE = { width: 1440, height: 900 };

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function caption(page, title, text) {
  await page.evaluate(([t, x]) => {
    let el = document.getElementById("__demo_caption");
    if (!el) {
      el = document.createElement("div");
      el.id = "__demo_caption";
      Object.assign(el.style, {
        position: "fixed", left: "50%", bottom: "28px", transform: "translateX(-50%)", zIndex: 99999,
        maxWidth: "980px", padding: "14px 22px", borderRadius: "10px", pointerEvents: "none",
        background: "rgba(8,10,11,0.92)", border: "1px solid #1FBFA8", color: "#E6EBED",
        font: "500 17px/1.45 'Segoe UI', Arial, sans-serif", boxShadow: "0 8px 30px rgba(0,0,0,.5)",
        transition: "opacity .25s",
      });
      document.body.appendChild(el);
    }
    el.innerHTML = `<div style="color:#1FBFA8;font-size:12px;letter-spacing:.08em;text-transform:uppercase;margin-bottom:3px">${t}</div>${x}`;
  }, [title, text]);
}

async function scrollBy(page, dy, steps = 6) {
  await page.mouse.move(SIZE.width / 2, SIZE.height / 2); // wheel over the content pane, not the sidebar
  for (let i = 0; i < steps; i++) {
    await page.mouse.wheel(0, dy / steps);
    await sleep(120);
  }
}

async function go(page, path) {
  await page.goto(`${BASE}${path}`, { waitUntil: "networkidle" });
  await sleep(600);
}

rmSync(tmpDir, { recursive: true, force: true });
mkdirSync(outDir, { recursive: true });
const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? "msedge" });
const context = await browser.newContext({ viewport: SIZE, recordVideo: { dir: tmpDir, size: SIZE } });
const page = await context.newPage();

try {
  // 1. Dashboard
  await go(page, "/");
  await caption(page, "AgentSentinel · SOC dashboard",
    "Security monitoring for AI coding agents. Every number comes from the database. Telemetry in v0.1 is <b>simulated</b>: seven replayed datasets (prompt injection, secret exposure, dependency confusion, shell, exfiltration, Git/CI, benign).");
  await sleep(7000);
  await scrollBy(page, 700, 10);
  await caption(page, "Posture at a glance", "Alert trend, MITRE coverage, agent risk and SLA status. Each count links to the filtered list behind it.");
  await sleep(6000);

  // 2. Alert feed
  await go(page, "/alerts");
  await caption(page, "Alert feed", "9 alerts from 6 rules. The benign dataset produced none. Critical alerts are already <b>Contained</b>: the response policy did it automatically.");
  await sleep(7000);

  // 3. Alert detail
  await go(page, "/alerts/ALT-0002");
  await caption(page, "Investigation · ALT-0002", "Potential secret exfiltration: the agent read <code>.env</code>, then POSTed data carrying the same secret fingerprint to a paste site. Secrets are redacted at ingestion; only HMAC fingerprints are stored.");
  await sleep(8000);
  await caption(page, "Why it fired", "Confidence = 10 + weighted signals (fingerprint in egress, destination not allowlisted, prior sensitive read…). Context and correlation, not keyword matching.");
  await sleep(7000);
  await scrollBy(page, 520);
  await caption(page, "Session timeline", "Every event in the correlation window, evidence highlighted. Select one to inspect the raw JSON.");
  await sleep(6000);
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: "smooth" }));
  await sleep(800);
  await caption(page, "MITRE + automated response", "Mapped to T1567 Exfiltration Over Web Service (verified against ATT&amp;CK v20). Response: quarantine flag, HMAC-signed webhook to the local mock, audit entry, then status set to Contained by <b>system</b>.");
  await sleep(9000);
  await scrollBy(page, 900, 10);
  await caption(page, "Tamper-evident audit trail", "Every system and analyst action is hash-chained; the console verifies the chain.");
  await sleep(6000);

  // 4. Hunting pivot
  const pivot = page.getByRole("link", { name: /Fingerprint .* in other sessions/ });
  if (await pivot.count()) {
    await pivot.first().scrollIntoViewIfNeeded();
    await caption(page, "Pivot to hunting", "One click: where else did this secret fingerprint appear?");
    await sleep(2500);
    await pivot.first().click();
    await page.waitForLoadState("networkidle");
  } else {
    await go(page, "/hunting?hq=" + encodeURIComponent("session:session-100"));
  }
  await sleep(800);
  await caption(page, "Threat hunting", "A small query language (field:value, AND / OR / NOT, wildcards) over the normalized events, with facets and a histogram.");
  await sleep(7000);

  // 5. Rules
  await go(page, "/rules");
  await caption(page, "Detection rules", "AS-001 … AS-006 with their signals, weights, false-positive rate and MITRE ATT&amp;CK v20 / ATLAS 5.6.0 mappings. Disabling a rule needs a reason and is audited.");
  await sleep(8000);

  // 6. Settings
  await go(page, "/settings?section=response");
  await caption(page, "Response policy", "Severity × action matrix. Critical: quarantine flag + SOC webhook + audit, then Contained. Quarantine only <b>copies</b> files inside the sample workspace; it never deletes or modifies anything.");
  await sleep(9000);
  await go(page, "/settings?section=integrations");
  await caption(page, "Integrations", "Signed webhook to the built-in mock, 3 attempts with back-off. An outage switch demonstrates failure handling: failed actions get a Retry button.");
  await sleep(8000);

  // 7. Reports
  await go(page, "/reports");
  await caption(page, "Reports", "MTTD, MTTA, MTTR, SLA compliance (targets from Settings), false-positive rate per rule, coverage by tactic and automated containment rate. CSV and print-to-PDF.");
  await sleep(8000);
  await scrollBy(page, 700, 10);
  await sleep(4000);

  // 8. Close
  await go(page, "/");
  await caption(page, "AgentSentinel v0.1", "One command: <code>docker compose up --build</code>. Docs: architecture, detection logic, threat mapping, SOC operating model (docs/).");
  await sleep(6000);
} finally {
  await context.close();
  await browser.close();
}

const file = readdirSync(tmpDir).find((f) => f.endsWith(".webm"));
if (!file) throw new Error("no video produced");
const target = join(outDir, "agentsentinel-demo.webm");
rmSync(target, { force: true });
renameSync(join(tmpDir, file), target);
console.log(`Wrote ${target}`);
