// Builds docs/AgentSentinel-architecture-and-operating-model.pdf from the Markdown docs.
//
//   cd scripts/docs-tools && npm install && npm run pdf
//
// Markdown → HTML with `marked`, Mermaid diagrams rendered in the page, printed to PDF by the locally
// installed Edge (falls back to Chrome) through playwright-core. Set BROWSER_CHANNEL=chrome to switch.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { Marked } from "marked";
import { chromium } from "playwright-core";

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..", "..");
const docs = join(root, "docs");
const OUT = join(docs, "AgentSentinel-architecture-and-operating-model.pdf");

// Order and titles of the parts. The first two are the subject of the PDF; the rest are appendices.
const PARTS = [
  { file: "architecture.md", part: "Part 1" },
  { file: "soc-operating-model.md", part: "Part 2" },
  { file: "alerting-and-response.md", part: "Appendix A" },
  { file: "threat-mapping.md", part: "Appendix B" },
];

const slug = (text) =>
  text.toLowerCase().replace(/<[^>]+>/g, "").replace(/[^\w\s-]/g, "").trim().replace(/\s+/g, "-");

function renderPart({ file, part }, index) {
  const md = readFileSync(join(docs, file), "utf8");
  const prefix = `p${index}-`;
  const marked = new Marked({
    gfm: true,
    renderer: {
      heading({ tokens, depth }) {
        const text = this.parser.parseInline(tokens);
        const id = prefix + slug(text);
        if (depth === 1) return `<h1 id="${id}"><span class="part">${part}</span>${text}</h1>`;
        return `<h${depth} id="${id}">${text}</h${depth}>`;
      },
      code({ text, lang }) {
        if (lang === "mermaid") return `<div class="diagram"><pre class="mermaid">${escape(text)}</pre></div>`;
        return `<pre class="code"><code>${escape(text)}</code></pre>`;
      },
      link({ href, tokens }) {
        const text = this.parser.parseInline(tokens);
        // Links to other docs: in-PDF anchor when the doc is included, otherwise the repository path.
        const m = href.match(/^([\w-]+\.md)(#(.*))?$/);
        if (m) {
          const target = PARTS.findIndex((p) => p.file === m[1]);
          if (target >= 0) return `<a href="#p${target}-${m[3] ?? ""}">${text}</a>`;
          return `${text} <span class="ref">(docs/${m[1]})</span>`;
        }
        if (href.startsWith("#")) return `<a href="#${prefix}${href.slice(1)}">${text}</a>`;
        return `<a href="${href}">${text}</a>`;
      },
    },
  });
  return { file, part, title: (md.match(/^# (.+)$/m) ?? [, file])[1], html: marked.parse(md) };
}

function escape(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

const parts = PARTS.map(renderPart);
const today = new Date().toISOString().slice(0, 10);
const mermaidUrl = pathToFileURL(join(here, "node_modules", "mermaid", "dist", "mermaid.min.js")).href;

const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>AgentSentinel: Architecture and SOC Operating Model</title>
<style>
  @page { size: A4; margin: 18mm 16mm 18mm 16mm; }
  :root { --teal: #0E8F7E; --ink: #15191C; --muted: #5B656B; --line: #D9DEE1; --soft: #F3F6F7; }
  * { box-sizing: border-box; }
  body { font-family: "Segoe UI", "Helvetica Neue", Arial, sans-serif; color: var(--ink); font-size: 10pt; line-height: 1.45; margin: 0; }
  .cover { height: 255mm; display: flex; flex-direction: column; justify-content: space-between; page-break-after: always; }
  .cover .brand { color: var(--teal); font-weight: 700; letter-spacing: .08em; text-transform: uppercase; font-size: 10pt; }
  .cover h1 { font-size: 30pt; line-height: 1.1; margin: 60mm 0 6mm; border: 0; }
  .cover .sub { font-size: 13pt; color: var(--muted); max-width: 150mm; }
  .cover .meta { border-top: 2px solid var(--teal); padding-top: 4mm; font-size: 9.5pt; color: var(--muted); }
  .cover .note { margin-top: 6mm; padding: 3mm 4mm; background: var(--soft); border-left: 3px solid var(--teal); font-size: 9pt; color: var(--ink); }
  .toc { page-break-after: always; }
  .toc h2 { border: 0; }
  .toc ol { padding-left: 5mm; } .toc li { margin: 2mm 0; } .toc a { color: var(--ink); text-decoration: none; }
  .toc .part { color: var(--teal); font-weight: 600; margin-right: 3mm; }
  section.doc { page-break-before: always; }
  h1 { font-size: 20pt; margin: 0 0 5mm; padding-bottom: 2mm; border-bottom: 2px solid var(--teal); }
  h1 .part { display: block; font-size: 9pt; color: var(--teal); text-transform: uppercase; letter-spacing: .08em; margin-bottom: 1mm; }
  h2 { font-size: 13.5pt; margin: 7mm 0 2.5mm; break-after: avoid; }
  h3 { font-size: 11pt; margin: 5mm 0 2mm; break-after: avoid; }
  p, li { orphans: 3; widows: 3; }
  a { color: var(--teal); } .ref { color: var(--muted); font-size: 8.5pt; }
  table { width: 100%; border-collapse: collapse; margin: 2.5mm 0 4mm; font-size: 8.6pt; break-inside: auto; }
  thead { display: table-header-group; }
  tr { break-inside: avoid; }
  th { text-align: left; background: var(--soft); font-weight: 600; }
  th, td { border: 1px solid var(--line); padding: 1.4mm 2mm; vertical-align: top; }
  code { font-family: Consolas, "Cascadia Mono", monospace; font-size: 8.6pt; background: var(--soft); padding: 0 1mm; border-radius: 2px; }
  pre.code { background: var(--soft); border: 1px solid var(--line); padding: 3mm; font-size: 8pt; line-height: 1.35; white-space: pre-wrap; break-inside: avoid; }
  pre.code code { background: none; padding: 0; }
  blockquote { margin: 3mm 0; padding: 2mm 4mm; border-left: 3px solid var(--teal); background: var(--soft); color: var(--ink); }
  .diagram { break-inside: avoid; margin: 3mm 0 5mm; text-align: center; }
  .diagram svg { max-width: 100% !important; height: auto; max-height: 200mm; }
  pre.mermaid { background: none; border: 0; }
</style></head>
<body>
  <section class="cover">
    <div class="brand">AgentSentinel</div>
    <div>
      <h1>Architecture and SOC Operating Model</h1>
      <div class="sub">Security monitoring for AI coding agents: telemetry, context-aware detection, MITRE-mapped alerts and controlled automated response.</div>
      <div class="note">v0.1 is a local prototype that runs on <b>simulated</b> coding-agent telemetry. Real IDE, Git, shell and cloud integrations are designed as adapters and are not claimed as built (Part 1, §9). Quarantine is simulated and limited to a sample directory; the SOC webhook goes to a built-in mock.</div>
    </div>
    <div class="meta">Version 0.1 · Generated ${today} from the repository's <code>docs/</code> Markdown · MITRE mappings verified against ATT&amp;CK v20 and ATLAS 5.6.0</div>
  </section>
  <section class="toc">
    <h2>Contents</h2>
    <ol>${parts.map((p, i) => `<li><a href="#p${i}-${slug(p.title)}"><span class="part">${p.part}</span>${escape(p.title)}</a></li>`).join("")}</ol>
    <p class="ref">Further detail in the repository: event schema, detection logic, data model, API reference, dashboard design system, delivery plan.</p>
  </section>
  ${parts.map((p) => `<section class="doc">${p.html}</section>`).join("\n")}
  <script src="${mermaidUrl}"></script>
  <script>
    mermaid.initialize({ startOnLoad: false, theme: "neutral", securityLevel: "strict", flowchart: { htmlLabels: true, useMaxWidth: true }, sequence: { useMaxWidth: true } });
    mermaid.run({ querySelector: "pre.mermaid" }).then(() => { document.body.dataset.ready = "1"; },
      (e) => { document.body.dataset.ready = "error:" + e; });
  </script>
</body></html>`;

const htmlPath = join(here, "build", "docs.html");
await import("node:fs").then((fs) => fs.mkdirSync(join(here, "build"), { recursive: true }));
writeFileSync(htmlPath, html, "utf8");

const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? "msedge" });
const page = await browser.newPage();
await page.goto(pathToFileURL(htmlPath).href);
await page.waitForFunction(() => document.body.dataset.ready, null, { timeout: 60_000 });
const state = await page.evaluate(() => document.body.dataset.ready);
if (state !== "1") throw new Error(`Mermaid failed: ${state}`);
await page.pdf({
  path: OUT,
  format: "A4",
  printBackground: true,
  displayHeaderFooter: true,
  headerTemplate: "<span></span>",
  footerTemplate: `<div style="font-family:Segoe UI,Arial;font-size:7.5pt;color:#5B656B;width:100%;padding:0 16mm;display:flex;justify-content:space-between"><span>AgentSentinel · Architecture and SOC Operating Model · v0.1</span><span><span class="pageNumber"></span> / <span class="totalPages"></span></span></div>`,
  margin: { top: "16mm", bottom: "18mm", left: "16mm", right: "16mm" },
});
await browser.close();
console.log(`Wrote ${OUT}`);
