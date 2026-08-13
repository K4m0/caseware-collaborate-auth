// Renders DESIGN.md to DESIGN.pdf with Mermaid diagrams as vector SVG.
//
//   cd tools && npm install && npm run export
//
// Uses the system Chromium (set CHROMIUM to override) rather than a bundled download.

import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { marked } from 'marked';
import puppeteer from 'puppeteer-core';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..');
const SRC = path.join(REPO, 'DESIGN.md');
const OUT = path.join(REPO, 'DESIGN.pdf');

const CHROMIUM = process.env.CHROMIUM
  ?? ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome-stable']
      .find(p => fs.existsSync(p));

if (!CHROMIUM) {
  console.error('No Chromium found. Install it (pacman -S chromium) or set CHROMIUM=/path/to/binary.');
  process.exit(1);
}

let md = fs.readFileSync(SRC, 'utf8');

// Lift the Mermaid blocks out before markdown rendering so they reach the page verbatim.
const diagrams = [];
md = md.replace(/```mermaid\n([\s\S]*?)```/g, (_, code) => {
  diagrams.push(code);
  return `\n@@MERMAID${diagrams.length - 1}@@\n`;
});

let body = marked.parse(md);
body = body.replace(/<p>@@MERMAID(\d+)@@<\/p>/g, (_, i) =>
  `<pre class="mermaid">${diagrams[+i].replace(/</g, '&lt;')}</pre>`);

const mermaidJs = fs.readFileSync(path.join(HERE, 'node_modules/mermaid/dist/mermaid.min.js'), 'utf8');

const html = `<!doctype html>
<html><head><meta charset="utf-8">
<style>
  @page { size: A4; margin: 14mm 15mm; }
  body {
    font-family: Georgia, 'Times New Roman', serif;
    font-size: 10pt; line-height: 1.42; color: #1a1a1a; max-width: none;
  }
  h1 { font-size: 18pt; margin: 0 0 .2em; border-bottom: 2px solid #333; padding-bottom: .2em; }
  h2 { font-size: 13pt; margin: 1.1em 0 .4em; border-bottom: 1px solid #bbb; padding-bottom: .15em; break-after: avoid; }
  h3 { font-size: 11pt; margin: .9em 0 .35em; break-after: avoid; }
  p { margin: .55em 0; }
  p, li { orphans: 3; widows: 3; }
  code { font-family: 'DejaVu Sans Mono', monospace; font-size: 9pt; background: #f2f2f2; padding: .1em .3em; border-radius: 3px; }
  table { border-collapse: collapse; width: 100%; margin: .8em 0; font-size: 9pt; break-inside: avoid; }
  th, td { border: 1px solid #ccc; padding: .4em .55em; text-align: left; vertical-align: top; }
  th { background: #f0f0f0; font-weight: bold; }
  hr { border: none; border-top: 1px solid #ddd; margin: 1.1em 0; }
  blockquote { border-left: 3px solid #ccc; margin-left: 0; padding-left: 1em; color: #555; }
  .mermaid { text-align: center; margin: .7em 0; break-inside: avoid; }
  .mermaid svg { max-width: 100% !important; max-height: 430px; height: auto !important; }
</style></head>
<body>${body}
<script>${mermaidJs}</script>
<script>
  mermaid.initialize({ startOnLoad: false, theme: 'neutral', flowchart: { useMaxWidth: true }, sequence: { useMaxWidth: true } });
  window.__done = mermaid.run({ querySelector: '.mermaid' }).then(() => true).catch(e => String(e));
</script>
</body></html>`;

const htmlPath = path.join(HERE, '.design.html');
fs.writeFileSync(htmlPath, html);

const browser = await puppeteer.launch({ executablePath: CHROMIUM, args: ['--no-sandbox'] });
const page = await browser.newPage();
const errors = [];
page.on('pageerror', e => errors.push(String(e)));

await page.goto('file://' + htmlPath, { waitUntil: 'networkidle0' });
const ran = await page.evaluate(() => window.__done);
if (ran !== true) errors.push('mermaid.run: ' + ran);

const rendered = await page.$$eval('.mermaid svg', els => els.length);
await page.pdf({ path: OUT, format: 'A4', printBackground: true });
await browser.close();
fs.unlinkSync(htmlPath);

if (rendered !== diagrams.length) {
  errors.push(`only ${rendered} of ${diagrams.length} diagrams rendered`);
}

if (errors.length) {
  console.error('FAILED: ' + errors.join(' | '));
  process.exit(1);
}

console.log(`${rendered} diagrams rendered · wrote ${OUT}`);
