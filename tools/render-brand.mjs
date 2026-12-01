// Renders the NxtVault logo SVGs to PNG (extension icons, app assets) and packs a multi-size .ico.
// Usage (from repo root):  node tools/render-brand.mjs
// Requires the extension's dev dependencies (Playwright + Chromium) to be installed.
import { createRequire } from 'node:module';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(resolve(root, 'extension/package.json'));
const { chromium } = require('@playwright/test');

const full = readFileSync(resolve(root, 'assets/brand/nxtvault-logo.svg'), 'utf8');
const small = readFileSync(resolve(root, 'assets/brand/nxtvault-logo-small.svg'), 'utf8');
const svgFor = (size) => (size <= 32 ? small : full);

const browser = await chromium.launch();
const page = await browser.newPage({ deviceScaleFactor: 1 });

async function png(size) {
  await page.setViewportSize({ width: size, height: size });
  await page.setContent(`<html><body style="margin:0;background:transparent">${svgFor(size).replace('<svg ', `<svg width="${size}" height="${size}" `)}</body></html>`);
  return page.screenshot({ omitBackground: true, clip: { x: 0, y: 0, width: size, height: size } });
}

const outputs = {
  'extension/public/icons': [16, 32, 48, 128],
  'src/Vault.App/Assets': [44, 256],
  'assets/brand/png': [16, 24, 32, 48, 64, 128, 256, 512],
};

const cache = new Map();
for (const [dir, sizes] of Object.entries(outputs)) {
  mkdirSync(resolve(root, dir), { recursive: true });
  for (const size of sizes) {
    if (!cache.has(size)) cache.set(size, await png(size));
    writeFileSync(resolve(root, dir, `nxtvault-${size}.png`), cache.get(size));
  }
}

// ICO with embedded PNG images (supported since Windows Vista).
const icoSizes = [16, 24, 32, 48, 64, 128, 256];
const images = [];
for (const size of icoSizes) images.push(cache.get(size) ?? (await png(size)));
const header = Buffer.alloc(6);
header.writeUInt16LE(0, 0);
header.writeUInt16LE(1, 2);
header.writeUInt16LE(images.length, 4);
const entries = [];
let offset = 6 + 16 * images.length;
images.forEach((data, i) => {
  const entry = Buffer.alloc(16);
  const size = icoSizes[i];
  entry.writeUInt8(size >= 256 ? 0 : size, 0);
  entry.writeUInt8(size >= 256 ? 0 : size, 1);
  entry.writeUInt8(0, 2);
  entry.writeUInt8(0, 3);
  entry.writeUInt16LE(1, 4);
  entry.writeUInt16LE(32, 6);
  entry.writeUInt32LE(data.length, 8);
  entry.writeUInt32LE(offset, 12);
  offset += data.length;
  entries.push(entry);
});
const ico = Buffer.concat([header, ...entries, ...images]);
writeFileSync(resolve(root, 'src/Vault.App/Assets/NxtVault.ico'), ico);
writeFileSync(resolve(root, 'assets/brand/NxtVault.ico'), ico);

// Preview sheet for review.
await page.setViewportSize({ width: 900, height: 300 });
const wordmark = readFileSync(resolve(root, 'assets/brand/nxtvault-wordmark.svg'), 'utf8');
await page.setContent(`<html><body style="margin:0;display:grid;grid-template-columns:1fr 1fr;font-family:Segoe UI">
  <div style="background:#f3f3f3;color:#1b1b1f;padding:24px">${wordmark.replace('<svg ', '<svg width="400" ')}
    <div style="display:flex;gap:12px;align-items:end;margin-top:16px">${[16, 32, 48, 128].map((s) => svgFor(s).replace('<svg ', `<svg width="${s}" height="${s}" `)).join('')}</div></div>
  <div style="background:#202020;color:#ececf1;padding:24px">${wordmark.replace('<svg ', '<svg width="400" ')}
    <div style="display:flex;gap:12px;align-items:end;margin-top:16px">${[16, 32, 48, 128].map((s) => svgFor(s).replace('<svg ', `<svg width="${s}" height="${s}" `)).join('')}</div></div>
</body></html>`);
writeFileSync(resolve(root, 'assets/brand/preview.png'), await page.screenshot());

await browser.close();
console.log('Rendered', [...cache.keys()].join(', '), 'px; wrote NxtVault.ico and preview.png');
