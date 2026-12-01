import { chromium, expect, test } from '@playwright/test';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const dist = resolve(import.meta.dirname, '..', 'dist');
const EXPECTED_ID = 'magpmemjnmjjlbjhonoopbmjlndcoiaa';

test('the built extension loads with the pinned id and shows the pairing screen', async () => {
  const profile = mkdtempSync(join(tmpdir(), 'nxtvault-e2e-'));
  const context = await chromium.launchPersistentContext(profile, {
    channel: 'chromium',
    headless: true,
    args: [`--disable-extensions-except=${dist}`, `--load-extension=${dist}`],
  });
  try {
    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent('serviceworker'));
    const id = new URL(worker.url()).host;
    expect(id).toBe(EXPECTED_ID);

    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${id}/popup/index.html`);
    await expect(popup.getByRole('button', { name: 'Pair with NxtVault' })).toBeVisible();
    await expect(popup.locator('#site')).toHaveText('not fillable');
  } finally {
    await context.close();
    rmSync(profile, { recursive: true, force: true });
  }
});

test('manifest asks for minimal permissions', () => {
  const manifest = JSON.parse(readFileSync(join(dist, 'manifest.json'), 'utf8')) as Record<string, unknown>;
  expect(manifest.permissions).toEqual(['nativeMessaging', 'activeTab', 'storage', 'scripting']);
  expect(manifest.host_permissions).toBeUndefined();
  expect(manifest.content_scripts).toBeUndefined();
  expect(JSON.stringify(manifest)).not.toContain('<all_urls>');
  expect((manifest.content_security_policy as { extension_pages: string }).extension_pages).toBe("script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'");
});
