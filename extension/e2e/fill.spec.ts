import { expect, test } from '@playwright/test';
import { fillPage, type FillResult } from '../src/content/fill';
import { honeypotForm, iframeHost, loginForm, onlyHiddenFields, serve } from './pages';

/** Calls the shipped function with three real arguments, as chrome.scripting.executeScript({ func, args }) does. */
function runFill(target: { evaluate: (script: string) => Promise<unknown> }, origin: string, username: string, password: string) {
  return target.evaluate(`(${fillPage.toString()})(${JSON.stringify(origin)}, ${JSON.stringify(username)}, ${JSON.stringify(password)})`) as Promise<FillResult>;
}

// The extension injects exactly this function (chrome.scripting.executeScript({ func: fillPage })).
// Playwright serializes it the same way, so these tests exercise the shipped code path.

test('fills a normal login form on the matching https origin', async ({ page }) => {
  await serve(page, { 'https://login.example.com/': loginForm });
  await page.goto('https://login.example.com/');

  const result = await runFill(page, 'https://login.example.com', 'alice@example.test', 'Fake-Pw-1');

  expect(result).toEqual({ filled: true, reason: 'ok' });
  await expect(page.locator('#user')).toHaveValue('alice@example.test');
  await expect(page.locator('#pass')).toHaveValue('Fake-Pw-1');
});

test('refuses a look-alike domain', async ({ page }) => {
  await serve(page, { 'https://examp1e.com/': loginForm });
  await page.goto('https://examp1e.com/');

  const result = await runFill(page, 'https://example.com', 'alice', 'Fake-Pw-1');

  expect(result.filled).toBe(false);
  expect(result.reason).toBe('origin-changed');
  await expect(page.locator('#pass')).toHaveValue('');
});

test('refuses a subdomain-spoofing domain', async ({ page }) => {
  await serve(page, { 'https://example.com.evil.net/': loginForm });
  await page.goto('https://example.com.evil.net/');

  const result = await runFill(page, 'https://example.com', 'alice', 'Fake-Pw-1');

  expect(result.filled).toBe(false);
  await expect(page.locator('#pass')).toHaveValue('');
});

test('refuses plain http', async ({ page }) => {
  await serve(page, { 'http://example.com/': loginForm });
  await page.goto('http://example.com/');

  const result = await runFill(page, 'https://example.com', 'alice', 'Fake-Pw-1');

  expect(result).toEqual({ filled: false, reason: 'not-https' });
  await expect(page.locator('#pass')).toHaveValue('');
});

test('never fills inside a cross-origin iframe', async ({ page }) => {
  await serve(page, {
    'https://example.com/': iframeHost('https://evil.example.net/login'),
    'https://evil.example.net/login': loginForm,
  });
  await page.goto('https://example.com/');
  const frame = page.frameLocator('#frame');
  await expect(frame.locator('#pass')).toBeVisible();
  const evil = page.frames().find((f) => f.url().startsWith('https://evil.example.net'))!;

  for (const origin of ['https://example.com', 'https://evil.example.net']) {
    const result = await runFill(evil, origin, 'alice', 'Fake-Pw-1');
    expect(result).toEqual({ filled: false, reason: 'not-top-frame' });
  }

  await expect(frame.locator('#pass')).toHaveValue('');
});

test('never fills inside a same-origin iframe either (top frame only)', async ({ page }) => {
  await serve(page, {
    'https://example.com/': iframeHost('https://example.com/login'),
    'https://example.com/login': loginForm,
  });
  await page.goto('https://example.com/');
  await expect(page.frameLocator('#frame').locator('#pass')).toBeVisible();
  const child = page.frames().find((f) => f.url() === 'https://example.com/login')!;

  const result = await runFill(child, 'https://example.com', 'alice', 'Fake-Pw-1');

  expect(result.reason).toBe('not-top-frame');
});

test('skips hidden, off-screen, transparent, tiny and aria-hidden honeypot fields', async ({ page }) => {
  await serve(page, { 'https://login.example.com/': honeypotForm });
  await page.goto('https://login.example.com/');

  const result = await runFill(page, 'https://login.example.com', 'alice', 'Fake-Pw-1');

  expect(result.filled).toBe(true);
  await expect(page.locator('#pass')).toHaveValue('Fake-Pw-1');
  await expect(page.locator('#user')).toHaveValue('alice');
  for (const id of ['hidden-user', 'hidden-pass', 'offscreen-pass', 'transparent-pass', 'tiny-pass', 'aria-pass']) {
    await expect(page.locator(`#${id}`)).toHaveValue('');
  }
});

test('does nothing when every field is invisible', async ({ page }) => {
  await serve(page, { 'https://login.example.com/': onlyHiddenFields });
  await page.goto('https://login.example.com/');

  const result = await runFill(page, 'https://login.example.com', 'alice', 'Fake-Pw-1');

  expect(result).toEqual({ filled: false, reason: 'no-password-field' });
  await expect(page.locator('#p')).toHaveValue('');
});

test('fires input events so frameworks see the values', async ({ page }) => {
  await serve(page, { 'https://login.example.com/': loginForm });
  await page.goto('https://login.example.com/');
  await page.evaluate(() => {
    (window as unknown as { events: string[] }).events = [];
    document.getElementById('pass')!.addEventListener('input', () => (window as unknown as { events: string[] }).events.push('input'));
  });

  await runFill(page, 'https://login.example.com', 'alice', 'Fake-Pw-1');

  expect(await page.evaluate(() => (window as unknown as { events: string[] }).events)).toEqual(['input']);
});
