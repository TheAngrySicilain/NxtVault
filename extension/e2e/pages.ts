import type { Page } from '@playwright/test';

/** Fake pages served at real-looking origins via request interception (no network, no server). */
export const loginForm = `<!doctype html><html><body>
<form id="f" action="/session" method="post">
  <input id="user" name="user" type="email" autocomplete="username">
  <input id="pass" name="pass" type="password">
  <button>Sign in</button>
</form></body></html>`;

export const honeypotForm = `<!doctype html><html><body>
<form>
  <input id="hidden-user" type="text" style="display:none">
  <input id="hidden-pass" type="password" style="display:none">
  <input id="offscreen-pass" type="password" style="position:absolute;left:-9999px;top:-9999px">
  <input id="transparent-pass" type="password" style="opacity:0">
  <input id="tiny-pass" type="password" style="width:1px;height:1px">
  <div aria-hidden="true"><input id="aria-pass" type="password"></div>
  <input id="user" type="text">
  <input id="pass" type="password">
</form></body></html>`;

export const onlyHiddenFields = `<!doctype html><html><body>
<form><input id="u" type="text" style="visibility:hidden"><input id="p" type="password" style="visibility:hidden"></form>
</body></html>`;

export function iframeHost(frameUrl: string): string {
  return `<!doctype html><html><body><h1>Example</h1><iframe id="frame" src="${frameUrl}" width="400" height="300"></iframe></body></html>`;
}

export async function serve(page: Page, routes: Record<string, string>): Promise<void> {
  await page.route('**/*', async (route) => {
    const url = new URL(route.request().url());
    const body = routes[url.origin + url.pathname] ?? routes[url.origin + '/'];
    if (body === undefined) return route.fulfill({ status: 404, body: 'not found' });
    return route.fulfill({ status: 200, contentType: 'text/html', body });
  });
}
