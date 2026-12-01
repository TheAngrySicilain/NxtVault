import type { PopupRequest, PopupState } from '../shared/messages';

const view = document.getElementById('view')!;
const site = document.getElementById('site')!;
const messageBox = document.getElementById('message')!;

async function call<T>(request: PopupRequest): Promise<T> {
  const response = (await chrome.runtime.sendMessage(request)) as { ok: boolean; result?: T; error?: string };
  if (!response?.ok) throw new Error(friendly(response?.error));
  return response.result as T;
}

function friendly(code: string | undefined): string {
  switch (code) {
    case 'locked': return 'NxtVault is locked. Unlock it in the app.';
    case 'unreachable': return 'The NxtVault app is not running.';
    case 'origin_not_allowed': return 'NxtVault does not fill on this page.';
    case 'not_found': return 'That login is no longer available. Reopen this popup.';
    default: return code ?? 'Something went wrong.';
  }
}

function show(text: string, error = false): void {
  messageBox.textContent = text;
  messageBox.className = error ? 'message error' : 'message';
  messageBox.hidden = false;
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, props: Partial<HTMLElementTagNameMap[K]> = {}, ...children: (Node | string)[]): HTMLElementTagNameMap[K] {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

async function activeTabId(): Promise<number> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.id === undefined) throw new Error('No active tab.');
  return tab.id;
}

async function render(): Promise<void> {
  const tabId = await activeTabId();
  view.replaceChildren(el('p', { className: 'muted', textContent: 'Connecting…' }));
  const s = await call<PopupState>({ type: 'state', tabId });
  site.textContent = s.origin ? new URL(s.origin).host : 'not fillable';
  view.replaceChildren();

  if (!s.paired) {
    view.append(
      el('p', { textContent: 'Connect this browser to the NxtVault desktop app. You will compare six words in both places.' }),
      el('button', { className: 'primary', textContent: 'Pair with NxtVault', onclick: () => void pair() }),
    );
    return;
  }

  if (!s.reachable) {
    view.append(el('p', { textContent: 'The NxtVault app is not running, or browser integration is turned off.' }));
    return;
  }

  if (s.locked) {
    view.append(el('p', { textContent: 'NxtVault is locked. Unlock it in the app, then reopen this popup.' }));
    return;
  }

  if (s.captured) {
    view.append(
      el('p', { textContent: `Save the login${s.captured.username ? ` for ${s.captured.username}` : ''} you just used on this site?` }),
      el('div', { className: 'row' },
        el('button', { className: 'primary', textContent: 'Save', onclick: () => void act({ type: 'capture-save', tabId }, 'Saved to NxtVault.') }),
        el('button', { textContent: 'Dismiss', onclick: () => void act({ type: 'capture-dismiss', tabId }) }),
      ),
    );
  }

  if (!s.origin) {
    view.append(el('p', { className: 'muted', textContent: 'NxtVault only fills on https pages.' }));
  } else if (s.logins.length === 0) {
    view.append(el('p', { className: 'muted', textContent: 'No logins saved for this site.' }));
  } else {
    const list = el('ul', { className: 'logins' });
    for (const login of s.logins) {
      list.append(
        el('li', {},
          el('div', { className: 'who' }, el('div', { textContent: login.title }), el('div', { className: 'muted', textContent: login.username })),
          el('button', { className: 'primary', textContent: 'Fill', onclick: () => void fill(tabId, login.ref) }),
        ),
      );
    }
    view.append(list);
  }

  view.append(
    el('div', { className: 'row' }, el('button', { textContent: 'Generate password', onclick: () => void generate() })),
    saveForm(tabId, s.origin !== null),
    settings(s),
  );
}

async function pair(): Promise<void> {
  try {
    const { code } = await call<{ code: string[] }>({ type: 'pair-start' });
    view.replaceChildren(
      el('p', { textContent: 'NxtVault shows a pairing request. Continue only if the app shows exactly these words:' }),
      el('div', { className: 'code', textContent: code.join(' ') }),
      el('div', { className: 'row' },
        el('button', { className: 'primary', textContent: 'The words match', onclick: () => void confirmPair() }),
        el('button', { textContent: 'Cancel', onclick: () => void call({ type: 'pair-cancel' }).then(render) }),
      ),
    );
  } catch (error) {
    show(error instanceof Error ? error.message : 'Pairing failed.', true);
  }
}

async function confirmPair(): Promise<void> {
  view.replaceChildren(el('p', { textContent: 'Now confirm the words in the NxtVault app…' }));
  try {
    await call({ type: 'pair-confirm' });
    show('Paired with NxtVault.');
  } catch (error) {
    show(error instanceof Error ? error.message : 'Pairing failed.', true);
  }
  await render();
}

async function fill(tabId: number, ref: string): Promise<void> {
  const result = await call<{ ok: boolean; message?: string }>({ type: 'fill', tabId, ref }).catch((e: Error) => ({ ok: false, message: e.message }));
  if (result.ok) window.close();
  else show(result.message ?? 'Could not fill.', true);
}

async function generate(): Promise<void> {
  try {
    const password = await call<string>({ type: 'generate' });
    await navigator.clipboard.writeText(password);
    show('A strong password was copied. Paste it into the page.');
  } catch (error) {
    show(error instanceof Error ? error.message : 'Could not generate.', true);
  }
}

function saveForm(tabId: number, enabled: boolean): HTMLElement {
  const username = el('input', { placeholder: 'Username', autocomplete: 'off' });
  const password = el('input', { type: 'password', placeholder: 'Password', autocomplete: 'off' });
  return el('details', {},
    el('summary', { textContent: 'Save a login for this site' }),
    el('div', { className: 'row spaced' }, username, password,
      el('button', {
        textContent: 'Save',
        disabled: !enabled,
        onclick: () => void act({ type: 'save', tabId, username: username.value, password: password.value }, 'Saved to NxtVault.').then(() => {
          password.value = '';
        }),
      }),
    ),
  );
}

function settings(s: PopupState): HTMLElement {
  const capture = el('input', { type: 'checkbox', checked: s.captureEnabled });
  capture.onchange = async () => {
    if (capture.checked) {
      // Must run in the click handler: the permission prompt needs a user gesture.
      const granted = await chrome.permissions.request({ origins: ['https://*/*'] });
      if (!granted) {
        capture.checked = false;
        return;
      }
    }
    await call({ type: 'set-capture', enabled: capture.checked });
    if (!capture.checked) await chrome.permissions.remove({ origins: ['https://*/*'] });
  };

  return el('details', {},
    el('summary', { textContent: 'Settings' }),
    el('label', { className: 'check' }, capture, 'Offer to save logins I submit (needs access to https sites)'),
    el('button', { textContent: 'Unpair this browser', onclick: () => void act({ type: 'unpair' }, 'Unpaired.') }),
  );
}

async function act(request: PopupRequest, success?: string): Promise<void> {
  try {
    await call(request);
    if (success) show(success);
    await render();
  } catch (error) {
    show(error instanceof Error ? error.message : 'Failed.', true);
  }
}

render().catch((error: unknown) => show(error instanceof Error ? error.message : 'Failed to load.', true));
