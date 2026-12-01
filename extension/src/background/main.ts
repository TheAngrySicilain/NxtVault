import { derivePairing, fromBase64, generateKeyPair, importPairingKey, pairProof, randomBytes, toBase64, verifyPairProof, type ExtensionKeyPair } from '../shared/crypto';
import { originOfTabUrl, parseOrigin, siteOf } from '../shared/origin';
import { PublicSuffixList } from '../shared/psl';
import { parseWordlist } from '../shared/wordlist';
import { fillPage } from '../content/fill';
import { forgetPairing, loadPairing, savePairing } from './keystore';
import { AppRequestError, AppSession, connect, type FrameQueue } from './native';
import type { PopupRequest, PopupState } from '../shared/messages';

let psl: PublicSuffixList | null = null;
let words: string[] | null = null;
let session: AppSession | null = null;
let sessionTimer: ReturnType<typeof setTimeout> | undefined;
let pending: { queue: FrameQueue; keyPair: ExtensionKeyPair; pairingId: Uint8Array<ArrayBuffer>; pairingKey: Uint8Array<ArrayBuffer> } | null = null;

const SESSION_IDLE_MS = 60_000;
const CAPTURE_SCRIPT_ID = 'nxtvault-capture';

async function data(): Promise<{ psl: PublicSuffixList; words: string[] }> {
  psl ??= new PublicSuffixList(await (await fetch(chrome.runtime.getURL('data/public_suffix_list.dat'))).text());
  words ??= parseWordlist(await (await fetch(chrome.runtime.getURL('data/eff_large_wordlist.txt'))).text());
  return { psl, words };
}

async function getSession(): Promise<AppSession> {
  clearTimeout(sessionTimer);
  sessionTimer = setTimeout(() => {
    session?.close();
    session = null;
  }, SESSION_IDLE_MS);
  if (session && !session.isClosed) return session;
  const pairing = await loadPairing();
  if (!pairing) throw new AppRequestError('unknown_pairing');
  session = await AppSession.open(pairing.id, pairing.key);
  return session;
}

/** The https origin of the tab, or null if the page must never be filled (http, chrome://, a public suffix...). */
async function tabOrigin(tabId: number): Promise<string | null> {
  const tab = await chrome.tabs.get(tabId);
  const origin = originOfTabUrl(tab.url);
  const host = parseOrigin(origin);
  if (!origin || !host) return null;
  return siteOf(host, (await data()).psl) === null ? null : origin;
}

async function state(tabId: number): Promise<PopupState> {
  const pairing = await loadPairing();
  const origin = await tabOrigin(tabId);
  const captured = (await chrome.storage.session.get(`capture:${tabId}`))[`capture:${tabId}`] as { origin: string; username: string } | undefined;
  const captureEnabled = (await chrome.scripting.getRegisteredContentScripts({ ids: [CAPTURE_SCRIPT_ID] })).length > 0;
  const base: PopupState = { paired: pairing !== null, reachable: false, locked: true, origin, logins: [], captureEnabled, captured: captured && captured.origin === origin ? { username: captured.username } : null };
  if (!pairing) return base;
  try {
    const s = await getSession();
    const status = await s.request('status');
    const locked = status.locked === true;
    let logins: PopupState['logins'] = [];
    if (!locked && origin) {
      const response = await s.request('logins', { origin });
      logins = (response.logins as { ref: string; title: string; username: string }[]).slice(0, 50);
    }
    return { ...base, reachable: true, locked, logins };
  } catch (error) {
    if (error instanceof AppRequestError && error.code === 'unknown_pairing') {
      await forgetPairing();
      return { ...base, paired: false };
    }
    return base;
  }
}

async function fill(tabId: number, ref: string): Promise<{ ok: boolean; message?: string }> {
  const origin = await tabOrigin(tabId);
  if (!origin) return { ok: false, message: 'NxtVault only fills on https sites.' };
  const response = await (await getSession()).request('fill', { origin, ref });
  const [result] = await chrome.scripting.executeScript({
    target: { tabId, frameIds: [0] }, // top frame only: never into iframes
    func: fillPage,
    args: [origin, String(response.username ?? ''), String(response.password ?? '')],
  });
  const outcome = result?.result as { filled: boolean; reason: string } | undefined;
  return outcome?.filled ? { ok: true } : { ok: false, message: outcome?.reason === 'no-password-field' ? 'No visible password field on this page.' : 'The page changed; try again.' };
}

async function startPairing(): Promise<{ code: string[] }> {
  cancelPairing();
  const { words } = await data();
  const queue = connect();
  const keyPair = await generateKeyPair();
  const extNonce = randomBytes(16);
  queue.send({ t: 'pair_init', ext_pub: toBase64(keyPair.publicKey), ext_nonce: toBase64(extNonce) });
  const offer = await queue.next(15_000);
  if (offer.t !== 'pair_offer') {
    queue.close();
    throw new Error(offer.error === 'busy' ? 'Another pairing is in progress. Wait a few seconds.' : 'The app refused to pair.');
  }

  const pairingId = fromBase64(String(offer.pairing_id), 16);
  const appPub = fromBase64(String(offer.app_pub), 32);
  const result = await derivePairing(keyPair.privateKey, appPub, keyPair.publicKey, appPub, extNonce, fromBase64(String(offer.app_nonce), 16), pairingId, words);
  pending = { queue, keyPair, pairingId, pairingKey: result.pairingKey };
  return { code: result.code };
}

async function confirmPairing(): Promise<void> {
  const p = pending;
  if (!p) throw new Error('No pairing in progress.');
  pending = null;
  try {
    p.queue.send({ t: 'pair_confirm', pairing_id: toBase64(p.pairingId), proof: toBase64(await pairProof(p.pairingKey, true)) });
    const done = await p.queue.next(130_000); // the user may still be confirming in the app
    if (done.t !== 'pair_done' || !(await verifyPairProof(p.pairingKey, false, fromBase64(String(done.proof), 32)))) {
      throw new Error('Pairing was rejected in the app.');
    }

    await savePairing({ id: p.pairingId, key: await importPairingKey(p.pairingKey) });
    session?.close();
    session = null;
  } finally {
    p.pairingKey.fill(0);
    p.queue.close();
  }
}

function cancelPairing(): void {
  pending?.pairingKey.fill(0);
  pending?.queue.close();
  pending = null;
}

async function setCapture(enabled: boolean): Promise<void> {
  const registered = (await chrome.scripting.getRegisteredContentScripts({ ids: [CAPTURE_SCRIPT_ID] })).length > 0;
  if (enabled && !registered) {
    await chrome.scripting.registerContentScripts([{ id: CAPTURE_SCRIPT_ID, matches: ['https://*/*'], js: ['capture.js'], runAt: 'document_idle', allFrames: false, persistAcrossSessions: true }]);
  } else if (!enabled && registered) {
    await chrome.scripting.unregisterContentScripts({ ids: [CAPTURE_SCRIPT_ID] });
  }
}

async function handlePopup(message: PopupRequest): Promise<unknown> {
  switch (message.type) {
    case 'state':
      return state(message.tabId);
    case 'fill':
      return fill(message.tabId, message.ref);
    case 'pair-start':
      return startPairing();
    case 'pair-confirm':
      return confirmPairing();
    case 'pair-cancel':
      return cancelPairing();
    case 'unpair':
      session?.close();
      session = null;
      return forgetPairing();
    case 'generate':
      return (await (await getSession()).request('generate', { length: 24 })).password;
    case 'save': {
      const origin = await tabOrigin(message.tabId);
      if (!origin) throw new Error('NxtVault only saves logins for https sites.');
      await (await getSession()).request('save', { origin, username: message.username, password: message.password, title: message.title });
      return true;
    }
    case 'capture-save': {
      const key = `capture:${message.tabId}`;
      const captured = (await chrome.storage.session.get(key))[key] as { origin: string; username: string; password: string } | undefined;
      await chrome.storage.session.remove(key);
      await chrome.action.setBadgeText({ tabId: message.tabId, text: '' });
      const origin = await tabOrigin(message.tabId);
      if (!captured || captured.origin !== origin) throw new Error('Nothing to save for this page.');
      await (await getSession()).request('save', { origin, username: captured.username, password: captured.password });
      return true;
    }
    case 'capture-dismiss':
      await chrome.storage.session.remove(`capture:${message.tabId}`);
      await chrome.action.setBadgeText({ tabId: message.tabId, text: '' });
      return true;
    case 'set-capture':
      return setCapture(message.enabled);
  }
}

chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  // Only our own pages (popup) may drive the extension; content scripts may only report captures.
  if (sender.id !== chrome.runtime.id) return false;
  const msg = message as { type?: unknown };

  if (msg.type === 'capture') {
    void (async () => {
      const m = message as { origin?: unknown; username?: unknown; password?: unknown };
      const tabId = sender.tab?.id;
      if (tabId === undefined || sender.frameId !== 0 || typeof m.origin !== 'string' || m.origin !== new URL(sender.url ?? 'about:blank').origin) return;
      if (typeof m.password !== 'string' || m.password.length === 0 || m.password.length > 1024 || typeof m.username !== 'string') return;
      if (originOfTabUrl(sender.url) === null) return;
      await chrome.storage.session.set({ [`capture:${tabId}`]: { origin: m.origin, username: m.username.slice(0, 4096), password: m.password } });
      await chrome.action.setBadgeText({ tabId, text: '1' });
    })();
    return false;
  }

  // Extension pages only: content scripts report the web page's URL here, never our extension origin.
  if (!sender.url?.startsWith(`chrome-extension://${chrome.runtime.id}/`)) return false;
  handlePopup(message as PopupRequest).then(
    (result) => sendResponse({ ok: true, result }),
    (error: unknown) => sendResponse({ ok: false, error: error instanceof AppRequestError ? error.code : error instanceof Error ? error.message : 'error' }),
  );
  return true;
});

// Captured credentials live only in memory-backed session storage and only for trusted extension contexts.
void chrome.storage.session.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
chrome.tabs.onRemoved.addListener((tabId) => void chrome.storage.session.remove(`capture:${tabId}`));
