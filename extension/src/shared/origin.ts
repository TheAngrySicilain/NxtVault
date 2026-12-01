import type { PublicSuffixList } from './psl';

/**
 * Origin rules (IPC_PROTOCOL §7), mirrored from Vault.Ipc.OriginPolicy. The app enforces them;
 * the extension checks too, so it never even asks for credentials for a page that cannot match.
 */
export function parseOrigin(origin: string | undefined | null): string | null {
  if (!origin || origin.length > 300 || !origin.startsWith('https://')) return null;
  const authority = origin.slice('https://'.length);
  if (authority.length === 0 || /[/?#@\\ %]/.test(authority)) return null;
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return null;
  }

  if (url.protocol !== 'https:' || url.username || url.password) return null;
  return url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
}

/** The https origin of a tab URL, or null for anything that must never be filled. */
export function originOfTabUrl(tabUrl: string | undefined): string | null {
  if (!tabUrl) return null;
  try {
    const url = new URL(tabUrl);
    return url.protocol === 'https:' && parseOrigin(url.origin) !== null ? url.origin : null;
  } catch {
    return null;
  }
}

export function siteOf(host: string, psl: PublicSuffixList): string | null {
  if (isIpLiteral(host)) return host.toLowerCase();
  return psl.registrableDomain(host);
}

export function sameSite(a: string, b: string, psl: PublicSuffixList): boolean {
  const siteA = siteOf(a, psl);
  return siteA !== null && siteA === siteOf(b, psl);
}

function isIpLiteral(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':');
}
