/**
 * Public Suffix List algorithm, a direct port of Vault.Ipc.PublicSuffixList so the extension and
 * the app agree on what a "site" is. Exception rules win; otherwise the longest rule (with "*"
 * wildcards); default rule "*". Hosts are lower-case ASCII (punycode) — the browser's URL parser
 * already gives us that form.
 */
export class PublicSuffixList {
  private readonly rules = new Set<string>();
  private readonly wildcards = new Set<string>();
  private readonly exceptions = new Set<string>();

  constructor(text: string) {
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (line.length === 0 || line.startsWith('//')) continue;
      const rule = toAscii(line.split(/\s/)[0]!);
      if (rule === null) continue;
      if (rule.startsWith('!')) this.exceptions.add(rule.slice(1));
      else if (rule.startsWith('*.')) this.wildcards.add(rule.slice(2));
      else this.rules.add(rule);
    }
  }

  get ruleCount(): number {
    return this.rules.size + this.wildcards.size + this.exceptions.size;
  }

  /** "login.example.co.uk" → "example.co.uk"; null if the host is a public suffix or invalid. */
  registrableDomain(host: string): string | null {
    const normalized = normalizeHost(host);
    if (normalized === null) return null;
    const labels = normalized.split('.');
    let suffixLabels = 1;
    let exception = false;
    for (let i = 0; i < labels.length && !exception; i++) {
      if (this.exceptions.has(labels.slice(i).join('.'))) {
        suffixLabels = labels.length - i - 1;
        exception = true;
      }
    }

    if (!exception) {
      for (let i = 0; i < labels.length; i++) {
        if (this.rules.has(labels.slice(i).join('.'))) suffixLabels = Math.max(suffixLabels, labels.length - i);
        if (i + 1 < labels.length && this.wildcards.has(labels.slice(i + 1).join('.'))) {
          suffixLabels = Math.max(suffixLabels, labels.length - i);
        }
      }
    }

    return suffixLabels >= labels.length ? null : labels.slice(labels.length - suffixLabels - 1).join('.');
  }
}

export function normalizeHost(host: string): string | null {
  const trimmed = host.replace(/\.$/, '');
  if (trimmed.length === 0 || trimmed.length > 253) return null;
  const ascii = toAscii(trimmed);
  if (ascii === null) return null;
  return ascii.split('.').every((l) => l.length > 0 && l.length <= 63) ? ascii : null;
}

/** IDN → punycode via the URL parser (no extra dependency). */
function toAscii(label: string): string | null {
  const prefix = label.startsWith('!') ? '!' : label.startsWith('*.') ? '*.' : '';
  const body = label.slice(prefix.length);
  try {
    const host = new URL(`https://${body}/`).hostname;
    return host.length > 0 ? prefix + host.toLowerCase() : null;
  } catch {
    return null;
  }
}
