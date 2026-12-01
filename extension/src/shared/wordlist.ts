/** Parses the EFF large wordlist ("11111\tabacus" lines) — the same file the app embeds. */
export function parseWordlist(text: string): string[] {
  const words = text
    .split(/\r?\n/)
    .filter((l) => l.length > 0)
    .map((l) => {
      const tab = l.indexOf('\t');
      return (tab >= 0 ? l.slice(tab + 1) : l).trim();
    });
  if (words.length !== 7776 || new Set(words).size !== 7776) {
    throw new Error('Wordlist failed validation.');
  }
  return words;
}
