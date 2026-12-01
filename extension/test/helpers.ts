import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { PublicSuffixList } from '../src/shared/psl';
import { parseWordlist } from '../src/shared/wordlist';

const repo = resolve(import.meta.dirname, '..', '..');

export const psl = new PublicSuffixList(readFileSync(resolve(repo, 'src/Vault.Ipc/Resources/public_suffix_list.dat'), 'utf8'));
export const words = parseWordlist(readFileSync(resolve(repo, 'src/Vault.Core/Resources/eff_large_wordlist.txt'), 'utf8'));
export const vectors = JSON.parse(readFileSync(resolve(import.meta.dirname, 'vectors/ipc-vectors.json'), 'utf8')) as Record<string, string | number>;
