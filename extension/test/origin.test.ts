import { describe, expect, it } from 'vitest';
import { originOfTabUrl, parseOrigin, sameSite } from '../src/shared/origin';
import { PublicSuffixList } from '../src/shared/psl';
import { psl } from './helpers';

// Same cases as tests/Vault.Ipc.Tests/OriginTests.cs: the app and the extension must agree.
describe('public suffix list (parity with Vault.Ipc)', () => {
  it.each([
    ['example.com', 'example.com'],
    ['www.example.com', 'example.com'],
    ['a.b.login.example.com', 'example.com'],
    ['www.example.co.uk', 'example.co.uk'],
    ['alice.github.io', 'alice.github.io'],
    ['WWW.Example.COM.', 'example.com'],
    ['münchen.de', 'xn--mnchen-3ya.de'],
    ['co.uk', null],
    ['github.io', null],
    ['com', null],
    ['', null],
    ['bad..host', null],
  ])('%s → %s', (host, expected) => {
    expect(psl.registrableDomain(host)).toBe(expected);
  });

  it('handles wildcard and exception rules', () => {
    const list = new PublicSuffixList('// test\nck\n*.ck\n!www.ck\ncom\n');
    expect(list.registrableDomain('a.b.ck')).toBe('a.b.ck');
    expect(list.registrableDomain('b.ck')).toBeNull();
    expect(list.registrableDomain('www.ck')).toBe('www.ck');
    expect(list.registrableDomain('x.www.ck')).toBe('www.ck');
  });

  it('loads the full list', () => {
    expect(psl.ruleCount).toBeGreaterThan(9000);
  });
});

describe('origins', () => {
  it.each([
    ['https://example.com', 'example.com'],
    ['https://login.Example.com:8443', 'login.example.com'],
    ['https://192.0.2.1', '192.0.2.1'],
  ])('accepts %s', (origin, host) => {
    expect(parseOrigin(origin)).toBe(host);
  });

  it.each([
    [null], [''], ['http://example.com'], ['https://example.com/'], ['https://example.com/login'], ['https://example.com?x=1'],
    ['https://user@example.com'], ['chrome-extension://abc'], ['https://exa mple.com'], ['https://example.com%2f.evil.com'],
  ])('rejects %s', (origin) => {
    expect(parseOrigin(origin as string | null)).toBeNull();
  });

  it('only https tabs are fillable', () => {
    expect(originOfTabUrl('https://login.example.com/path?q=1')).toBe('https://login.example.com');
    expect(originOfTabUrl('http://example.com/')).toBeNull();
    expect(originOfTabUrl('chrome://settings')).toBeNull();
    expect(originOfTabUrl('file:///C:/x.html')).toBeNull();
    expect(originOfTabUrl(undefined)).toBeNull();
  });

  it.each([
    ['login.example.com', 'www.example.com', true],
    ['example.com', 'examp1e.com', false],
    ['example.com', 'example.com.evil.net', false],
    ['alice.github.io', 'bob.github.io', false],
    ['example.co.uk', 'other.co.uk', false],
    ['192.0.2.1', '192.0.2.1', true],
    ['192.0.2.1', '192.0.2.2', false],
    ['github.io', 'github.io', false],
  ])('sameSite(%s, %s) = %s', (a, b, expected) => {
    expect(sameSite(a, b, psl)).toBe(expected);
  });
});
