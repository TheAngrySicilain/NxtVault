import { describe, expect, it } from 'vitest';
import { SecureChannel, derivePairing, fromBase64, importPairingKey, pairProof, toBase64, verifyPairProof } from '../src/shared/crypto';
import { vectors, words } from './helpers';

const v = (name: string) => fromBase64(String(vectors[name]));
const b64url = (b: Uint8Array) => toBase64(b).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** WebCrypto cannot import raw X25519 private keys; JWK works. */
async function importPrivate(priv: Uint8Array, pub: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'X25519', d: b64url(priv), x: b64url(pub) }, { name: 'X25519' }, false, ['deriveBits']);
}

describe('IPC interop with Vault.Core (shared vectors)', () => {
  it('derives the same pairing key, code and proofs as the app', async () => {
    const extPriv = await importPrivate(v('ext_private'), v('ext_public'));
    const result = await derivePairing(extPriv, v('app_public'), v('ext_public'), v('app_public'), v('ext_nonce'), v('app_nonce'), v('pairing_id'), words);

    expect(toBase64(result.pairingKey)).toBe(vectors.pairing_key);
    expect(result.code.join(' ')).toBe(vectors.code);
    expect(toBase64(await pairProof(result.pairingKey, true))).toBe(vectors.proof_ext);
    expect(await verifyPairProof(result.pairingKey, false, v('proof_app'))).toBe(true);
    expect(await verifyPairProof(result.pairingKey, true, v('proof_app'))).toBe(false);
  });

  it('the app side derives the same key from the other direction', async () => {
    const appPriv = await importPrivate(v('app_private'), v('app_public'));
    const result = await derivePairing(appPriv, v('ext_public'), v('ext_public'), v('app_public'), v('ext_nonce'), v('app_nonce'), v('pairing_id'), words);
    expect(toBase64(result.pairingKey)).toBe(vectors.pairing_key);
  });

  it('encrypts requests and decrypts responses exactly like the app', async () => {
    const key = await importPairingKey(v('pairing_key'));
    const ext = await SecureChannel.open(key, v('pairing_id'), v('session_ext_nonce'), v('session_app_nonce'));

    const sealed = await ext.seal(new TextEncoder().encode(String(vectors.request_plaintext)));
    expect(sealed.seq).toBe(vectors.request_seq);
    expect(toBase64(sealed.ct)).toBe(vectors.request_ciphertext);

    const plain = await ext.open(Number(vectors.response_seq), v('response_ciphertext'));
    expect(new TextDecoder().decode(plain)).toBe(vectors.response_plaintext);
  });
});

describe('SecureChannel', () => {
  async function pair() {
    const key = await importPairingKey(crypto.getRandomValues(new Uint8Array(32)));
    const id = crypto.getRandomValues(new Uint8Array(16));
    const en = crypto.getRandomValues(new Uint8Array(16));
    const an = crypto.getRandomValues(new Uint8Array(16));
    return { ext: await SecureChannel.open(key, id, en, an, false), app: await SecureChannel.open(key, id, en, an, true), key, id, en, an };
  }

  it('rejects replay, gaps, reflection and tampering', async () => {
    let { ext, app } = await pair();
    const one = await ext.seal(new Uint8Array([1]));
    await app.open(one.seq, one.ct);
    await expect(app.open(one.seq, one.ct)).rejects.toThrow();

    ({ ext, app } = await pair());
    await ext.seal(new Uint8Array([1]));
    const two = await ext.seal(new Uint8Array([2]));
    await expect(app.open(two.seq, two.ct)).rejects.toThrow();

    ({ ext, app } = await pair());
    const reflected = await ext.seal(new Uint8Array([1]));
    await expect(ext.open(reflected.seq, reflected.ct)).rejects.toThrow();

    ({ ext, app } = await pair());
    const tampered = await ext.seal(new Uint8Array([1, 2, 3]));
    tampered.ct[0]! ^= 1;
    await expect(app.open(tampered.seq, tampered.ct)).rejects.toThrow();
  });

  it('pairing keys stored by the extension are not extractable', async () => {
    const key = await importPairingKey(crypto.getRandomValues(new Uint8Array(32)));
    expect(key.extractable).toBe(false);
    await expect(crypto.subtle.exportKey('raw', key)).rejects.toThrow();
  });
});
