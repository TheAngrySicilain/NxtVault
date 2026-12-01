/**
 * IPC cryptography with WebCrypto only (CRYPTO_SPEC §12, IPC_PROTOCOL §3–5). Must produce exactly
 * the same bytes as Vault.Core.Ipc.IpcCrypto — checked against shared test vectors.
 */
type Bytes = Uint8Array<ArrayBuffer>;

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();

export const NONCE_SIZE = 16;
export const PAIRING_ID_SIZE = 16;
export const DIR_EXT_TO_APP = 1;
export const DIR_APP_TO_EXT = 2;

/** CRYPTO_SPEC §3 label: u8 length || "NxtVault/v1/" + name. */
export function label(name: string): Bytes {
  const text = encoder.encode('NxtVault/v1/' + name);
  if (text.length > 255) throw new Error('label too long');
  return concat(new Uint8Array([text.length]), text);
}

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function randomBytes(n: number): Bytes {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

export function toBase64(bytes: Uint8Array): string {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function fromBase64(text: string, expectedLength?: number): Bytes {
  const raw = atob(text);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  if (expectedLength !== undefined && out.length !== expectedLength) throw new Error('bad length');
  return out;
}

function u64be(n: number): Bytes {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
}

async function hkdfBits(ikm: Bytes | CryptoKey, salt: Bytes, info: Bytes, length: number): Promise<Bytes> {
  const key = ikm instanceof Uint8Array ? await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']) : ikm;
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, key, length * 8));
}

export interface ExtensionKeyPair {
  privateKey: CryptoKey;
  publicKey: Bytes;
}

/** Ephemeral X25519 key pair; the private key is not extractable. */
export async function generateKeyPair(): Promise<ExtensionKeyPair> {
  const pair = (await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits'])) as CryptoKeyPair;
  return { privateKey: pair.privateKey, publicKey: new Uint8Array(await subtle.exportKey('raw', pair.publicKey)) };
}

export interface PairingResult {
  pairingKey: Bytes;
  code: string[];
}

export async function derivePairing(
  ownPrivate: CryptoKey,
  peerPublic: Bytes,
  extPublic: Bytes,
  appPublic: Bytes,
  extNonce: Bytes,
  appNonce: Bytes,
  pairingId: Bytes,
  words: readonly string[],
): Promise<PairingResult> {
  for (const [value, size] of [[peerPublic, 32], [extPublic, 32], [appPublic, 32], [extNonce, 16], [appNonce, 16], [pairingId, 16]] as const) {
    if (value.length !== size) throw new Error('bad length');
  }

  const peer = await subtle.importKey('raw', peerPublic, { name: 'X25519' }, false, []);
  const shared = new Uint8Array(await subtle.deriveBits({ name: 'X25519', public: peer }, ownPrivate, 256));
  if (shared.every((b) => b === 0)) throw new Error('degenerate shared secret');

  const transcript = new Uint8Array(await subtle.digest('SHA-256', concat(label('ipc/pair'), extPublic, appPublic, extNonce, appNonce, pairingId)));
  const pairingKey = await hkdfBits(shared, transcript, label('ipc/pair-key'), 32);
  const codeBytes = await hkdfBits(shared, transcript, label('ipc/pair-code'), 24);
  shared.fill(0);

  const view = new DataView(codeBytes.buffer);
  const code = Array.from({ length: 6 }, (_, i) => words[view.getUint32(i * 4) % words.length]!);
  return { pairingKey, code };
}

export async function pairProof(pairingKey: Bytes, fromExtension: boolean): Promise<Bytes> {
  const key = await subtle.importKey('raw', pairingKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', key, label(fromExtension ? 'ipc/pair-proof-ext' : 'ipc/pair-proof-app')));
}

export async function verifyPairProof(pairingKey: Bytes, fromExtension: boolean, proof: Bytes): Promise<boolean> {
  const key = await subtle.importKey('raw', pairingKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
  return subtle.verify('HMAC', key, proof, label(fromExtension ? 'ipc/pair-proof-ext' : 'ipc/pair-proof-app'));
}

/** Stores the pairing key as a non-extractable HKDF key (IndexedDB can persist it as-is). */
export function importPairingKey(pairingKey: Bytes): Promise<CryptoKey> {
  return subtle.importKey('raw', pairingKey, 'HKDF', false, ['deriveBits', 'deriveKey']);
}

/**
 * One AES-256-GCM session. Sequence numbers start at 1 and must increase by exactly one; any
 * failure poisons the channel.
 */
export class SecureChannel {
  private sent = 0;
  private received = 0;
  private poisoned = false;

  private constructor(
    private readonly pairingId: Bytes,
    private readonly sendKey: CryptoKey,
    private readonly receiveKey: CryptoKey,
    private readonly sendDirection: number,
    private readonly receiveDirection: number,
  ) {}

  static async open(pairingKey: CryptoKey, pairingId: Bytes, extNonce: Bytes, appNonce: Bytes, isApp = false): Promise<SecureChannel> {
    const salt = concat(extNonce, appNonce);
    const derive = (name: string) =>
      subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: label(name) }, pairingKey, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    const e2a = await derive('ipc/e2a');
    const a2e = await derive('ipc/a2e');
    return isApp
      ? new SecureChannel(pairingId, a2e, e2a, DIR_APP_TO_EXT, DIR_EXT_TO_APP)
      : new SecureChannel(pairingId, e2a, a2e, DIR_EXT_TO_APP, DIR_APP_TO_EXT);
  }

  async seal(plaintext: Bytes): Promise<{ seq: number; ct: Bytes }> {
    if (this.poisoned) throw new Error('channel closed');
    const seq = ++this.sent;
    const ct = await subtle.encrypt({ name: 'AES-GCM', iv: nonce(seq), additionalData: this.ad(this.sendDirection, seq), tagLength: 128 }, this.sendKey, plaintext);
    return { seq, ct: new Uint8Array(ct) };
  }

  async open(seq: number, ct: Bytes): Promise<Bytes> {
    if (this.poisoned || seq !== this.received + 1 || ct.length < 16) {
      this.poisoned = true;
      throw new Error('bad message');
    }

    try {
      const plain = await subtle.decrypt({ name: 'AES-GCM', iv: nonce(seq), additionalData: this.ad(this.receiveDirection, seq), tagLength: 128 }, this.receiveKey, ct);
      this.received = seq;
      return new Uint8Array(plain);
    } catch {
      this.poisoned = true;
      throw new Error('bad message');
    }
  }

  private ad(direction: number, seq: number): Bytes {
    return concat(label('ipc/msg'), this.pairingId, new Uint8Array([direction]), u64be(seq));
  }
}

function nonce(seq: number): Bytes {
  return concat(new Uint8Array(4), u64be(seq));
}
