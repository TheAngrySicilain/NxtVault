/**
 * Persists the pairing as { id, key } in IndexedDB. The key is a non-extractable WebCrypto
 * CryptoKey: script (including ours) can use it but can never read its bytes. No vault data is
 * ever stored by the extension (CLAUDE.md rule 7).
 */
const DB = 'nxtvault';
const STORE = 'pairing';

export interface StoredPairing {
  id: Uint8Array<ArrayBuffer>;
  key: CryptoKey;
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function tx<T>(mode: IDBTransactionMode, run: (store: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const request = run(db.transaction(STORE, mode).objectStore(STORE));
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  } finally {
    db.close();
  }
}

export async function loadPairing(): Promise<StoredPairing | null> {
  const value = (await tx('readonly', (s) => s.get('current'))) as StoredPairing | undefined;
  return value && value.key instanceof CryptoKey && value.key.extractable === false ? value : null;
}

export async function savePairing(pairing: StoredPairing): Promise<void> {
  if (pairing.key.extractable) throw new Error('pairing key must not be extractable');
  await tx('readwrite', (s) => s.put(pairing, 'current'));
}

export async function forgetPairing(): Promise<void> {
  await tx('readwrite', (s) => s.delete('current'));
}
