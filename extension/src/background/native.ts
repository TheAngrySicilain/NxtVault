import { SecureChannel, fromBase64, randomBytes, toBase64 } from '../shared/crypto';

export const HOST_NAME = 'com.nxtvault.host';

/** Frames from the native host, delivered in order; rejects pending reads when the port closes. */
export class FrameQueue {
  private readonly frames: unknown[] = [];
  private readonly waiters: { resolve: (v: unknown) => void; reject: (e: Error) => void }[] = [];
  private closed: Error | null = null;

  constructor(readonly port: chrome.runtime.Port) {
    port.onMessage.addListener((message) => {
      const waiter = this.waiters.shift();
      if (waiter) waiter.resolve(message);
      else this.frames.push(message);
    });
    port.onDisconnect.addListener(() => {
      this.closed = new Error(chrome.runtime.lastError?.message ?? 'disconnected');
      for (const w of this.waiters.splice(0)) w.reject(this.closed);
    });
  }

  get isClosed(): boolean {
    return this.closed !== null;
  }

  next(timeoutMs = 10_000): Promise<Record<string, unknown>> {
    if (this.frames.length > 0) return Promise.resolve(asObject(this.frames.shift()));
    if (this.closed) return Promise.reject(this.closed);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
      this.waiters.push({
        resolve: (v) => {
          clearTimeout(timer);
          resolve(asObject(v));
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
    });
  }

  send(message: object): void {
    if (this.closed) throw this.closed;
    this.port.postMessage(message);
  }

  close(): void {
    try {
      this.port.disconnect();
    } catch {
      // already closed
    }
  }
}

function asObject(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('bad frame');
  return value as Record<string, unknown>;
}

export function connect(): FrameQueue {
  return new FrameQueue(chrome.runtime.connectNative(HOST_NAME));
}

export type AppError = 'locked' | 'bad_request' | 'origin_not_allowed' | 'not_found' | 'too_large' | 'internal' | 'unknown_pairing' | 'unreachable';

export class AppRequestError extends Error {
  constructor(readonly code: AppError) {
    super(code);
  }
}

/** An encrypted session with the app (IPC_PROTOCOL §5–6). Requests are answered strictly in order. */
export class AppSession {
  private nextId = 1;
  private chain: Promise<unknown> = Promise.resolve();

  private constructor(private readonly queue: FrameQueue, private readonly channel: SecureChannel) {}

  get isClosed(): boolean {
    return this.queue.isClosed;
  }

  static async open(pairingId: Uint8Array<ArrayBuffer>, pairingKey: CryptoKey): Promise<AppSession> {
    const queue = connect();
    try {
      const nonce = randomBytes(16);
      queue.send({ t: 'hello', pairing_id: toBase64(pairingId), nonce: toBase64(nonce) });
      const reply = await queue.next();
      if (reply.t === 'error') throw new AppRequestError(reply.error === 'unknown_pairing' ? 'unknown_pairing' : 'internal');
      if (reply.t !== 'hello_ok' || typeof reply.nonce !== 'string') throw new AppRequestError('internal');
      const channel = await SecureChannel.open(pairingKey, pairingId, nonce, fromBase64(reply.nonce, 16));
      return new AppSession(queue, channel);
    } catch (error) {
      queue.close();
      if (error instanceof AppRequestError) throw error;
      throw new AppRequestError('unreachable');
    }
  }

  request(type: string, fields: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const run = this.chain.then(() => this.send(type, fields));
    this.chain = run.catch(() => undefined);
    return run;
  }

  close(): void {
    this.queue.close();
  }

  private async send(type: string, fields: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    const { seq, ct } = await this.channel.seal(new TextEncoder().encode(JSON.stringify({ ...fields, id, type })));
    this.queue.send({ t: 'msg', seq, ct: toBase64(ct) });
    const frame = await this.queue.next();
    if (frame.t !== 'msg' || typeof frame.seq !== 'number' || typeof frame.ct !== 'string') {
      this.close();
      throw new AppRequestError('internal');
    }

    const plain = await this.channel.open(frame.seq, fromBase64(frame.ct));
    const response = JSON.parse(new TextDecoder().decode(plain)) as Record<string, unknown>;
    plain.fill(0);
    if (response.id !== id) {
      this.close();
      throw new AppRequestError('internal');
    }

    if (response.ok !== true) throw new AppRequestError((response.error as AppError) ?? 'internal');
    return response;
  }
}
