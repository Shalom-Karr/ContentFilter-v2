import { Env, Device } from './types';

const encoder = new TextEncoder();
const toB64 = (bytes: ArrayBuffer | Uint8Array) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = (text: string) => Uint8Array.from(atob(text), c => c.charCodeAt(0));

/** Takes the same time wherever the difference is. */
export function sameText(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Another key for each use. The secret is not in the database, so whoever reads only that cannot try codes. */
async function keyFor(env: Env, use: string, kind: { name: string; hash?: string; length: number }, usages: string[]): Promise<CryptoKey> {
  if (!env.JWT_SECRET) throw new Error('JWT_SECRET is not set. Run: npx --prefix workers wrangler secret put JWT_SECRET');
  const secret = await crypto.subtle.importKey('raw', encoder.encode(env.JWT_SECRET), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(), info: encoder.encode(use) }, secret, kind, false, usages);
}

export type CodePurpose = 'verify_email' | 'login' | 'reset' | 'uninstall';

/** What the database keeps of a code of 6 or 8 digits. It fits only this row and purpose. A plain hash of so few digits is guessed at once. */
export async function codeHash(env: Env, purpose: CodePurpose, id: string, code: string): Promise<string> {
  const key = await keyFor(env, 'filter: hash of codes', { name: 'HMAC', hash: 'SHA-256', length: 256 }, ['sign']);
  return toB64(await crypto.subtle.sign('HMAC', key, encoder.encode(`${purpose}:${id}:${code}`)));
}

export async function codeFits(env: Env, purpose: CodePurpose, row: { id: string; code: string }, typed: string): Promise<boolean> {
  // The server before 0.5.1 stored the code itself.
  const stored = /^\d{6,8}$/.test(row.code) ? await codeHash(env, purpose, row.id, row.code) : row.code;
  return sameText(await codeHash(env, purpose, row.id, typed), stored);
}

const SEALED = 'v1:';
const sealKey = (env: Env) => keyFor(env, 'filter: recovery codes', { name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt']);

/** A recovery code is shown again later, so it is encrypted and not hashed. It opens only for this PC. */
export async function sealRecovery(env: Env, deviceId: string, code: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(deviceId) }, await sealKey(env), encoder.encode(code));
  return `${SEALED}${toB64(iv)}:${toB64(sealed)}`;
}

/** Null when it was encrypted with another secret, or for another PC. */
export async function openRecovery(env: Env, deviceId: string, stored: string): Promise<string | null> {
  if (!stored.startsWith(SEALED)) return stored;
  const key = await sealKey(env);
  try {
    const [iv, sealed] = stored.slice(SEALED.length).split(':').map(fromB64);
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: encoder.encode(deviceId) }, key, sealed));
  } catch {
    return null;
  }
}

/** Encrypts the recovery codes that the server before 0.5.1 stored as they are. */
export async function sealOldRecovery(env: Env, devices: Pick<Device, 'id' | 'recovery_code' | 'recovery_next_code'>[]): Promise<void> {
  const steps = [];
  for (const { id, recovery_code: now, recovery_next_code: next } of devices) {
    const [sealedNow, sealedNext] = await Promise.all([now, next].map(code => (code && !code.startsWith(SEALED) ? sealRecovery(env, id, code) : code)));
    if (sealedNow === now && sealedNext === next) continue;
    // The PC may have confirmed the next one meanwhile.
    steps.push(env.DB.prepare('UPDATE devices SET recovery_code = ?, recovery_next_code = ? WHERE id = ? AND recovery_code IS ? AND recovery_next_code IS ?')
      .bind(sealedNow, sealedNext, id, now, next));
  }
  if (steps.length) await env.DB.batch(steps);
}
