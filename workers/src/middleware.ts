import { Env, Account, Device } from './types';
import { execute, queryOne } from './db';
import { withinLimit } from './ratelimit';

const encoder = new TextEncoder();

const SESSION_COOKIE = '__Host-session';
const SESSION_SECONDS = 24 * 3600;

function cookie(request: Request, name: string): string | null {
  const part = request.headers.get('Cookie')?.split(';').map(c => c.trim()).find(c => c.startsWith(`${name}=`));
  return part?.slice(name.length + 1) || null;
}
const sessionToken = (request: Request) => cookie(request, SESSION_COOKIE);

const KNOWN_COOKIE = '__Host-known';
const KNOWN_SECONDS = 180 * 24 * 3600;
/** Only the server can work it out, from the salted password hash. It ends with the password, and nothing has to be stored. */
const knownValue = (account: Pick<Account, 'password_hash'>) => sha256Hex(`known browser:${account.password_hash}`);

/** Whether this browser was signed in to this account before. Then other people's wrong passwords do not count for it. */
export const isKnownBrowser = async (request: Request, account: Pick<Account, 'password_hash'>) => cookie(request, KNOWN_COOKIE) === await knownValue(account);

export const knownCookie = async (account: Pick<Account, 'password_hash'>) =>
  ({ 'Set-Cookie': `${KNOWN_COOKIE}=${await knownValue(account)}; Max-Age=${KNOWN_SECONDS}; Path=/; HttpOnly; Secure; SameSite=Strict` });

const sessionCookie = (token: string, seconds: number) =>
  `${SESSION_COOKIE}=${token}; Max-Age=${seconds}; Path=/; HttpOnly; Secure; SameSite=Strict`;

export async function startSession(env: Env, accountId: string): Promise<Record<string, string>> {
  const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), b => b.toString(16).padStart(2, '0')).join('');
  await execute(env.DB, `INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, datetime('now', '+${SESSION_SECONDS} seconds'))`,
    [await sha256Hex(token), accountId]);
  return { 'Set-Cookie': sessionCookie(token, SESSION_SECONDS) };
}

export async function logout(request: Request, env: Env): Promise<Response> {
  const token = sessionToken(request);
  if (token) await execute(env.DB, 'DELETE FROM sessions WHERE token_hash = ?', [await sha256Hex(token)]);
  return jsonResponse({ success: true }, 200, { 'Set-Cookie': sessionCookie('', 0) });
}

/** Signs out every browser of the account, except the one that asks. */
export async function endOtherSessions(request: Request, env: Env, accountId: string): Promise<void> {
  await execute(env.DB, 'DELETE FROM sessions WHERE account_id = ? AND token_hash != ?',
    [accountId, await sha256Hex(sessionToken(request) ?? '')]);
}

/** Another site can make a browser send a form here, but not with this header and origin. */
export function fromDashboard(request: Request): boolean {
  if (request.method === 'GET') return true;
  const origin = request.headers.get('Origin');
  return request.headers.get('X-Filter-Dashboard') === '1' && (!origin || origin === new URL(request.url).origin);
}

export const notFromDashboard = () => jsonResponse({ error: 'Open the dashboard and try again' }, 403);

/** Changes by one family account. Each can add to the audit log, which is never deleted. */
const MAX_FAMILY_CHANGES_PER_DAY = 300;

export async function adminAuth(request: Request, env: Env, alsoPending = false): Promise<{ account: Account } | Response> {
  const token = sessionToken(request);
  if (!token) return jsonResponse({ error: 'Sign in first' }, 401);
  if (!fromDashboard(request)) return notFromDashboard();

  const account = await queryOne<Account>(
    env.DB,
    "SELECT a.* FROM accounts a JOIN sessions s ON s.account_id = a.id WHERE s.token_hash = ? AND s.expires_at > datetime('now')",
    [await sha256Hex(token)]
  );
  if (!account) return jsonResponse({ error: 'Your session ended. Sign in again.' }, 401);
  if (account.status !== 'approved' && !(alsoPending && account.status === 'pending')) return jsonResponse({ error: 'Account not active' }, 403);
  if (account.role === 'user' && request.method !== 'GET' && !await withinLimit(env, `day:changes:${account.id}`, MAX_FAMILY_CHANGES_PER_DAY)) {
    return jsonResponse({ error: 'You made too many changes today. Try again tomorrow.' }, 429);
  }

  return { account };
}

/** The PCs an account may manage: those it added, and those it is in charge of as IT partner. Every "own PCs" goes through this. */
export function ownPcs(account: Account): { sql: string; params: unknown[] } {
  return account.role === 'super_admin'
    ? { sql: 'SELECT id FROM devices', params: [] }
    : { sql: 'SELECT id FROM devices WHERE managed_by = ? OR partner_id = ?', params: [account.id, account.id] };
}

/**
 * `ownPcs` for the WHERE of a change, with an account that is still active. Between the check at the start of a request and
 * its write, someone else can take charge or the owner can suspend the account. Every change to a PC goes through this.
 */
export function ownNow(account: Account): { sql: string; params: unknown[] } {
  const own = ownPcs(account);
  return { sql: `SELECT id FROM (${own.sql}) WHERE EXISTS (SELECT 1 FROM accounts WHERE id = ? AND status = 'approved')`, params: [...own.params, account.id] };
}

export const changedMeanwhile = () => jsonResponse({ error: 'This PC was changed at the same moment. Reload the page.' }, 409);

/** Null when the body has more than `max` bytes. Reads on to the end, because the sender only hears the answer after that, but keeps nothing. */
export async function readUpTo({ body }: { body: ReadableStream<Uint8Array> | null }, max: number): Promise<string | null> {
  const reader = body?.getReader();
  if (!reader) return '';
  const decoder = new TextDecoder();
  let text = '';
  for (let size = 0; ;) {
    const { done, value } = await reader.read();
    if (done) return size > max ? null : text + decoder.decode();
    size += value.byteLength;
    text = size > max ? '' : text + decoder.decode(value, { stream: true });
  }
}

/** The signed-in manager and one of the PCs they may manage. */
export async function ownDevice(request: Request, env: Env, deviceId: string): Promise<{ account: Account; device: Device } | Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const own = ownPcs(auth.account);
  const device = await queryOne<Device & { mine: number }>(env.DB, `SELECT *, id IN (${own.sql}) AS mine FROM devices WHERE id = ?`, [...own.params, deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);
  if (!device.mine) return jsonResponse({ error: 'Access denied' }, 403);
  return { account: auth.account, device };
}

/** `limit` and `offset` of a list request, kept inside sane bounds. */
export function pageOf(url: URL): { limit: number; offset: number } {
  const whole = (name: string, fallback: number) => {
    const n = Number(url.searchParams.get(name) ?? fallback);
    return Number.isInteger(n) && n >= 0 ? n : fallback;
  };
  return { limit: Math.min(whole('limit', 50), 200), offset: whole('offset', 0) };
}

/** Every digit equally likely. */
export function randomCode(digits: number): string {
  const codes = 10 ** digits;
  let num: number;
  // The last, incomplete run of numbers would make some codes likelier.
  do [num] = crypto.getRandomValues(new Uint32Array(1)); while (num >= 2 ** 32 - (2 ** 32 % codes));
  return (num % codes).toString().padStart(digits, '0');
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(input));
  return Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
}

export async function deviceAuth(request: Request, env: Env): Promise<{ device: Device } | Response> {
  const authHeader = request.headers.get('Authorization');
  if (!authHeader?.startsWith('Bearer ')) {
    return jsonResponse({ error: 'Missing device token' }, 401);
  }

  const device = await queryOne<Device>(
    env.DB,
    'SELECT * FROM devices WHERE token_hash = ?',
    [await sha256Hex(authHeader.slice(7))]
  );
  if (!device) {
    return jsonResponse({ error: 'Invalid device token' }, 401);
  }

  return { device };
}

export function roleGuard(account: Account, ...roles: string[]): Response | null {
  if (!roles.includes(account.role)) {
    return jsonResponse({ error: 'Insufficient permissions' }, 403);
  }
  return null;
}

export function jsonResponse(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}
