import { Env, Account, Device } from './types';
import { queryAll, queryOne, execute } from './db';
import { jsonResponse } from './middleware';
import { sealOldRecovery } from './codes';

const MAX_ATTEMPTS = 5;
const WINDOW_SECONDS = 900; // 15 min
const LOCKOUT_SECONDS = 1800; // 30 min

const MAX_NEW_KEYS_PER_HOUR = 300;

interface RateEntry {
  key: string;
  attempts: number;
  first_attempt: string;
  last_attempt: string;
  locked_until: string | null;
}

/** One line of IPv6 has 2^64 addresses, so all of them count as one. */
function getClientIp(request: Request): string {
  const ip = request.headers.get('CF-Connecting-IP') ?? request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ?? 'unknown';
  if (!ip.includes(':')) return ip;
  const [start, end] = ip.split('::').map(half => (half ? half.split(':') : []));
  const groups = end ? [...start, ...Array(Math.max(0, 8 - start.length - end.length)).fill('0'), ...end] : start;
  return `${groups.slice(0, 4).join(':')}::/64`;
}

export async function checkRateLimit(
  request: Request,
  env: Env,
  action: string,
  identifier?: string
): Promise<Response | null> {
  const ip = getClientIp(request);
  const key = `${action}:${ip}${identifier ? ':' + identifier : ''}`;

  const entry = await queryOne<RateEntry>(
    env.DB, 'SELECT * FROM rate_limits WHERE key = ?', [key]
  );

  if (entry?.locked_until) {
    const lockedUntil = new Date(entry.locked_until);
    if (lockedUntil > new Date()) {
      const retryAfter = Math.ceil((lockedUntil.getTime() - Date.now()) / 1000);
      return jsonResponse(
        { error: 'Too many attempts. Try again later.', retry_after: retryAfter },
        429
      );
    }
    await execute(env.DB, 'DELETE FROM rate_limits WHERE key = ?', [key]);
  }

  if (entry && !entry.locked_until) {
    const windowStart = new Date(entry.first_attempt);
    const windowEnd = new Date(windowStart.getTime() + WINDOW_SECONDS * 1000);
    if (new Date() > windowEnd) {
      await execute(env.DB, 'DELETE FROM rate_limits WHERE key = ?', [key]);
    }
  }

  return null;
}

export async function recordFailedAttempt(
  request: Request,
  env: Env,
  action: string,
  identifier?: string
): Promise<void> {
  const ip = getClientIp(request);
  const key = `${action}:${ip}${identifier ? ':' + identifier : ''}`;

  const entry = await queryOne<RateEntry>(
    env.DB, 'SELECT * FROM rate_limits WHERE key = ?', [key]
  );

  if (!entry) {
    // Without this, changing address would add rows without end. What is protected here also has a limit that does not depend on the address.
    if (!await withinLimit(env, 'new-keys', MAX_NEW_KEYS_PER_HOUR)) return;
    await execute(env.DB,
      `INSERT OR IGNORE INTO rate_limits (key, attempts, first_attempt, last_attempt) VALUES (?, 1, datetime('now'), datetime('now'))`,
      [key]
    );
    return;
  }

  const windowStart = new Date(entry.first_attempt);
  const windowEnd = new Date(windowStart.getTime() + WINDOW_SECONDS * 1000);

  if (new Date() > windowEnd) {
    await execute(env.DB,
      `UPDATE rate_limits SET attempts = 1, first_attempt = datetime('now'), last_attempt = datetime('now'), locked_until = NULL WHERE key = ?`,
      [key]
    );
    return;
  }

  const newAttempts = entry.attempts + 1;

  if (newAttempts >= MAX_ATTEMPTS) {
    const lockUntil = new Date(Date.now() + LOCKOUT_SECONDS * 1000).toISOString();
    await execute(env.DB,
      `UPDATE rate_limits SET attempts = ?, last_attempt = datetime('now'), locked_until = ? WHERE key = ?`,
      [newAttempts, lockUntil, key]
    );
  } else {
    await execute(env.DB,
      `UPDATE rate_limits SET attempts = ?, last_attempt = datetime('now') WHERE key = ?`,
      [newAttempts, key]
    );
  }
}

export async function clearRateLimit(
  request: Request,
  env: Env,
  action: string,
  identifier?: string
): Promise<void> {
  const ip = getClientIp(request);
  const key = `${action}:${ip}${identifier ? ':' + identifier : ''}`;
  await execute(env.DB, 'DELETE FROM rate_limits WHERE key = ?', [key]);
}

/** When the time that a key counts for began. */
const WINDOW_START = "datetime('now', CASE WHEN key LIKE 'day:%' THEN '-1 day' ELSE '-1 hour' END)";

/**
 * Counts something from every address together: the new count, or 0 when `most` would be passed. Then nothing is written, because
 * D1 counts written rows. A key that starts with "day:" counts for a day, all others for an hour. `by` counts an amount instead.
 */
export async function withinLimit(env: Env, key: string, most: number, by = 1): Promise<number> {
  if (by > most) return 0;
  const start = WINDOW_START;
  const row = await queryOne<{ attempts: number }>(
    env.DB,
    `INSERT INTO rate_limits (key, attempts) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET
       attempts = CASE WHEN first_attempt < ${start} THEN ?2 ELSE attempts + ?2 END,
       first_attempt = CASE WHEN first_attempt < ${start} THEN datetime('now') ELSE first_attempt END
     WHERE first_attempt < ${start} OR attempts + ?2 <= ?3
     RETURNING attempts`,
    [key, by, most]
  );
  return row?.attempts ?? 0;
}

/** Bytes the PCs of one account can store in a day. History is never deleted, so a family needs about two months for 100 MB. */
const PER_DAY: Record<'user' | 'it_partner', { events: number; extra: number }> = {
  user: { events: 1_000_000, extra: 200_000 },
  it_partner: { events: 25_000_000, extra: 2_000_000 },
};
/** Anyone can make family accounts, one after the other. Only for events: strangers could otherwise silence the requests and reports of every family. */
const ALL_FAMILIES_PER_DAY = 15_000_000;
/** A PC that was offline for days sends its backlog once a minute, at most 400 entries of about 550 bytes: 13 million. */
const PER_PC_PER_HOUR = 15_000_000;
/** What a row takes besides its text: ids, times and indexes. */
export const ROW_SIZE = 450;

const encoder = new TextEncoder();
export const bytesOf = (text: string) => encoder.encode(text).length;

/**
 * Whether a PC can store this much more. "extra" is a share of its own for what must arrive on a day with too many events: requests,
 * reports and attempts to get around the filter. "stopped" is a PC of an account that is suspended or denied. It still gets its settings.
 */
export async function roomFor(env: Env, device: Device, size: number, share: 'events' | 'extra' = 'events'): Promise<'yes' | 'full' | 'stopped'> {
  const account = await queryOne<Account>(env.DB, 'SELECT id, role, status FROM accounts WHERE id = ?', [device.managed_by]);
  if (account && ['suspended', 'denied'].includes(account.status)) return 'stopped';
  const limits: Record<string, number> = share === 'events' ? { [`stored:${device.id}`]: PER_PC_PER_HOUR } : {};
  if (account && account.role !== 'super_admin') limits[`day:${share}:${account.id}`] = PER_DAY[account.role][share];
  if (account?.role === 'user' && share === 'events') limits['day:families'] = ALL_FAMILIES_PER_DAY;

  // Looked at together first, so that what one of them refuses does not use up the others.
  const used = await queryAll<{ key: string; attempts: number }>(
    env.DB, `SELECT key, attempts FROM rate_limits WHERE key IN (SELECT value FROM json_each(?)) AND first_attempt >= ${WINDOW_START}`, [JSON.stringify(Object.keys(limits))]);
  if (Object.entries(limits).some(([key, most]) => (used.find(u => u.key === key)?.attempts ?? 0) + size > most)) return 'full';
  for (const [key, most] of Object.entries(limits)) if (!await withinLimit(env, key, most, size)) return 'full';
  return 'yes';
}

/** Only what no longer works. The history of a PC and the audit log stay: the owner decided so, and the privacy page says it. */
export async function cleanupExpiredEntries(env: Env): Promise<void> {
  await execute(env.DB,
    `DELETE FROM rate_limits WHERE locked_until IS NOT NULL AND datetime(locked_until) < datetime('now')`
  );
  await execute(env.DB,
    `DELETE FROM rate_limits WHERE locked_until IS NULL AND first_attempt < ${WINDOW_START}`
  );
  await execute(env.DB, "DELETE FROM sessions WHERE expires_at < datetime('now')");
  await execute(env.DB, "DELETE FROM uninstall_challenges WHERE datetime(expires_at) < datetime('now')");
  // Kept for two days, because the daily mail limit counts them.
  await execute(env.DB, "DELETE FROM email_otps WHERE created_at < datetime('now', '-2 days')");
  await execute(env.DB, "DELETE FROM password_resets WHERE created_at < datetime('now', '-2 days')");
  // Their codes are not needed for that.
  for (const table of ['email_otps', 'password_resets']) {
    await execute(env.DB, `UPDATE ${table} SET code = '' WHERE code != '' AND (used = 1 OR datetime(expires_at) < datetime('now'))`);
  }
  // A few each hour: Cloudflare's free plan allows 50 queries in one run.
  await sealOldRecovery(env, await queryAll<Device>(env.DB,
    "SELECT id, recovery_code, recovery_next_code FROM devices WHERE recovery_code NOT LIKE 'v1:%' OR recovery_next_code NOT LIKE 'v1:%' LIMIT 30"));
}
