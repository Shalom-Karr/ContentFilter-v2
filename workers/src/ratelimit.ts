import { Env } from './types';
import { queryOne, execute } from './db';
import { jsonResponse } from './middleware';

const MAX_ATTEMPTS = 5;
const WINDOW_SECONDS = 900; // 15 min
const LOCKOUT_SECONDS = 1800; // 30 min

interface RateEntry {
  key: string;
  attempts: number;
  first_attempt: string;
  last_attempt: string;
  locked_until: string | null;
}

function getClientIp(request: Request): string {
  return request.headers.get('CF-Connecting-IP') ??
    request.headers.get('X-Forwarded-For')?.split(',')[0]?.trim() ??
    'unknown';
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
    await execute(env.DB,
      `INSERT INTO rate_limits (key, attempts, first_attempt, last_attempt) VALUES (?, 1, datetime('now'), datetime('now'))`,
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

/** Counts an attempt at one account or code from every address together, and says how many there were this hour. `by` counts an amount instead. */
export async function countAttempt(env: Env, key: string, by = 1): Promise<number> {
  const row = await queryOne<{ attempts: number }>(
    env.DB,
    `INSERT INTO rate_limits (key, attempts) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET
       attempts = CASE WHEN first_attempt < datetime('now', '-1 hour') THEN ?2 ELSE attempts + ?2 END,
       first_attempt = CASE WHEN first_attempt < datetime('now', '-1 hour') THEN datetime('now') ELSE first_attempt END
     RETURNING attempts`,
    [key, by]
  );
  return row?.attempts ?? Infinity;
}

/** Only what no longer works. The history of a PC and the audit log stay: the owner decided so, and the privacy page says it. */
export async function cleanupExpiredEntries(env: Env): Promise<void> {
  await execute(env.DB,
    `DELETE FROM rate_limits WHERE locked_until IS NOT NULL AND datetime(locked_until) < datetime('now')`
  );
  await execute(env.DB,
    `DELETE FROM rate_limits WHERE locked_until IS NULL AND first_attempt < datetime('now', '-1 hour')`
  );
  await execute(env.DB, "DELETE FROM sessions WHERE expires_at < datetime('now')");
  await execute(env.DB, "DELETE FROM uninstall_challenges WHERE datetime(expires_at) < datetime('now')");
  // Kept for two days, because the daily mail limit counts them.
  await execute(env.DB, "DELETE FROM email_otps WHERE created_at < datetime('now', '-2 days')");
  await execute(env.DB, "DELETE FROM password_resets WHERE created_at < datetime('now', '-2 days')");
}
