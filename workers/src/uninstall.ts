import { Env, Device } from './types';
import { generateId, execute, queryOne } from './db';
import { changedMeanwhile, deviceAuth, jsonResponse, ownDevice, ownNow, randomCode } from './middleware';
import { getClientIp, logAudit } from './audit';
import { checkRateLimit, recordFailedAttempt, roomFor, ROW_SIZE, withinLimit } from './ratelimit';
import { hashPin } from './pin';
import { codeFits, codeHash, openRecovery, sealOldRecovery, sealRecovery } from './codes';

const MAX_TRIES_PER_HOUR = 30;
const MAX_NEW_CODES_PER_HOUR = 10;

export async function createUninstallCode(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { device } = owned;

  const id = generateId();
  const code = randomCode(8);
  const expiresAt = new Date(Date.now() + 3600000).toISOString();

  const own = ownNow(owned.account);
  const [, saved] = await env.DB.batch([
    env.DB.prepare(`UPDATE uninstall_challenges SET used = 1 WHERE device_id = ? AND used = 0 AND device_id IN (${own.sql})`).bind(device.id, ...own.params),
    env.DB.prepare(`INSERT INTO uninstall_challenges (id, device_id, challenge_code, response_code, expires_at) SELECT ?, ?, ?, '', ? WHERE ? IN (${own.sql})`)
      .bind(id, device.id, await codeHash(env, 'uninstall', id, code), expiresAt, device.id, ...own.params),
  ]);
  if (!saved.meta.changes) return changedMeanwhile();

  await logAudit(env, 'uninstall_code_created', {
    accountId: owned.account.id, targetType: 'device', targetId: device.id, details: JSON.stringify({ name: device.name }), ip: getClientIp(request),
  });

  return jsonResponse({ code, expires_at: expiresAt }, 201);
}

export async function redeemUninstallCode(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const limited = await checkRateLimit(request, env, 'uninstall', device.id);
  if (limited) return limited;
  // From every address together, because the limit above can be passed by changing address.
  if (!await withinLimit(env, `uninstall:${device.id}`, MAX_TRIES_PER_HOUR)) return jsonResponse({ error: 'Too many attempts. Try again in an hour.' }, 429);

  const { code } = await request.json<{ code?: string }>();
  const open = await queryOne<{ id: string; code: string }>(
    env.DB,
    "SELECT id, challenge_code AS code FROM uninstall_challenges WHERE device_id = ? AND used = 0 AND datetime(expires_at) > datetime('now') ORDER BY rowid DESC LIMIT 1",
    [device.id]
  );
  const ok = !!open && await codeFits(env, 'uninstall', open, String(code ?? ''))
    // Asked again here: it works once, and not after someone else took charge.
    && (await execute(env.DB, "UPDATE uninstall_challenges SET used = 1, challenge_code = '' WHERE id = ? AND used = 0", [open.id])).meta.changes > 0;

  if (ok || await roomFor(env, device, ROW_SIZE, 'extra') === 'yes') {
    await execute(
      env.DB,
      'INSERT INTO activity_log (id, device_id, event_type) VALUES (?, ?, ?)',
      [generateId(), device.id, ok ? 'uninstall_authorized' : 'uninstall_attempt']
    );
  }
  if (!ok) {
    await recordFailedAttempt(request, env, 'uninstall', device.id);
    return jsonResponse({ error: 'Wrong or expired uninstall code' }, 403);
  }
  return jsonResponse({ authorized: true });
}

/** No I, L, O or U, which are easily misread. The PC takes these for 1 and 0. */
const LETTERS = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/** 100 random bits, so nobody can find it from the hash on the PC. */
function newRecoveryCode(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(20)), b => LETTERS[b & 31]).join('');
}

/**
 * The hash this PC must keep, given what it says it has. A code is replaced once it was used, or an hour after
 * someone looked at it. The old one stays valid, here and there, until the PC confirms the new one: it may lose
 * its internet in between.
 */
export async function recoveryHash(env: Env, device: Device, has: string | null, used: boolean): Promise<string | null> {
  if (has && has === device.recovery_next_hash) {
    await execute(env.DB,
      `UPDATE devices SET recovery_shown_at = CASE WHEN recovery_hash IS NULL THEN recovery_shown_at END,
         recovery_code = recovery_next_code, recovery_hash = recovery_next_hash, recovery_next_code = NULL, recovery_next_hash = NULL
       WHERE id = ? AND recovery_next_hash = ?`, [device.id, has]);
    return has;
  }
  const seen = !!device.recovery_shown_at && Date.now() - Date.parse(device.recovery_shown_at) > 3600000;
  if (has && has === device.recovery_hash && !used && !seen) return has;
  if (device.recovery_next_hash) return device.recovery_next_hash;
  // A real PC needs a new one once in a while. Until then the one it has stays, also on a server without its secret: the settings must still arrive.
  if (!env.JWT_SECRET || !await withinLimit(env, `recovery:${device.id}`, MAX_NEW_CODES_PER_HOUR)) return device.recovery_hash;

  if (used) {
    await execute(env.DB, "INSERT INTO activity_log (id, device_id, event_type, details) VALUES (?, ?, 'uninstall_authorized', ?)",
      [generateId(), device.id, JSON.stringify({ message: 'With the recovery code' })]);
  }
  const code = newRecoveryCode();
  await execute(env.DB, 'UPDATE devices SET recovery_next_code = ?, recovery_next_hash = ? WHERE id = ? AND recovery_next_hash IS NULL',
    [await sealRecovery(env, device.id, code), await hashPin(code), device.id]);
  // Another sync at the same moment may have been first.
  const now = await queryOne<Device>(env.DB, 'SELECT recovery_next_hash FROM devices WHERE id = ?', [device.id]);
  return now?.recovery_next_hash ?? null;
}

export async function showRecoveryCode(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  await sealOldRecovery(env, [owned.device]);
  // One statement, so that the code that is shown is also the one that gets replaced.
  // The earliest time stays: a code that has to be replaced, because someone else took charge, gets no new hour by being looked at.
  const own = ownNow(owned.account);
  const now = new Date().toISOString();
  const shown = await queryOne<Device>(env.DB,
    `UPDATE devices SET recovery_shown_at = MIN(COALESCE(recovery_shown_at, ?), ?) WHERE id = ? AND COALESCE(recovery_code, recovery_next_code) IS NOT NULL
     AND id IN (${own.sql}) RETURNING recovery_code, recovery_next_code, recovery_shown_at`, [now, now, deviceId, ...own.params]);
  if (!shown) return jsonResponse({ error: 'This PC has no recovery code yet.' }, 409);

  const code = await openRecovery(env, deviceId, (shown.recovery_code ?? shown.recovery_next_code)!);
  if (!code) {
    // The server's secret was changed. The old time makes the next sync replace the code, see recoveryHash().
    await execute(env.DB, "UPDATE devices SET recovery_shown_at = '1970-01-01T00:00:00.000Z' WHERE id = ?", [deviceId]);
    return jsonResponse({ error: 'The server can no longer read this code. The PC gets a new one the next time it is online. Try again after that.' }, 409);
  }

  await logAudit(env, 'recovery_code_shown', {
    accountId: owned.account.id, targetType: 'device', targetId: deviceId, details: JSON.stringify({ name: owned.device.name }), ip: getClientIp(request),
  });
  return jsonResponse({ code: code.match(/.{4}/g)!.join('-'), confirmed: !!shown.recovery_code,
    // The PC gets another one with its next sync, for example because someone else took charge.
    ...(Date.now() - Date.parse(shown.recovery_shown_at!) > 3600000 && { ends_soon: true }) });
}
