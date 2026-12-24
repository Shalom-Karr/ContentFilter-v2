import { Env } from './types';
import { generateId, execute } from './db';
import { deviceAuth, jsonResponse, ownDevice, randomCode } from './middleware';
import { getClientIp, logAudit } from './audit';
import { checkRateLimit, recordFailedAttempt } from './ratelimit';

export async function createUninstallCode(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { device } = owned;

  const code = randomCode(8);
  const expiresAt = new Date(Date.now() + 3600000).toISOString();

  await env.DB.batch([
    env.DB.prepare('UPDATE uninstall_challenges SET used = 1 WHERE device_id = ? AND used = 0').bind(device.id),
    env.DB.prepare("INSERT INTO uninstall_challenges (id, device_id, challenge_code, response_code, expires_at) VALUES (?, ?, ?, '', ?)")
      .bind(generateId(), device.id, code, expiresAt),
  ]);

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

  const { code } = await request.json<{ code?: string }>();
  const redeemed = await execute(
    env.DB,
    "UPDATE uninstall_challenges SET used = 1 WHERE device_id = ? AND challenge_code = ? AND used = 0 AND datetime(expires_at) > datetime('now')",
    [device.id, String(code ?? '')]
  );
  const ok = redeemed.meta.changes > 0;

  await execute(
    env.DB,
    'INSERT INTO activity_log (id, device_id, event_type) VALUES (?, ?, ?)',
    [generateId(), device.id, ok ? 'uninstall_authorized' : 'uninstall_attempt']
  );
  if (!ok) {
    await recordFailedAttempt(request, env, 'uninstall', device.id);
    return jsonResponse({ error: 'Wrong or expired uninstall code' }, 403);
  }
  return jsonResponse({ authorized: true });
}
