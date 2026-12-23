import { Env, Device } from './types';
import { generateId, queryOne, execute } from './db';
import { adminAuth, deviceAuth, jsonResponse } from './middleware';
import { checkRateLimit, recordFailedAttempt } from './ratelimit';

function generateCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(4));
  const num = new DataView(bytes.buffer).getUint32(0) % 100000000;
  return num.toString().padStart(8, '0');
}

export async function createUninstallCode(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  const code = generateCode();
  const expiresAt = new Date(Date.now() + 3600000).toISOString();

  await env.DB.batch([
    env.DB.prepare('UPDATE uninstall_challenges SET used = 1 WHERE device_id = ? AND used = 0').bind(device.id),
    env.DB.prepare("INSERT INTO uninstall_challenges (id, device_id, challenge_code, response_code, expires_at) VALUES (?, ?, ?, '', ?)")
      .bind(generateId(), device.id, code, expiresAt),
  ]);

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
