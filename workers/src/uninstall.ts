import { Env, Device, UninstallChallenge } from './types';
import { generateId, queryOne, execute } from './db';
import { adminAuth, jsonResponse } from './middleware';

const encoder = new TextEncoder();

function generateCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(4));
  const num = new DataView(bytes.buffer).getUint32(0) % 100000000;
  return num.toString().padStart(8, '0');
}

async function computeResponse(challenge: string, deviceId: string, secret: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const data = `${challenge}:${deviceId}`;
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
  const num = new DataView(sig).getUint32(0) % 100000000;
  return num.toString().padStart(8, '0');
}

export async function generateChallenge(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  const challengeCode = generateCode();
  const responseCode = await computeResponse(challengeCode, device.device_id, env.JWT_SECRET);
  const expiresAt = new Date(Date.now() + 3600000).toISOString();
  const id = generateId();

  await execute(
    env.DB,
    'INSERT INTO uninstall_challenges (id, device_id, challenge_code, response_code, expires_at) VALUES (?, ?, ?, ?, ?)',
    [id, device.id, challengeCode, responseCode, expiresAt]
  );

  return jsonResponse({
    id,
    challenge_code: challengeCode,
    expires_at: expiresAt,
  }, 201);
}

export async function verifyChallenge(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  const body = await request.json<{ challenge_id: string; response_code: string }>();
  if (!body.challenge_id || !body.response_code) {
    return jsonResponse({ error: 'challenge_id and response_code required' }, 400);
  }

  const challenge = await queryOne<UninstallChallenge>(
    env.DB,
    "SELECT * FROM uninstall_challenges WHERE id = ? AND device_id = ? AND used = 0 AND datetime(expires_at) > datetime('now')",
    [body.challenge_id, device.id]
  );
  if (!challenge) {
    return jsonResponse({ error: 'Challenge not found or expired' }, 404);
  }

  if (body.response_code !== challenge.response_code) {
    return jsonResponse({ error: 'Invalid response code' }, 401);
  }

  await execute(env.DB, 'UPDATE uninstall_challenges SET used = 1 WHERE id = ?', [challenge.id]);

  return jsonResponse({ valid: true, message: 'Uninstall authorized' });
}
