import { Env, Device, DevicePause } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { adminAuth, deviceAuth, jsonResponse } from './middleware';

const encoder = new TextEncoder();

async function hashPin(pin: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(pin),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const hash = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  const saltB64 = btoa(String.fromCharCode(...salt));
  const hashB64 = btoa(String.fromCharCode(...new Uint8Array(hash)));
  return `${saltB64}:${hashB64}`;
}

async function verifyPin(pin: string, stored: string): Promise<boolean> {
  const [saltB64, hashB64] = stored.split(':');
  const salt = Uint8Array.from(atob(saltB64), c => c.charCodeAt(0));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(pin),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const hash = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  const computedB64 = btoa(String.fromCharCode(...new Uint8Array(hash)));
  return computedB64 === hashB64;
}

export async function setPin(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  const body = await request.json<{
    pin?: string;
    max_pause_minutes?: number;
    pin_permissions?: string | string[];
  }>();

  const updates: string[] = [];
  const params: unknown[] = [];

  if (body.pin) {
    if (body.pin.length < 4) {
      return jsonResponse({ error: 'PIN must be at least 4 characters' }, 400);
    }
    const pinHash = await hashPin(body.pin);
    updates.push('pin_hash = ?');
    params.push(pinHash);
  }

  if (body.max_pause_minutes !== undefined) {
    updates.push('max_pause_minutes = ?');
    params.push(body.max_pause_minutes);
  }

  if (body.pin_permissions !== undefined) {
    updates.push('pin_permissions = ?');
    const perms = typeof body.pin_permissions === 'string' ? body.pin_permissions : JSON.stringify(body.pin_permissions);
    params.push(perms);
  }

  if (updates.length === 0) {
    return jsonResponse({ error: 'No fields to update' }, 400);
  }

  params.push(deviceId);
  await execute(env.DB, `UPDATE devices SET ${updates.join(', ')} WHERE id = ?`, params);

  return jsonResponse({ success: true });
}

export async function verifyDevicePin(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  if (!device.pin_hash) {
    return jsonResponse({ error: 'No PIN configured' }, 400);
  }

  const body = await request.json<{ pin: string }>();
  if (!body.pin) {
    return jsonResponse({ error: 'PIN required' }, 400);
  }

  const valid = await verifyPin(body.pin, device.pin_hash);
  if (!valid) {
    return jsonResponse({ error: 'Invalid PIN' }, 401);
  }

  return jsonResponse({
    valid: true,
    permissions: JSON.parse(device.pin_permissions),
    max_pause_minutes: device.max_pause_minutes,
  });
}

export async function createPause(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const body = await request.json<{ pin: string; minutes: number }>();
  if (!body.pin || !body.minutes) {
    return jsonResponse({ error: 'PIN and minutes required' }, 400);
  }

  if (!device.pin_hash) {
    return jsonResponse({ error: 'No PIN configured' }, 400);
  }

  const valid = await verifyPin(body.pin, device.pin_hash);
  if (!valid) {
    return jsonResponse({ error: 'Invalid PIN' }, 401);
  }

  const permissions: string[] = JSON.parse(device.pin_permissions);
  if (!permissions.includes('pause')) {
    return jsonResponse({ error: 'Pause not permitted' }, 403);
  }

  if (device.max_pause_minutes > 0 && body.minutes > device.max_pause_minutes) {
    return jsonResponse({ error: `Maximum pause is ${device.max_pause_minutes} minutes` }, 400);
  }

  const activePause = await queryOne<DevicePause>(
    env.DB,
    "SELECT * FROM device_pauses WHERE device_id = ? AND cancelled = 0 AND expires_at > datetime('now')",
    [device.id]
  );
  if (activePause) {
    return jsonResponse({ error: 'Already paused' }, 409);
  }

  const id = generateId();
  const expiresAt = new Date(Date.now() + body.minutes * 60000).toISOString();

  await execute(
    env.DB,
    'INSERT INTO device_pauses (id, device_id, expires_at, created_by) VALUES (?, ?, ?, ?)',
    [id, device.id, expiresAt, 'pin']
  );

  return jsonResponse({ id, device_id: device.id, expires_at: expiresAt }, 201);
}

export async function getPauseStatus(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const pause = await queryOne<DevicePause>(
    env.DB,
    "SELECT * FROM device_pauses WHERE device_id = ? AND cancelled = 0 AND expires_at > datetime('now') ORDER BY expires_at DESC LIMIT 1",
    [device.id]
  );

  return jsonResponse({
    is_paused: !!pause,
    pause: pause ?? null,
  });
}
