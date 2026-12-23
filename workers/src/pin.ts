import { Env, Account, Device } from './types';
import { generateId, queryOne, execute } from './db';
import { adminAuth, jsonResponse } from './middleware';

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
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-512' },
    keyMaterial,
    512
  );
  const saltB64 = btoa(String.fromCharCode(...salt));
  const hashB64 = btoa(String.fromCharCode(...new Uint8Array(hash)));
  return `sha512:${saltB64}:${hashB64}`;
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

async function ownedDevice(env: Env, account: Account, deviceId: string): Promise<Device | Response> {
  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);
  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }
  return device;
}

async function recordPause(env: Env, device: Device, account: Account, expiresAt: string, cancelled: boolean): Promise<void> {
  await env.DB.batch([
    env.DB.prepare('INSERT INTO device_pauses (id, device_id, expires_at, cancelled, created_by) VALUES (?, ?, ?, ?, ?)')
      .bind(generateId(), device.id, expiresAt, cancelled ? 1 : 0, account.id),
    env.DB.prepare('INSERT INTO activity_log (id, device_id, event_type, details) VALUES (?, ?, ?, ?)')
      .bind(generateId(), device.id, cancelled ? 'resume_requested' : 'pause_requested', JSON.stringify({ expires_at: expiresAt })),
  ]);
}

export async function pauseDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const device = await ownedDevice(env, auth.account, deviceId);
  if (device instanceof Response) return device;

  const { minutes } = await request.json<{ minutes: number }>();
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
    return jsonResponse({ error: 'minutes must be a whole number from 1 to 1440' }, 400);
  }

  const expiresAt = new Date(Date.now() + minutes * 60000).toISOString();
  await recordPause(env, device, auth.account, expiresAt, false);
  return jsonResponse({ expires_at: expiresAt }, 201);
}

export async function resumeDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const device = await ownedDevice(env, auth.account, deviceId);
  if (device instanceof Response) return device;

  await recordPause(env, device, auth.account, new Date().toISOString(), true);
  return jsonResponse({ success: true });
}
