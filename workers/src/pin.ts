import { Env, Account, Device } from './types';
import { generateId, execute } from './db';
import { jsonResponse, ownDevice } from './middleware';

/** Pausing is the only thing a PIN can do. */
const pinPermissions = (value: unknown) => (Array.isArray(value) && value.includes('pause') ? ['pause'] : []);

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
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;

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
    if (!Number.isInteger(body.max_pause_minutes) || body.max_pause_minutes < 0 || body.max_pause_minutes > 1440) {
      return jsonResponse({ error: 'The longest pause must be 0 to 1440 minutes' }, 400);
    }
    updates.push('max_pause_minutes = ?');
    params.push(body.max_pause_minutes);
  }

  if (body.pin_permissions !== undefined) {
    let asked: unknown = body.pin_permissions;
    if (typeof asked === 'string') {
      // Older pages send the list as text. Text that is not a list is the caller's mistake, not a server error.
      try { asked = JSON.parse(asked); } catch { return jsonResponse({ error: 'pin_permissions must be a list' }, 400); }
    }
    updates.push('pin_permissions = ?');
    params.push(JSON.stringify(pinPermissions(asked)));
  }

  if (updates.length === 0) {
    return jsonResponse({ error: 'No fields to update' }, 400);
  }

  params.push(deviceId);
  await execute(env.DB, `UPDATE devices SET ${updates.join(', ')} WHERE id = ?`, params);

  return jsonResponse({ success: true });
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
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { account, device } = owned;

  const { minutes } = await request.json<{ minutes: number }>();
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
    return jsonResponse({ error: 'minutes must be a whole number from 1 to 1440' }, 400);
  }

  const expiresAt = new Date(Date.now() + minutes * 60000).toISOString();
  await recordPause(env, device, account, expiresAt, false);
  return jsonResponse({ expires_at: expiresAt }, 201);
}

export async function resumeDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { account, device } = owned;

  await recordPause(env, device, account, new Date().toISOString(), true);
  return jsonResponse({ success: true });
}
