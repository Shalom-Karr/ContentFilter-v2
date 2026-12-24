import { Env, Account, Device } from './types';
import { generateId, execute } from './db';
import { jsonResponse, ownDevice } from './middleware';
import { getClientIp, logAudit } from './audit';

/** Pausing is the only thing a PIN can do. */
const pinPermissions = (value: unknown) => (Array.isArray(value) && value.includes('pause') ? ['pause'] : []);

const encoder = new TextEncoder();

/** What is wrong with a PIN or longest pause, in words for the manager. The PC's own field takes 4 to 8 digits. */
export function pinProblem({ pin, max_pause_minutes: longest }: { pin?: unknown; max_pause_minutes?: unknown }): string | null {
  if (pin && !/^\d{4,8}$/.test(String(pin))) return 'The PIN must be 4 to 8 digits';
  if (longest !== undefined && !(Number.isInteger(longest) && (longest as number) >= 0 && (longest as number) <= 1440)) {
    return 'The longest pause must be 0 to 1440 minutes';
  }
  return null;
}

export async function hashPin(pin: string): Promise<string> {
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

  const problem = pinProblem(body);
  if (problem) return jsonResponse({ error: problem }, 400);

  if (body.pin) {
    const pinHash = await hashPin(body.pin);
    updates.push('pin_hash = ?');
    params.push(pinHash);
  }

  if (body.max_pause_minutes !== undefined) {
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
  await audited(env, request, owned, 'pin_changed', { changed: updates.map(u => u.split(' ')[0]) });

  return jsonResponse({ success: true });
}

function audited(env: Env, request: Request, { account, device }: { account: Account; device: Device }, action: string, more: object): Promise<void> {
  return logAudit(env, action, {
    accountId: account.id, targetType: 'device', targetId: device.id, details: JSON.stringify({ name: device.name, ...more }), ip: getClientIp(request),
  });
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
  if (!device.last_heartbeat) return jsonResponse({ error: 'The filter is not installed on this PC yet.' }, 409);

  const { minutes } = await request.json<{ minutes: number }>();
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 1440) {
    return jsonResponse({ error: 'minutes must be a whole number from 1 to 1440' }, 400);
  }

  const expiresAt = new Date(Date.now() + minutes * 60000).toISOString();
  await recordPause(env, device, account, expiresAt, false);
  await audited(env, request, owned, 'filter_paused', { minutes });
  return jsonResponse({ expires_at: expiresAt }, 201);
}

export async function resumeDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { account, device } = owned;

  await recordPause(env, device, account, new Date().toISOString(), true);
  await audited(env, request, owned, 'filter_resumed', {});
  return jsonResponse({ success: true });
}
