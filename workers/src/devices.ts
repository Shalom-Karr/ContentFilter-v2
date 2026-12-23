import { Env, Account, Device } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { adminAuth, deviceAuth, roleGuard, jsonResponse } from './middleware';

export async function dashboardStats(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const ownerFilter = account.role === 'super_admin' ? '' : ' WHERE managed_by = ?';
  const ownerParams = account.role === 'super_admin' ? [] : [account.id];

  const totalResult = await queryOne<{ count: number }>(
    env.DB, `SELECT COUNT(*) as count FROM devices${ownerFilter}`, ownerParams
  );
  const activeResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM devices WHERE last_heartbeat > datetime('now', '-5 minutes')${account.role !== 'super_admin' ? ' AND managed_by = ?' : ''}`,
    ownerParams
  );

  const deviceSubquery = account.role === 'super_admin'
    ? ''
    : ' AND device_id IN (SELECT id FROM devices WHERE managed_by = ?)';
  const blockedResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM activity_log WHERE event_type = 'blocked' AND created_at > datetime('now', '-1 day')${deviceSubquery}`,
    ownerParams
  );
  const unblockResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM unblock_requests WHERE status = 'pending'${account.role !== 'super_admin' ? ' AND device_id IN (SELECT id FROM devices WHERE managed_by = ?)' : ''}`,
    ownerParams
  );

  return jsonResponse({
    total_devices: totalResult?.count ?? 0,
    active_devices: activeResult?.count ?? 0,
    blocked_today: blockedResult?.count ?? 0,
    pending_unblocks: unblockResult?.count ?? 0,
  });
}

export async function listDevices(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  let devices: Device[];
  if (account.role === 'super_admin') {
    devices = await queryAll<Device>(env.DB, 'SELECT * FROM devices ORDER BY created_at DESC');
  } else {
    devices = await queryAll<Device>(
      env.DB,
      'SELECT * FROM devices WHERE managed_by = ? ORDER BY created_at DESC',
      [account.id]
    );
  }

  return jsonResponse(devices.map(d => ({
    ...d,
    pin_permissions: JSON.parse(d.pin_permissions),
    settings: JSON.parse(d.settings),
    pin_hash: undefined,
  })));
}

export async function createDevice(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const body = await request.json<{ device_id: string; name: string; settings?: Record<string, unknown> }>();
  if (!body.device_id || !body.name) {
    return jsonResponse({ error: 'device_id and name required' }, 400);
  }

  const existing = await queryOne<Device>(
    env.DB,
    'SELECT id FROM devices WHERE device_id = ?',
    [body.device_id]
  );
  if (existing) {
    return jsonResponse({ error: 'Device ID already registered' }, 409);
  }

  const id = generateId();
  const activationKey = generateActivationKey();
  await execute(
    env.DB,
    `INSERT INTO devices (id, device_id, name, managed_by, settings, activation_key) VALUES (?, ?, ?, ?, ?, ?)`,
    [id, body.device_id, body.name, account.id, JSON.stringify(body.settings ?? {}), activationKey]
  );

  return jsonResponse({ id, device_id: body.device_id, name: body.name, managed_by: account.id, activation_key: activationKey }, 201);
}

function generateActivationKey(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export async function activateDevice(request: Request, env: Env): Promise<Response> {
  const body = await request.json<{ activation_key: string; hostname?: string }>();
  if (!body.activation_key) {
    return jsonResponse({ error: 'activation_key required' }, 400);
  }

  const device = await queryOne<Device & { activation_key?: string; managed_by: string }>(
    env.DB,
    'SELECT * FROM devices WHERE activation_key = ?',
    [body.activation_key]
  );

  if (!device) {
    return jsonResponse({ error: 'Invalid activation key' }, 404);
  }

  if (body.hostname) {
    await execute(
      env.DB,
      "UPDATE devices SET activation_key = NULL, last_heartbeat = datetime('now') WHERE id = ?",
      [device.id]
    );
  } else {
    await execute(
      env.DB,
      'UPDATE devices SET activation_key = NULL WHERE id = ?',
      [device.id]
    );
  }

  await execute(
    env.DB,
    "INSERT INTO activity_log (id, device_id, event_type, details) VALUES (?, ?, 'device_activated', ?)",
    [generateId(), device.id, JSON.stringify({ hostname: body.hostname ?? 'unknown' })]
  );

  return jsonResponse({
    device_id: device.device_id,
    account_id: device.managed_by,
  });
}

export async function getDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  return jsonResponse({
    ...device,
    pin_permissions: JSON.parse(device.pin_permissions),
    settings: JSON.parse(device.settings),
    pin_hash: undefined,
  });
}

export async function updateDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  const body = await request.json<{
    name?: string;
    max_pause_minutes?: number;
    pin_permissions?: string[];
    settings?: Record<string, unknown>;
  }>();

  const updates: string[] = [];
  const params: unknown[] = [];

  if (body.name !== undefined) {
    updates.push('name = ?');
    params.push(body.name);
  }
  if (body.max_pause_minutes !== undefined) {
    updates.push('max_pause_minutes = ?');
    params.push(body.max_pause_minutes);
  }
  if (body.pin_permissions !== undefined) {
    updates.push('pin_permissions = ?');
    params.push(JSON.stringify(body.pin_permissions));
  }
  if (body.settings !== undefined) {
    updates.push('settings = ?');
    params.push(JSON.stringify(body.settings));
  }

  if (updates.length === 0) {
    return jsonResponse({ error: 'No fields to update' }, 400);
  }

  params.push(deviceId);
  await execute(env.DB, `UPDATE devices SET ${updates.join(', ')} WHERE id = ?`, params);

  return jsonResponse({ success: true });
}

export async function deleteDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  await execute(env.DB, 'DELETE FROM devices WHERE id = ?', [deviceId]);
  return jsonResponse({ success: true });
}

export async function heartbeat(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  await execute(
    env.DB,
    "UPDATE devices SET last_heartbeat = datetime('now') WHERE id = ?",
    [device.id]
  );

  return jsonResponse({ status: 'ok' });
}

export async function syncConfig(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const pauses = await queryAll(
    env.DB,
    "SELECT * FROM device_pauses WHERE device_id = ? AND cancelled = 0 AND expires_at > datetime('now')",
    [device.id]
  );

  const blocklist = await queryAll(
    env.DB,
    'SELECT category, domain FROM blocklist_entries'
  );

  const approvedDomains = await queryAll(
    env.DB,
    "SELECT domain FROM unblock_requests WHERE device_id = ? AND status = 'approved'",
    [device.id]
  );

  return jsonResponse({
    settings: JSON.parse(device.settings),
    pin_permissions: JSON.parse(device.pin_permissions),
    max_pause_minutes: device.max_pause_minutes,
    is_paused: pauses.length > 0,
    pause: pauses[0] ?? null,
    blocklist,
    approved_domains: approvedDomains.map((d: any) => d.domain),
  });
}

export async function uploadLogs(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const body = await request.json<{ logs: { event_type: string; details?: string; timestamp?: string }[] }>();
  if (!Array.isArray(body.logs)) {
    return jsonResponse({ error: 'logs array required' }, 400);
  }

  const stmt = env.DB.prepare(
    'INSERT INTO activity_log (id, device_id, event_type, details, created_at) VALUES (?, ?, ?, ?, ?)'
  );
  const batch = body.logs.map(log =>
    stmt.bind(generateId(), device.id, log.event_type, log.details ?? null, log.timestamp ?? new Date().toISOString())
  );

  if (batch.length > 0) {
    await env.DB.batch(batch);
  }

  return jsonResponse({ received: batch.length });
}

export async function listAllLogs(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const url = new URL(request.url);
  const limit = Math.min(parseInt(url.searchParams.get('limit') ?? '50', 10), 200);
  const offset = parseInt(url.searchParams.get('offset') ?? '0', 10);
  const deviceId = url.searchParams.get('device_id');
  const eventType = url.searchParams.get('event_type');

  let where = '';
  const params: unknown[] = [];

  if (account.role !== 'super_admin') {
    where += ' AND a.device_id IN (SELECT id FROM devices WHERE managed_by = ?)';
    params.push(account.id);
  }
  if (deviceId) {
    where += ' AND a.device_id = ?';
    params.push(deviceId);
  }
  if (eventType) {
    where += ' AND a.event_type = ?';
    params.push(eventType);
  }

  const logs = await queryAll(
    env.DB,
    `SELECT a.*, d.name as device_name FROM activity_log a LEFT JOIN devices d ON a.device_id = d.id WHERE 1=1${where} ORDER BY a.created_at DESC LIMIT ? OFFSET ?`,
    [...params, limit, offset]
  );

  return jsonResponse(logs);
}

export async function getDeviceLogs(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  const url = new URL(request.url);
  const limit = parseInt(url.searchParams.get('limit') ?? '100', 10);
  const offset = parseInt(url.searchParams.get('offset') ?? '0', 10);

  const logs = await queryAll(
    env.DB,
    'SELECT * FROM activity_log WHERE device_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?',
    [deviceId, limit, offset]
  );

  return jsonResponse(logs);
}
