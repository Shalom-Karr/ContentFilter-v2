import { Env, Account, Device } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { adminAuth, deviceAuth, jsonResponse, sha256Hex } from './middleware';
import { buildPolicy } from './policy';
import { takeCommands } from './commands';
import { UPDATE_EVENTS } from './updates';
import { getClientIp, logAudit } from './audit';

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
    update_state: d.update_state ? JSON.parse(d.update_state) : null,
    pin_permissions: JSON.parse(d.pin_permissions),
    settings: JSON.parse(d.settings),
    pin_hash: undefined,
    token_hash: undefined,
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
  const activationKey = randomHex(16);
  await execute(
    env.DB,
    `INSERT INTO devices (id, device_id, name, managed_by, settings, activation_key) VALUES (?, ?, ?, ?, ?, ?)`,
    [id, body.device_id, body.name, account.id, JSON.stringify(body.settings ?? {}), activationKey]
  );

  return jsonResponse({ id, device_id: body.device_id, name: body.name, managed_by: account.id, activation_key: activationKey }, 201);
}

function randomHex(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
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

  const deviceToken = randomHex(32);
  const claimed = await execute(
    env.DB,
    "UPDATE devices SET activation_key = NULL, token_hash = ?, last_heartbeat = datetime('now') WHERE id = ? AND activation_key = ?",
    [await sha256Hex(deviceToken), device.id, body.activation_key]
  );
  if (!claimed.meta.changes) {
    return jsonResponse({ error: 'Invalid activation key' }, 404);
  }

  await execute(
    env.DB,
    "INSERT INTO activity_log (id, device_id, event_type, details) VALUES (?, ?, 'device_activated', ?)",
    [generateId(), device.id, JSON.stringify({ hostname: body.hostname ?? 'unknown' })]
  );

  return jsonResponse({
    device_id: device.device_id,
    account_id: device.managed_by,
    device_token: deviceToken,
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

  const { revision, policy, pause } = await buildPolicy(env, device);
  return jsonResponse({
    ...device,
    pin_permissions: JSON.parse(device.pin_permissions),
    settings: { ...JSON.parse(device.settings), categories: policy.categories },
    pin_hash: undefined,
    token_hash: undefined,
    policy_applied: device.applied_revision === revision,
    paused_until: pause?.expires_at ?? null,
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
    watch_only?: boolean;
  }>();

  // Older versions would keep blocking while the dashboard says they do not.
  if (body.watch_only === true && (device.agent_version ?? '').localeCompare('0.5.0', undefined, { numeric: true }) < 0) {
    return jsonResponse({ error: 'Needs filter version 0.5.0. Update this PC first.' }, 409);
  }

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
  let settings = 'settings';
  if (body.settings !== undefined) {
    // These two are not changed here, so a page opened earlier cannot take an update request back or end protection.
    settings = "json_set(?, '$.update_requested', json_extract(settings, '$.update_requested'), '$.watch_only', json(settings -> '$.watch_only'))";
    params.push(JSON.stringify(body.settings));
  }
  if (typeof body.watch_only === 'boolean') {
    settings = `json_set(${settings}, '$.watch_only', json(?))`;
    params.push(String(body.watch_only));
  }
  if (settings !== 'settings') updates.push(`settings = ${settings}`);

  if (updates.length === 0) {
    return jsonResponse({ error: 'No fields to update' }, 400);
  }

  params.push(deviceId);
  await execute(env.DB, `UPDATE devices SET ${updates.join(', ')} WHERE id = ?`, params);

  const watch = body.watch_only;
  if (typeof watch === 'boolean' && watch !== (JSON.parse(device.settings || '{}').watch_only === true)) {
    await logAudit(env, watch ? 'watch_only_on' : 'watch_only_off', {
      accountId: account.id, targetType: 'device', targetId: device.id, details: JSON.stringify({ name: device.name }), ip: getClientIp(request),
    });
  }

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

export async function syncConfig(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const body = await request.json<{ applied_revision?: string; version?: string; take_commands?: boolean; unprotected?: boolean | null }>();
  const applied = body.applied_revision || null;
  const version = /^\d+\.\d+\.\d+$/.test(body.version ?? '') ? body.version : null;

  if (version && version !== device.agent_version) {
    await execute(env.DB, 'UPDATE devices SET agent_version = ? WHERE id = ?', [version, device.id]);
  }

  if (typeof body.unprotected === 'boolean' && Number(body.unprotected) !== device.unprotected) {
    await execute(env.DB, 'UPDATE devices SET unprotected = ? WHERE id = ?', [Number(body.unprotected), device.id]);
  }

  if (applied && applied !== device.applied_revision) {
    await env.DB.batch([
      env.DB.prepare("UPDATE devices SET last_heartbeat = datetime('now'), applied_revision = ?, applied_at = datetime('now') WHERE id = ?")
        .bind(applied, device.id),
      env.DB.prepare("INSERT INTO activity_log (id, device_id, event_type, details) VALUES (?, ?, 'policy_applied', ?)")
        .bind(generateId(), device.id, JSON.stringify({ revision: applied })),
    ]);
  } else {
    await execute(env.DB, "UPDATE devices SET last_heartbeat = datetime('now') WHERE id = ?", [device.id]);
  }

  return jsonResponse({
    ...await buildPolicy(env, device),
    commands: body.take_commands === true ? await takeCommands(env, device) : [],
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

  const update = body.logs.filter(log => UPDATE_EVENTS.includes(log.event_type)).pop();
  if (update) {
    const state = { event: update.event_type, details: update.details ?? '', at: new Date().toISOString() };
    batch.push(env.DB.prepare('UPDATE devices SET update_state = ? WHERE id = ?').bind(JSON.stringify(state), device.id));
  }

  if (batch.length > 0) {
    await env.DB.batch(batch);
  }

  return jsonResponse({ received: body.logs.length });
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

  const from = url.searchParams.get('from');
  const before = url.searchParams.get('before');
  if (from) {
    where += ' AND datetime(a.created_at) >= datetime(?)';
    params.push(from);
  }
  if (before) {
    where += ' AND datetime(a.created_at) < datetime(?)';
    params.push(before);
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
