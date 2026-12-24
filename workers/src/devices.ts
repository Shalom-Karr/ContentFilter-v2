import { Env, Account, Device } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { adminAuth, deviceAuth, jsonResponse, ownDevice, pageOf, sha256Hex } from './middleware';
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

  // Someone keeps ending the filter: the third time within five minutes, seen in the last day.
  const { results: alerts } = await env.DB.prepare(
    `SELECT e.device_id, d.name, MAX(e.created_at) AS last_at FROM (
       SELECT device_id, created_at, LAG(created_at, 2) OVER (PARTITION BY device_id ORDER BY datetime(created_at)) AS third_last
       FROM activity_log
       WHERE event_type = 'bypass_attempt' AND created_at > datetime('now', '-1 day')
         AND json_valid(details) AND json_extract(details, '$.type') = 'filter_ended'
     ) e JOIN devices d ON d.id = e.device_id
     WHERE datetime(e.created_at) <= datetime(e.third_last, '+5 minutes')${account.role === 'super_admin' ? '' : ' AND d.managed_by = ?'}
     GROUP BY e.device_id ORDER BY last_at DESC`
  ).bind(...ownerParams).all();

  return jsonResponse({
    alerts,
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

  const body = await request.json<{ name: string; settings?: Record<string, unknown> }>();
  const name = String(body.name ?? '').trim().slice(0, 100);
  if (!name) return jsonResponse({ error: 'Name required' }, 400);

  const id = generateId();
  const deviceId = randomHex(16);
  const activationKey = randomHex(16);
  await execute(
    env.DB,
    `INSERT INTO devices (id, device_id, name, managed_by, settings, activation_key) VALUES (?, ?, ?, ?, ?, ?)`,
    [id, deviceId, name, account.id, JSON.stringify(body.settings ?? {}), activationKey]
  );

  return jsonResponse({ id, device_id: deviceId, name, managed_by: account.id, activation_key: activationKey }, 201);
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
    "UPDATE devices SET activation_key = NULL, token_hash = ? WHERE id = ? AND activation_key = ?",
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
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { device } = owned;

  const { revision, policy, pause } = await buildPolicy(env, device);
  return jsonResponse({
    ...device,
    pin_permissions: JSON.parse(device.pin_permissions),
    settings: { ...JSON.parse(device.settings), categories: policy.categories },
    settings_revision: await sha256Hex(device.settings),
    pin_hash: undefined,
    token_hash: undefined,
    policy_applied: device.applied_revision === revision,
    paused_until: pause?.expires_at ?? null,
  });
}

export async function updateDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { account, device } = owned;

  const body = await request.json<{
    name?: string;
    max_pause_minutes?: number;
    pin_permissions?: string[];
    settings?: Record<string, unknown>;
    settings_revision?: string;
    watch_only?: boolean;
  }>();

  // Older versions would keep blocking while the dashboard says they do not.
  if (body.watch_only === true && (device.agent_version ?? '').localeCompare('0.5.0', undefined, { numeric: true }) < 0) {
    return jsonResponse({ error: 'Needs filter version 0.5.0. Update this PC first.' }, 409);
  }

  const changed = () => jsonResponse({ error: 'These settings were changed somewhere else. Reload the page and try again.' }, 409);
  if (body.settings !== undefined && body.settings_revision !== await sha256Hex(device.settings)) return changed();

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

  let where = 'id = ?';
  params.push(deviceId);
  if (body.settings !== undefined) {
    // Another change can arrive between reading the PC above and writing it here.
    where += ' AND settings = ?';
    params.push(device.settings);
  }
  const saved = await queryOne<{ settings: string }>(env.DB, `UPDATE devices SET ${updates.join(', ')} WHERE ${where} RETURNING settings`, params);
  if (!saved) return changed();

  const watch = body.watch_only;
  if (typeof watch === 'boolean' && watch !== (JSON.parse(device.settings || '{}').watch_only === true)) {
    await logAudit(env, watch ? 'watch_only_on' : 'watch_only_off', {
      accountId: account.id, targetType: 'device', targetId: device.id, details: JSON.stringify({ name: device.name }), ip: getClientIp(request),
    });
  }

  return jsonResponse({ success: true, settings_revision: await sha256Hex(saved.settings) });
}

export async function deleteDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;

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
  return findLogs(url, env, account, url.searchParams.get('device_id'));
}

async function findLogs(url: URL, env: Env, account: Account, deviceId: string | null): Promise<Response> {
  const { limit, offset } = pageOf(url);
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
    `SELECT a.*, d.name as device_name FROM activity_log a LEFT JOIN devices d ON a.device_id = d.id WHERE 1=1${where} ORDER BY a.created_at DESC, a.id LIMIT ? OFFSET ?`,
    [...params, limit, offset]
  );

  const total = await queryOne<{ n: number }>(env.DB, `SELECT COUNT(*) AS n FROM activity_log a WHERE 1=1${where}`, params);
  return jsonResponse(logs, 200, { 'X-Total-Count': String(total?.n ?? 0) });
}

export async function getDeviceLogs(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  return findLogs(new URL(request.url), env, owned.account, deviceId);
}
