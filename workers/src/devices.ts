import { Env, Account, Device } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { adminAuth, deviceAuth, jsonResponse, ownDevice, pageOf, sha256Hex } from './middleware';
import { allowedCategoriesOf, buildPolicy, categoriesOf, DEFAULT_CATEGORIES, fullBlockProblem, lockedCategories, normalizeDomain } from './policy';
import { hashPin, pinProblem } from './pin';
import { takeCommands } from './commands';
import { UPDATE_EVENTS } from './updates';
import { getClientIp, logAudit } from './audit';
import { recoveryHash } from './uninstall';

/** What a PC can say is not working. Must match agent/src/sync.rs. */
const PROBLEMS = ['settings_not_saved', 'lists', 'pages', 'firewall'];

export async function dashboardStats(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const ownerFilter = account.role === 'super_admin' ? '' : ' AND managed_by = ?';
  const ownerParams = account.role === 'super_admin' ? [] : [account.id];

  const totalResult = await queryOne<{ count: number }>(
    env.DB, `SELECT COUNT(*) as count FROM devices WHERE removed_at IS NULL${ownerFilter}`, ownerParams
  );
  const activeResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM devices WHERE removed_at IS NULL AND last_heartbeat > datetime('now', '-5 minutes')${ownerFilter}`,
    ownerParams
  );

  const own = `device_id IN (SELECT id FROM devices${account.role === 'super_admin' ? '' : ' WHERE managed_by = ?'})`;
  const blockedResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM activity_log WHERE event_type = 'blocked' AND at > datetime('now', '-1 day') AND ${own}`,
    ownerParams
  );
  const unblockResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM unblock_requests WHERE status = 'pending'${account.role !== 'super_admin' ? ' AND device_id IN (SELECT id FROM devices WHERE managed_by = ?)' : ''}`,
    ownerParams
  );

  // Someone keeps ending the filter: the third time within five minutes, seen in the last day.
  const { results: alerts } = await env.DB.prepare(
    `SELECT e.device_id, d.name, MAX(e.at) AS last_at FROM (
       SELECT device_id, at, LAG(at, 2) OVER (PARTITION BY device_id ORDER BY at) AS third_last
       FROM activity_log
       WHERE event_type = 'bypass_attempt' AND at > datetime('now', '-1 day') AND ${own}
         AND json_valid(details) AND json_extract(details, '$.type') = 'filter_ended'
     ) e JOIN devices d ON d.id = e.device_id
     WHERE e.at <= datetime(e.third_last, '+5 minutes')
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

/** One page of the list. The settings themselves come with the one PC that is opened. */
export async function listDevices(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const url = new URL(request.url);
  const { limit, offset } = pageOf(url);
  let where = url.searchParams.get('removed') === '1' ? 'removed_at IS NOT NULL' : 'removed_at IS NULL';
  const params: unknown[] = [];
  if (account.role !== 'super_admin') {
    where += ' AND managed_by = ?';
    params.push(account.id);
  }
  const manager = account.role === 'super_admin' ? "(SELECT COALESCE(NULLIF(TRIM(name), ''), email) FROM accounts WHERE id = managed_by) AS manager," : '';
  const devices = await queryAll<Device & { watch_only: number; full_block: number }>(
    env.DB,
    `SELECT id, device_id, name, managed_by, ${manager} agent_version, last_heartbeat, update_state, unprotected, removed_at, created_at,
       json_extract(settings, '$.full_block') = 1 AS full_block,
       json_extract(settings, '$.watch_only') = 1 AS watch_only, json_extract(settings, '$.update_requested') AS update_requested
     FROM devices WHERE ${where} ORDER BY created_at DESC, id LIMIT ? OFFSET ?`,
    [...params, limit, offset]
  );
  const total = await queryOne<{ n: number }>(env.DB, `SELECT COUNT(*) AS n FROM devices WHERE ${where}`, params);

  return jsonResponse(devices.map(d => ({
    ...d,
    watch_only: d.watch_only === 1,
    full_block: d.full_block === 1,
    update_state: d.update_state ? JSON.parse(d.update_state) : null,
  })), 200, { 'X-Total-Count': String(total?.n ?? 0) });
}

/** Refuses to turn off a locked category that is on now, or to allow one. The page shows the same, but only this decides. */
function lockedOff(account: Account, now: string[], next: Record<string, unknown>, allowedNow: string[] = []): Response | null {
  const locked = lockedCategories(account);
  const refuse = (what: string, refused: string[]) => refused.length
    ? jsonResponse({ error: `Locked. Only the owner can ${what} this${what === 'turn' ? ' off' : ''}: ${refused.map(c => c === 'Proxy' ? 'VPNs and proxies' : c).join(', ')}.` }, 403)
    : null;
  return refuse('turn', locked.filter(c => now.includes(c) && !categoriesOf(next).includes(c)))
    ?? refuse('allow', locked.filter(c => allowedCategoriesOf(next).includes(c) && !allowedNow.includes(c)));
}

export async function createDevice(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const body = await request.json<{
    name: string; settings?: Record<string, unknown>; pin?: string; max_pause_minutes?: number; request_id?: string;
  }>();
  const name = String(body.name ?? '').trim().slice(0, 100);
  if (!name) return jsonResponse({ error: 'Name required' }, 400);
  const problem = pinProblem(body);
  if (problem) return jsonResponse({ error: problem }, 400);
  const refusal = lockedOff(account, DEFAULT_CATEGORIES, body.settings ?? {});
  if (refusal) return refusal;
  const refused = fullBlockProblem(body.settings ?? {}, body.settings?.watch_only === true);
  if (refused) return jsonResponse({ error: refused }, 400);

  const requestId = typeof body.request_id === 'string' ? body.request_id.slice(0, 64) : null;
  const added = await queryOne<Device & { activation_key: string }>(
    env.DB,
    `INSERT INTO devices (id, device_id, name, managed_by, settings, activation_key, pin_hash, max_pause_minutes, pin_permissions, request_id)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(managed_by, request_id) DO NOTHING RETURNING *`,
    [generateId(), randomHex(16), name, account.id, JSON.stringify(body.settings ?? {}), randomHex(16),
      body.pin ? await hashPin(body.pin) : null, body.max_pause_minutes ?? 0, JSON.stringify(body.pin ? ['pause'] : []), requestId]
  );
  // Asked for before, but the answer got lost.
  const device = added ?? await queryOne<Device & { activation_key: string }>(
    env.DB, 'SELECT * FROM devices WHERE managed_by = ? AND request_id = ?', [account.id, requestId]);
  if (!device) return jsonResponse({ error: 'Something went wrong. Try again.' }, 500);
  if (added) await audit(env, request, account, 'device_added', device);

  return jsonResponse({ id: device.id, device_id: device.device_id, name: device.name, managed_by: account.id, activation_key: device.activation_key }, added ? 201 : 200);
}

/** Who did what to which PC. Never the PIN, a code or the settings' content. */
function audit(env: Env, request: Request, account: Account, action: string, device: Device, more: Record<string, unknown> = {}): Promise<void> {
  return logAudit(env, action, {
    accountId: account.id, targetType: 'device', targetId: device.id, details: JSON.stringify({ name: device.name, ...more }), ip: getClientIp(request),
  });
}

function randomHex(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export async function activateDevice(request: Request, env: Env): Promise<Response> {
  const body = await request.json<{ activation_key: string; hostname?: string; device_token?: string }>();
  if (!body.activation_key) {
    return jsonResponse({ error: 'activation_key required' }, 400);
  }

  const device = await queryOne<Device & { activation_key?: string; managed_by: string }>(
    env.DB,
    'SELECT * FROM devices WHERE activation_key = ?',
    [body.activation_key]
  );

  const chosen = /^[0-9a-f]{64}$/.test(body.device_token ?? '') ? body.device_token! : null;
  if (!device) {
    // Setup was closed after this server took the key. It kept the token it had chosen and asks again.
    const again = chosen && await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE token_hash = ?', [await sha256Hex(chosen)]);
    if (again) return jsonResponse({ device_id: again.device_id, account_id: again.managed_by, device_token: chosen });
    return jsonResponse({ error: 'Invalid activation key' }, 404);
  }

  const deviceToken = chosen ?? randomHex(32);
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
  const { account, device } = owned;

  const { revision, policy, pause, pauseAskedAt } = await buildPolicy(env, device);
  const approved = await queryAll(
    env.DB, "SELECT id, domain FROM unblock_requests WHERE device_id = ? AND status = 'approved' ORDER BY domain", [device.id]);
  return jsonResponse({
    ...device,
    pin_permissions: JSON.parse(device.pin_permissions),
    settings: { ...JSON.parse(device.settings), categories: policy.categories, allowed_categories: policy.allowed_categories, mode: policy.mode },
    settings_revision: await sha256Hex(device.settings),
    pin_hash: undefined,
    token_hash: undefined,
    request_id: undefined,
    recovery_code: undefined,
    recovery_hash: undefined,
    recovery_next_code: undefined,
    recovery_next_hash: undefined,
    recovery_shown_at: undefined,
    recovery_ready: !!(device.recovery_code ?? device.recovery_next_code),
    locked_categories: lockedCategories(account).filter(c => policy.categories.includes(c)),
    installed: !!device.token_hash,
    approved_sites: approved,
    reported: device.reported ? JSON.parse(device.reported) : null,
    policy_applied: device.applied_revision === revision,
    paused_until: pause?.expires_at ?? null,
    pause_asked_at: pauseAskedAt,
  });
}

const SITE_LISTS = ['whitelisted_domains', 'blacklisted_domains'];
/** Settings the PC only understands from 0.5.0 on. */
const NEW_SETTINGS = ['allow_work_tools', 'strict_udp'];
const siteList = (settings: Record<string, unknown>, key: string): string[] =>
  Array.isArray(settings[key]) ? [...new Set((settings[key] as unknown[]).map(site => normalizeDomain(String(site))).filter(Boolean))] : [];

/** Keeps a site in one list only: whichever it was added to last. Gives the sites whose earlier approval ends. */
function oneListEach(before: Record<string, unknown>, after: Record<string, unknown>): string[] {
  const [allowed, blocked] = SITE_LISTS.map(key => siteList(after, key));
  const fresh = (key: string, list: string[]) => list.filter(site => !siteList(before, key).includes(site));
  const nowBlocked = fresh('blacklisted_domains', blocked), nowAllowed = fresh('whitelisted_domains', allowed);
  if (after.whitelisted_domains !== undefined) after.whitelisted_domains = allowed.filter(site => !nowBlocked.includes(site));
  if (after.blacklisted_domains !== undefined) after.blacklisted_domains = blocked.filter(site => !nowAllowed.includes(site) || nowBlocked.includes(site));
  return nowBlocked;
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

  const before = JSON.parse(device.settings || '{}') as Record<string, unknown>;
  const watching = body.watch_only ?? before.watch_only === true;
  const refused = fullBlockProblem(body.settings ?? { full_block: before.full_block === true }, watching);
  if (refused) return jsonResponse({ error: refused }, 400);
  let nowBlocked: string[] = [];
  let changedKeys: string[] = [];
  if (body.settings !== undefined) {
    const older = device.agent_version && device.agent_version.localeCompare('0.5.0', undefined, { numeric: true }) < 0;
    if (older && NEW_SETTINGS.some(key => body.settings![key] === true && before[key] !== true)) {
      return jsonResponse({ error: 'Needs filter version 0.5.0. Update this PC first.' }, 409);
    }
    const refusal = lockedOff(account, categoriesOf(before), body.settings, allowedCategoriesOf(before));
    if (refusal) return refusal;
    nowBlocked = oneListEach(before, body.settings);
    const after = body.settings;
    changedKeys = [...new Set([...Object.keys(before), ...Object.keys(after)])]
      .filter(key => !['watch_only', 'update_requested'].includes(key) && JSON.stringify(before[key]) !== JSON.stringify(after[key]));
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

  let where = 'id = ?';
  params.push(deviceId);
  if (body.settings !== undefined) {
    // Another change can arrive between reading the PC above and writing it here.
    where += ' AND settings = ?';
    params.push(device.settings);
  }
  const saved = await queryOne<{ settings: string }>(env.DB, `UPDATE devices SET ${updates.join(', ')} WHERE ${where} RETURNING settings`, params);
  if (!saved) return changed();
  const settings_revision = await sha256Hex(saved.settings);

  if (nowBlocked.length) {
    await execute(env.DB,
      `UPDATE unblock_requests SET status = 'revoked', reviewed_by = ?, reviewed_at = datetime('now')
       WHERE device_id = ? AND status = 'approved' AND domain IN (SELECT value FROM json_each(?))`,
      [account.id, device.id, JSON.stringify(nowBlocked)]);
  }
  if (changedKeys.length) await audit(env, request, account, 'settings_changed', device, { changed: changedKeys, revision: settings_revision.slice(0, 12) });

  const watch = body.watch_only;
  if (typeof watch === 'boolean' && watch !== (before.watch_only === true)) {
    await audit(env, request, account, watch ? 'watch_only_on' : 'watch_only_off', device);
  }
  if (changedKeys.includes('full_block')) {
    await audit(env, request, account, body.settings?.full_block === true ? 'full_block_on' : 'full_block_off', device);
  }

  return jsonResponse({ success: true, settings: JSON.parse(saved.settings), settings_revision });
}

/** A linked PC only leaves the list. With `forever` and its name typed, the PC and its history are deleted. */
export async function deleteDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { account, device } = owned;

  if (device.token_hash) {
    const { forever, name } = await request.json<{ forever?: boolean; name?: string }>().catch(() => ({ forever: false, name: '' }));
    if (forever !== true) {
      await execute(env.DB, "UPDATE devices SET removed_at = COALESCE(removed_at, datetime('now')) WHERE id = ?", [deviceId]);
      await audit(env, request, account, 'device_removed', device);
      return jsonResponse({ success: true, removed: true });
    }
    if (!device.removed_at) return jsonResponse({ error: 'Remove this PC from the list first.' }, 409);
    if (name !== device.name) return jsonResponse({ error: 'That is not the name of this PC.' }, 400);
  }
  await execute(env.DB, 'DELETE FROM devices WHERE id = ?', [deviceId]);
  await audit(env, request, account, 'device_deleted', device);
  return jsonResponse({ success: true, removed: false });
}

export async function restoreDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  await execute(env.DB, 'UPDATE devices SET removed_at = NULL WHERE id = ?', [deviceId]);
  await audit(env, request, owned.account, 'device_restored', owned.device);
  return jsonResponse({ success: true });
}

export async function syncConfig(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const body = await request.json<{ applied_revision?: string; version?: string; take_commands?: boolean; unprotected?: boolean | null; paused_until?: string | null; problems?: unknown; recovery_hash?: string | null; recovery_used?: boolean }>();
  const applied = body.applied_revision || null;
  const version = /^\d+\.\d+\.\d+$/.test(body.version ?? '') ? body.version : null;

  if (version && version !== device.agent_version) {
    await execute(env.DB, 'UPDATE devices SET agent_version = ? WHERE id = ?', [version, device.id]);
  }

  if (typeof body.unprotected === 'boolean' && Number(body.unprotected) !== device.unprotected) {
    await execute(env.DB, 'UPDATE devices SET unprotected = ? WHERE id = ?', [Number(body.unprotected), device.id]);
  }

  // Versions before 0.5.0 do not say this.
  const reported = Array.isArray(body.problems) ? JSON.stringify({
    paused_until: Number.isNaN(Date.parse(body.paused_until ?? '')) ? null : body.paused_until,
    problems: PROBLEMS.filter(p => (body.problems as unknown[]).includes(p)),
  }) : null;
  if (reported !== device.reported) {
    await execute(env.DB, 'UPDATE devices SET reported = ? WHERE id = ?', [reported, device.id]);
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

  const { revision, policy, pause } = await buildPolicy(env, device);
  return jsonResponse({
    revision, policy, pause,
    recovery_hash: await recoveryHash(env, device, body.recovery_hash ?? null, body.recovery_used === true),
    commands: body.take_commands === true ? await takeCommands(env, device) : [],
  });
}

const MAX_LOGS = 1000;
const MAX_LOG_BYTES = 2_000_000;

export async function uploadLogs(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const raw = await request.text();
  // The agent sends at most 100 of each kind. Far more than that is not our agent.
  if (raw.length > MAX_LOG_BYTES) return jsonResponse({ error: 'Too much at once' }, 413);
  const body = JSON.parse(raw) as { logs: { id?: string; event_type: string; details?: string; timestamp?: string }[] };
  if (!Array.isArray(body?.logs) || body.logs.some(log => typeof log?.event_type !== 'string')) {
    return jsonResponse({ error: 'logs array required' }, 400);
  }
  if (body.logs.length > MAX_LOGS) return jsonResponse({ error: 'Too much at once' }, 413);

  const stmt = env.DB.prepare(
    'INSERT OR IGNORE INTO activity_log (id, device_id, event_type, details, created_at) VALUES (?, ?, ?, ?, ?)'
  );
  const batch = body.logs.map(log =>
    // The PC gives each event an id and sends it again when our answer got lost. Versions before 0.5.0 send none.
    stmt.bind(/^[0-9a-f]{32}$/.test(log.id ?? '') ? `${device.id}:${log.id}` : generateId(), device.id,
      log.event_type.slice(0, 64), log.details == null ? null : String(log.details).slice(0, 4000), log.timestamp ?? new Date().toISOString())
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
