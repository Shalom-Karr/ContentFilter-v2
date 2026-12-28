import { Env, Account, Device } from './types';
import { generateId, queryOne, queryAll, execute, randomHex } from './db';
import { adminAuth, changedMeanwhile, deviceAuth, jsonResponse, ownDevice, ownNow, ownPcs, pageOf, sha256Hex } from './middleware';
import { allowedCategoriesOf, buildPolicy, categoriesOf, DEFAULT_CATEGORIES, fullBlockProblem, hoursNotKept, hoursProblem, isOneSite, lockedCategories, normalizeDomain, onlineProblem, openedSites, STILL_OPEN } from './policy';
import { hashPin, pinPermissions, pinProblem, pinRefusal } from './pin';
import { takeCommands } from './commands';
import { UPDATE_EVENTS } from './updates';
import { getClientIp, logAudit } from './audit';
import { recoveryHash } from './uninstall';
import { bytesOf, roomFor, ROW_SIZE, withinLimit } from './ratelimit';

/** What a PC can say is not working. Must match agent/src/sync.rs. */
const PROBLEMS = ['settings_not_saved', 'lists', 'pages', 'firewall', 'programs'];

export async function dashboardStats(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const { sql: ownIds, params: ownerParams } = ownPcs(account);

  const totalResult = await queryOne<{ count: number }>(
    env.DB, `SELECT COUNT(*) as count FROM devices WHERE removed_at IS NULL AND id IN (${ownIds})`, ownerParams
  );
  const activeResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM devices WHERE removed_at IS NULL AND last_heartbeat > datetime('now', '-5 minutes') AND id IN (${ownIds})`,
    ownerParams
  );

  const own = `device_id IN (${ownIds})`;
  const blockedResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM activity_log WHERE event_type = 'blocked' AND at > datetime('now', '-1 day') AND ${own}`,
    ownerParams
  );
  const unblockResult = await queryOne<{ count: number }>(
    env.DB,
    `SELECT COUNT(*) as count FROM unblock_requests WHERE status = 'pending' AND ${own}`,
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
  const { sql: ownIds, params } = ownPcs(account);
  where += ` AND id IN (${ownIds})`;
  const manager = account.role === 'super_admin' ? "(SELECT COALESCE(NULLIF(TRIM(name), ''), email) FROM accounts WHERE id = managed_by) AS manager, (SELECT COALESCE(NULLIF(TRIM(name), ''), email) FROM accounts WHERE id = partner_id) AS partner," : '';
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

const WATCH_ONLY_REFUSED = 'Only your IT partner or the owner can turn on watch-only mode';

/** For a family account. A PC that was removed from the list counts too, because its filter still runs. */
export const MOST_FAMILY_PCS = 10;

export async function createDevice(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const body = await request.json<{
    name: string; settings?: Record<string, unknown>; pin?: string; max_pause_minutes?: number; request_id?: string;
  }>();
  const name = String(body.name ?? '').trim().slice(0, 100);
  if (!name) return jsonResponse({ error: 'Name required' }, 400);
  const noPin = pinRefusal(account, body);
  if (noPin) return noPin;
  if (account.role === 'user' && body.settings?.watch_only) return jsonResponse({ error: WATCH_ONLY_REFUSED }, 403);
  const problem = pinProblem(body);
  if (problem) return jsonResponse({ error: problem }, 400);
  const refusal = lockedOff(account, DEFAULT_CATEGORIES, body.settings ?? {});
  if (refusal) return refusal;
  const refused = fullBlockProblem(body.settings ?? {}, body.settings?.watch_only === true) ?? hoursProblem(body.settings ?? {}) ?? onlineProblem(body.settings ?? {}) ?? sitesProblem({}, body.settings ?? {});
  if (refused) return jsonResponse({ error: refused }, 400);

  const requestId = typeof body.request_id === 'string' ? body.request_id.slice(0, 64) : null;
  const added = await queryOne<Device & { activation_key: string }>(
    env.DB,
    `INSERT INTO devices (id, device_id, name, managed_by, settings, activation_key, pin_hash, max_pause_minutes, pin_permissions, request_id, pin_set_by)
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, CASE WHEN ?7 IS NOT NULL THEN ?4 END WHERE (?11 != 'user' OR (SELECT COUNT(*) FROM devices WHERE managed_by = ?4) < ${MOST_FAMILY_PCS})
       AND EXISTS (SELECT 1 FROM accounts WHERE id = ?4 AND status = 'approved')
     ON CONFLICT(managed_by, request_id) DO NOTHING RETURNING *`,
    [generateId(), randomHex(16), name, account.id, JSON.stringify(body.settings ?? {}), randomHex(16),
      body.pin ? await hashPin(body.pin) : null, body.max_pause_minutes ?? 0, JSON.stringify(body.pin ? ['pause'] : []), requestId, account.role]
  );
  // Asked for before, but the answer got lost.
  const device = added ?? await queryOne<Device & { activation_key: string }>(
    env.DB, 'SELECT * FROM devices WHERE managed_by = ? AND request_id = ?', [account.id, requestId]);
  if (!device && account.role === 'user') {
    return jsonResponse({ error: `A family account can have ${MOST_FAMILY_PCS} PCs, with removed ones. Delete one for good to add another.` }, 403);
  }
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
    [generateId(), device.id, JSON.stringify({ hostname: String(body.hostname ?? 'unknown').slice(0, 255) })]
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
  const wait = await queryOne<{ wait: number }>(env.DB, `SELECT ${EVENTS_WAIT} AS wait FROM devices WHERE id = ?`, [device.id]);
  const approved = await openedSites(env, device.id);
  // For the family and the owner: whom they said no to.
  const refused = account.role === 'it_partner' ? [] : await queryAll(env.DB,
    "SELECT a.id, COALESCE(NULLIF(TRIM(a.name), ''), a.email) AS name FROM refused_partners r JOIN accounts a ON a.id = r.account_id WHERE r.device_id = ? ORDER BY r.rowid", [device.id]);
  const partner = await queryOne<{ name: string }>(env.DB, "SELECT COALESCE(NULLIF(TRIM(name), ''), email) AS name FROM accounts WHERE id = ?", [device.partner_id]);
  return jsonResponse({
    ...device,
    mine: undefined,
    partner_change: undefined,
    pin_set_by: undefined,
    // Only for the account that added the PC. A partner whose link ends would otherwise keep it.
    activation_key: notTheirs(owned) ? undefined : (device as { activation_key?: string }).activation_key,
    /** The IT partner a family's PC is linked to. */
    partner: partner?.name ?? null,
    linked_to_me: device.partner_id === account.id,
    refused_partners: refused,
    pin_permissions: JSON.parse(device.pin_permissions),
    settings: { ...JSON.parse(device.settings), categories: policy.categories, allowed_categories: policy.allowed_categories, mode: policy.mode },
    settings_revision: await sha256Hex(device.settings),
    utc_offset_minutes: policy.utc_offset_minutes,
    pin_hash: undefined,
    has_pin: !!device.pin_hash,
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
    events_wait: wait?.wait === 1,
    reported: device.reported ? JSON.parse(device.reported) : null,
    // A PC ends watch-only mode by itself when it cannot reach us, and still has the same revision.
    policy_applied: device.applied_revision === revision && (!policy.watch_only || device.unprotected === 1),
    paused_until: pause?.expires_at ?? null,
    pause_asked_at: pauseAskedAt,
  });
}

const SITE_LISTS = ['whitelisted_domains', 'blacklisted_domains'];
/** Settings the PC only understands from this version on. */
const NEW_SETTINGS = { allow_work_tools: '0.5.0', strict_udp: '0.5.0', only_installed: '0.5.2' };
const siteList = (settings: Record<string, unknown>, key: string): string[] =>
  Array.isArray(settings[key]) ? [...new Set((settings[key] as unknown[]).map(site => normalizeDomain(String(site))).filter(Boolean))] : [];

/** Room for about 15,000 sites. Every sync reads the settings. */
const MAX_SETTINGS = 300_000;

/** Why these settings cannot be saved, or null. Endings saved earlier are left out when the PC asks, so they do not stop another change. */
function sitesProblem(before: Record<string, unknown>, after: Record<string, unknown>): string | null {
  if (JSON.stringify(after).length > MAX_SETTINGS) return 'These lists are too long. Take some sites out.';
  // Page checking leaves private sites alone, so an ending there would turn it off for everything under it.
  for (const key of ['whitelisted_domains', 'private_sites']) {
    const known = siteList(before, key);
    const wrong = siteList(after, key).find(site => !isOneSite(site) && !known.includes(site));
    if (wrong) return `"${wrong.slice(0, 100)}" is not one site. Write a whole name, for example example.com.`;
  }
  return null;
}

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

  const noPin = pinRefusal(account, body);
  if (noPin) return noPin;
  if (account.role === 'user' && body.watch_only) return jsonResponse({ error: WATCH_ONLY_REFUSED }, 403);
  const problem = pinProblem(body);
  if (problem) return jsonResponse({ error: problem }, 400);
  const name = body.name === undefined ? undefined : String(body.name).trim().slice(0, 100);
  if (name === '') return jsonResponse({ error: 'Name required' }, 400);

  // Older versions would keep blocking while the dashboard says they do not.
  if (body.watch_only === true && (device.agent_version ?? '').localeCompare('0.5.0', undefined, { numeric: true }) < 0) {
    return jsonResponse({ error: 'Needs filter version 0.5.0. Update this PC first.' }, 409);
  }

  const changed = () => jsonResponse({ error: 'These settings were changed somewhere else. Reload the page and try again.' }, 409);
  if (body.settings !== undefined && body.settings_revision !== await sha256Hex(device.settings)) return changed();

  const before = JSON.parse(device.settings || '{}') as Record<string, unknown>;
  const watching = body.watch_only ?? before.watch_only === true;
  const refused = fullBlockProblem(body.settings ?? { full_block: before.full_block === true }, watching) ?? hoursProblem(body.settings ?? {}) ?? onlineProblem(body.settings ?? {}) ?? sitesProblem(before, body.settings ?? {});
  if (refused) return jsonResponse({ error: refused }, 400);
  let nowBlocked: string[] = [];
  let changedKeys: string[] = [];
  if (body.settings !== undefined) {
    const tooNew = Object.entries(NEW_SETTINGS).filter(([key, version]) => device.agent_version
      && device.agent_version.localeCompare(version, undefined, { numeric: true }) < 0 && body.settings![key] === true && before[key] !== true);
    if (tooNew.length) {
      return jsonResponse({ error: `Needs filter version ${tooNew.map(([, version]) => version).sort().pop()}. Update this PC first.` }, 409);
    }
    const known = hoursNotKept(before, device.agent_version);
    if (hoursNotKept(body.settings, device.agent_version).some(row => !known.includes(row))) {
      return jsonResponse({ error: 'Needs filter version 0.5.1 for these hours. Update this PC first.' }, 409);
    }
    const refusal = lockedOff(account, categoriesOf(before), body.settings, allowedCategoriesOf(before));
    if (refusal) return refusal;
    nowBlocked = oneListEach(before, body.settings);
    const after = body.settings;
    changedKeys = [...new Set([...Object.keys(before), ...Object.keys(after)])]
      .filter(key => /^[a-z_]{1,30}$/.test(key) && !['watch_only', 'update_requested'].includes(key) && JSON.stringify(before[key]) !== JSON.stringify(after[key]));
  }

  const updates: string[] = [];
  const params: unknown[] = [];

  if (name !== undefined) {
    updates.push('name = ?');
    params.push(name);
  }
  if (body.max_pause_minutes !== undefined) {
    updates.push('max_pause_minutes = ?');
    params.push(body.max_pause_minutes);
  }
  if (body.pin_permissions !== undefined) {
    updates.push('pin_permissions = ?');
    params.push(JSON.stringify(pinPermissions(body.pin_permissions)));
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
    // The revision can be one that this PC confirmed the last time, so it has to say it again.
    if (body.watch_only && before.watch_only !== true) updates.push('applied_revision = NULL');
  }
  if (settings !== 'settings') updates.push(`settings = ${settings}`);

  if (updates.length === 0) {
    return jsonResponse({ error: 'No fields to update' }, 400);
  }

  const own = ownNow(account);
  let where = `id = ? AND id IN (${own.sql})`;
  params.push(deviceId, ...own.params);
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
       WHERE device_id = ? AND ${STILL_OPEN} AND domain IN (SELECT value FROM json_each(?)) AND device_id IN (${own.sql})`,
      [account.id, device.id, JSON.stringify(nowBlocked), ...own.params]);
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

/** Only the account that added a PC takes it off the list or deletes its history, not the partner it is linked to. */
function notTheirs({ account, device }: { account: Account; device: Device }): Response | null {
  return account.role === 'super_admin' || device.managed_by === account.id ? null
    : jsonResponse({ error: 'This PC belongs to a family. You can stop looking after it, but not remove it.' }, 403);
}

/** A linked PC only leaves the list. With `forever` and its name typed, the PC and its history are deleted. */
export async function deleteDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { account, device } = owned;
  const refused = notTheirs(owned);
  if (refused) return refused;
  const own = ownNow(account);

  if (device.token_hash) {
    const { forever, name } = await request.json<{ forever?: boolean; name?: string }>().catch(() => ({ forever: false, name: '' }));
    if (forever !== true) {
      const saved = await execute(env.DB, `UPDATE devices SET removed_at = COALESCE(removed_at, datetime('now')) WHERE id = ? AND id IN (${own.sql})`, [deviceId, ...own.params]);
      if (!saved.meta.changes) return changedMeanwhile();
      await audit(env, request, account, 'device_removed', device);
      return jsonResponse({ success: true, removed: true });
    }
    if (!device.removed_at) return jsonResponse({ error: 'Remove this PC from the list first.' }, 409);
    if (name !== device.name) return jsonResponse({ error: 'That is not the name of this PC.' }, 400);
  }
  const gone = await execute(env.DB, `DELETE FROM devices WHERE id = ? AND id IN (${own.sql})`, [deviceId, ...own.params]);
  if (!gone.meta.changes) return changedMeanwhile();
  await audit(env, request, account, 'device_deleted', device);
  return jsonResponse({ success: true, removed: false });
}

export async function restoreDevice(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const refused = notTheirs(owned);
  if (refused) return refused;
  const own = ownNow(owned.account);
  const saved = await execute(env.DB, `UPDATE devices SET removed_at = NULL WHERE id = ? AND id IN (${own.sql})`, [deviceId, ...own.params]);
  if (!saved.meta.changes) return changedMeanwhile();
  await audit(env, request, owned.account, 'device_restored', owned.device);
  return jsonResponse({ success: true });
}

/** Changes of what a PC says about itself. It says them again with every sync, so what is left out arrives the next day. */
const MAX_CHANGES_PER_DAY = 200;

export async function syncConfig(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const body = await request.json<{ applied_revision?: string; version?: string; take_commands?: boolean; unprotected?: boolean | null; paused_until?: string | null; problems?: unknown; recovery_hash?: string | null; recovery_used?: boolean }>();
  // Ours are 64 characters long.
  const applied = body.applied_revision ? String(body.applied_revision).slice(0, 64) : null;
  const version = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/.test(body.version ?? '') ? body.version! : null;

  const unprotected = typeof body.unprotected === 'boolean' ? Number(body.unprotected) : device.unprotected;

  // Versions before 0.5.0 do not say this.
  const reported = Array.isArray(body.problems) ? JSON.stringify({
    paused_until: Number.isNaN(Date.parse(body.paused_until ?? '')) ? null : new Date(body.paused_until!).toISOString(),
    problems: PROBLEMS.filter(p => (body.problems as unknown[]).includes(p)),
  }) : null;
  const isNew = !!applied && applied !== device.applied_revision;
  const changed = isNew || (version && version !== device.agent_version) || unprotected !== device.unprotected || reported !== device.reported;

  if (changed && await withinLimit(env, `day:state:${device.id}`, MAX_CHANGES_PER_DAY)) {
    const steps = [env.DB.prepare(
      `UPDATE devices SET last_heartbeat = datetime('now'), agent_version = COALESCE(?, agent_version), unprotected = ?, reported = ?${isNew ? ", applied_revision = ?, applied_at = datetime('now')" : ''} WHERE id = ?`
    ).bind(version, unprotected, reported, ...(isNew ? [applied] : []), device.id)];
    if (isNew && await roomFor(env, device, ROW_SIZE + 80) === 'yes') {
      steps.push(env.DB.prepare("INSERT INTO activity_log (id, device_id, event_type, details) VALUES (?, ?, 'policy_applied', ?)")
        .bind(generateId(), device.id, JSON.stringify({ revision: applied })));
    }
    await env.DB.batch(steps);
  } else {
    // Every second minute is enough to see that a PC is online. Each write costs.
    await execute(env.DB, "UPDATE devices SET last_heartbeat = datetime('now') WHERE id = ? AND (last_heartbeat IS NULL OR last_heartbeat < datetime('now', '-100 seconds'))", [device.id]);
  }

  const { revision, policy, pause } = await buildPolicy(env, { ...device, agent_version: version ?? device.agent_version });
  return jsonResponse({
    revision, policy, pause,
    // Ends what is open for a time only, whatever the clock of the PC says. Not in the policy, or its revision would never be the same.
    time: new Date().toISOString(),
    recovery_hash: await recoveryHash(env, device, body.recovery_hash ?? null, body.recovery_used === true),
    commands: body.take_commands === true ? await takeCommands(env, device) : [],
  });
}

const MAX_LOGS = 1000;
/** True in SQL while events of a PC wait, because the limit of its account for the day is reached. */
export const EVENTS_WAIT = "EXISTS (SELECT 1 FROM rate_limits WHERE key = 'day:full:' || devices.id AND first_attempt > datetime('now', '-1 day'))";

/** The longest a PC sends. A site name is ASCII: others arrive as punycode. These four are stored twice more, in columns and an index. */
const DETAIL_LENGTHS: Record<string, number> = { domain: 253, app: 260, category: 64, reason: 300, page: 200 };

/** The details of an event with nothing longer than it has to be, and the bytes they take. */
function detailsOf(details: unknown): { text: string | null; size: number } {
  if (details == null) return { text: null, size: 0 };
  let text = String(details), twice = 0;
  try {
    const found = JSON.parse(text);
    const long = Object.keys(DETAIL_LENGTHS).filter(key => found?.[key] != null);
    if (long.length) {
      for (const key of long) {
        const value = String(found[key]);
        found[key] = (key === 'domain' ? value.replace(/[^\x20-\x7e]/g, '?') : value).slice(0, DETAIL_LENGTHS[key]);
        twice += bytesOf(found[key]);
      }
      text = JSON.stringify(found);
    }
  } catch { /* plain text */ }
  text = text.slice(0, 4000);
  return { text, size: bytesOf(text) + twice };
}

export async function uploadLogs(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const raw = await request.text();
  const body = JSON.parse(raw) as { logs: { id?: string; event_type: string; details?: string; timestamp?: string }[] };
  if (!Array.isArray(body?.logs) || body.logs.some(log => typeof log?.event_type !== 'string')) {
    return jsonResponse({ error: 'logs array required' }, 400);
  }
  // The agent sends at most 100 of each kind. Far more than that is not our agent.
  if (body.logs.length > MAX_LOGS) return jsonResponse({ error: 'Too much at once' }, 413);
  if (!body.logs.length) return jsonResponse({ received: 0 });
  const entries = body.logs.map(log => ({ ...log, ...detailsOf(log.details) }));
  const room = await roomFor(env, device, entries.reduce((sum, e) => sum + e.size + ROW_SIZE, 0));
  if (room === 'stopped') return jsonResponse({ error: 'The account of this PC is not active' }, 403);

  const now = new Date().toISOString();
  // An event far ahead, because the PC's clock is wrong, would stay on top of the list. One without a real time would never be found.
  const stmt = env.DB.prepare(
    `INSERT OR IGNORE INTO activity_log (id, device_id, event_type, details, created_at)
     VALUES (?1, ?2, ?3, ?4, CASE WHEN datetime(?5) < datetime('now', '+1 day') THEN ?5 ELSE ?6 END)`
  );
  const rows = (logs: typeof entries) => logs.map(log =>
    // The PC gives each event an id and sends it again when our answer got lost. Versions before 0.5.0 send none.
    stmt.bind(/^[0-9a-f]{32}$/.test(log.id ?? '') ? `${device.id}:${log.id}` : generateId(), device.id,
      log.event_type.slice(0, 64), log.text, String(log.timestamp ?? now).slice(0, 40), now)
  );

  if (room === 'full') {
    // The PC keeps everything and sends it again. Attempts to get around the filter are stored now, so nobody can hide them behind many events.
    const ids = entries.filter(e => e.event_type === 'bypass_attempt' && /^[0-9a-f]{32}$/.test(e.id ?? '')).map(e => e.id!);
    const { results } = await env.DB.prepare('SELECT substr(id, -32) AS id FROM activity_log WHERE id IN (SELECT ? || value FROM json_each(?))').bind(`${device.id}:`, JSON.stringify(ids)).all<{ id: string }>();
    const fresh = entries.filter(e => ids.includes(e.id!) && e.event_type === 'bypass_attempt' && !results.some(r => r.id === e.id));
    const size = fresh.reduce((sum, e) => sum + e.size + ROW_SIZE, 0);
    if (fresh.length && await roomFor(env, device, size, 'extra') === 'yes') await env.DB.batch(rows(fresh));
    await withinLimit(env, `day:full:${device.id}`, 1);
    return jsonResponse({ error: 'Too many events for now. Send them again later.' }, 429);
  }

  const batch = rows(entries);
  batch.push(env.DB.prepare('DELETE FROM rate_limits WHERE key = ?').bind(`day:full:${device.id}`));
  const update = body.logs.filter(log => UPDATE_EVENTS.includes(log.event_type)).pop();
  if (update) {
    const state = { event: update.event_type, details: String(update.details ?? '').slice(0, 4000), at: new Date().toISOString() };
    batch.push(env.DB.prepare('UPDATE devices SET update_state = ? WHERE id = ?').bind(JSON.stringify(state), device.id));
  }

  await env.DB.batch(batch);

  return jsonResponse({ received: body.logs.length });
}

async function findLogs(url: URL, env: Env, account: Account, deviceId: string | null): Promise<Response> {
  const { limit, offset } = pageOf(url);
  const eventType = url.searchParams.get('event_type');

  let where = '';
  const params: unknown[] = [];

  if (account.role !== 'super_admin') {
    const own = ownPcs(account);
    where += ` AND a.device_id IN (${own.sql})`;
    params.push(...own.params);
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
