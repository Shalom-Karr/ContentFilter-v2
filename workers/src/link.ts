import { Env, Account, Device } from './types';
import { generateId, execute, queryAll, queryOne, randomHex } from './db';
import { adminAuth, changedMeanwhile, jsonResponse, ownDevice, ownNow } from './middleware';
import { getClientIp, logAudit } from './audit';
import { checkRateLimit, recordFailedAttempt, withinLimit } from './ratelimit';
import { mailRoom } from './auth';
import { noticeEmail, sendEmail } from './email';

const MAX_LINKS_PER_HOUR = 30;

const nameOf = (account: Account) => account.name.trim() || account.email;
const accountOf = (env: Env, id: string | null) => (id ? queryOne<Account>(env.DB, 'SELECT * FROM accounts WHERE id = ?', [id]) : null);

/** The partner in charge: of a family's PC the one it is linked to, of any other the partner who has it. */
async function inCharge(env: Env, device: Device): Promise<{ manager: Account | null; partner: Account | null }> {
  const manager = await accountOf(env, device.managed_by);
  return { manager, partner: manager?.role === 'user' ? await accountOf(env, device.partner_id) : manager?.role === 'it_partner' ? manager : null };
}

/**
 * Puts another partner in charge, or none. All or nothing: every statement needs the one before it, and the first
 * needs the PC to be as `device` says, so of two partners at the same moment one gets it. False for the other.
 * Settings and allowed sites stay. What the earlier partner could still use stops working.
 */
async function handOver(env: Env, request: Request, by: Account, device: Device, next: Account | null): Promise<boolean> {
  const { manager, partner: earlier } = await inCharge(env, device);
  const family = manager?.role === 'user' ? manager : null;
  const change = generateId();
  const managedBy = family ? family.id : (next ?? by).id;
  const changed = 'EXISTS (SELECT 1 FROM devices WHERE id = ? AND partner_change = ?)';
  const here = [device.id, change];

  // A PC that is not installed yet gets a new activation key, because the earlier partner has the old one.
  const steps = [env.DB.prepare(
    `UPDATE devices SET managed_by = ?1, partner_id = ?2, partner_change = ?3, request_id = CASE WHEN managed_by = ?1 THEN request_id END,
       activation_key = CASE WHEN managed_by = ?1 OR activation_key IS NULL THEN activation_key ELSE COALESCE(?10, activation_key) END
     WHERE id = ?4 AND managed_by = ?5 AND partner_id IS ?6 AND removed_at IS ?7
       AND NOT EXISTS (SELECT 1 FROM accounts WHERE id IN (?8, ?9) AND status != 'approved')
       AND (?11 = 0 OR NOT EXISTS (SELECT 1 FROM refused_partners WHERE device_id = ?4 AND account_id = ?8))`
  ).bind(managedBy, family && next ? next.id : null, change, device.id, device.managed_by, device.partner_id, device.removed_at, by.id, (next ?? by).id, earlier ? randomHex(16) : null, Number(next?.id === by.id))];

  if (earlier) {
    steps.push(
      // A PIN from the owner stays. The time makes the next sync replace the recovery code, see recoveryHash().
      env.DB.prepare(
        `UPDATE devices SET pin_hash = NULL, pin_permissions = '[]', max_pause_minutes = 0, pin_set_by = NULL
         WHERE id = ? AND partner_change = ? AND NOT EXISTS (SELECT 1 FROM accounts WHERE id = pin_set_by AND role = 'super_admin')`).bind(...here),
      env.DB.prepare("UPDATE devices SET recovery_shown_at = '1970-01-01T00:00:00.000Z' WHERE id = ? AND partner_change = ?").bind(...here),
      env.DB.prepare(`UPDATE uninstall_challenges SET used = 1 WHERE used = 0 AND device_id = ? AND ${changed}`).bind(device.id, ...here),
      env.DB.prepare(
        `UPDATE device_commands SET sent_at = datetime('now'), output = 'Not run: another person is in charge of this PC now.'
         WHERE sent_at IS NULL AND device_id = ? AND created_by = ? AND ${changed}`).bind(device.id, earlier.id, ...here),
      // Also ends a pause with the PIN, which only the PC knows about. A pause from the owner goes on.
      env.DB.prepare(
        `INSERT INTO device_pauses (id, device_id, expires_at, cancelled, created_by) SELECT ?1, ?2, ?3, 1, ?4
         WHERE EXISTS (SELECT 1 FROM devices WHERE id = ?2 AND partner_change = ?5) AND NOT EXISTS (
           SELECT 1 FROM device_pauses p JOIN accounts a ON a.id = p.created_by WHERE a.role = 'super_admin' AND p.cancelled = 0
             AND datetime(p.expires_at) > datetime('now') AND p.rowid = (SELECT MAX(rowid) FROM device_pauses WHERE device_id = ?2))`
      ).bind(generateId(), device.id, new Date().toISOString(), by.id, change),
    );
  }

  // A no from the family or the owner holds until one of them allows it again. A partner who stops by themselves can come back.
  if (earlier && by.role !== 'it_partner') {
    steps.push(env.DB.prepare(`INSERT OR IGNORE INTO refused_partners (device_id, account_id) SELECT ?, ? WHERE ${changed}`).bind(device.id, earlier.id, ...here));
  }
  if (next && by.role === 'super_admin') {
    steps.push(env.DB.prepare(`DELETE FROM refused_partners WHERE device_id = ? AND account_id = ? AND ${changed}`).bind(device.id, next.id, ...here));
  }

  // Everyone concerned hears of it, except the one who did it.
  const told: [Account, string][] = [];
  if (family) {
    told.push([family, next ? `${nameOf(next)} is now the IT partner for ${device.name}. Your IT partner can see this PC's activity and change its settings. You can end this on the page of the PC.`
      : `${device.name} has no IT partner any more.`]);
  }
  if (earlier) told.push([earlier, `You are no longer in charge of ${device.name}. ${next ? 'Another IT partner has it now.' : ''}`.trim()]);
  if (next) told.push([next, `You are now in charge of ${device.name}.`]);
  if (next && earlier) {
    const owners = await queryAll<Account>(env.DB, "SELECT * FROM accounts WHERE role = 'super_admin'");
    told.push(...owners.map((owner): [Account, string] => [owner, `${nameOf(next)} took over ${device.name} from ${nameOf(earlier)}.`]));
  }
  const notices = told.filter(([to]) => to.id !== by.id).map(([to, message]) => ({ id: generateId(), to, message }));
  for (const { id, to, message } of notices) {
    steps.push(env.DB.prepare(`INSERT INTO notices (id, account_id, message) SELECT ?, ?, ? WHERE ${changed}`).bind(id, to.id, message, ...here));
  }
  steps.push(env.DB.prepare(`INSERT INTO activity_log (id, device_id, event_type, details) SELECT ?, ?, ?, ? WHERE ${changed}`)
    .bind(generateId(), device.id, next ? 'partner_linked' : 'partner_ended', JSON.stringify({ message: nameOf((next ?? earlier)!) }), ...here));

  const [first] = await env.DB.batch(steps);
  if (!first.meta.changes) return false;

  await logAudit(env, !next ? 'pc_link_ended' : earlier ? 'pc_taken_over' : 'pc_linked', {
    accountId: by.id, targetType: 'device', targetId: device.id, ip: getClientIp(request),
    details: JSON.stringify({ name: device.name, from: earlier?.email ?? null, to: next?.email ?? null }),
  });
  for (const { id, to, message } of notices) {
    // The notice on the dashboard is always there. The email goes out only while the day's share lasts.
    if (to.id !== family?.id && to.id !== earlier?.id) continue;
    const room = mailRoom(to.role, true);
    const counted = await execute(env.DB, `UPDATE notices SET mailed_at = datetime('now') WHERE id = ? AND ${room.sql}`, [id, ...room.params]);
    if (counted.meta.changes) await sendEmail(env, { ...noticeEmail(to.name, message), to: to.email });
  }
  return true;
}

/** An IT partner takes charge of a PC by its whole device ID. */
export async function linkPc(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;
  if (account.role !== 'it_partner') return jsonResponse({ error: 'Only an IT partner can link a PC' }, 403);

  const limited = await checkRateLimit(request, env, 'link');
  if (limited) return limited;
  if (!await withinLimit(env, `link:${account.id}`, MAX_LINKS_PER_HOUR)) return jsonResponse({ error: 'Too many attempts. Try again in an hour.' }, 429);

  const body = await request.json<{ device_id?: unknown; take_over?: unknown }>();
  const typed = typeof body.device_id === 'string' ? body.device_id.trim() : '';
  const device = /^[0-9a-f]{32}$/.test(typed)
    ? await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE device_id = ?', [typed]) : null;
  const refused = device && await queryOne(env.DB, 'SELECT 1 FROM refused_partners WHERE device_id = ? AND account_id = ?', [device.id, account.id]);
  const { manager, partner } = device ? await inCharge(env, device) : { manager: null, partner: null };

  if (!device || device.removed_at || !manager || manager.role === 'super_admin' || refused) {
    // One answer for an unknown, a removed and the owner's own PC, and for a partner the family or the owner sent away. The owner sees which it was.
    await recordFailedAttempt(request, env, 'link');
    await logAudit(env, 'pc_link_refused', {
      accountId: account.id, targetType: 'device', targetId: device?.id,
      details: device ? JSON.stringify({ name: device.name, ...(refused ? { sent_away_before: true } : {}) }) : `unknown device ID: ${typed.slice(0, 64)}`, ip: getClientIp(request),
    });
    return jsonResponse({ error: 'No PC with this device ID can be linked. Check all 32 characters.' }, 404);
  }

  const taken = () => jsonResponse({ error: 'This PC is looked after by another IT partner. Take it over?', taken: true }, 409);
  if (partner?.id !== account.id) {
    if (partner && body.take_over !== true) return taken();
    // Someone else was first, so there is somebody to take it over from.
    if (!await handOver(env, request, account, device, account)) return taken();
  }
  return jsonResponse({ id: device.id, name: device.name });
}

/** The family, the partner in charge or the owner ends a link. */
export async function endLink(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  if (!owned.device.partner_id) return jsonResponse({ error: 'This PC is not linked to an IT partner' }, 409);
  return await handOver(env, request, owned.account, owned.device, null)
    ? jsonResponse({ success: true }) : jsonResponse({ error: 'This was changed at the same moment. Reload the page.' }, 409);
}

/** The owner puts a partner in charge, for example to give a PC back. */
export async function givePc(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { account, device } = owned;
  if (account.role !== 'super_admin') return jsonResponse({ error: 'Super admin only' }, 403);

  const { partner_id } = await request.json<{ partner_id?: unknown }>();
  const next = typeof partner_id === 'string' ? await accountOf(env, partner_id) : null;
  if (next?.role !== 'it_partner' || next.status !== 'approved') return jsonResponse({ error: 'Choose an approved IT partner' }, 400);
  if ((await inCharge(env, device)).partner?.id === next.id) return jsonResponse({ success: true });
  return await handOver(env, request, account, device, next)
    ? jsonResponse({ success: true }) : jsonResponse({ error: 'This was changed at the same moment. Reload the page.' }, 409);
}

/** The family or the owner lets a partner they sent away link this PC again. */
export async function allowPartner(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;
  const { account, device } = owned;
  if (account.role === 'it_partner') return jsonResponse({ error: 'Only the family or the owner can allow this' }, 403);

  const { partner_id } = await request.json<{ partner_id?: unknown }>();
  const own = ownNow(account);
  const allowed = await execute(env.DB, `DELETE FROM refused_partners WHERE device_id = ? AND account_id = ? AND device_id IN (${own.sql})`,
    [device.id, String(partner_id), ...own.params]);
  if (!allowed.meta.changes) return changedMeanwhile();
  await logAudit(env, 'pc_link_allowed', {
    accountId: account.id, targetType: 'device', targetId: device.id, ip: getClientIp(request),
    details: JSON.stringify({ name: device.name, partner: (await accountOf(env, String(partner_id)))?.email }),
  });
  return jsonResponse({ success: true });
}

export async function listNotices(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  return jsonResponse(await queryAll(env.DB,
    'SELECT id, message, created_at FROM notices WHERE account_id = ? AND seen_at IS NULL ORDER BY rowid DESC LIMIT 20', [auth.account.id]));
}

export async function dismissNotice(request: Request, env: Env, noticeId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const seen = await execute(env.DB, "UPDATE notices SET seen_at = datetime('now') WHERE id = ? AND account_id = ?", [noticeId, auth.account.id]);
  return seen.meta.changes ? jsonResponse({ success: true }) : jsonResponse({ error: 'Notice not found' }, 404);
}
