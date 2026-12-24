import { Env, Device, UnblockRequest } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { adminAuth, changedMeanwhile, deviceAuth, jsonResponse, ownDevice, ownNow, ownPcs, pageOf } from './middleware';
import { getClientIp, logAudit } from './audit';
import { bytesOf, roomFor, ROW_SIZE } from './ratelimit';
import { isOneSite, normalizeDomain } from './policy';

const PER_HOUR = 20;

export async function createUnblockRequest(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const body = await request.json<{ domain?: string; reason?: string }>();
  const domain = normalizeDomain(body.domain ?? '');
  if (!isOneSite(domain)) {
    return jsonResponse({ error: 'Valid domain required' }, 400);
  }

  const pending = await queryOne<UnblockRequest>(
    env.DB,
    "SELECT id FROM unblock_requests WHERE device_id = ? AND domain = ? AND status = 'pending'",
    [device.id, domain]
  );
  if (pending) return jsonResponse({ id: pending.id });

  const reason = (body.reason ?? '').slice(0, 500);
  const room = await roomFor(env, device, ROW_SIZE + bytesOf(domain + reason), 'extra');
  if (room === 'stopped') return jsonResponse({ error: 'The account of this PC is not active' }, 403);
  if (room === 'full') return jsonResponse({ error: 'Too many requests. Try again later.' }, 429);

  const id = generateId();
  // Counted in the same statement, so requests sent at the same moment all count.
  const saved = await execute(
    env.DB,
    `INSERT INTO unblock_requests (id, device_id, domain, reason) SELECT ?1, ?2, ?3, ?4
     WHERE (SELECT COUNT(*) FROM unblock_requests WHERE device_id = ?2 AND created_at > datetime('now', '-1 hour')) < ${PER_HOUR}`,
    [id, device.id, domain, reason]
  );
  if (!saved.meta.changes) return jsonResponse({ error: 'Too many requests. Try again later.' }, 429);
  return jsonResponse({ id }, 201);
}

export async function getDeviceUnblockRequests(request: Request, env: Env, deviceId: string): Promise<Response> {
  const owned = await ownDevice(request, env, deviceId);
  if (owned instanceof Response) return owned;

  const requests = await queryAll<UnblockRequest>(
    env.DB,
    'SELECT * FROM unblock_requests WHERE device_id = ? ORDER BY created_at DESC',
    [deviceId]
  );

  return jsonResponse(requests);
}

export async function listAllUnblockRequests(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const url = new URL(request.url);
  const status = url.searchParams.get('status');
  const { limit, offset } = pageOf(url);

  let where = '';
  const params: unknown[] = [];

  if (account.role !== 'super_admin') {
    const own = ownPcs(account);
    where += ` AND ur.device_id IN (${own.sql})`;
    params.push(...own.params);
  }

  if (status === 'pending') {
    where += " AND ur.status = 'pending'";
  } else if (status === 'decided') {
    where += " AND ur.status != 'pending'";
  }

  // Whoever waited longest comes first.
  const order = status === 'pending' ? 'ur.created_at, ur.id' : 'COALESCE(ur.reviewed_at, ur.created_at) DESC, ur.id';
  const total = await queryOne<{ n: number }>(env.DB, `SELECT COUNT(*) AS n FROM unblock_requests ur WHERE 1=1${where}`, params);
  const requests = await queryAll<UnblockRequest>(
    env.DB,
    `SELECT ur.*, d.name as device_name FROM unblock_requests ur LEFT JOIN devices d ON ur.device_id = d.id WHERE 1=1${where} ORDER BY ${order} LIMIT ? OFFSET ?`,
    [...params, limit, offset]
  );

  return jsonResponse(requests, 200, { 'X-Total-Count': String(total?.n ?? 0) });
}

export async function reviewUnblockRequest(request: Request, env: Env, requestId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const unblockReq = await queryOne<UnblockRequest>(
    env.DB,
    'SELECT * FROM unblock_requests WHERE id = ?',
    [requestId]
  );
  if (!unblockReq) return jsonResponse({ error: 'Request not found' }, 404);

  const own = ownPcs(account);
  const device = await queryOne<Device>(env.DB, `SELECT * FROM devices WHERE id = ? AND id IN (${own.sql})`, [unblockReq.device_id, ...own.params]);
  if (!device) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

  const { status } = await request.json<{ status: 'approved' | 'denied' | 'revoked' }>();
  if (!['approved', 'denied', 'revoked'].includes(status)) {
    return jsonResponse({ error: 'Status must be approved, denied or revoked' }, 400);
  }
  if (status === 'revoked' && unblockReq.status !== 'approved') {
    return jsonResponse({ error: 'Only an approved site can be blocked again' }, 409);
  }

  if (status === 'approved' && !isOneSite(unblockReq.domain)) {
    return jsonResponse({ error: `${unblockReq.domain} is not one site. Everything under it would open.` }, 400);
  }

  const now = ownNow(account);
  const changes = [env.DB.prepare(`UPDATE unblock_requests SET status = ?, reviewed_by = ?, reviewed_at = datetime('now') WHERE device_id = ? AND domain = ? AND (id = ? OR (? = 'revoked' AND status = 'approved')) AND device_id IN (${now.sql})`)
    .bind(status, account.id, device.id, unblockReq.domain, requestId, status, ...now.params)];
  if (status === 'approved') {
    // The PC gives an allowed site priority, so leaving it under blocked sites would only mislead.
    changes.push(env.DB.prepare(
      `UPDATE devices SET settings = json_set(settings, '$.blacklisted_domains',
         (SELECT json_group_array(value) FROM json_each(settings, '$.blacklisted_domains') WHERE value != ?))
       WHERE id = ? AND EXISTS (SELECT 1 FROM json_each(settings, '$.blacklisted_domains') WHERE value = ?) AND id IN (${now.sql})`
    ).bind(unblockReq.domain, device.id, unblockReq.domain, ...now.params));
  }
  const [saved] = await env.DB.batch(changes);
  if (!saved.meta.changes) return changedMeanwhile();
  await logAudit(env, `unblock_${status}`, {
    accountId: account.id, targetType: 'device', targetId: device.id,
    details: JSON.stringify({ name: device.name, site: unblockReq.domain }), ip: getClientIp(request),
  });

  return jsonResponse({ success: true, status });
}
