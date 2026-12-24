import { Env, Device, UnblockRequest } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { adminAuth, deviceAuth, jsonResponse, ownDevice, ownPcs, pageOf } from './middleware';
import { getClientIp, logAudit } from './audit';
import { normalizeDomain } from './policy';

const PER_HOUR = 20;

export async function createUnblockRequest(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const body = await request.json<{ domain?: string; reason?: string }>();
  const domain = normalizeDomain(body.domain ?? '');
  if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(domain)) {
    return jsonResponse({ error: 'Valid domain required' }, 400);
  }

  const pending = await queryOne<UnblockRequest>(
    env.DB,
    "SELECT id FROM unblock_requests WHERE device_id = ? AND domain = ? AND status = 'pending'",
    [device.id, domain]
  );
  if (pending) return jsonResponse({ id: pending.id });

  const recent = await queryOne<{ count: number }>(
    env.DB,
    "SELECT COUNT(*) AS count FROM unblock_requests WHERE device_id = ? AND created_at > datetime('now', '-1 hour')",
    [device.id]
  );
  if ((recent?.count ?? 0) >= PER_HOUR) return jsonResponse({ error: 'Too many requests. Try again later.' }, 429);

  const id = generateId();
  await execute(
    env.DB,
    'INSERT INTO unblock_requests (id, device_id, domain, reason) VALUES (?, ?, ?, ?)',
    [id, device.id, domain, (body.reason ?? '').slice(0, 500)]
  );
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

  const changes = [env.DB.prepare("UPDATE unblock_requests SET status = ?, reviewed_by = ?, reviewed_at = datetime('now') WHERE device_id = ? AND domain = ? AND (id = ? OR (? = 'revoked' AND status = 'approved'))")
    .bind(status, account.id, device.id, unblockReq.domain, requestId, status)];
  if (status === 'approved') {
    // The PC gives an allowed site priority, so leaving it under blocked sites would only mislead.
    changes.push(env.DB.prepare(
      `UPDATE devices SET settings = json_set(settings, '$.blacklisted_domains',
         (SELECT json_group_array(value) FROM json_each(settings, '$.blacklisted_domains') WHERE value != ?1))
       WHERE id = ?2 AND EXISTS (SELECT 1 FROM json_each(settings, '$.blacklisted_domains') WHERE value = ?1)`
    ).bind(unblockReq.domain, device.id));
  }
  await env.DB.batch(changes);
  await logAudit(env, `unblock_${status}`, {
    accountId: account.id, targetType: 'device', targetId: device.id,
    details: JSON.stringify({ name: device.name, site: unblockReq.domain }), ip: getClientIp(request),
  });

  return jsonResponse({ success: true, status });
}
