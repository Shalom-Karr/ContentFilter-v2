import { Env, Account, Device, BlocklistEntry, UnblockRequest } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { adminAuth, deviceAuth, roleGuard, jsonResponse } from './middleware';
import { normalizeDomain } from './policy';

export async function listBlocklist(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;

  const url = new URL(request.url);
  const category = url.searchParams.get('category');

  let entries: BlocklistEntry[];
  if (category) {
    entries = await queryAll<BlocklistEntry>(
      env.DB,
      'SELECT * FROM blocklist_entries WHERE category = ? ORDER BY domain',
      [category]
    );
  } else {
    entries = await queryAll<BlocklistEntry>(
      env.DB,
      'SELECT * FROM blocklist_entries ORDER BY category, domain'
    );
  }

  return jsonResponse(entries);
}

export async function addBlocklistEntry(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const guard = roleGuard(account, 'super_admin');
  if (guard) return guard;

  const body = await request.json<{ category: string; domain: string }>();
  if (!body.category || !body.domain) {
    return jsonResponse({ error: 'category and domain required' }, 400);
  }

  const existing = await queryOne<BlocklistEntry>(
    env.DB,
    'SELECT id FROM blocklist_entries WHERE category = ? AND domain = ?',
    [body.category, body.domain]
  );
  if (existing) {
    return jsonResponse({ error: 'Entry already exists' }, 409);
  }

  const id = generateId();
  await execute(
    env.DB,
    'INSERT INTO blocklist_entries (id, category, domain, added_by) VALUES (?, ?, ?, ?)',
    [id, body.category, body.domain, account.id]
  );

  return jsonResponse({ id, category: body.category, domain: body.domain }, 201);
}

export async function deleteBlocklistEntry(request: Request, env: Env, entryId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const guard = roleGuard(account, 'super_admin');
  if (guard) return guard;

  const entry = await queryOne<BlocklistEntry>(env.DB, 'SELECT * FROM blocklist_entries WHERE id = ?', [entryId]);
  if (!entry) return jsonResponse({ error: 'Entry not found' }, 404);

  await execute(env.DB, 'DELETE FROM blocklist_entries WHERE id = ?', [entryId]);
  return jsonResponse({ success: true });
}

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

  const id = generateId();
  await execute(
    env.DB,
    'INSERT INTO unblock_requests (id, device_id, domain, reason) VALUES (?, ?, ?, ?)',
    [id, device.id, domain, (body.reason ?? '').slice(0, 500)]
  );
  return jsonResponse({ id }, 201);
}

export async function getDeviceUnblockRequests(request: Request, env: Env, deviceId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [deviceId]);
  if (!device) return jsonResponse({ error: 'Device not found' }, 404);

  if (account.role !== 'super_admin' && device.managed_by !== account.id) {
    return jsonResponse({ error: 'Access denied' }, 403);
  }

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
  const limit = Math.min(parseInt(url.searchParams.get('limit') ?? '50', 10), 200);
  const offset = parseInt(url.searchParams.get('offset') ?? '0', 10);

  let where = '';
  const params: unknown[] = [];

  if (account.role !== 'super_admin') {
    where += ' AND ur.device_id IN (SELECT id FROM devices WHERE managed_by = ?)';
    params.push(account.id);
  }

  if (status === 'pending') {
    where += " AND ur.status = 'pending'";
  } else if (status === 'decided') {
    where += " AND ur.status != 'pending'";
  }

  const requests = await queryAll<UnblockRequest>(
    env.DB,
    `SELECT ur.*, d.name as device_name FROM unblock_requests ur LEFT JOIN devices d ON ur.device_id = d.id WHERE 1=1${where} ORDER BY ur.created_at DESC LIMIT ? OFFSET ?`,
    [...params, limit, offset]
  );

  return jsonResponse(requests);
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

  if (account.role !== 'super_admin') {
    const device = await queryOne<Device>(env.DB, 'SELECT * FROM devices WHERE id = ?', [unblockReq.device_id]);
    if (!device || device.managed_by !== account.id) {
      return jsonResponse({ error: 'Access denied' }, 403);
    }
  }

  const body = await request.json<{ status: 'approved' | 'denied' }>();
  if (!body.status || !['approved', 'denied'].includes(body.status)) {
    return jsonResponse({ error: 'Status must be approved or denied' }, 400);
  }

  await execute(
    env.DB,
    "UPDATE unblock_requests SET status = ?, reviewed_by = ?, reviewed_at = datetime('now') WHERE id = ?",
    [body.status, account.id, requestId]
  );

  return jsonResponse({ success: true, status: body.status });
}
