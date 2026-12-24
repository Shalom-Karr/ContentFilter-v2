import { Env } from './types';
import { execute, queryAll, queryOne } from './db';
import { adminAuth, deviceAuth, jsonResponse } from './middleware';

const KINDS = ['should_open', 'should_block', 'other'];
const PER_HOUR = 20;

interface ReportBody {
  id?: string;
  kind?: string;
  domain?: string;
  message?: string;
  version?: string;
  created_at?: string;
}

const text = (value: unknown, max: number) => (typeof value === 'string' ? value.slice(0, max) : '');

export async function createReport(request: Request, env: Env): Promise<Response> {
  const auth = await deviceAuth(request, env);
  if (auth instanceof Response) return auth;
  const { device } = auth;

  const body = await request.json<ReportBody>().catch(() => null);
  const written = Date.parse(body?.created_at ?? '');
  if (!body || !/^[0-9a-f]{32}$/.test(body.id ?? '') || !KINDS.includes(body.kind ?? '') || Number.isNaN(written)) {
    return jsonResponse({ error: 'Not a valid report' }, 400);
  }

  const recent = await queryOne<{ count: number }>(
    env.DB,
    "SELECT COUNT(*) AS count FROM problem_reports WHERE device_id = ? AND id != ? AND received_at > datetime('now', '-1 hour')",
    [device.id, body.id]
  );
  if ((recent?.count ?? 0) >= PER_HOUR) return jsonResponse({ error: 'Too many reports. Try again later.' }, 429);

  await execute(
    env.DB,
    'INSERT OR IGNORE INTO problem_reports (id, device_id, kind, domain, message, version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    [body.id, device.id, body.kind, text(body.domain, 253), text(body.message, 2000), text(body.version, 20), new Date(written).toISOString()]
  );
  return jsonResponse({ id: body.id }, 201);
}

export async function listReports(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const everyone = account.role === 'super_admin';
  return jsonResponse(await queryAll(
    env.DB,
    `SELECT r.*, d.name AS device_name FROM problem_reports r JOIN devices d ON d.id = r.device_id
     ${everyone ? '' : 'WHERE d.managed_by = ?'} ORDER BY r.done_at IS NOT NULL, r.created_at DESC LIMIT 200`,
    everyone ? [] : [account.id]
  ));
}

export async function updateReport(request: Request, env: Env, reportId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const { done } = await request.json<{ done?: boolean }>();
  const changed = await execute(
    env.DB,
    `UPDATE problem_reports SET done_at = ${done === false ? 'NULL' : "datetime('now')"} WHERE id = ?1
     AND (?2 = 'super_admin' OR device_id IN (SELECT id FROM devices WHERE managed_by = ?3))`,
    [reportId, account.role, account.id]
  );
  return changed.meta.changes ? jsonResponse({ success: true }) : jsonResponse({ error: 'Report not found' }, 404);
}
