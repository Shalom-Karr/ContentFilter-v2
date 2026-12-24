import { Env } from './types';
import { execute, queryAll, queryOne } from './db';
import { bytesOf, roomFor, ROW_SIZE } from './ratelimit';
import { adminAuth, deviceAuth, jsonResponse, ownNow, ownPcs, pageOf } from './middleware';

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

  const message = text(body.message, 2000);
  const room = await roomFor(env, device, ROW_SIZE + bytesOf(message), 'extra');
  if (room === 'stopped') return jsonResponse({ error: 'The account of this PC is not active' }, 403);
  if (room === 'full') return jsonResponse({ error: 'Too many reports. Try again later.' }, 429);

  // Counted in the same statement, so reports sent at the same moment all count.
  const saved = await execute(
    env.DB,
    `INSERT OR IGNORE INTO problem_reports (id, device_id, kind, domain, message, version, created_at) SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
     WHERE (SELECT COUNT(*) FROM problem_reports WHERE device_id = ?2 AND received_at > datetime('now', '-1 hour')) < ${PER_HOUR}`,
    [body.id, device.id, body.kind, text(body.domain, 253), message, text(body.version, 20), new Date(written).toISOString()]
  );
  if (!saved.meta.changes && !await queryOne(env.DB, 'SELECT 1 FROM problem_reports WHERE id = ?', [body.id])) {
    return jsonResponse({ error: 'Too many reports. Try again later.' }, 429);
  }
  return jsonResponse({ id: body.id }, 201);
}

export async function listReports(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const own = ownPcs(account);
  const { limit, offset } = pageOf(new URL(request.url));
  const from = `FROM problem_reports r JOIN devices d ON d.id = r.device_id WHERE d.id IN (${own.sql})`;
  const { params } = own;
  const total = await queryOne<{ n: number }>(env.DB, `SELECT COUNT(*) AS n ${from}`, params);
  const reports = await queryAll(
    env.DB,
    `SELECT r.*, d.name AS device_name ${from} ORDER BY r.done_at IS NOT NULL, r.created_at DESC, r.id LIMIT ? OFFSET ?`,
    [...params, limit, offset]
  );
  return jsonResponse(reports, 200, { 'X-Total-Count': String(total?.n ?? 0) });
}

export async function updateReport(request: Request, env: Env, reportId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const own = ownNow(account);
  const { done } = await request.json<{ done?: boolean }>();
  const changed = await execute(
    env.DB,
    `UPDATE problem_reports SET done_at = ${done === false ? 'NULL' : "datetime('now')"} WHERE id = ?
     AND device_id IN (${own.sql})`,
    [reportId, ...own.params]
  );
  return changed.meta.changes ? jsonResponse({ success: true }) : jsonResponse({ error: 'Report not found' }, 404);
}
