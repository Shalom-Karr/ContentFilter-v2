import { Env } from './types';
import { generateId, queryAll, queryOne, execute } from './db';
import { adminAuth, jsonResponse, pageOf } from './middleware';

/** Nothing here is ever deleted, and some of it was written by strangers. */
const MAX_DETAILS = 2000;

export async function logAudit(
  env: Env,
  action: string,
  opts: { accountId?: string; targetType?: string; targetId?: string; details?: string; ip?: string }
): Promise<void> {
  try {
    await execute(env.DB,
      'INSERT INTO audit_log (id, account_id, action, target_type, target_id, details, ip_address) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [generateId(), opts.accountId ?? null, action, opts.targetType ?? null, opts.targetId ?? null, opts.details?.slice(0, MAX_DETAILS) ?? null, opts.ip ?? null]
    );
  } catch (e) {
    // The change itself is already made. Only the owner can see this, in the Worker's log.
    console.error(`audit entry lost: ${action} ${opts.targetId ?? ''}`, e);
  }
}

export function getClientIp(request: Request): string {
  return request.headers.get('cf-connecting-ip') ?? request.headers.get('x-forwarded-for')?.split(',')[0]?.trim() ?? 'unknown';
}

export async function listAuditLogs(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  if (account.role !== 'super_admin') {
    return jsonResponse({ error: 'Super admin only' }, 403);
  }

  const url = new URL(request.url);
  const { limit, offset } = pageOf(url);
  const action = url.searchParams.get('action');
  const accountId = url.searchParams.get('account_id');

  let query = `SELECT al.*, a.email as account_email, a.name as account_name
    FROM audit_log al LEFT JOIN accounts a ON al.account_id = a.id`;
  const params: unknown[] = [];
  const conditions: string[] = [];

  if (action) { conditions.push('al.action = ?'); params.push(action); }
  if (accountId) { conditions.push('al.account_id = ?'); params.push(accountId); }
  if (conditions.length) query += ' WHERE ' + conditions.join(' AND ');

  query += ' ORDER BY al.created_at DESC, al.id LIMIT ? OFFSET ?';
  params.push(limit, offset);

  const logs = await queryAll<Record<string, unknown>>(env.DB, query, params);
  const total = await queryOne<{ n: number }>(
    env.DB, `SELECT COUNT(*) AS n FROM audit_log al${conditions.length ? ` WHERE ${conditions.join(' AND ')}` : ''}`, params.slice(0, -2));
  return jsonResponse(logs, 200, { 'X-Total-Count': String(total?.n ?? 0) });
}
