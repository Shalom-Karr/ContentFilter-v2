import { Env } from './types';
import { execute } from './db';
import { adminAuth, jsonResponse } from './middleware';
import { getClientIp, logAudit } from './audit';

/** Events from agent/src/update.rs. */
export const UPDATE_EVENTS = ['updating', 'updated', 'update_check', 'update_failed', 'update_rejected'];

/** Asks PCs to look for an update now: those in `device_ids`, or every PC of this account without it. */
export async function requestUpdates(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const { device_ids: ids } = await request.json<{ device_ids?: unknown }>();
  if (ids !== undefined && !(Array.isArray(ids) && ids.length > 0 && ids.every(id => typeof id === 'string'))) {
    return jsonResponse({ error: 'Choose at least one PC' }, 400);
  }

  const requested_at = new Date().toISOString();
  let where = 'token_hash IS NOT NULL';
  const params: unknown[] = [requested_at];
  if (account.role !== 'super_admin') {
    where += ' AND managed_by = ?';
    params.push(account.id);
  }
  if (ids) {
    where += ' AND id IN (SELECT value FROM json_each(?))';
    params.push(JSON.stringify(ids));
  }
  const result = await execute(
    env.DB,
    `UPDATE devices SET settings = json_set(COALESCE(settings, '{}'), '$.update_requested', ?), update_state = NULL WHERE ${where}`,
    params
  );
  const count = result.meta.changes;
  await logAudit(env, 'update_requested', {
    accountId: account.id, targetType: 'device', details: `${count} PCs`, ip: getClientIp(request),
  });
  return jsonResponse({ count, requested_at });
}
