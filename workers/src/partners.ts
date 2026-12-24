import { Env, Account } from './types';
import { queryOne, queryAll, execute } from './db';
import { adminAuth, roleGuard, jsonResponse } from './middleware';
import { sendEmail, accountApprovedEmail, accountDeniedEmail } from './email';
import { logAudit, getClientIp } from './audit';

export async function listPartners(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const guard = roleGuard(account, 'super_admin');
  if (guard) return guard;

  const url = new URL(request.url);
  const status = url.searchParams.get('status');

  let partners: Account[];
  if (status) {
    partners = await queryAll<Account>(
      env.DB,
      "SELECT id, email, name, role, status, organization, application_reason, created_at, reviewed_at, (SELECT COUNT(*) FROM devices WHERE managed_by = accounts.id) AS device_count FROM accounts WHERE role = 'it_partner' AND status = ? ORDER BY created_at DESC",
      [status]
    );
  } else {
    partners = await queryAll<Account>(
      env.DB,
      "SELECT id, email, name, role, status, organization, application_reason, created_at, reviewed_at, (SELECT COUNT(*) FROM devices WHERE managed_by = accounts.id) AS device_count FROM accounts WHERE role = 'it_partner' ORDER BY created_at DESC"
    );
  }

  return jsonResponse(partners);
}

/** Runs one decision about a partner. Owners are not partners, so nobody can lock an owner out here. */
async function decide(request: Request, env: Env, partnerId: string, status: 'approved' | 'denied' | 'suspended', action: string, email?: (name: string) => { subject: string; html: string }): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const guard = roleGuard(account, 'super_admin');
  if (guard) return guard;

  const partner = await queryOne<Account>(env.DB, 'SELECT * FROM accounts WHERE id = ?', [partnerId]);
  if (!partner) return jsonResponse({ error: 'Partner not found' }, 404);
  if (partner.role !== 'it_partner') return jsonResponse({ error: 'Not an IT partner account' }, 400);

  await execute(
    env.DB,
    "UPDATE accounts SET status = ?, reviewed_at = datetime('now'), reviewed_by = ? WHERE id = ?",
    [status, account.id, partnerId]
  );

  if (email) await sendEmail(env, { ...email(partner.name), to: partner.email });
  await logAudit(env, action, { accountId: account.id, targetType: 'account', targetId: partnerId, details: partner.email, ip: getClientIp(request) });

  return jsonResponse({ success: true, status });
}

export const approvePartner = (request: Request, env: Env, id: string) => decide(request, env, id, 'approved', 'partner_approved', accountApprovedEmail);
export const denyPartner = (request: Request, env: Env, id: string) => decide(request, env, id, 'denied', 'partner_denied', accountDeniedEmail);
export const suspendPartner = (request: Request, env: Env, id: string) => decide(request, env, id, 'suspended', 'partner_suspended');
export const activatePartner = (request: Request, env: Env, id: string) => decide(request, env, id, 'approved', 'partner_activated');
