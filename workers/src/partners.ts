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

export async function approvePartner(request: Request, env: Env, partnerId: string): Promise<Response> {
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
    "UPDATE accounts SET status = 'approved', reviewed_at = datetime('now'), reviewed_by = ? WHERE id = ?",
    [account.id, partnerId]
  );

  const tmpl = accountApprovedEmail(partner.name);
  await sendEmail(env, { ...tmpl, to: partner.email });
  await logAudit(env, 'partner_approved', { accountId: account.id, targetType: 'account', targetId: partnerId, details: partner.email, ip: getClientIp(request) });

  return jsonResponse({ success: true, status: 'approved' });
}

export async function denyPartner(request: Request, env: Env, partnerId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const guard = roleGuard(account, 'super_admin');
  if (guard) return guard;

  const partner = await queryOne<Account>(env.DB, 'SELECT * FROM accounts WHERE id = ?', [partnerId]);
  if (!partner) return jsonResponse({ error: 'Partner not found' }, 404);

  await execute(
    env.DB,
    "UPDATE accounts SET status = 'denied', reviewed_at = datetime('now'), reviewed_by = ? WHERE id = ?",
    [account.id, partnerId]
  );

  const tmpl = accountDeniedEmail(partner.name);
  await sendEmail(env, { ...tmpl, to: partner.email });
  await logAudit(env, 'partner_denied', { accountId: account.id, targetType: 'account', targetId: partnerId, details: partner.email, ip: getClientIp(request) });

  return jsonResponse({ success: true, status: 'denied' });
}

export async function suspendPartner(request: Request, env: Env, partnerId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const guard = roleGuard(account, 'super_admin');
  if (guard) return guard;

  const partner = await queryOne<Account>(env.DB, 'SELECT * FROM accounts WHERE id = ?', [partnerId]);
  if (!partner) return jsonResponse({ error: 'Partner not found' }, 404);

  await execute(
    env.DB,
    "UPDATE accounts SET status = 'suspended', reviewed_at = datetime('now'), reviewed_by = ? WHERE id = ?",
    [account.id, partnerId]
  );

  return jsonResponse({ success: true, status: 'suspended' });
}

export async function activatePartner(request: Request, env: Env, partnerId: string): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const guard = roleGuard(account, 'super_admin');
  if (guard) return guard;

  const partner = await queryOne<Account>(env.DB, 'SELECT * FROM accounts WHERE id = ?', [partnerId]);
  if (!partner) return jsonResponse({ error: 'Partner not found' }, 404);

  await execute(
    env.DB,
    "UPDATE accounts SET status = 'approved', reviewed_at = datetime('now'), reviewed_by = ? WHERE id = ?",
    [account.id, partnerId]
  );

  return jsonResponse({ success: true, status: 'approved' });
}
