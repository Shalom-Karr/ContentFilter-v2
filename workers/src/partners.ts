import { Env, Account } from './types';
import { queryOne, queryAll, execute } from './db';
import { adminAuth, roleGuard, jsonResponse } from './middleware';
import { sendEmail, accountApprovedEmail, accountDeniedEmail } from './email';
import { logAudit, getClientIp } from './audit';
import { DEFAULT_CATEGORIES } from './policy';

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
      "SELECT id, email, name, role, status, organization, application_reason, unlocked_categories, created_at, reviewed_at, (SELECT COUNT(*) FROM devices WHERE managed_by = accounts.id) AS device_count FROM accounts WHERE role = 'it_partner' AND status = ? ORDER BY created_at DESC",
      [status]
    );
  } else {
    partners = await queryAll<Account>(
      env.DB,
      "SELECT id, email, name, role, status, organization, application_reason, unlocked_categories, created_at, reviewed_at, (SELECT COUNT(*) FROM devices WHERE managed_by = accounts.id) AS device_count FROM accounts WHERE role = 'it_partner' ORDER BY created_at DESC"
    );
  }

  return jsonResponse(partners.map(p => ({ ...p, unlocked_categories: JSON.parse(p.unlocked_categories) })));
}

/** The super admin who asks, and the partner. Owners are not partners, so nobody can lock an owner out here. */
async function partnerOf(request: Request, env: Env, partnerId: string): Promise<{ account: Account; partner: Account } | Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const guard = roleGuard(account, 'super_admin');
  if (guard) return guard;

  const partner = await queryOne<Account>(env.DB, 'SELECT * FROM accounts WHERE id = ?', [partnerId]);
  if (!partner) return jsonResponse({ error: 'Partner not found' }, 404);
  if (partner.role !== 'it_partner') return jsonResponse({ error: 'Not an IT partner account' }, 400);
  return { account, partner };
}

/** Runs one decision about a partner. */
async function decide(request: Request, env: Env, partnerId: string, status: 'approved' | 'denied' | 'suspended', action: string, email?: (name: string) => { subject: string; html: string }): Promise<Response> {
  const found = await partnerOf(request, env, partnerId);
  if (found instanceof Response) return found;
  const { account, partner } = found;

  await execute(
    env.DB,
    "UPDATE accounts SET status = ?, reviewed_at = datetime('now'), reviewed_by = ? WHERE id = ?",
    [status, account.id, partnerId]
  );

  if (email) await sendEmail(env, { ...email(partner.name), to: partner.email });
  await logAudit(env, action, { accountId: account.id, targetType: 'account', targetId: partnerId, details: partner.email, ip: getClientIp(request) });

  return jsonResponse({ success: true, status });
}

/** Which of the locked categories this partner may turn off. Nothing changes on their PCs by itself. */
export async function unlockCategories(request: Request, env: Env, partnerId: string): Promise<Response> {
  const found = await partnerOf(request, env, partnerId);
  if (found instanceof Response) return found;
  const { account, partner } = found;

  const { unlocked } = await request.json<{ unlocked?: unknown }>();
  if (!Array.isArray(unlocked) || !unlocked.every(c => DEFAULT_CATEGORIES.includes(c))) return jsonResponse({ error: 'Unknown category' }, 400);
  const list = DEFAULT_CATEGORIES.filter(c => unlocked.includes(c));

  await execute(env.DB, 'UPDATE accounts SET unlocked_categories = ? WHERE id = ?', [JSON.stringify(list), partnerId]);
  await logAudit(env, 'partner_categories_changed', {
    accountId: account.id, targetType: 'account', targetId: partnerId, details: `${partner.email} can turn off: ${list.join(', ') || 'none'}`, ip: getClientIp(request),
  });
  return jsonResponse({ success: true, unlocked_categories: list });
}

export const approvePartner = (request: Request, env: Env, id: string) => decide(request, env, id, 'approved', 'partner_approved', accountApprovedEmail);
export const denyPartner = (request: Request, env: Env, id: string) => decide(request, env, id, 'denied', 'partner_denied', accountDeniedEmail);
export const suspendPartner = (request: Request, env: Env, id: string) => decide(request, env, id, 'suspended', 'partner_suspended');
export const activatePartner = (request: Request, env: Env, id: string) => decide(request, env, id, 'approved', 'partner_activated');
