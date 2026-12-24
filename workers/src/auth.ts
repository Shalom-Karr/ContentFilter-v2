import { Env, Account } from './types';
import { generateId, queryOne, execute } from './db';
import { jsonResponse, adminAuth, sha256Hex, randomCode, startSession, endOtherSessions } from './middleware';
import { sendEmail, passwordResetEmail } from './email';
import { checkRateLimit, recordFailedAttempt, clearRateLimit, countAttempt } from './ratelimit';
import { logAudit, getClientIp } from './audit';
import { lockedCategories } from './policy';

const encoder = new TextEncoder();
// Cloudflare allows 100,000 rounds in one call, so each call starts from the result of the one before.
const ROUNDS_PER_CALL = 100_000;
const HASH_CALLS = 6;

const toB64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

async function slowHash(password: string, salt: Uint8Array, calls: number): Promise<string> {
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  let hash = salt;
  for (let i = 0; i < calls; i++) {
    hash = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: hash, iterations: ROUNDS_PER_CALL, hash: 'SHA-256' }, key, 256));
  }
  return toB64(hash);
}

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  return `${HASH_CALLS}:${toB64(salt)}:${await slowHash(password, salt, HASH_CALLS)}`;
}

/** Hashes from before 0.5.0 have no first part: they were made with one call. */
const hashCalls = (stored: string) => (stored.split(':').length === 3 ? Number(stored.split(':')[0]) : 1);

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [salt, hash] = stored.split(':').slice(-2);
  return sameText(await slowHash(password, Uint8Array.from(atob(salt), c => c.charCodeAt(0)), hashCalls(stored)), hash);
}

/** Takes the same time wherever the difference is. */
function sameText(a: string, b: string): boolean {
  let diff = a.length ^ b.length;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

const MAX_GUESSES = 5;
const MAX_CODES_PER_HOUR = 5;
const MAX_PASSWORDS_PER_HOUR = 30;
/** Mail that anyone can ask for, without a password. */
const MAX_OPEN_MAIL_PER_DAY = 50;
/**
 * Family accounts have a share of their own, because anyone can make one. Together with the line above it stays under the
 * 100 emails a day of the mail service, so the owner and partners can always sign in.
 */
const MAX_FAMILY_MAIL_PER_DAY = 40;
const MAX_OPEN_FAMILY_MAIL_PER_DAY = 20;

/** An IT partner with an address at exactly one of these is approved once the emailed code is confirmed. register.html names them too, and a test compares. */
export const AUTO_PARTNER_DOMAINS = ['tag.org'];

/** Only plain addresses: one @, no quotes, spaces or other scripts, so nothing can look like the domain and be delivered elsewhere. */
const approvedByAddress = (email: string) =>
  /^[a-z0-9._+-]+@[a-z0-9.-]+$/.test(email) && AUTO_PARTNER_DOMAINS.includes(email.slice(email.lastIndexOf('@') + 1));

type CodeTable = 'email_otps' | 'password_resets';
interface Code { id: string; code: string; expires_at: string; used: number; challenge_hash?: string | null }

/** Only the newest code counts, so a new one cancels the older ones. */
async function openCode(env: Env, table: CodeTable, accountId: string, purpose?: string): Promise<Code | null> {
  const latest = await queryOne<Code>(
    env.DB,
    `SELECT * FROM ${table} WHERE account_id = ?${purpose ? ' AND purpose = ?' : ''} ORDER BY created_at DESC, rowid DESC LIMIT 1`,
    purpose ? [accountId, purpose] : [accountId]
  );
  return latest && !latest.used && new Date(latest.expires_at) > new Date() ? latest : null;
}

/** A login code belongs to the browser that gave the right password. */
async function openLogin(env: Env, accountId: string, challenge: unknown): Promise<Code | null> {
  const latest = await openCode(env, 'email_otps', accountId, 'login');
  return latest?.challenge_hash && sameText(await sha256Hex(String(challenge)), latest.challenge_hash) ? latest : null;
}

/** Five guesses from anywhere, and the code works once. */
async function useCode(env: Env, table: CodeTable, latest: Code | null, code: string): Promise<boolean> {
  if (!latest) return false;
  // Counted before comparing, so guesses sent at the same moment all count.
  if (await countAttempt(env, `code:${latest.id}`) > MAX_GUESSES || !sameText(String(code), latest.code)) return false;
  const used = await env.DB.prepare(`UPDATE ${table} SET used = 1 WHERE id = ? AND used = 0`).bind(latest.id).run();
  return used.meta.changes === 1;
}

/** Limited per account, because every new code brings new guesses. */
async function tooManyCodes(env: Env, table: CodeTable, accountId: string, purpose?: string): Promise<boolean> {
  const sent = await queryOne<{ n: number }>(
    env.DB,
    `SELECT COUNT(*) AS n FROM ${table} WHERE account_id = ?${purpose ? ' AND purpose = ?' : ''} AND created_at > datetime('now', '-1 hour')`,
    purpose ? [accountId, purpose] : [accountId]
  );
  return (sent?.n ?? 0) >= MAX_CODES_PER_HOUR;
}

/** `open` is mail that anyone can ask for without a password. Family accounts and all others are counted apart. */
export async function mailIsUsedUp(env: Env, role: Account['role'], open: boolean): Promise<boolean> {
  const family = role === 'user';
  const sent = await queryOne<{ all_mail: number; open_mail: number }>(
    env.DB,
    `SELECT COUNT(*) AS all_mail, COALESCE(SUM(m.open), 0) AS open_mail FROM (
       SELECT account_id, purpose = 'verify_email' AS open FROM email_otps WHERE created_at > datetime('now', '-1 day')
       UNION ALL SELECT account_id, 1 FROM password_resets WHERE created_at > datetime('now', '-1 day')
       UNION ALL SELECT account_id, 1 FROM notices WHERE mailed_at > datetime('now', '-1 day')
     ) m JOIN accounts a ON a.id = m.account_id WHERE (a.role = 'user') = ?`,
    [Number(family)]
  );
  return (family && sent!.all_mail >= MAX_FAMILY_MAIL_PER_DAY)
    || (open && sent!.open_mail >= (family ? MAX_OPEN_FAMILY_MAIL_PER_DAY : MAX_OPEN_MAIL_PER_DAY));
}

const mailUsedUp = () => jsonResponse({ error: 'Too many emails were sent today. Try again tomorrow.' }, 429);
const codesUsedUp = () => jsonResponse({ error: 'Too many codes were sent. Try again in an hour.' }, 429);
type Mail = 'sent' | 'failed' | 'hour' | 'day';
const refusedMail = (mail: Mail) => (mail === 'hour' ? codesUsedUp() : mail === 'day' ? mailUsedUp() : null);

export async function login(request: Request, env: Env): Promise<Response> {
  const body = await request.json<{ email: string; password: string }>();
  if (!body.email || !body.password) {
    return jsonResponse({ error: 'Email and password required' }, 400);
  }

  const email = body.email.toLowerCase();
  const rateLimited = await checkRateLimit(request, env, 'login', email);
  if (rateLimited) return rateLimited;

  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [email]
  );
  const ip = getClientIp(request);

  if (!account) {
    await recordFailedAttempt(request, env, 'login', email);
    await logAudit(env, 'login_failed', { details: `unknown email: ${email}`, ip });
    return jsonResponse({ error: 'Invalid credentials' }, 401);
  }

  // From every address together, because the limit above can be passed by changing address.
  if (await countAttempt(env, `password:${account.id}`) > MAX_PASSWORDS_PER_HOUR) {
    return jsonResponse({ error: 'Too many attempts. Try again in an hour, or reset your password.' }, 429);
  }

  const valid = await verifyPassword(body.password, account.password_hash);
  if (!valid) {
    await recordFailedAttempt(request, env, 'login', email);
    await logAudit(env, 'login_failed', { accountId: account.id, details: 'wrong password', ip });
    return jsonResponse({ error: 'Invalid credentials' }, 401);
  }

  if (account.status === 'pending_verification') {
    const mail = await sendOtp(env, account, 'verify_email');
    const refused = refusedMail(mail);
    if (refused) return refused;
    await logAudit(env, 'login_pending_verification', { accountId: account.id, ip });
    return jsonResponse({ requires_verification: true, email: account.email, sent: mail === 'sent' }, 200);
  }

  if (account.status === 'denied' || account.status === 'suspended') {
    await logAudit(env, 'login_blocked', { accountId: account.id, details: `status: ${account.status}`, ip });
    return jsonResponse({ error: 'Account not active' }, 403);
  }

  if (hashCalls(account.password_hash) < HASH_CALLS) {
    await execute(env.DB, 'UPDATE accounts SET password_hash = ? WHERE id = ?', [await hashPassword(body.password), account.id]);
  }
  await clearRateLimit(request, env, 'login', email);
  await execute(env.DB, 'DELETE FROM rate_limits WHERE key = ?', [`password:${account.id}`]);
  const challenge = generateId() + generateId();
  const mail = await sendOtp(env, account, 'login', await sha256Hex(challenge));
  const refused = refusedMail(mail);
  if (refused) return refused;
  await logAudit(env, mail === 'sent' ? 'otp_sent' : 'otp_not_sent', { accountId: account.id, details: 'login OTP', ip });

  return jsonResponse({ requires_otp: true, email: account.email, challenge, sent: mail === 'sent' });
}

export async function register(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'register');
  if (rateLimited) return rateLimited;
  await recordFailedAttempt(request, env, 'register');

  const body = await request.json<{
    email: string;
    password: string;
    name: string;
    organization?: string;
    application_reason?: string;
    account_type?: string;
    bootstrap_secret?: string;
  }>();

  if (!body.email || !body.password || !body.name) {
    return jsonResponse({ error: 'Email, password, and name required' }, 400);
  }
  if (body.password.length < 8) {
    return jsonResponse({ error: 'Password must be at least 8 characters' }, 400);
  }

  const email = body.email.toLowerCase();
  const existing = await queryOne<Account>(
    env.DB, 'SELECT id FROM accounts WHERE email = ?', [email]
  );
  if (existing) {
    return jsonResponse({ error: 'Email already registered' }, 409);
  }

  // The owner's account needs the secret set with the deploy, so a stranger cannot claim a new server.
  const isOwner = body.bootstrap_secret !== undefined;
  if (isOwner && !(env.BOOTSTRAP_SECRET && sameText(await sha256Hex(String(body.bootstrap_secret)), await sha256Hex(env.BOOTSTRAP_SECRET)))) {
    return jsonResponse({ error: 'Wrong bootstrap secret' }, 403);
  }

  // Anything but "family" is a partner, who waits for approval. A role in the request is not read.
  const role = isOwner ? 'super_admin' : body.account_type === 'family' ? 'user' : 'it_partner';
  if (!isOwner && await mailIsUsedUp(env, role, true)) return mailUsedUp();

  const id = generateId();
  const passwordHash = await hashPassword(body.password);
  const status = isOwner ? 'approved' : 'pending_verification';

  const created = await env.DB.prepare(
    `INSERT INTO accounts (id, email, password_hash, name, role, status, organization, application_reason)
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
     WHERE ?5 != 'super_admin' OR NOT EXISTS (SELECT 1 FROM accounts WHERE role = 'super_admin')`
  ).bind(
    id, email, passwordHash, body.name, role, status,
    body.organization ?? null, body.application_reason ?? null,
  ).run();
  if (created.meta.changes !== 1) return jsonResponse({ error: 'This server already has an owner' }, 409);

  const ip = getClientIp(request);
  await logAudit(env, 'account_registered', { accountId: id, details: `role: ${role}, org: ${body.organization ?? 'none'}`, ip });

  if (!isOwner) {
    await sendOtp(env, { id, email, name: body.name, role }, 'verify_email');
  }

  return jsonResponse({
    id, email, name: body.name, role, status,
    requires_verification: !isOwner,
  }, 201);
}

export async function verifyEmail(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'verify_email');
  if (rateLimited) return rateLimited;

  const body = await request.json<{ email: string; code: string }>();
  if (!body.email || !body.code) {
    return jsonResponse({ error: 'Email and verification code required' }, 400);
  }

  const email = body.email.toLowerCase();
  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [email]
  );
  if (!account) {
    await recordFailedAttempt(request, env, 'verify_email');
    return jsonResponse({ error: 'Invalid verification code' }, 400);
  }

  if (account.status !== 'pending_verification' || !(await useCode(env, 'email_otps', await openCode(env, 'email_otps', account.id, 'verify_email'), body.code))) {
    await recordFailedAttempt(request, env, 'verify_email');
    return jsonResponse({ error: 'Invalid or expired verification code' }, 400);
  }

  // Whoever was looked at before keeps that decision.
  const byAddress = account.role === 'it_partner' && !account.reviewed_at && approvedByAddress(account.email);
  const newStatus = account.role === 'it_partner' && !byAddress ? 'pending' : 'approved';
  // Without a name under reviewed_by the page of the owner says "approved by address".
  const confirmed = await execute(env.DB, `UPDATE accounts SET status = ?${byAddress ? ", reviewed_at = datetime('now')" : ''} WHERE id = ? AND status = 'pending_verification'`, [newStatus, account.id]);
  if (!confirmed.meta.changes) return jsonResponse({ error: 'Invalid or expired verification code' }, 400);
  await clearRateLimit(request, env, 'verify_email');
  if (byAddress) await logAudit(env, 'partner_approved_by_address', { accountId: account.id, targetType: 'account', targetId: account.id, details: account.email, ip: getClientIp(request) });
  await logAudit(env, 'email_verified', { accountId: account.id, details: `new status: ${newStatus}`, ip: getClientIp(request) });

  return jsonResponse({
    account: {
      id: account.id, email: account.email, name: account.name,
      role: account.role, status: newStatus, organization: account.organization,
    },
  }, 200, newStatus === 'approved' ? await startSession(env, account.id) : {});
}

export async function verifyLoginOtp(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'verify_login');
  if (rateLimited) return rateLimited;

  const body = await request.json<{ email: string; code: string; challenge: string }>();
  if (!body.email || !body.code || !body.challenge) {
    return jsonResponse({ error: 'Email, code and challenge required' }, 400);
  }

  const email = body.email.toLowerCase();
  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [email]
  );
  if (!account) {
    await recordFailedAttempt(request, env, 'verify_login');
    return jsonResponse({ error: 'Invalid code' }, 401);
  }

  if (['denied', 'suspended'].includes(account.status) || !(await useCode(env, 'email_otps', await openLogin(env, account.id, body.challenge), body.code))) {
    await recordFailedAttempt(request, env, 'verify_login');
    return jsonResponse({ error: 'Invalid or expired code' }, 401);
  }

  await clearRateLimit(request, env, 'verify_login');
  await logAudit(env, 'login_success', { accountId: account.id, ip: getClientIp(request) });

  return jsonResponse({
    account: {
      id: account.id, email: account.email, name: account.name,
      role: account.role, status: account.status, organization: account.organization,
    },
  }, 200, await startSession(env, account.id));
}

export async function resendOtp(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'resend_otp');
  if (rateLimited) return rateLimited;
  await recordFailedAttempt(request, env, 'resend_otp');

  const body = await request.json<{ email: string; purpose: string; challenge?: string }>();
  if (!body.email || !['verify_email', 'login'].includes(body.purpose)) {
    return jsonResponse({ error: 'Email and purpose required' }, 400);
  }

  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [body.email.toLowerCase()]
  );
  if (body.purpose === 'login') {
    const open = account && await openLogin(env, account.id, body.challenge);
    if (!open) return jsonResponse({ error: 'Sign in again to get a new code' }, 401);
    const mail = await sendOtp(env, account, 'login', open.challenge_hash);
    return refusedMail(mail) ?? jsonResponse({ success: true, sent: mail === 'sent' });
  }

  if (await mailIsUsedUp(env, 'it_partner', true)) return mailUsedUp();
  if (account?.status !== 'pending_verification') return jsonResponse({ success: true });
  // No `sent` here: anyone can ask, and it would tell them which addresses have an account.
  if (await sendOtp(env, account, 'verify_email') === 'hour') return codesUsedUp();
  return jsonResponse({ success: true });
}

async function sendOtp(env: Env, { id: accountId, email, name, role }: Pick<Account, 'id' | 'email' | 'name' | 'role'>, purpose: string, challengeHash: string | null = null): Promise<Mail> {
  if (await tooManyCodes(env, 'email_otps', accountId, purpose)) return 'hour';
  if (await mailIsUsedUp(env, role, purpose === 'verify_email')) return 'day';
  const code = randomCode(6);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

  await execute(env.DB,
    `INSERT INTO email_otps (id, account_id, code, purpose, expires_at, challenge_hash) VALUES (?, ?, ?, ?, ?, ?)`,
    [generateId(), accountId, code, purpose, expiresAt, challengeHash]
  );

  const subjectMap: Record<string, string> = {
    verify_email: 'Verify your email - ShalomKarr Filter',
    login: 'Login verification code - ShalomKarr Filter',
  };

  const sent = await sendEmail(env, {
    to: email,
    subject: subjectMap[purpose] ?? 'Verification code - ShalomKarr Filter',
    html: `
      <div style="font-family: system-ui, sans-serif; max-width: 480px; margin: 0 auto;">
        <h2 style="color: #10b981;">Verification Code</h2>
        <p>Hi ${name.replace(/[<>&"]/g, '')},</p>
        <p>Your verification code is:</p>
        <p style="font-size:32px; font-weight:bold; letter-spacing:6px; text-align:center; padding:20px; background:#f3f4f6; border-radius:8px; color:#111;">${code}</p>
        <p>This code expires in 10 minutes.</p>
        <p style="color:#888; font-size:13px;">If you didn't request this, you can ignore this email. — ShalomKarr Filter</p>
      </div>`,
  });
  return sent ? 'sent' : 'failed';
}

export async function forgotPassword(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'forgot_password');
  if (rateLimited) return rateLimited;
  await recordFailedAttempt(request, env, 'forgot_password');

  const body = await request.json<{ email: string }>();
  if (!body.email) return jsonResponse({ error: 'Email required' }, 400);
  if (await mailIsUsedUp(env, 'it_partner', true)) return mailUsedUp();

  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [body.email.toLowerCase()]
  );
  // The same answer for a family account over its limit: another one would tell strangers that the account exists.
  if (!account || await tooManyCodes(env, 'password_resets', account.id) || await mailIsUsedUp(env, account.role, true)) return jsonResponse({ success: true });

  const code = randomCode(8);

  const expiresAt = new Date(Date.now() + 15 * 60 * 1000).toISOString();

  await execute(env.DB,
    `INSERT INTO password_resets (id, account_id, code, expires_at) VALUES (?, ?, ?, ?)`,
    [generateId(), account.id, code, expiresAt]
  );

  const tmpl = passwordResetEmail(account.name, code);
  await sendEmail(env, { ...tmpl, to: account.email });

  return jsonResponse({ success: true });
}

export async function resetPassword(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'reset_password');
  if (rateLimited) return rateLimited;

  const body = await request.json<{ email: string; code: string; password: string }>();
  if (!body.email || !body.code || !body.password) {
    return jsonResponse({ error: 'Email, code, and new password required' }, 400);
  }
  if (body.password.length < 8) {
    return jsonResponse({ error: 'Password must be at least 8 characters' }, 400);
  }

  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [body.email.toLowerCase()]
  );
  if (!account || !(await useCode(env, 'password_resets', await openCode(env, 'password_resets', account.id), body.code))) {
    await recordFailedAttempt(request, env, 'reset_password');
    return jsonResponse({ error: 'Invalid or expired reset code' }, 400);
  }

  const newHash = await hashPassword(body.password);
  await execute(env.DB, 'UPDATE accounts SET password_hash = ? WHERE id = ?', [newHash, account.id]);
  await endOtherSessions(request, env, account.id);
  await logAudit(env, 'password_reset', { accountId: account.id, ip: getClientIp(request) });

  return jsonResponse({ success: true });
}

export async function changePassword(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const body = await request.json<{ current_password: string; new_password: string }>();
  if (!body.current_password || !body.new_password) {
    return jsonResponse({ error: 'Current and new password required' }, 400);
  }
  if (body.new_password.length < 8) {
    return jsonResponse({ error: 'Password must be at least 8 characters' }, 400);
  }

  const valid = await verifyPassword(body.current_password, account.password_hash);
  if (!valid) return jsonResponse({ error: 'Current password is incorrect' }, 401);

  const newHash = await hashPassword(body.new_password);
  await execute(env.DB, 'UPDATE accounts SET password_hash = ? WHERE id = ?', [newHash, account.id]);
  await endOtherSessions(request, env, account.id);

  return jsonResponse({ success: true });
}

export async function getProfile(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env, true);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  return jsonResponse({
    id: account.id,
    email: account.email,
    name: account.name,
    role: account.role,
    status: account.status,
    organization: account.organization,
    created_at: account.created_at,
    locked_categories: lockedCategories(account),
  });
}

export async function updateProfile(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const body = await request.json<{ name?: string; organization?: string }>();
  const name = body.name ?? account.name;
  const org = body.organization ?? account.organization;

  await execute(env.DB,
    'UPDATE accounts SET name = ?, organization = ? WHERE id = ?',
    [name, org, account.id]
  );

  return jsonResponse({ success: true, name, organization: org });
}
