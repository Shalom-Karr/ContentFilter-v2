import { Env, Account, JwtPayload } from './types';
import { generateId, queryOne, queryAll, execute } from './db';
import { signJwt, jsonResponse, adminAuth } from './middleware';
import { sendEmail, passwordResetEmail } from './email';
import { checkRateLimit, recordFailedAttempt, clearRateLimit } from './ratelimit';
import { logAudit, getClientIp } from './audit';

const encoder = new TextEncoder();

async function hashPassword(password: string): Promise<string> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const hash = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  const saltB64 = btoa(String.fromCharCode(...salt));
  const hashB64 = btoa(String.fromCharCode(...new Uint8Array(hash)));
  return `${saltB64}:${hashB64}`;
}

async function verifyPassword(password: string, stored: string): Promise<boolean> {
  const [saltB64, hashB64] = stored.split(':');
  const salt = Uint8Array.from(atob(saltB64), c => c.charCodeAt(0));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    encoder.encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const hash = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  const computedB64 = btoa(String.fromCharCode(...new Uint8Array(hash)));
  return computedB64 === hashB64;
}

const MAX_GUESSES = 5;
const MAX_CODES_PER_HOUR = 5;

/** Only the newest code counts, for five guesses from anywhere, and it works once. */
async function useCode(env: Env, table: 'email_otps' | 'password_resets', accountId: string, purpose: string | null, code: string): Promise<boolean> {
  const latest = await queryOne<{ id: string; code: string; expires_at: string; used: number }>(
    env.DB,
    `SELECT * FROM ${table} WHERE account_id = ?${purpose ? ' AND purpose = ?' : ''} ORDER BY created_at DESC, rowid DESC LIMIT 1`,
    purpose ? [accountId, purpose] : [accountId]
  );
  if (!latest || latest.used || new Date(latest.expires_at) < new Date()) return false;
  // Counted before comparing, so guesses sent at the same moment all count.
  const guess = await queryOne<{ attempts: number }>(
    env.DB,
    'INSERT INTO rate_limits (key) VALUES (?) ON CONFLICT(key) DO UPDATE SET attempts = attempts + 1 RETURNING attempts',
    [`code:${latest.id}`]
  );
  if (!guess || guess.attempts > MAX_GUESSES || latest.code !== String(code)) return false;
  const used = await env.DB.prepare(`UPDATE ${table} SET used = 1 WHERE id = ? AND used = 0`).bind(latest.id).run();
  return used.meta.changes === 1;
}

/** Limited per account, because every new code brings new guesses. */
async function tooManyCodes(env: Env, table: 'email_otps' | 'password_resets', accountId: string, purpose?: string): Promise<boolean> {
  const sent = await queryOne<{ n: number }>(
    env.DB,
    `SELECT COUNT(*) AS n FROM ${table} WHERE account_id = ?${purpose ? ' AND purpose = ?' : ''} AND created_at > datetime('now', '-1 hour')`,
    purpose ? [accountId, purpose] : [accountId]
  );
  return (sent?.n ?? 0) >= MAX_CODES_PER_HOUR;
}

const codesUsedUp = () => jsonResponse({ error: 'Too many codes were sent. Try again in an hour.' }, 429);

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

  const valid = await verifyPassword(body.password, account.password_hash);
  if (!valid) {
    await recordFailedAttempt(request, env, 'login', email);
    await logAudit(env, 'login_failed', { accountId: account.id, details: 'wrong password', ip });
    return jsonResponse({ error: 'Invalid credentials' }, 401);
  }

  if (account.status === 'pending_verification') {
    if (!(await sendOtp(env, account.id, account.email, account.name, 'verify_email'))) return codesUsedUp();
    await logAudit(env, 'login_pending_verification', { accountId: account.id, ip });
    return jsonResponse({ requires_verification: true, email: account.email }, 200);
  }

  if (account.status === 'denied' || account.status === 'suspended') {
    await logAudit(env, 'login_blocked', { accountId: account.id, details: `status: ${account.status}`, ip });
    return jsonResponse({ error: 'Account not active' }, 403);
  }

  await clearRateLimit(request, env, 'login', email);
  if (!(await sendOtp(env, account.id, account.email, account.name, 'login'))) return codesUsedUp();
  await logAudit(env, 'otp_sent', { accountId: account.id, details: 'login OTP', ip });

  return jsonResponse({ requires_otp: true, email: account.email });
}

export async function register(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'register');
  if (rateLimited) return rateLimited;

  const body = await request.json<{
    email: string;
    password: string;
    name: string;
    organization?: string;
    application_reason?: string;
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

  const allAccounts = await queryAll<Account>(env.DB, 'SELECT id FROM accounts');
  const isFirst = allAccounts.length === 0;

  const id = generateId();
  const passwordHash = await hashPassword(body.password);
  const role = isFirst ? 'super_admin' : 'it_partner';
  const status = isFirst ? 'approved' : 'pending_verification';

  await env.DB.prepare(
    `INSERT INTO accounts (id, email, password_hash, name, role, status, organization, application_reason)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    id, email, passwordHash, body.name, role, status,
    body.organization ?? null, body.application_reason ?? null,
  ).run();

  const ip = getClientIp(request);
  await logAudit(env, 'account_registered', { accountId: id, details: `role: ${role}, org: ${body.organization ?? 'none'}`, ip });

  if (!isFirst) {
    await sendOtp(env, id, email, body.name, 'verify_email');
  }

  return jsonResponse({
    id, email, name: body.name, role, status,
    requires_verification: !isFirst,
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

  if (account.status !== 'pending_verification' || !(await useCode(env, 'email_otps', account.id, 'verify_email', body.code))) {
    await recordFailedAttempt(request, env, 'verify_email');
    return jsonResponse({ error: 'Invalid or expired verification code' }, 400);
  }

  const newStatus = account.role === 'super_admin' ? 'approved' : 'pending';
  await execute(env.DB, 'UPDATE accounts SET status = ? WHERE id = ?', [newStatus, account.id]);
  await clearRateLimit(request, env, 'verify_email');
  await logAudit(env, 'email_verified', { accountId: account.id, details: `new status: ${newStatus}`, ip: getClientIp(request) });

  const payload: JwtPayload = {
    sub: account.id,
    role: account.role,
    status: newStatus,
    exp: Math.floor(Date.now() / 1000) + 86400,
  };
  const token = await signJwt(payload, env.JWT_SECRET);

  return jsonResponse({
    token,
    account: {
      id: account.id, email: account.email, name: account.name,
      role: account.role, status: newStatus, organization: account.organization,
    },
  });
}

export async function verifyLoginOtp(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'verify_login');
  if (rateLimited) return rateLimited;

  const body = await request.json<{ email: string; code: string }>();
  if (!body.email || !body.code) {
    return jsonResponse({ error: 'Email and code required' }, 400);
  }

  const email = body.email.toLowerCase();
  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [email]
  );
  if (!account) {
    await recordFailedAttempt(request, env, 'verify_login');
    return jsonResponse({ error: 'Invalid code' }, 401);
  }

  if (['denied', 'suspended'].includes(account.status) || !(await useCode(env, 'email_otps', account.id, 'login', body.code))) {
    await recordFailedAttempt(request, env, 'verify_login');
    return jsonResponse({ error: 'Invalid or expired code' }, 401);
  }

  await clearRateLimit(request, env, 'verify_login');
  await logAudit(env, 'login_success', { accountId: account.id, ip: getClientIp(request) });

  const payload: JwtPayload = {
    sub: account.id,
    role: account.role,
    status: account.status,
    exp: Math.floor(Date.now() / 1000) + 86400,
  };
  const token = await signJwt(payload, env.JWT_SECRET);

  return jsonResponse({
    token,
    account: {
      id: account.id, email: account.email, name: account.name,
      role: account.role, status: account.status, organization: account.organization,
    },
  });
}

export async function resendOtp(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'resend_otp');
  if (rateLimited) return rateLimited;

  // A new login code needs the password, so it comes from /auth/login.
  const body = await request.json<{ email: string; purpose: string }>();
  if (!body.email || body.purpose !== 'verify_email') {
    return jsonResponse({ error: 'Sign in again to get a new code' }, 400);
  }

  const email = body.email.toLowerCase();
  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [email]
  );
  if (account?.status !== 'pending_verification') return jsonResponse({ success: true });

  if (!(await sendOtp(env, account.id, account.email, account.name, 'verify_email'))) return codesUsedUp();

  return jsonResponse({ success: true });
}

async function sendOtp(env: Env, accountId: string, email: string, name: string, purpose: string): Promise<boolean> {
  if (await tooManyCodes(env, 'email_otps', accountId, purpose)) return false;
  const code = generateCode(6);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

  await execute(env.DB,
    `INSERT INTO email_otps (id, account_id, code, purpose, expires_at) VALUES (?, ?, ?, ?, ?)`,
    [generateId(), accountId, code, purpose, expiresAt]
  );

  const subjectMap: Record<string, string> = {
    verify_email: 'Verify your email - ShalomKarr Filter',
    login: 'Login verification code - ShalomKarr Filter',
  };

  await sendEmail(env, {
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
  return true;
}

function generateCode(digits: number): string {
  const [num] = crypto.getRandomValues(new Uint32Array(1));
  return (num % 10 ** digits).toString().padStart(digits, '0');
}

export async function forgotPassword(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'forgot_password');
  if (rateLimited) return rateLimited;

  const body = await request.json<{ email: string }>();
  if (!body.email) return jsonResponse({ error: 'Email required' }, 400);

  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [body.email.toLowerCase()]
  );
  if (!account || await tooManyCodes(env, 'password_resets', account.id)) return jsonResponse({ success: true });

  const code = generateCode(8);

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
  if (!account || !(await useCode(env, 'password_resets', account.id, null, body.code))) {
    await recordFailedAttempt(request, env, 'reset_password');
    return jsonResponse({ error: 'Invalid or expired reset code' }, 400);
  }

  const newHash = await hashPassword(body.password);
  await execute(env.DB, 'UPDATE accounts SET password_hash = ? WHERE id = ?', [newHash, account.id]);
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

  return jsonResponse({ success: true });
}

export async function getProfile(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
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
