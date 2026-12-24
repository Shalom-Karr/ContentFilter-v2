import { Env, Account } from './types';
import { generateId, queryOne, execute } from './db';
import { jsonResponse, adminAuth, sha256Hex, randomCode, startSession, endOtherSessions, isKnownBrowser, knownCookie } from './middleware';
import { sendEmail, passwordResetEmail } from './email';
import { checkRateLimit, recordFailedAttempt, clearRateLimit, withinLimit } from './ratelimit';
import { logAudit, getClientIp } from './audit';
import { lockedCategories } from './policy';
import { codeFits, codeHash, sameText } from './codes';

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

const MAX_GUESSES = 5;
const MAX_CODES_PER_HOUR = 5;
/** Sign-in codes for one account, so that no partner can use up the mail that the others and the owner sign in with. */
const MAX_LOGIN_CODES_PER_DAY = 10;
const MAX_LOGIN_CODES_PER_DAY_OWNER = 30;
const MAX_PASSWORDS_PER_HOUR = 30;
/** The audit log has no end, so after these the others of the same hour are not listed. */
const LISTED_FAILURES = { known: 5, unknown: 20 };
/** Mail that anyone can cause: everything asked for without a password, news about a PC, and sign-in codes of accounts that are not approved. */
const MAX_OPEN_MAIL_PER_DAY = 50;
/** Family accounts have a share of their own, because anyone can make one. */
const MAX_FAMILY_MAIL_PER_DAY = 40;
const MAX_OPEN_FAMILY_MAIL_PER_DAY = 20;
/**
 * Both shares together, also when an unconfirmed sign-up changes from one to the other. The mail service sends 100 a day, so 10
 * stay for sign-in codes of the owner and approved partners. The owner's answers to applications are not counted and come out of those 10.
 */
const MAX_SHARED_MAIL_PER_DAY = 90;

const MAX_EMAIL = 254;
/** One address and nothing else: the mail service also takes "Any text <address>". */
const isAddress = (email: string) => email.length <= MAX_EMAIL && /^[^\s@<>()",;:]+@[^\s@<>()",;:]+$/.test(email);
const short = (value: unknown, max: number) => String(value ?? '').trim().slice(0, max);
const MAX_NAME = 100;
const NAME_REFUSED = 'Write your name without a web address';

/** An IT partner with an address at exactly one of these is approved once the emailed code is confirmed. register.html names them too, and a test compares. */
export const AUTO_PARTNER_DOMAINS = ['tag.org'];

/**
 * Only plain addresses: one @, no quotes, spaces or other scripts, so nothing can look like the domain and be delivered elsewhere.
 * No "+" either: the owner decides about those, because they are usually a second name for a mailbox that may have been suspended.
 */
const approvedByAddress = (email: string) =>
  /^[a-z0-9._-]+@[a-z0-9.-]+$/.test(email) && AUTO_PARTNER_DOMAINS.includes(email.slice(email.lastIndexOf('@') + 1));

type CodeTable = 'email_otps' | 'password_resets';
interface Code { id: string; code: string; expires_at: string; used: number; purpose?: 'verify_email' | 'login'; challenge_hash?: string | null }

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

/** Only after a code from the mailbox. The password alone does not show who it is. */
const clearPasswordCount = (env: Env, accountId: string) =>
  execute(env.DB, 'DELETE FROM rate_limits WHERE key IN (?, ?)', [`password:${accountId}`, `password:${accountId}:known`]);

/** Five guesses from anywhere, and the code works once. */
async function useCode(env: Env, table: CodeTable, latest: Code | null, code: string): Promise<boolean> {
  if (!latest) return false;
  // Counted before comparing, so guesses sent at the same moment all count.
  if (!await withinLimit(env, `code:${latest.id}`, MAX_GUESSES) || !await codeFits(env, latest.purpose ?? 'reset', latest, String(code))) return false;
  const used = await env.DB.prepare(`UPDATE ${table} SET used = 1, code = '' WHERE id = ? AND used = 0`).bind(latest.id).run();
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

/**
 * True in SQL while one more email may go out. It belongs in the statement that counts the email, so that requests at the same
 * moment cannot pass together. `open` is mail that anyone can cause. Family accounts and all others are counted apart.
 */
export function mailRoom(role: Account['role'], open: boolean): { sql: string; params: unknown[] } {
  const family = role === 'user';
  if (!family && !open) return { sql: '1', params: [] };
  return {
    sql: `(SELECT COUNT(*) < ? AND COUNT(*) FILTER (WHERE family = ?) < ? AND COUNT(*) FILTER (WHERE family = ? AND open) < ? FROM (
       SELECT a.role = 'user' AS family, m.open OR a.status != 'approved' AS open FROM (
         SELECT account_id, purpose = 'verify_email' AS open FROM email_otps WHERE created_at > datetime('now', '-1 day')
         UNION ALL SELECT account_id, 1 FROM password_resets WHERE created_at > datetime('now', '-1 day')
         UNION ALL SELECT account_id, 1 FROM notices WHERE mailed_at > datetime('now', '-1 day')
       ) m JOIN accounts a ON a.id = m.account_id
     ) WHERE family OR open)`,
    params: [MAX_SHARED_MAIL_PER_DAY, Number(family), family ? MAX_FAMILY_MAIL_PER_DAY : MAX_OPEN_MAIL_PER_DAY,
      Number(family), !open ? MAX_FAMILY_MAIL_PER_DAY : family ? MAX_OPEN_FAMILY_MAIL_PER_DAY : MAX_OPEN_MAIL_PER_DAY],
  };
}

/** For an answer before any work is done. Only the statement that counts the email decides. */
async function mailIsUsedUp(env: Env, role: Account['role'], open: boolean): Promise<boolean> {
  const room = mailRoom(role, open);
  return !(await queryOne<{ room: number }>(env.DB, `SELECT ${room.sql} AS room`, room.params))!.room;
}

const mailUsedUp = () => jsonResponse({ error: 'Too many emails were sent today. Try again tomorrow.' }, 429);
const codesUsedUp = () => jsonResponse({ error: 'Too many codes were sent. Try again in an hour.' }, 429);
type Mail = 'sent' | 'failed' | 'hour' | 'day' | 'account';
const refusedMail = (mail: Mail) => (mail === 'account'
  ? jsonResponse({ error: 'This account got too many sign-in codes in the last 24 hours. Try again tomorrow. Browsers that are signed in stay signed in.' }, 429)
  : mail === 'hour' ? codesUsedUp() : mail === 'day' ? mailUsedUp() : null);

async function logFailedLogin(env: Env, ip: string, account: Account | null, details: string): Promise<void> {
  const most = account ? LISTED_FAILURES.known : LISTED_FAILURES.unknown;
  const n = await withinLimit(env, `failed:${account?.id ?? 'unknown'}`, most);
  if (n) await logAudit(env, 'login_failed', { accountId: account?.id, details: n === most ? `${details}. More in the next hour are not listed` : details, ip });
}

export async function login(request: Request, env: Env): Promise<Response> {
  const body = await request.json<{ email: string; password: string }>();
  if (!body.email || !body.password) {
    return jsonResponse({ error: 'Email and password required' }, 400);
  }

  const email = body.email.toLowerCase();
  // Nobody has such an address, and it would be stored below.
  if (email.length > MAX_EMAIL) return jsonResponse({ error: 'Invalid credentials' }, 401);
  const rateLimited = await checkRateLimit(request, env, 'login', email);
  if (rateLimited) return rateLimited;

  const account = await queryOne<Account>(
    env.DB, 'SELECT * FROM accounts WHERE email = ?', [email]
  );
  const ip = getClientIp(request);

  if (!account) {
    await recordFailedAttempt(request, env, 'login', email);
    await logFailedLogin(env, ip, null, `unknown email: ${email}`);
    return jsonResponse({ error: 'Invalid credentials' }, 401);
  }

  // From every address together, because the limit above can be passed by changing address. Browsers that were signed in before have
  // a count of their own, so a stranger's guesses do not keep the person out.
  if (!await withinLimit(env, `password:${account.id}${await isKnownBrowser(request, account) ? ':known' : ''}`, MAX_PASSWORDS_PER_HOUR)) {
    return jsonResponse({ error: 'Too many attempts. Try again in an hour, or reset your password.' }, 429);
  }

  const valid = await verifyPassword(body.password, account.password_hash);
  if (!valid) {
    await recordFailedAttempt(request, env, 'login', email);
    await logFailedLogin(env, ip, account, 'wrong password');
    return jsonResponse({ error: 'Invalid credentials' }, 401);
  }

  if (account.status === 'pending_verification') {
    const mail = await sendOtp(env, account, 'verify_email');
    const refused = refusedMail(mail);
    if (refused) return refused;
    await logAudit(env, 'login_pending_verification', { accountId: account.id, ip });
    return jsonResponse({ requires_verification: true, email: account.email, challenge: await signUpChallenge(account), sent: mail === 'sent' }, 200);
  }

  if (account.status === 'denied' || account.status === 'suspended') {
    await logAudit(env, 'login_blocked', { accountId: account.id, details: `status: ${account.status}`, ip });
    return jsonResponse({ error: 'Account not active' }, 403);
  }

  if (hashCalls(account.password_hash) < HASH_CALLS) {
    await execute(env.DB, 'UPDATE accounts SET password_hash = ? WHERE id = ? AND password_hash = ?', [await hashPassword(body.password), account.id, account.password_hash]);
  }
  await clearRateLimit(request, env, 'login', email);
  const challenge = generateId() + generateId();
  const mail = await sendOtp(env, account, 'login', await sha256Hex(challenge));
  const refused = refusedMail(mail);
  if (refused) return refused;
  await logAudit(env, mail === 'sent' ? 'otp_sent' : 'otp_not_sent', { accountId: account.id, details: 'login OTP', ip });

  return jsonResponse({ requires_otp: true, email: account.email, challenge, sent: mail === 'sent' });
}

/**
 * Goes to the browser that signed up. A sign-up that nobody confirmed can be replaced by another one for the same address, and
 * then this no longer fits. So nobody confirms, with the code from their own mailbox, a sign-up with someone else's password.
 */
const signUpChallenge = (account: Pick<Account, 'password_hash'>) => sha256Hex(account.password_hash);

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
  if (!isAddress(email)) return jsonResponse({ error: 'Enter one email address, for example name@example.com' }, 400);
  const name = short(body.name, MAX_NAME);
  if (!name || name.includes('://')) return jsonResponse({ error: NAME_REFUSED }, 400);
  const existing = await queryOne<Account>(
    env.DB, 'SELECT id, status, reviewed_at FROM accounts WHERE email = ?', [email]
  );
  // Nobody has shown yet that this address is theirs, so the next person to sign up with it gets the same chance.
  if (existing && (existing.status !== 'pending_verification' || existing.reviewed_at)) {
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
  if (!isOwner && existing && await tooManyCodes(env, 'email_otps', existing.id, 'verify_email')) return codesUsedUp();

  const passwordHash = await hashPassword(body.password);
  const status = isOwner ? 'approved' : 'pending_verification';

  const organization = short(body.organization, 200) || null;

  const replaceable = "status = 'pending_verification' AND reviewed_at IS NULL";
  const cancel = (table: CodeTable) => env.DB.prepare(`UPDATE ${table} SET used = 1 WHERE account_id IN (SELECT id FROM accounts WHERE email = ? AND ${replaceable})`).bind(email);
  const [, , created] = await env.DB.batch<{ id: string }>([
    // Kept and not deleted, because the daily mail limit counts them.
    cancel('email_otps'), cancel('password_resets'),
    env.DB.prepare(
      `INSERT INTO accounts (id, email, password_hash, name, role, status, organization, application_reason)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8
       WHERE ?5 != 'super_admin' OR NOT EXISTS (SELECT 1 FROM accounts WHERE role = 'super_admin')
       ON CONFLICT(email) DO UPDATE SET password_hash = excluded.password_hash, name = excluded.name, role = excluded.role, status = excluded.status,
         organization = excluded.organization, application_reason = excluded.application_reason, unlocked_categories = '[]', created_at = excluded.created_at
       WHERE accounts.status = 'pending_verification' AND accounts.reviewed_at IS NULL
       RETURNING id`
    ).bind(generateId(), email, passwordHash, name, role, status, organization, short(body.application_reason, 2000) || null),
  ]);
  const id = created.results[0]?.id;
  if (!id) return jsonResponse({ error: isOwner ? 'This server already has an owner' : 'Email already registered' }, 409);

  const ip = getClientIp(request);
  await logAudit(env, 'account_registered', { accountId: id, details: `role: ${role}, org: ${organization ?? 'none'}`, ip });

  if (!isOwner) {
    await sendOtp(env, { id, email, name, role, status }, 'verify_email');
  }

  return jsonResponse({
    id, email, name, role, status,
    requires_verification: !isOwner,
    challenge: isOwner ? undefined : await signUpChallenge({ password_hash: passwordHash }),
  }, 201);
}

export async function verifyEmail(request: Request, env: Env): Promise<Response> {
  const rateLimited = await checkRateLimit(request, env, 'verify_email');
  if (rateLimited) return rateLimited;

  const body = await request.json<{ email: string; code: string; challenge?: unknown }>();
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

  // Before the code is looked at: a stranger without it must not use up the guesses.
  if (account.status === 'pending_verification' && !sameText(String(body.challenge), await signUpChallenge(account))) {
    return jsonResponse({ error: 'This page no longer fits your sign-up. Start again: sign in with your password to get a new code, or sign up once more.' }, 409);
  }
  if (account.status !== 'pending_verification' || !(await useCode(env, 'email_otps', await openCode(env, 'email_otps', account.id, 'verify_email'), body.code))) {
    await recordFailedAttempt(request, env, 'verify_email');
    return jsonResponse({ error: 'Invalid or expired verification code' }, 400);
  }

  // Whoever was looked at before keeps that decision. The password hash below is new with every sign-up, so another one cannot slip in here.
  const byAddress = account.role === 'it_partner' && !account.reviewed_at && approvedByAddress(account.email);
  const newStatus = account.role === 'it_partner' && !byAddress ? 'pending' : 'approved';
  // Without a name under reviewed_by the page of the owner says "approved by address".
  const confirmed = await execute(env.DB, `UPDATE accounts SET status = ?${byAddress ? ", reviewed_at = datetime('now')" : ''} WHERE id = ? AND status = 'pending_verification' AND password_hash = ?`, [newStatus, account.id, account.password_hash]);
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
  await clearPasswordCount(env, account.id);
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

async function sendOtp(env: Env, { id: accountId, email, name, role, status }: Pick<Account, 'id' | 'email' | 'name' | 'role' | 'status'>, purpose: 'verify_email' | 'login', challengeHash: string | null = null): Promise<Mail> {
  if (await tooManyCodes(env, 'email_otps', accountId, purpose)) return 'hour';
  const toConfirm = purpose === 'verify_email';
  const perDay = toConfirm ? Infinity : role === 'super_admin' ? MAX_LOGIN_CODES_PER_DAY_OWNER : MAX_LOGIN_CODES_PER_DAY;
  const today = await queryOne<{ n: number }>(env.DB, "SELECT COUNT(*) AS n FROM email_otps WHERE account_id = ? AND purpose = ? AND created_at > datetime('now', '-1 day')", [accountId, purpose]);
  if (today!.n >= perDay) return 'account';
  const room = mailRoom(role, toConfirm || status !== 'approved');
  // With this code and nothing else, such a partner can start.
  const code = randomCode(toConfirm && role === 'it_partner' && approvedByAddress(email) ? 8 : 6);
  const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

  const id = generateId();
  const counted = await execute(env.DB,
    `INSERT INTO email_otps (id, account_id, code, purpose, expires_at, challenge_hash) SELECT ?, ?, ?, ?, ?, ? WHERE ${room.sql}
       AND (SELECT COUNT(*) FROM email_otps WHERE account_id = ? AND purpose = ? AND created_at > datetime('now', '-1 hour')) < ${MAX_CODES_PER_HOUR}`,
    [id, accountId, await codeHash(env, purpose, id, code), purpose, expiresAt, challengeHash, ...room.params, accountId, purpose]
  );
  if (!counted.meta.changes) return 'day';

  // Without the name while the address is not confirmed: a stranger typed both, and could send their own words to anyone.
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
        <p>${toConfirm ? 'Hello' : `Hi ${name.replace(/[<>&"]/g, '')}`},</p>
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

  const room = mailRoom(account.role, true);
  const id = generateId();
  const counted = await execute(env.DB,
    `INSERT INTO password_resets (id, account_id, code, expires_at) SELECT ?, ?, ?, ? WHERE ${room.sql}`,
    [id, account.id, await codeHash(env, 'reset', id, code), expiresAt, ...room.params]
  );
  if (!counted.meta.changes) return jsonResponse({ success: true });

  const tmpl = passwordResetEmail(account.status === 'pending_verification' ? 'there' : account.name, code);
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
  await clearPasswordCount(env, account.id);
  await logAudit(env, 'password_reset', { accountId: account.id, ip: getClientIp(request) });

  // This browser had the code from the mailbox, so it can sign in while a stranger goes on guessing.
  return jsonResponse({ success: true }, 200, await knownCookie({ password_hash: newHash }));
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
    // Here and not with the sign-in, so browsers that are signed in already get it too.
  }, 200, await isKnownBrowser(request, account) ? {} : await knownCookie(account));
}

export async function updateProfile(request: Request, env: Env): Promise<Response> {
  const auth = await adminAuth(request, env);
  if (auth instanceof Response) return auth;
  const { account } = auth;

  const body = await request.json<{ name?: string; organization?: string }>();
  const name = short(body.name ?? account.name, MAX_NAME);
  if (name.includes('://')) return jsonResponse({ error: NAME_REFUSED }, 400);
  const org = short(body.organization ?? account.organization, 200) || null;

  await execute(env.DB,
    'UPDATE accounts SET name = ?, organization = ? WHERE id = ?',
    [name, org, account.id]
  );

  return jsonResponse({ success: true, name, organization: org });
}
