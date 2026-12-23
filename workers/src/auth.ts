import { Env, Account, JwtPayload } from './types';
import { generateId, queryOne, queryAll } from './db';
import { signJwt, jsonResponse } from './middleware';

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
    { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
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
    { name: 'PBKDF2', salt, iterations: 600000, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  const computedB64 = btoa(String.fromCharCode(...new Uint8Array(hash)));
  return computedB64 === hashB64;
}

export async function login(request: Request, env: Env): Promise<Response> {
  const body = await request.json<{ email: string; password: string }>();
  if (!body.email || !body.password) {
    return jsonResponse({ error: 'Email and password required' }, 400);
  }

  const account = await queryOne<Account>(
    env.DB,
    'SELECT * FROM accounts WHERE email = ?',
    [body.email.toLowerCase()]
  );
  if (!account) {
    return jsonResponse({ error: 'Invalid credentials' }, 401);
  }

  const valid = await verifyPassword(body.password, account.password_hash);
  if (!valid) {
    return jsonResponse({ error: 'Invalid credentials' }, 401);
  }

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
      id: account.id,
      email: account.email,
      name: account.name,
      role: account.role,
      status: account.status,
      organization: account.organization,
    },
  });
}

export async function register(request: Request, env: Env): Promise<Response> {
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

  const existing = await queryOne<Account>(
    env.DB,
    'SELECT id FROM accounts WHERE email = ?',
    [body.email.toLowerCase()]
  );
  if (existing) {
    return jsonResponse({ error: 'Email already registered' }, 409);
  }

  const allAccounts = await queryAll<Account>(env.DB, 'SELECT id FROM accounts');
  const isFirst = allAccounts.length === 0;

  const id = generateId();
  const passwordHash = await hashPassword(body.password);

  await env.DB.prepare(
    `INSERT INTO accounts (id, email, password_hash, name, role, status, organization, application_reason)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).bind(
    id,
    body.email.toLowerCase(),
    passwordHash,
    body.name,
    isFirst ? 'super_admin' : 'it_partner',
    isFirst ? 'approved' : 'pending',
    body.organization ?? null,
    body.application_reason ?? null,
  ).run();

  return jsonResponse({
    id,
    email: body.email.toLowerCase(),
    name: body.name,
    role: isFirst ? 'super_admin' : 'it_partner',
    status: isFirst ? 'approved' : 'pending',
  }, 201);
}
