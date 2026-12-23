import { Env, Account, Device, JwtPayload } from './types';
import { queryOne } from './db';

const encoder = new TextEncoder();

async function getSigningKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

export async function signJwt(payload: JwtPayload, secret: string): Promise<string> {
  const header = { alg: 'HS256', typ: 'JWT' };
  const headerB64 = btoa(JSON.stringify(header)).replace(/=+$/, '');
  const payloadB64 = btoa(JSON.stringify(payload)).replace(/=+$/, '');
  const data = `${headerB64}.${payloadB64}`;

  const key = await getSigningKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
  const sigB64 = btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/=+$/, '');

  return `${data}.${sigB64}`;
}

export async function verifyJwt(token: string, secret: string): Promise<JwtPayload | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;

  const [headerB64, payloadB64, sigB64] = parts;
  const data = `${headerB64}.${payloadB64}`;

  const key = await getSigningKey(secret);
  const sigBytes = Uint8Array.from(atob(sigB64.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  const valid = await crypto.subtle.verify('HMAC', key, sigBytes, encoder.encode(data));
  if (!valid) return null;

  const payload: JwtPayload = JSON.parse(atob(payloadB64.replace(/-/g, '+').replace(/_/g, '/')));
  if (payload.exp < Date.now() / 1000) return null;

  return payload;
}

export async function adminAuth(request: Request, env: Env): Promise<{ account: Account } | Response> {
  const authHeader = request.headers.get('Authorization');
  if (!authHeader?.startsWith('Bearer ')) {
    return jsonResponse({ error: 'Missing authorization' }, 401);
  }

  const token = authHeader.slice(7);
  const payload = await verifyJwt(token, env.JWT_SECRET);
  if (!payload) {
    return jsonResponse({ error: 'Invalid or expired token' }, 401);
  }

  const account = await queryOne<Account>(
    env.DB,
    'SELECT * FROM accounts WHERE id = ?',
    [payload.sub]
  );
  if (!account) {
    return jsonResponse({ error: 'Account not found' }, 401);
  }
  if (account.status !== 'approved' && account.role !== 'super_admin') {
    return jsonResponse({ error: 'Account not active' }, 403);
  }

  return { account };
}

export async function deviceAuth(request: Request, env: Env): Promise<{ device: Device } | Response> {
  const deviceId = request.headers.get('X-Device-ID');
  const timestamp = request.headers.get('X-Timestamp');
  const signature = request.headers.get('X-Signature');

  if (!deviceId || !timestamp || !signature) {
    return jsonResponse({ error: 'Missing device auth headers' }, 401);
  }

  const ts = parseInt(timestamp, 10);
  const now = Date.now() / 1000;
  if (Math.abs(now - ts) > 300) {
    return jsonResponse({ error: 'Request expired' }, 401);
  }

  const key = await getSigningKey(env.JWT_SECRET);
  const data = `${deviceId}:${timestamp}`;
  const expectedSig = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
  const expectedB64 = btoa(String.fromCharCode(...new Uint8Array(expectedSig)));

  if (signature !== expectedB64) {
    return jsonResponse({ error: 'Invalid signature' }, 401);
  }

  const device = await queryOne<Device>(
    env.DB,
    'SELECT * FROM devices WHERE device_id = ?',
    [deviceId]
  );
  if (!device) {
    return jsonResponse({ error: 'Device not found' }, 401);
  }

  return { device };
}

export function roleGuard(account: Account, ...roles: string[]): Response | null {
  if (!roles.includes(account.role)) {
    return jsonResponse({ error: 'Insufficient permissions' }, 403);
  }
  return null;
}

export function jsonResponse(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      ...headers,
    },
  });
}

export function corsHeaders(): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': 'https://filter.shalomkarr.com',
    'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-Device-ID, X-Timestamp, X-Signature',
    'Access-Control-Max-Age': '86400',
  };
}

export function handleCors(): Response {
  return new Response(null, { status: 204, headers: corsHeaders() });
}
