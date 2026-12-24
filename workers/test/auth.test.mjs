import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';

const root = new URL('..', import.meta.url);
const PASSWORD = 'first password';
let mf, db, people = 0;

/** Every call comes from another address, as an attacker's would. */
async function call(path, body, ip = `203.0.113.${Math.floor(Math.random() * 1e9)}`) {
  const res = await mf.dispatchFetch(`http://filter.test/api/auth/${path}`, {
    method: 'POST', body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
  });
  return { status: res.status, body: await res.json() };
}

async function person(status = 'approved') {
  const email = `person${++people}@example.test`;
  assert.equal((await call('register', { email, password: PASSWORD, name: 'Avery Lane' })).status, 201);
  const { id } = await db.prepare('SELECT id FROM accounts WHERE email = ?').bind(email).first();
  await db.prepare('UPDATE accounts SET status = ? WHERE id = ?').bind(status, id).run();
  return { id, email };
}

const codes = async (table, id, purpose) => (await db.prepare(
  `SELECT code FROM ${table} WHERE account_id = ?${purpose ? ` AND purpose = '${purpose}'` : ''} ORDER BY rowid DESC`).bind(id).all()).results.map(r => r.code);
const other = code => String((Number(code) + 1) % 10 ** code.length).padStart(code.length, '0');

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  mf = new Miniflare({
    modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23',
    bindings: { JWT_SECRET: 'test-secret', BOOTSTRAP_SECRET: 'set at deploy time' }, d1Databases: ['DB'],
  });
  db = await mf.getD1Database('DB');
  for (const file of ['schema.sql', ...readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`)]) {
    const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
    for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
  }
});

after(() => mf?.dispose());

test('signing in needs the password and then the code, once', async () => {
  const { id, email } = await person();
  assert.equal((await call('login', { email, password: 'wrong password' })).status, 401);
  assert.deepEqual(await codes('email_otps', id, 'login'), []);
  const { challenge } = (await call('login', { email, password: PASSWORD })).body;
  const [code] = await codes('email_otps', id, 'login');
  assert.ok((await call('verify-login-otp', { email, code, challenge })).body.token);
  assert.equal((await call('verify-login-otp', { email, code, challenge })).status, 401);
});

test('nobody gets a login code without the password', async () => {
  const { id, email } = await person();
  await call('resend-otp', { email, purpose: 'login' });
  assert.deepEqual(await codes('email_otps', id, 'login'), []);

  // Not either while the owner is signing in: the code alone is not enough, nor is asking for another.
  const { challenge } = (await call('login', { email, password: PASSWORD })).body;
  const [code] = await codes('email_otps', id, 'login');
  for (const wrong of [undefined, 'guess', null]) {
    assert.notEqual((await call('verify-login-otp', { email, code, challenge: wrong })).status, 200);
    assert.equal((await call('resend-otp', { email, purpose: 'login', challenge: wrong })).status, 401);
  }
  assert.equal((await codes('email_otps', id, 'login')).length, 1);

  // The right browser can ask again, and the first code is then dead.
  assert.equal((await call('resend-otp', { email, purpose: 'login', challenge })).status, 200);
  const [second, first] = await codes('email_otps', id, 'login');
  if (first !== second) assert.equal((await call('verify-login-otp', { email, code: first, challenge })).status, 401);
  assert.equal((await call('verify-login-otp', { email, code: second, challenge })).status, 200);
  assert.equal((await call('resend-otp', { email, purpose: 'login', challenge })).status, 401);
});

test('confirming an email does not sign in to an account that is already in use', async () => {
  for (const status of ['approved', 'suspended']) {
    const { id, email } = await person(status);
    const [code] = await codes('email_otps', id, 'verify_email');
    assert.equal((await call('verify-email', { email, code })).status, 400);
    await call('resend-otp', { email, purpose: 'verify_email' });
    assert.equal((await codes('email_otps', id, 'verify_email')).length, 1);
    assert.equal((await db.prepare('SELECT status FROM accounts WHERE id = ?').bind(id).first()).status, status);
  }
  const { id, email } = await person('pending_verification');
  const [code] = await codes('email_otps', id, 'verify_email');
  assert.equal((await call('verify-email', { email, code })).body.account.status, 'pending');
});

test('a login code dies after five wrong guesses from any address', async () => {
  const { id, email } = await person();
  const { challenge } = (await call('login', { email, password: PASSWORD })).body;
  const [code] = await codes('email_otps', id, 'login');
  const guesses = await Promise.all(Array.from({ length: 5 }, () => call('verify-login-otp', { email, code: other(code), challenge })));
  assert.ok(guesses.every(g => g.status === 401));
  assert.equal((await call('verify-login-otp', { email, code, challenge })).status, 401);
});

test('a reset code works once, and dies after five wrong guesses', async () => {
  const { id, email } = await person();
  await call('forgot-password', { email });
  const [code] = await codes('password_resets', id);
  assert.match(code, /^\d{8}$/);
  assert.equal((await call('reset-password', { email, code: other(code), password: 'second password' })).status, 400);
  assert.equal((await call('reset-password', { email, code, password: 'second password' })).status, 200);
  assert.equal((await call('reset-password', { email, code, password: 'third password' })).status, 400);
  assert.equal((await call('login', { email, password: PASSWORD })).status, 401);
  assert.equal((await call('login', { email, password: 'second password' })).status, 200);

  await call('forgot-password', { email });
  const [next] = await codes('password_resets', id);
  for (let i = 0; i < 5; i++) await call('reset-password', { email, code: other(next), password: 'third password' });
  assert.equal((await call('reset-password', { email, code: next, password: 'third password' })).status, 400);
});

test('new codes run out, and only the newest one works', async () => {
  const { id, email } = await person();
  for (let i = 0; i < 9; i++) await call('forgot-password', { email });
  const sent = await codes('password_resets', id);
  assert.equal(sent.length, 5);
  if (sent[0] !== sent[4]) assert.equal((await call('reset-password', { email, code: sent[4], password: 'second password' })).status, 400);
  for (let i = 0; i < 5; i++) assert.equal((await call('login', { email, password: PASSWORD })).status, 200);
  assert.equal((await call('login', { email, password: PASSWORD })).status, 429);
});

test('a server error does not show its details', async () => {
  const res = await mf.dispatchFetch('http://filter.test/api/auth/login', { method: 'POST', body: '{broken' });
  assert.equal(res.status, 500);
  assert.deepEqual(await res.json(), { error: 'Something went wrong on the server' });
});

test('passwords cannot be guessed from many addresses', async () => {
  const { email } = await person();
  const wrong = await Promise.all(Array.from({ length: 31 }, () => call('login', { email, password: 'wrong password' })));
  assert.equal(wrong.filter(r => r.status === 401).length, 30);
  assert.equal((await call('login', { email, password: PASSWORD })).status, 429);
});

test('one address cannot flood people with emails', async () => {
  for (const [path, body] of [['resend-otp', { purpose: 'verify_email' }], ['forgot-password', {}]]) {
    const { id, email } = await person('pending_verification');
    const ip = `198.51.100.${path.length}`;
    const answers = [];
    for (let i = 0; i < 8; i++) answers.push((await call(path, { email: i % 2 ? email : 'nobody@example.test', ...body }, ip)).status);
    assert.deepEqual(answers, [200, 200, 200, 200, 200, 429, 429, 429]);
    assert.ok(id);
  }
});

test('only the deploy secret makes an owner, and only one', async () => {
  const owner = (n, bootstrap_secret) => call('register', { email: `owner${n}@example.test`, password: PASSWORD, name: 'Casey Morgan', ...(bootstrap_secret && { bootstrap_secret }) });
  assert.equal((await owner(0)).body.role, 'it_partner');
  assert.equal((await owner(1, 'a guess')).status, 403);
  const race = await Promise.all([2, 3, 4, 5].map(n => owner(n, 'set at deploy time')));
  assert.deepEqual(race.map(r => r.status).sort(), [201, 409, 409, 409]);
  assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM accounts WHERE role = 'super_admin'").first()).n, 1);
});
