import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { pbkdf2Sync } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { codesFor, mailbox } from './mailbox.mjs';
import { Miniflare } from 'miniflare';

const root = new URL('..', import.meta.url);
const PASSWORD = 'first password';
let mf, db, worker, people = 0;

/** Every call comes from another address, as an attacker's would. */
async function call(path, body, ip = `203.0.113.${Math.floor(Math.random() * 1e9)}`) {
  const res = await mf.dispatchFetch(`http://filter.test/api/auth/${path}`, {
    method: 'POST', body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', 'X-Filter-Dashboard': '1', 'CF-Connecting-IP': ip },
  });
  return { status: res.status, body: await res.json(), cookie: res.headers.get('set-cookie') };
}

async function person(status = 'approved') {
  const email = `person${++people}@example.test`;
  const made = await call('register', { email, password: PASSWORD, name: 'Avery Lane' });
  assert.equal(made.status, 201);
  const { id } = await db.prepare('SELECT id FROM accounts WHERE email = ?').bind(email).first();
  await db.prepare('UPDATE accounts SET status = ? WHERE id = ?').bind(status, id).run();
  return { id, email, challenge: made.body.challenge };
}

const codes = async (table, id, purpose = 'reset') => codesFor(await db.prepare('SELECT email FROM accounts WHERE id = ?').bind(id).first('email'), purpose);
const other = code => String((Number(code) + 1) % 10 ** code.length).padStart(code.length, '0');

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  worker = out.outputFiles[0].text;
  mf = new Miniflare({
    modules: true, script: worker, compatibilityDate: '2024-09-23',
    ...mailbox, bindings: { ...mailbox.bindings, BOOTSTRAP_SECRET: 'set at deploy time' }, d1Databases: ['DB'],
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
  assert.match((await call('verify-login-otp', { email, code, challenge })).cookie, /^__Host-session=[0-9a-f]{64}; Max-Age=86400; Path=\/; HttpOnly; Secure; SameSite=Strict$/);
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
  const { id, email, challenge } = await person('pending_verification');
  const [code] = await codes('email_otps', id, 'verify_email');
  assert.equal((await call('verify-email', { email, code, challenge })).body.account.status, 'pending');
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
  const res = await mf.dispatchFetch('http://filter.test/api/auth/login', { method: 'POST', headers: { 'X-Filter-Dashboard': '1' }, body: '{broken' });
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

/** A request with a browser's cookie. */
const browse = async (cookie, method, path, headers = { 'X-Filter-Dashboard': '1' }, body) => {
  const res = await mf.dispatchFetch(`http://filter.test/api/${path}`, {
    method, headers: { ...(cookie && { Cookie: cookie.split(';')[0] }), ...headers }, body: body && JSON.stringify(body),
  });
  return { status: res.status, body: await res.json(), headers: res.headers };
};

async function signIn({ id, email }, password = PASSWORD) {
  const { challenge } = (await call('login', { email, password })).body;
  const [code] = await codes('email_otps', id, 'login');
  return (await call('verify-login-otp', { email, code, challenge })).cookie;
}

test('a session ends when signing out, and with a new password everywhere else', async () => {
  const who = await person();
  const [here, there] = [await signIn(who), await signIn(who)];
  assert.equal((await browse(here, 'GET', 'account/profile')).body.email, who.email);
  await browse(there, 'POST', 'auth/logout');
  assert.equal((await browse(there, 'GET', 'account/profile')).status, 401);

  const third = await signIn(who);
  assert.equal((await browse(here, 'POST', 'account/change-password', undefined, { current_password: PASSWORD, new_password: 'second password' })).status, 200);
  assert.deepEqual([(await browse(here, 'GET', 'account/profile')).status, (await browse(third, 'GET', 'account/profile')).status], [200, 401]);

  await call('forgot-password', { email: who.email });
  const [code] = await codes('password_resets', who.id);
  await call('reset-password', { email: who.email, code, password: 'third password' });
  assert.equal((await browse(here, 'GET', 'account/profile')).status, 401);

  const old = await signIn(who, 'third password');
  await db.prepare("UPDATE sessions SET expires_at = datetime('now', '-1 second') WHERE account_id = ?").bind(who.id).run();
  assert.equal((await browse(old, 'GET', 'account/profile')).status, 401);
});

test('another site cannot use a manager\'s session', async () => {
  const cookie = await signIn(await person());
  const add = headers => browse(cookie, 'POST', 'devices', headers, { name: 'Study PC' });
  assert.equal((await add({})).status, 403);
  assert.equal((await add({ 'X-Filter-Dashboard': '1', Origin: 'https://evil.example' })).status, 403);
  assert.equal((await add({ 'X-Filter-Dashboard': '1', Origin: 'http://filter.test' })).status, 201);
  assert.equal((await browse(null, 'POST', 'auth/login', { Origin: 'https://evil.example' }, {})).status, 403);
  const seen = await browse(cookie, 'GET', 'devices');
  assert.equal(seen.headers.get('access-control-allow-origin'), null);
  assert.match(seen.headers.get('content-security-policy'), /script-src 'self';/);
});

test('an account waiting for approval sees its own status and nothing else', async () => {
  const cookie = await signIn(await person('pending'));
  assert.equal((await browse(cookie, 'GET', 'account/profile')).body.status, 'pending');
  assert.equal((await browse(cookie, 'GET', 'devices')).status, 403);
});

test('an old password hash still works and is made stronger at sign-in', async () => {
  const { id, email } = await person();
  const stored = () => db.prepare('SELECT password_hash AS h FROM accounts WHERE id = ?').bind(id).first('h');
  assert.match(await stored(), /^6:/);
  const salt = Buffer.alloc(16, 7);
  await db.prepare('UPDATE accounts SET password_hash = ? WHERE id = ?')
    .bind(`${salt.toString('base64')}:${pbkdf2Sync('old password', salt, 100000, 32, 'sha256').toString('base64')}`, id).run();
  assert.equal((await call('login', { email, password: 'wrong password' })).status, 401);
  assert.equal((await call('login', { email, password: 'old password' })).status, 200);
  assert.match(await stored(), /^6:/);
  assert.equal((await call('login', { email, password: 'old password' })).status, 200);
});

test('strangers cannot use up the day\'s emails, and signing in still works', async () => {
  const { id, email } = await person();
  for (let i = 0; i < 50; i++) await db.prepare("INSERT INTO email_otps (id, account_id, code, purpose, expires_at) VALUES (?, ?, '000000', 'verify_email', '2000-01-01')").bind(`flood${i}`, id).run();
  assert.equal((await call('forgot-password', { email })).status, 429);
  assert.equal((await call('register', { email: 'late@example.test', password: PASSWORD, name: 'Blake Rivera' })).status, 429);
  assert.equal((await call('login', { email, password: PASSWORD })).status, 200);
  await db.prepare("DELETE FROM email_otps WHERE id LIKE 'flood%'").run();
});

test('every address shows the right page', async () => {
  const pages = { '/index.html': 'dashboard', '/login.html': 'sign in', '/home.html': 'website', '/index-block.html': 'blocked', '/index-block.js': 'block script', '/download.html': 'download', '/privacy.html': 'privacy', '/style.css': 'css', '/updates.xml': 'xml' };
  const site = new Miniflare({
    modules: true, script: worker, compatibilityDate: '2024-09-23', d1Databases: ['DB'],
    serviceBindings: { ASSETS: req => { const body = pages[new URL(req.url).pathname]; return new Response(body ?? '', { status: body ? 200 : 404 }); } },
  });
  try {
    for (const [path, want] of [['/', 'website'], ['/anything/else', 'website'], ['/admin', 'dashboard'], ['/admin/', 'dashboard'], ['/admin/index.html', 'dashboard'],
      ['/admin/login.html', 'sign in'], ['/admin/login', 'sign in'], ['/login', 'sign in'], ['/admin/style.css', 'css'], ['/style.css', 'css'], ['/download', 'download'], ['/download/', 'download'], ['/privacy', 'privacy'], ['/administrator', 'website']]) {
      const res = await site.dispatchFetch(`http://filter.test${path}`);
      assert.equal(await res.text(), want, path);
      assert.equal(res.status, ['/anything/else', '/administrator'].includes(path) ? 404 : 200, path);
      assert.match(res.headers.get('content-security-policy'), /default-src 'self'/);
    }
    const moved = await site.dispatchFetch('http://filter.test/?domain=games.example&category=Gaming', { redirect: 'manual' });
    assert.deepEqual([moved.status, moved.headers.get('location')], [302, 'https://blockpage.shalomkarr.com/?domain=games.example&category=Gaming']);
    for (const [path, want] of [['/', 'blocked'], ['/?domain=games.example', 'blocked'], ['/admin/index-block.js', 'block script'], ['/admin/', 'blocked'], ['/login', 'blocked'], ['/api/account/profile', 'blocked']]) {
      assert.equal(await (await site.dispatchFetch(`http://blockpage.shalomkarr.com${path}`)).text(), want, `block page host: ${path}`);
    }
    const missing = await site.dispatchFetch('http://filter.test/admin/nothing.html', { redirect: 'manual' });
    assert.deepEqual([missing.status, missing.headers.get('location')], [302, 'http://filter.test/admin/login.html']);
    assert.equal((await site.dispatchFetch('http://filter.test/updates.xml')).headers.get('content-type'), 'application/xml');
  } finally {
    await site.dispose();
  }
});
