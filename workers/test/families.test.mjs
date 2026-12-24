// Family accounts: anyone can make one, so what it can reach and use up is checked here.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { codesFor, mailbox } from './mailbox.mjs';
import { Miniflare } from 'miniflare';

const root = new URL('..', import.meta.url);
const PASSWORD = 'first password';
let mf, db, people = 0;

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  mf = new Miniflare({ modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23', ...mailbox, bindings: { ...mailbox.bindings, BOOTSTRAP_SECRET: 'set at deploy time' }, d1Databases: ['DB'] });
  db = await mf.getD1Database('DB');
  for (const file of ['schema.sql', ...readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`)]) {
    const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
    for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
  }
});
after(() => mf?.dispose());
beforeEach(async () => { for (const table of ['audit_log', 'devices', 'accounts', 'rate_limits']) await db.prepare(`DELETE FROM ${table}`).run(); });

/** Every call comes from another address, as a stranger's would. */
async function call(method, path, body, who) {
  const res = await mf.dispatchFetch(`http://filter.test/api${path}`, {
    method, body: body && JSON.stringify(body),
    headers: { 'X-Filter-Dashboard': '1', 'CF-Connecting-IP': `203.0.113.${Math.floor(Math.random() * 1e9)}`, ...(who?.token ? { Authorization: `Bearer ${who.token}` } : who && { Cookie: who.cookie }) },
  });
  return { status: res.status, body: await res.json(), cookie: res.headers.get('set-cookie')?.split(';')[0], total: Number(res.headers.get('X-Total-Count')) };
}
const signUp = (more = {}, email = `person${++people}@example.test`) => call('POST', '/auth/register', { email, password: PASSWORD, name: 'Avery Lane', ...more });
const account = id => db.prepare('SELECT * FROM accounts WHERE id = ?').bind(id).first();
const lastCode = async (id, purpose) => codesFor((await account(id)).email, purpose)[0];

/** Signs up and enters the code. */
async function confirmed(more) {
  const { body: { id, email, challenge } } = await signUp(more);
  const answer = await call('POST', '/auth/verify-email', { email, challenge, code: await lastCode(id, 'verify_email') });
  return { id, email, cookie: answer.cookie, status: answer.body.account.status };
}
const family = () => confirmed({ account_type: 'family' });
async function owner() {
  const { body: { id, email } } = await signUp({ bootstrap_secret: 'set at deploy time' });
  const { challenge } = (await call('POST', '/auth/login', { email, password: PASSWORD })).body;
  return { id, email, cookie: (await call('POST', '/auth/verify-login-otp', { email, challenge, code: await lastCode(id, 'login') })).cookie };
}
async function pc(who, name = 'Study PC', settings) {
  const { body } = await call('POST', '/devices', { name, settings }, who);
  const { device_token } = (await call('POST', '/devices/activate', { activation_key: body.activation_key })).body;
  return { id: body.id, token: device_token };
}

test('a family can add a PC as soon as its email address is confirmed, and not before', async () => {
  const { status, body } = await signUp({ account_type: 'family' });
  assert.deepEqual([status, body.role, body.status, body.requires_verification], [201, 'user', 'pending_verification', true]);
  const early = await call('POST', '/auth/login', { email: body.email, password: PASSWORD });
  assert.deepEqual([early.body.requires_verification, early.cookie], [true, undefined]);
  const code = await lastCode(body.id, 'verify_email');
  assert.equal((await call('POST', '/auth/verify-email', { email: body.email, challenge: body.challenge, code: String((Number(code) + 1) % 1e6).padStart(6, '0') })).status, 400);
  const answer = await call('POST', '/auth/verify-email', { email: body.email, challenge: body.challenge, code });
  assert.equal(answer.body.account.status, 'approved');
  assert.equal((await call('POST', '/devices', { name: 'Study PC' }, answer)).status, 201);
});

test('a partner still waits for the owner, whatever the request says', async () => {
  for (const more of [{}, { account_type: 'partner' }, { account_type: 'Family' }, { account_type: ['family'] }, { role: 'user', status: 'approved' }]) {
    const who = await confirmed(more);
    assert.deepEqual([(await account(who.id)).role, who.status, who.cookie], ['it_partner', 'pending', undefined], JSON.stringify(more));
  }
});

test('no request turns a family into a partner or an owner', async () => {
  const wanted = { role: 'super_admin', status: 'approved', account_type: 'partner', managed_by: 'x', parent_id: 'x', unlocked_categories: '["Adult"]' };
  const made = await confirmed({ ...wanted, account_type: 'family' });
  const before = await account(made.id);
  assert.deepEqual([before.role, before.parent_id, before.unlocked_categories], ['user', null, '[]']);
  assert.equal((await call('PUT', '/account/profile', { name: 'Avery Lane', ...wanted }, made)).status, 200);
  assert.deepEqual(await account(made.id), before);
  assert.equal((await signUp({ account_type: 'partner' }, made.email)).status, 409);
  for (const what of ['approve', 'activate', 'suspend', 'deny', 'categories']) assert.equal((await call('PUT', `/partners/${made.id}/${what}`, { unlocked: ['Adult'] }, made)).status, 403, what);
  for (const path of ['/partners', '/families', '/audit-logs']) assert.equal((await call('GET', path, undefined, made)).status, 403, path);
  assert.deepEqual(await account(made.id), before);
  assert.equal((await signUp({ account_type: 'family', bootstrap_secret: 'a guess' })).status, 403);
});

test('a family reaches only its own PCs and what they sent', async () => {
  const [avery, blake, partner, boss] = [await family(), await family(), await confirmed({}), await owner()];
  await call('PUT', `/partners/${partner.id}/approve`, undefined, boss);
  const { challenge } = (await call('POST', '/auth/login', { email: partner.email, password: PASSWORD })).body;
  partner.cookie = (await call('POST', '/auth/verify-login-otp', { email: partner.email, challenge, code: await lastCode(partner.id, 'login') })).cookie;

  const mine = await pc(avery);
  await call('POST', '/devices/logs', { logs: [{ event_type: 'blocked', details: '{"domain":"secret.example","category":"Adult"}' }] }, mine);
  const request = (await call('POST', '/devices/unblock-request', { domain: 'secret.example' }, mine)).body.id;
  const report = 'a'.repeat(32);
  await call('POST', '/devices/reports', { id: report, kind: 'other', message: 'slow', created_at: new Date().toISOString() }, mine);

  const see = async who => {
    const lists = await Promise.all(['/devices', '/logs', '/unblock-requests', '/reports', '/updates'].map(path => call('GET', path, undefined, who)));
    const { body } = await call('GET', '/dashboard/overview', undefined, who);
    return [...lists.map(l => l.body.length), body.pcs.length, body.requests.count, body.reports.count];
  };
  assert.deepEqual((await see(avery)).filter((_, i) => i !== 4), [1, 2, 1, 1, 1, 1, 1]);
  assert.deepEqual((await see(boss)).filter((_, i) => i !== 4), [1, 2, 1, 1, 1, 1, 1]);
  for (const other of [blake, partner]) {
    assert.deepEqual((await see(other)).map(n => n || 0), Array(8).fill(0));
    for (const [method, path, body] of [['GET', ''], ['PUT', '', { name: 'Taken' }], ['DELETE', ''], ['POST', '/restore'], ['PUT', '/pin', { pin: '123456' }], ['POST', '/pause', { minutes: 5 }], ['DELETE', '/pause'],
      ['POST', '/uninstall-code'], ['POST', '/recovery-code'], ['GET', '/commands'], ['POST', '/commands', { line: 'status' }], ['GET', '/logs'], ['GET', '/unblock-requests']]) {
      assert.equal((await call(method, `/devices/${mine.id}${path}`, body, other)).status, 403, `${method} ${path}`);
    }
    assert.equal((await call('PUT', `/unblock-requests/${request}`, { status: 'approved' }, other)).status, 403);
    assert.equal((await call('PUT', `/reports/${report}`, { done: true }, other)).status, 404);
    assert.equal((await call('POST', '/updates', { device_ids: [mine.id] }, other)).body.requested ?? 0, 0);
  }
  assert.equal((await db.prepare('SELECT name FROM devices WHERE id = ?').bind(mine.id).first()).name, 'Study PC');
});

test('the basic categories are locked for a family, until the owner unlocks one', async () => {
  const [avery, boss] = [await family(), await owner()];
  const without = category => ({ categories: ['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy', 'Dating', 'Violence'].filter(c => c !== category) });
  const add = category => call('POST', '/devices', { name: 'Study PC', settings: without(category) }, avery);
  assert.equal((await add('Dating')).status, 403);
  assert.equal((await call('PUT', `/partners/${avery.id}/categories`, { unlocked: ['Dating'] }, boss)).status, 200);
  assert.deepEqual([(await add('Dating')).status, (await add('Adult')).status], [201, 403]);
});

test('a family has at most 10 PCs, also when all are added at once', async () => {
  const avery = await family();
  const added = await Promise.all(Array.from({ length: 13 }, (_, i) => call('POST', '/devices', { name: `PC ${i}`, request_id: `r${i}` }, avery)));
  assert.deepEqual([added.filter(a => a.status === 201).length, added.filter(a => a.status === 403).length], [10, 3]);
  const first = added.findIndex(a => a.status === 201);
  const retry = await call('POST', '/devices', { name: 'again', request_id: `r${first}` }, avery);
  assert.deepEqual([retry.status, retry.body.id], [200, added[first].body.id], 'a lost answer can still be asked for');

  // Taking a PC off the list makes no room, because its filter still runs. Deleting it for good does.
  await call('POST', '/devices/activate', { activation_key: added[first].body.activation_key });
  const { id, name } = added[first].body;
  assert.equal((await call('DELETE', `/devices/${id}`, undefined, avery)).body.removed, true);
  const refused = await call('POST', '/devices', { name: 'One more' }, avery);
  assert.deepEqual([refused.status, refused.body.error], [403, 'A family account can have 10 PCs, with removed ones. Delete one for good to add another.']);
  assert.equal((await call('DELETE', `/devices/${id}`, { forever: true, name }, avery)).status, 200);
  assert.equal((await call('POST', '/devices', { name: 'One more' }, avery)).status, 201);
});

test('partners and the owner have no such limit', async () => {
  const boss = await owner();
  for (let i = 0; i < 11; i++) assert.equal((await call('POST', '/devices', { name: `PC ${i}` }, boss)).status, 201);
});

test('the owner sees the families, and can suspend and reactivate one', async () => {
  const [avery, boss] = [await family(), await owner()];
  const { body: unconfirmed } = await signUp({ account_type: 'family' });
  await call('POST', '/devices', { name: 'Study PC' }, avery);
  const list = await call('GET', '/families?limit=50', undefined, boss);
  assert.equal(list.total, 2);
  assert.deepEqual(Object.fromEntries(list.body.map(f => [f.id, [f.status, f.device_count, f.password_hash]])), { [avery.id]: ['approved', 1, undefined], [unconfirmed.id]: ['pending_verification', 0, undefined] });
  assert.equal((await call('GET', '/partners', undefined, boss)).body.length, 0);

  const put = (id, what) => call('PUT', `/partners/${id}/${what}`, undefined, boss);
  assert.equal((await put(avery.id, 'suspend')).status, 200);
  assert.equal((await call('GET', '/devices', undefined, avery)).status, 403);
  assert.equal((await call('POST', '/auth/login', { email: avery.email, password: PASSWORD })).status, 403);
  assert.equal((await put(avery.id, 'activate')).status, 200);
  assert.equal((await call('GET', '/devices', undefined, avery)).status, 200);

  // Nobody confirmed this address, so it cannot be let in by hand either.
  for (const what of ['approve', 'activate', 'suspend', 'deny']) assert.equal((await put(unconfirmed.id, what)).status, 409, what);
  assert.equal((await account(unconfirmed.id)).status, 'pending_verification');
  const { results } = await db.prepare("SELECT action FROM audit_log WHERE action LIKE 'family_%' ORDER BY rowid").all();
  assert.deepEqual(results.map(r => r.action), ['family_suspended', 'family_activated']);
});

test('only a partner or the owner turns on watch-only mode, and a family can turn it off', async () => {
  const [avery, boss] = [await family(), await owner()];
  const mine = await pc(avery);
  await call('POST', '/devices/sync', { version: '0.5.0' }, mine);
  const watching = () => db.prepare("SELECT json_extract(settings, '$.watch_only') AS w FROM devices WHERE id = ?").bind(mine.id).first('w');
  const refused = await call('PUT', `/devices/${mine.id}`, { watch_only: true }, avery);
  assert.deepEqual([refused.status, refused.body.error], [403, 'Only your IT partner or the owner can turn on watch-only mode']);
  assert.equal((await call('POST', '/devices', { name: 'Office PC', settings: { watch_only: true } }, avery)).status, 403);
  // Hidden among the settings it changes nothing.
  const { settings_revision } = (await call('GET', `/devices/${mine.id}`, undefined, avery)).body;
  await call('PUT', `/devices/${mine.id}`, { settings: { watch_only: true }, settings_revision }, avery);
  assert.ok(!await watching());

  assert.equal((await call('PUT', `/devices/${mine.id}`, { watch_only: true }, boss)).status, 200);
  assert.equal(await watching(), 1);
  assert.equal((await call('PUT', `/devices/${mine.id}`, { watch_only: false }, avery)).status, 200);
  assert.equal(await watching(), 0);
});

test('a family cannot set or change a PIN, its rights or the longest pause, but can remove the PIN', async () => {
  const [avery, boss] = [await family(), await owner()];
  const mine = await pc(avery);
  const pin = () => db.prepare('SELECT pin_hash, pin_permissions, max_pause_minutes FROM devices WHERE id = ?').bind(mine.id).first();
  assert.equal((await call('PUT', `/devices/${mine.id}/pin`, { pin: '432100', pin_permissions: ['pause'], max_pause_minutes: 30 }, boss)).status, 200);
  const before = await pin();
  assert.match(before.pin_hash, /^sha512:/);

  const { settings_revision } = (await call('GET', `/devices/${mine.id}`, undefined, avery)).body;
  for (const field of [{ pin: '123456' }, { pin_permissions: ['pause'] }, { max_pause_minutes: 1440 }, { pin_hash: 'x' }]) {
    for (const [method, path, body] of [['PUT', `/devices/${mine.id}/pin`, field], ['PUT', `/devices/${mine.id}`, { name: 'Study PC', ...field }],
      ['PUT', `/devices/${mine.id}`, { settings: field, settings_revision }], ['POST', '/devices', { name: 'Office PC', ...field }], ['POST', '/devices', { name: 'Office PC', settings: field }]]) {
      const refused = await call(method, path, body, avery);
      assert.deepEqual([refused.status, refused.body.error], [403, 'Only your IT partner or the owner can set a PIN'], `${method} ${path} ${JSON.stringify(body)}`);
    }
  }
  assert.deepEqual(await pin(), before);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM devices').first('n'), 1);

  const seen = (await call('GET', `/devices/${mine.id}`, undefined, avery)).body;
  assert.deepEqual([seen.has_pin, seen.pin_hash], [true, undefined]);
  assert.equal((await call('DELETE', `/devices/${mine.id}/pin`, undefined, await family())).status, 403, 'not of another family');
  assert.equal((await call('DELETE', `/devices/${mine.id}/pin`, undefined, avery)).status, 200);
  const { policy } = (await call('POST', '/devices/sync', {}, mine)).body;
  assert.deepEqual([policy.pin_hash, policy.pin_permissions], [null, []]);
});

test('a family cannot pause its PC, but can turn the filter back on', async () => {
  const [avery, boss] = [await family(), await owner()];
  const mine = await pc(avery);
  await call('POST', '/devices/sync', {}, mine);
  const pause = async () => (await call('POST', '/devices/sync', {}, mine)).body.pause;
  const refused = await call('POST', `/devices/${mine.id}/pause`, { minutes: 5 }, avery);
  assert.deepEqual([refused.status, refused.body.error], [403, 'To pause the filter, ask your IT partner or the owner']);
  assert.equal((await call('POST', `/devices/${mine.id}/commands`, { line: 'pause 5' }, avery)).status, 400);
  assert.equal(await pause(), null);

  assert.equal((await call('POST', `/devices/${mine.id}/pause`, { minutes: 5 }, boss)).status, 201);
  assert.ok((await pause()).expires_at);
  assert.equal((await call('DELETE', `/devices/${mine.id}/pause`, undefined, avery)).status, 200);
  assert.equal((await pause()).expires_at, null);
});

/** Emails that went out today to this account. */
const mails = (id, n, purpose) => db.prepare(`WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < ?1)
  INSERT INTO email_otps (id, account_id, code, purpose, expires_at, created_at) SELECT ?2 || ?3 || i, ?2, '000000', ?3, '2000-01-01', datetime('now', '-2 hours') FROM k`).bind(n, id, purpose).run();

test('families that sign up use up only their own emails', async () => {
  const [avery, boss, partner] = [await family(), await owner(), await confirmed({})];
  await call('PUT', `/partners/${partner.id}/approve`, undefined, boss);
  await mails(avery.id, 19, 'verify_email');
  const refused = await signUp({ account_type: 'family' });
  assert.deepEqual([refused.status, refused.body.error], [429, 'Too many emails were sent today. Try again tomorrow.']);

  const login = who => call('POST', '/auth/login', { email: who.email, password: PASSWORD });
  assert.equal((await login(avery)).body.requires_otp, true, 'families that are confirmed still sign in');
  for (const who of [partner, boss]) assert.equal((await login(who)).body.requires_otp, true);
  assert.equal((await signUp()).status, 201, 'partners still sign up');
  await call('POST', '/auth/forgot-password', { email: partner.email });
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM password_resets').first('n'), 1, 'and reset a password');

  // Nor does a reset for a family go out. The answer is the same as for an address without an account.
  assert.deepEqual([(await call('POST', '/auth/forgot-password', { email: avery.email })).body, (await call('POST', '/auth/forgot-password', { email: 'nobody@example.test' })).body], [{ success: true }, { success: true }]);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM password_resets').first('n'), 1);
});

test('all emails to families together have a limit, sign-in codes too', async () => {
  const [avery, boss] = [await family(), await owner()];
  await mails(avery.id, 39, 'login');
  assert.equal((await call('POST', '/auth/login', { email: avery.email, password: PASSWORD })).status, 429);
  assert.equal((await call('POST', '/auth/login', { email: boss.email, password: PASSWORD })).body.requires_otp, true);
});

test('signing in with an unconfirmed address does not send emails past the limit', async () => {
  for (const [account_type, open] of [['family', 20], ['partner', 50]]) {
    const { body: { id, email } } = await signUp({ account_type });
    await mails(id, open - 1, 'verify_email');
    assert.equal((await call('POST', '/auth/login', { email, password: PASSWORD })).status, 429, account_type);
    await call('POST', '/auth/resend-otp', { email, purpose: 'verify_email' });
    assert.equal(await db.prepare("SELECT COUNT(*) AS n FROM email_otps WHERE account_id = ? AND purpose = 'verify_email'").bind(id).first('n'), open, account_type);
  }
});

test('one address can ask for five accounts, then it has to wait', async () => {
  const ask = () => mf.dispatchFetch('http://filter.test/api/auth/register', { method: 'POST', headers: { 'X-Filter-Dashboard': '1', 'CF-Connecting-IP': '198.51.100.7' },
    body: JSON.stringify({ email: `one${++people}@example.test`, password: PASSWORD, name: 'Blake Rivera', account_type: 'family' }) }).then(async r => { await r.text(); return r.status; });
  const answers = [];
  for (let i = 0; i < 6; i++) answers.push(await ask());
  assert.deepEqual(answers, [201, 201, 201, 201, 201, 429]);
});
