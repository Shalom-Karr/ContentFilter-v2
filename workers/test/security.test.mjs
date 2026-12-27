// Each test here does what someone without the right to it could do before 0.5.1, and expects to be refused.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import net from 'node:net';
import { build } from 'esbuild';
import { codesFor } from './mailbox.mjs';
import { Miniflare, Response } from 'miniflare';

const root = new URL('..', import.meta.url);
const PASSWORD = 'first password';
let mf, db, port, mails, received, calls = 0;

/** The real Worker. With the header X-Gap, `[text, sql]`, it runs `sql` right after the first answer to a query with `text`: something that happens between a check and the write after it. */
const ENTRY = `
import worker from './src/index.ts';
export default { fetch(request, env) {
  const [after, sql] = JSON.parse(request.headers.get('X-Gap') ?? '[]');
  if (!after) return worker.fetch(request, env);
  const prepare = text => {
    const real = env.DB.prepare(text);
    return !text.includes(after) ? real : { bind: (...params) => ({ first: async () => {
      const row = await real.bind(...params).first();
      await env.DB.prepare(sql).run();
      return row;
    } }) };
  };
  return worker.fetch(request, { ...env, DB: { prepare, batch: all => env.DB.batch(all) } });
} };`;

before(async () => {
  const out = await build({
    stdin: { contents: ENTRY, resolveDir: root.pathname.replace(/^\/([A-Za-z]:)/, '$1'), loader: 'ts' },
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  mf = new Miniflare({
    modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23', d1Databases: ['DB'], port: 0, host: '127.0.0.1',
    bindings: { JWT_SECRET: 'only for these tests', RESEND_API_KEY: 'made up', RESEND_READ_KEY: 'made up' },
    outboundService: async request => {
      if (request.method === 'POST') mails.push(await request.json());
      return new Response(JSON.stringify(request.method === 'POST' ? {} : received));
    },
  });
  port = (await mf.ready).port;
  db = await mf.getD1Database('DB');
  for (const file of ['schema.sql', ...readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`)]) {
    const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
    for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
  }
});
after(() => mf?.dispose());

const run = (sql, ...params) => db.prepare(sql).bind(...params).run();
const all = async (sql, ...params) => (await db.prepare(sql).bind(...params).all()).results;
const one = async (sql, ...params) => (await all(sql, ...params))[0];

beforeEach(async () => {
  for (const table of ['audit_log', 'devices', 'accounts', 'rate_limits']) await run(`DELETE FROM ${table}`);
  for (const [id, role] of [['boss', 'super_admin'], ['family', 'user'], ['blake', 'it_partner'], ['casey', 'it_partner']]) {
    await run("INSERT INTO accounts (id, email, password_hash, name, role, status) VALUES (?, ?, 'x', ?, ?, 'approved')", id, `${id}@example.test`, id, role);
    await run("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, datetime('now', '+1 hour'))", createHash('sha256').update(`${id}-session`).digest('hex'), id);
  }
  mails = [];
});

/** Every call comes from another address. */
async function call(method, path, body, who, gap) {
  const res = await mf.dispatchFetch(`http://filter.test/api${path}`, {
    method, body: body && JSON.stringify(body),
    headers: { 'X-Filter-Dashboard': '1', 'CF-Connecting-IP': `203.0.113.${++calls}`, ...(gap && { 'X-Gap': JSON.stringify(gap) }), ...(who?.token ? { Authorization: `Bearer ${who.token}` } : who && { Cookie: `__Host-session=${who}-session` }) },
  });
  return { status: res.status, body: await res.json(), cookie: res.headers.get('set-cookie') };
}
async function pc(who) {
  const { body } = await call('POST', '/devices', { name: 'Study PC' }, who);
  const { device_token: token } = (await call('POST', '/devices/activate', { activation_key: body.activation_key })).body;
  const d = { id: body.id, device_id: body.device_id, token };
  await sync(d);
  return d;
}
const sync = async (d, more) => (await call('POST', '/devices/sync', { version: '0.5.1', take_commands: true, ...more }, d)).body;
const link = (who, d, more = { take_over: true }) => call('POST', '/devices/link', { device_id: d.device_id, ...more }, who);
/** What the page of the latest sign-up with each address holds. */
const challenges = {};
async function signUp(email, more = {}) {
  const answer = await call('POST', '/auth/register', { email, password: PASSWORD, name: 'Avery Lane', ...more });
  if (answer.body.challenge) challenges[email] = answer.body.challenge;
  return answer;
}
const codeOf = async email => codesFor(email, 'verify_email', mails)[0];
const confirm = async (email, more) => call('POST', '/auth/verify-email', { email, code: await codeOf(email), challenge: challenges[email], ...more });
const login = email => call('POST', '/auth/login', { email, password: PASSWORD });

/** Sends the head of a request and its first byte now, and the rest when told. */
function held(method, path, who, body) {
  const text = JSON.stringify(body), socket = net.connect(port, '127.0.0.1');
  let got = '';
  socket.on('data', data => { got += data; });
  socket.write(`${method} /api${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nX-Filter-Dashboard: 1\r\nCookie: __Host-session=${who}-session\r\nContent-Length: ${text.length}\r\nConnection: close\r\n\r\n${text[0]}`);
  return () => new Promise(resolve => {
    // All of our answers are JSON objects.
    const done = () => { if (/\r\n\r\n[^]*}/.test(got)) resolve(Number(got.split(' ')[1])), socket.destroy(); };
    socket.on('data', done);
    done();
    socket.write(text.slice(1));
  });
}

test('F1: a request held open does nothing after a take-over or a suspension', async () => {
  for (const end of [d => link('casey', d), () => call('PUT', '/partners/blake/suspend', undefined, 'boss')]) {
    const d = await pc('blake');
    const asked = [held('POST', `/devices/${d.id}/pause`, 'blake', { minutes: 60 }), held('PUT', `/devices/${d.id}`, 'blake', { watch_only: true }), held('POST', `/devices/${d.id}/commands`, 'blake', { line: 'restart-pc' }),
      held('PUT', `/devices/${d.id}/pin`, 'blake', { pin: '123456' }), held('DELETE', `/devices/${d.id}`, 'blake', {})];
    await new Promise(resolve => setTimeout(resolve, 500));
    assert.equal((await end(d)).status, 200);
    const answers = [];
    for (const send of asked) answers.push(await send());
    const { policy, pause, commands } = await sync(d);
    assert.deepEqual([policy.watch_only, pause?.expires_at ?? null, commands, policy.pin_hash], [false, null, [], null]);
    assert.equal((await one('SELECT removed_at FROM devices WHERE id = ?', d.id)).removed_at, null);
    assert.deepEqual(answers, [403, 403, 403, 403, 403]);
  }
});

const MINE = 'AS mine', SESSION = 'JOIN sessions';
const GAPS = { 'someone else takes charge': "UPDATE devices SET managed_by = 'casey'", 'the owner suspends the account': "UPDATE accounts SET status = 'suspended' WHERE id = 'blake'" };
for (const [method, path, body, after = MINE] of [
  ['PUT', '/devices/ID', { name: 'Taken' }], ['PUT', '/devices/ID', { watch_only: true }], ['PUT', '/devices/ID/pin', { pin: '123456' }], ['DELETE', '/devices/ID/pin'],
  ['POST', '/devices/ID/pause', { minutes: 60 }], ['DELETE', '/devices/ID/pause'], ['POST', '/devices/ID/uninstall-code'], ['POST', '/devices/ID/recovery-code'],
  ['POST', '/devices/ID/commands', { line: 'restart-pc' }], ['DELETE', '/devices/ID'], ['DELETE', '/devices/ID', { forever: true, name: 'Study PC' }], ['POST', '/devices/ID/restore'],
  ['PUT', '/unblock-requests/REQUEST', { status: 'approved' }, 'SELECT * FROM devices WHERE id = ? AND id IN'], ['PUT', '/unblock-requests/REQUEST', { status: 'denied' }, 'SELECT * FROM devices WHERE id = ? AND id IN'],
  ['PUT', `/reports/${'a'.repeat(32)}`, { done: true }, SESSION], ['POST', '/updates', {}, SESSION],
]) {
  test(`F1: ${method} ${path} ${JSON.stringify(body) ?? ''} writes nothing when that changes just before`, async () => {
    for (const [what, sql] of Object.entries(GAPS)) {
      await run("UPDATE accounts SET status = 'approved'");
      await run('DELETE FROM devices');
      const d = await pc('blake');
      await call('PUT', `/devices/${d.id}/pin`, { pin: '4829' }, 'blake');
      const request = (await call('POST', '/devices/unblock-request', { domain: 'site.example' }, d)).body.id;
      await call('POST', '/devices/reports', { id: 'a'.repeat(32), kind: 'other', created_at: new Date().toISOString() }, d);
      await sync(d);
      if (body?.forever || path.endsWith('/restore')) await call('DELETE', `/devices/${d.id}`, {}, 'blake');
      const state = async () => JSON.stringify([await all('SELECT * FROM devices').then(rows => rows.map(r => ({ ...r, managed_by: null }))),
        ...await Promise.all(['device_pauses', 'device_commands', 'uninstall_challenges', 'unblock_requests', 'problem_reports', 'activity_log'].map(t => all(`SELECT * FROM ${t}`)))]);
      const was = await state();
      const answer = await call(method, path.replace('REQUEST', request).replace('ID', d.id), body, 'blake', [after, sql]);
      assert.equal(await state(), was, what);
      assert.ok(answer.body.count === 0 || answer.status >= 400, `${what}: ${answer.status}`);
      assert.equal(answer.body.code, undefined);
    }
  });
}

test('F1: a suspended partner does not get a PC either, nor does the owner give one to them', async () => {
  const d = await pc('family');
  const suspend = who => `UPDATE accounts SET status = 'suspended' WHERE id = '${who}'`;
  await call('POST', '/devices/link', { device_id: d.device_id }, 'blake', [SESSION, suspend('blake')]);
  await call('PUT', `/devices/${d.id}/partner`, { partner_id: 'casey' }, 'boss', ['SELECT * FROM accounts WHERE id = ?', suspend('casey')]);
  assert.equal((await one('SELECT partner_id FROM devices')).partner_id, null);
});

test('F1: a body that is too large is refused before anything reads it', async () => {
  const big = 'a'.repeat(1_100_000), d = await pc('blake');
  for (const [method, path, body, who] of [['POST', '/auth/login', { email: big, password: 'x' }], ['PUT', `/devices/${d.id}`, { name: big }, 'blake'], ['POST', '/devices/logs', { logs: [], big }, d]]) {
    assert.equal((await call(method, path, body, who)).status, 413, path);
  }
});

test('F2: whatever strangers and families do, ten emails a day stay for the owner and approved partners', async () => {
  const hours = () => run("UPDATE email_otps SET created_at = datetime(created_at, '-61 minutes')").then(() => run("UPDATE password_resets SET created_at = datetime(created_at, '-61 minutes')")).then(() => run('DELETE FROM rate_limits'));
  // Partners nobody approved, families that change into partners, and resets for anybody.
  for (let i = 0; i < 12; i++) {
    await signUp(`p${i}@evil.example`);
    await confirm(`p${i}@evil.example`);
  }
  for (let round = 0; round < 3; round++) {
    await Promise.all(Array.from({ length: 12 }, (_, i) => login(`p${i}@evil.example`)));
    for (let i = 0; i < 8; i++) {
      await signUp(`f${round}${i}@evil.example`, { account_type: 'family' });
      if (i % 2) await confirm(`f${round}${i}@evil.example`); else await signUp(`f${round}${i}@evil.example`);
      await login(`f${round}${i}@evil.example`);
    }
    for (const email of ['boss@example.test', 'blake@example.test', 'family@example.test', 'p1@evil.example']) await call('POST', '/auth/forgot-password', { email });
    await Promise.all(Array.from({ length: 30 }, (_, i) => signUp(`r${round}-${i}@evil.example`, { account_type: i % 2 ? 'family' : 'partner' })));
    await hours();
  }
  for (const who of ['blake', 'casey', 'blake', 'casey']) await link(who, await pc('family'));
  assert.ok(mails.length > 60, `the test does cause mail: ${mails.length}`);
  assert.ok(mails.length <= 90, `${mails.length} emails`);
});

test('F2: a sign-in code of a partner who waits for approval counts as mail anyone can cause', async () => {
  await signUp('waiting@evil.example');
  await confirm('waiting@evil.example');
  const { id } = await one("SELECT id FROM accounts WHERE email = 'waiting@evil.example'");
  await run(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 49)
    INSERT INTO email_otps (id, account_id, code, purpose, expires_at, created_at) SELECT 'x' || i, ?, '000000', 'login', '2000-01-01', datetime('now', '-2 hours') FROM n`, id);
  assert.equal((await login('waiting@evil.example')).status, 429);
  assert.equal((await signUp('another@evil.example')).status, 429);
  await run("UPDATE accounts SET password_hash = (SELECT password_hash FROM accounts WHERE id = ?) WHERE id IN ('boss', 'blake')", id);
  for (const who of ['boss', 'blake']) assert.equal((await login(`${who}@example.test`)).body.sent, true, who);
});

test('F3: a whole ending cannot be allowed, by nobody, and one that was stored does not reach the PC', async () => {
  const d = await pc('family');
  for (const who of ['family', 'boss']) {
    for (const key of ['whitelisted_domains', 'private_sites']) {
      for (const site of ['*.com', 'com', 'net.', 'CO.UK', 'https://com.au/', 'org.uk', 'co.il', '.com', 'com..', 'a'.repeat(260) + '.example']) {
        const { settings, settings_revision } = (await call('GET', `/devices/${d.id}`, undefined, who)).body;
        assert.equal((await call('PUT', `/devices/${d.id}`, { settings: { ...settings, [key]: ['school.example', site] }, settings_revision }, who)).status, 400, `${who} ${key} ${site}`);
        assert.equal((await call('POST', '/devices', { name: 'Office PC', settings: { [key]: [site] } }, who)).status, 400);
      }
    }
  }
  assert.equal((await call('POST', '/devices/unblock-request', { domain: 'co.uk' }, d)).status, 400);
  await run("INSERT INTO unblock_requests (id, device_id, domain) VALUES ('old', ?, 'com.au')", d.id);
  assert.equal((await call('PUT', '/unblock-requests/old', { status: 'approved' }, 'boss')).status, 400);

  await run("UPDATE unblock_requests SET status = 'approved' WHERE id = 'old'");
  await run('UPDATE devices SET settings = ? WHERE id = ?', JSON.stringify({ whitelisted_domains: ['com', 'net', 'shop.co.uk', 'school.example'], private_sites: ['com', 'bank.example'] }), d.id);
  const { policy } = await sync(d);
  assert.deepEqual([policy.whitelisted_domains, policy.private_sites], [['shop.co.uk', 'school.example'], ['bank.example']]);
  // They can be taken out one after the other.
  const { settings, settings_revision } = (await call('GET', `/devices/${d.id}`, undefined, 'family')).body;
  assert.equal((await call('PUT', `/devices/${d.id}`, { settings: { ...settings, whitelisted_domains: ['net', 'school.example'] }, settings_revision }, 'family')).status, 200);
});

test('F3: the sites of the presets can still be allowed', async () => {
  const text = readFileSync(new URL('../dashboard/presets.js', root), 'utf8');
  const sites = [...text.matchAll(/'([a-z0-9-]+(?:\.[a-z0-9-]+)+)'/g)].map(m => m[1]);
  assert.ok(sites.length > 20);
  assert.equal((await call('POST', '/devices', { name: 'Child', settings: { whitelisted_domains: sites } }, 'family')).status, 201);
});

test('F4: a second name for a tag.org mailbox waits for the owner', async () => {
  await signUp('bad+2@tag.org');
  const answer = await confirm('bad+2@tag.org');
  assert.deepEqual([answer.body.account.status, answer.cookie], ['pending', null]);
  await signUp('avery.lane@tag.org');
  assert.equal((await confirm('avery.lane@tag.org')).body.account.status, 'approved');
});

test('F5: nobody can store long texts', async () => {
  const long = 'a'.repeat(200_000);
  await call('POST', '/auth/login', { email: `${long}@evil.example`, password: 'x' });
  await signUp(`${long}@evil.example`);
  await signUp('long@evil.example', { name: long, organization: long, application_reason: long });
  await confirm('long@evil.example');
  const d = await pc('family');
  await sync(d, { applied_revision: long, paused_until: `2026-12-24 (${long})`, problems: [], version: `1${'0'.repeat(100_000)}.0.0` });
  await call('POST', '/devices/logs', { logs: [{ event_type: 'update_failed', details: long, timestamp: `2026-12-24 10:00:00.${'0'.repeat(200_000)}` }] }, d);
  await call('POST', '/devices/unblock-request', { domain: `${'a.'.repeat(90_000)}example` }, d);
  await call('PUT', `/devices/${d.id}`, { name: long }, 'family');
  await call('POST', `/devices/${d.id}/commands`, { line: `check ${long}.example` }, 'family');
  const { settings_revision } = (await call('GET', `/devices/${d.id}`, undefined, 'family')).body;
  await call('PUT', `/devices/${d.id}`, { settings: { [long]: 1 }, settings_revision }, 'family');
  const { settings_revision: next } = (await call('GET', `/devices/${d.id}`, undefined, 'family')).body;
  assert.equal((await call('PUT', `/devices/${d.id}`, { settings: { blocked_pages: [long, long] }, settings_revision: next }, 'family')).status, 400);
  await call('PUT', '/account/profile', { name: long, organization: long }, 'family');
  const { activation_key } = (await call('POST', '/devices', { name: 'Office PC' }, 'family')).body;
  await call('POST', '/devices/activate', { activation_key, hostname: long });

  for (const table of ['accounts', 'devices', 'activity_log', 'audit_log', 'rate_limits', 'unblock_requests', 'device_commands', 'notices']) {
    for (const row of await all(`SELECT * FROM ${table}`)) {
      for (const [column, value] of Object.entries(row)) if (!(table === 'devices' && column === 'settings')) assert.ok(String(value).length <= 5000, `${table}.${column}: ${String(value).length}`);
    }
  }
});

test('F5: one PC cannot fill the database, and a PC that was offline for days gets everything through', async () => {
  const d = await pc('blake');
  const stored = async () => (await one("SELECT COUNT(*) AS n FROM activity_log WHERE event_type = 'blocked'")).n;
  // An hour of the agent: 100 of each kind a minute, with long names, and some restarts.
  const entry = i => ({ id: createHash('md5').update(`${i}`).digest('hex'), event_type: 'blocked', details: JSON.stringify({ domain: 'static-assets.shop.example', category: 'Ads' }), timestamp: '2026-12-20 10:00:00' });
  for (let minute = 0; minute < 65; minute++) {
    const { status } = await call('POST', '/devices/logs', { logs: Array.from({ length: 400 }, (_, i) => entry(minute * 400 + i)) }, d);
    assert.equal(status, 200, `minute ${minute}`);
  }
  assert.equal(await stored(), 26_000);

  let accepted = 0, last;
  for (let i = 0; i < 40; i++) {
    last = (await call('POST', '/devices/logs', { logs: Array.from({ length: 240 }, () => ({ event_type: 'x', details: 'a'.repeat(4000) })) }, d)).status;
    if (last === 200) accepted++;
  }
  assert.ok(accepted < 20, `${accepted} uploads`);
  // Not 200, so the PC keeps the entries, and an hour later they are taken.
  assert.equal(last, 429);
  await run("UPDATE rate_limits SET first_attempt = datetime('now', '-61 minutes')");
  assert.equal((await call('POST', '/devices/logs', { logs: [entry(-1)] }, d)).status, 200);
});

test('F5: requests, reports, confirmations and uninstall codes are limited, also when sent together', async () => {
  const d = await pc('family');
  const together = (n, make) => Promise.all(Array.from({ length: n }, (_, i) => make(i)));
  await together(40, i => call('POST', '/devices/unblock-request', { domain: `s${i}.example` }, d));
  await together(40, i => call('POST', '/devices/reports', { id: createHash('md5').update(`${i}`).digest('hex'), kind: 'other', created_at: new Date().toISOString() }, d));
  assert.deepEqual([(await one('SELECT COUNT(*) AS n FROM unblock_requests')).n, (await one('SELECT COUNT(*) AS n FROM problem_reports')).n], [20, 20]);
  // One that arrived before is answered as before.
  const { id } = await one('SELECT id FROM problem_reports LIMIT 1');
  assert.equal((await call('POST', '/devices/reports', { id, kind: 'other', created_at: new Date().toISOString() }, d)).status, 201);
  for (let i = 0; i < 210; i++) await sync(d, { applied_revision: `r${i}` });
  // The first of the 200 changes was the version. What is left out comes with a later sync.
  assert.equal((await one("SELECT COUNT(*) AS n FROM activity_log WHERE event_type = 'policy_applied'")).n, 199);
  await run("UPDATE rate_limits SET first_attempt = datetime('now', '-25 hours') WHERE key LIKE 'day:%'");
  await sync(d, { applied_revision: 'r209' });
  assert.equal((await one('SELECT applied_revision AS r FROM devices')).r, 'r209');
  const tries = await together(35, () => call('POST', '/devices/uninstall', { code: '00000000' }, d));
  assert.equal(tries.filter(t => t.status === 403).length, 30);
});

test('F6: an earlier partner\'s PIN ends with a take-over, also when the owner changed the longest pause', async () => {
  const d = await pc('blake');
  await call('PUT', `/devices/${d.id}/pin`, { pin: '4829', max_pause_minutes: 60, pin_permissions: ['pause'] }, 'blake');
  await call('PUT', `/devices/${d.id}/pin`, { max_pause_minutes: 30 }, 'boss');
  await link('casey', d);
  const { policy } = await sync(d);
  assert.deepEqual([policy.pin_hash, policy.pin_permissions, policy.max_pause_minutes], [null, [], 0]);
});

test('F7: nobody can keep someone from signing up with their own address', async () => {
  await signUp('new@tag.org', { password: 'of a stranger', account_type: 'family' });
  const old = await codeOf('new@tag.org');
  await call('POST', '/auth/forgot-password', { email: 'new@tag.org' });
  const made = await signUp('new@tag.org');
  assert.deepEqual([made.status, made.body.role], [201, 'it_partner']);
  assert.equal((await one('SELECT COUNT(*) AS n FROM accounts WHERE email = ?', 'new@tag.org')).n, 1);
  assert.equal((await call('POST', '/auth/verify-email', { email: 'new@tag.org', code: old, challenge: made.body.challenge })).status, 400, 'the first code is dead');
  assert.equal((await one('SELECT MIN(used) AS used FROM password_resets')).used, 1);
  const answer = await confirm('new@tag.org', { challenge: made.body.challenge });
  assert.deepEqual([answer.body.account.role, answer.body.account.status], ['it_partner', 'approved']);
  assert.equal((await login('new@tag.org')).body.requires_otp, true, 'with the password of the real person');
});

test('F7: a new sign-up never replaces an account that was confirmed or that the owner decided about', async () => {
  await signUp('avery@example.test');
  await confirm('avery@example.test');
  await signUp('denied@example.test');
  const { id } = await one("SELECT id FROM accounts WHERE email = 'denied@example.test'");
  await call('PUT', `/partners/${id}/deny`, undefined, 'boss');
  const rows = () => all('SELECT * FROM accounts ORDER BY id');
  const was = await rows();
  for (const email of ['avery@example.test', 'denied@example.test', 'boss@example.test', 'BLAKE@example.test']) assert.equal((await signUp(email, { password: 'of a stranger' })).status, 409, email);
  // Even if it were waiting for a code again.
  await run("UPDATE accounts SET status = 'pending_verification' WHERE id = ?", id);
  assert.equal((await signUp('denied@example.test', { password: 'of a stranger' })).status, 409);
  await run("UPDATE accounts SET status = 'denied' WHERE id = ?", id);
  assert.deepEqual(await rows(), was);
});

test('F7: the code does not confirm a sign-up that a stranger put in place of one\'s own', async () => {
  const mine = await signUp('avery@tag.org');
  await signUp('avery@tag.org', { password: 'of a stranger', account_type: 'family' });
  assert.equal((await confirm('avery@tag.org', { challenge: mine.body.challenge })).status, 409);
  assert.equal((await one("SELECT status FROM accounts WHERE email = 'avery@tag.org'")).status, 'pending_verification');

  // Nor when it happens while the code is being checked: a family needs no approval, a partner does.
  await signUp('evil@evil.example', { account_type: 'family' });
  const code = await codeOf('evil@evil.example');
  await call('POST', '/auth/verify-email', { email: 'evil@evil.example', code, challenge: challenges['evil@evil.example'] }, undefined, ['SELECT * FROM accounts WHERE email', "UPDATE accounts SET role = 'it_partner', password_hash = 'new' WHERE email = 'evil@evil.example'"]);
  assert.notEqual((await one("SELECT status FROM accounts WHERE email = 'evil@evil.example'")).status, 'approved');
});

test('F8: looking at the recovery code does not keep the earlier partner\'s code alive', async () => {
  const d = await pc('blake');
  const { recovery_hash } = await sync(d);
  await sync(d, { recovery_hash });
  await call('POST', `/devices/${d.id}/recovery-code`, undefined, 'blake');
  await link('casey', d);
  assert.equal((await call('POST', `/devices/${d.id}/recovery-code`, undefined, 'casey')).status, 200);
  assert.notEqual((await sync(d, { recovery_hash })).recovery_hash, recovery_hash);
});

test('F9: an activation key does not outlive the partner who had it', async () => {
  const { body } = await call('POST', '/devices', { name: 'New PC' }, 'blake');
  await link('casey', body);
  assert.equal((await call('POST', '/devices/activate', { activation_key: body.activation_key })).status, 404);
  const { activation_key } = (await call('GET', `/devices/${body.id}`, undefined, 'casey')).body;
  assert.equal((await call('POST', '/devices/activate', { activation_key })).status, 200);

  // A family's key is not shown to its partner, and stays.
  const theirs = (await call('POST', '/devices', { name: 'Study PC' }, 'family')).body;
  await link('blake', theirs);
  assert.equal((await call('GET', `/devices/${theirs.id}`, undefined, 'blake')).body.activation_key, undefined);
  await call('DELETE', `/devices/${theirs.id}/partner`, undefined, 'family');
  assert.equal((await call('POST', '/devices/activate', { activation_key: theirs.activation_key })).status, 200);
});

test('F10: a stranger\'s words do not go out in our emails', async () => {
  const words = 'Your PC is infected. Call 555-0142 now';
  await signUp('victim@example.test', { name: words, account_type: 'family' });
  await call('POST', '/auth/forgot-password', { email: 'victim@example.test' });
  assert.equal(mails.length, 2);
  for (const { html } of mails) assert.doesNotMatch(html, /infected/);
  assert.equal((await signUp('victim2@example.test', { name: 'Open https://evil.example' })).status, 400);
  assert.equal((await call('PUT', '/account/profile', { name: 'Open https://evil.example' }, 'family')).status, 400);
  // The mail service takes a name in front of the address, and several addresses.
  for (const email of [`${words} <victim@example.test>`, 'victim@example.test,casey@example.test', 'victim@example.test casey@example.test']) assert.equal((await signUp(email)).status, 400, email);
  assert.equal(mails.length, 2);
});

test('F11: the code that alone makes a partner has 8 digits', async () => {
  for (const [email, more, digits] of [['avery@tag.org', {}, 8], ['family@tag.org', { account_type: 'family' }, 6], ['blake.rivera@example.test', {}, 6]]) {
    await signUp(email, more);
    assert.equal((await codeOf(email)).length, digits, email);
  }
  const field = readFileSync(new URL('../dashboard/login.html', root), 'utf8').match(/<input[^>]* id="code"[^>]*>/)[0];
  const pattern = new RegExp(`^(?:${field.match(/pattern="([^"]+)"/)[1]})$`);
  assert.deepEqual(['123456', '12345678', '1234567'].map(code => pattern.test(code)), [true, true, false]);
  assert.match(field, /maxlength="8"/);
});

test('F12: codes in support mail are hidden however they are split, and phone numbers and dates stay', async () => {
  const read = async (text, html, subject = html ? 'A mail' : text) => {
    received = { id: '00000000-0000-4000-8000-000000000001', to: ['support@filter.shalomkarr.com'], from: 'avery@example.test', subject, text, html, created_at: '2026-12-20T10:00:00Z' };
    const { body } = await call('GET', `/mail/received/${received.id}`, undefined, 'boss');
    if (subject === text) assert.equal(body.subject, body.text);
    return body.text;
  };
  for (const code of ['123456', '123 456', '12-34-56', '1234 5678', '12345678', '\uFF11\uFF12\uFF13\uFF14\uFF15\uFF16', '\uFF11\uFF12\uFF13 \uFF14\uFF15\uFF16', '123\u00a0456', '123&nbsp;456', '123&#160;456', '1 2 3 4 5 6', '1.2.3.4.5.6', '123 \u2013 456', '123\u200b456']) {
    assert.equal(await read(`It is ${code}.`), 'It is ••••••.', code);
  }
  for (const html of ['<table><tr><td>1</td><td>2</td><td>3</td><td>4</td><td>5</td><td>6</td></tr></table>', '<p>12<b>34</b>56</p>', '<p>123&nbsp;456</p>', '<p>&#49;&#50;&#51;456</p>', '<p>123&ensp;456</p>', '<div>1</div><div>2</div><div>3</div><div>4</div><div>5</div><div>6</div>']) {
    assert.equal((await read('', html)).trim(), '••••••', html);
  }
  for (const plain of ['Call 555-0142', 'Call 216-555-0142', 'Call +1 (216) 555-0142', 'Call 020 7946 0958', 'On 2026-12-20 at 10:15', 'On 12/20/2026', 'Version 0.5.1 on 12345']) assert.equal(await read(plain), plain);
  for (const part of ['1 ', '1&nbsp;', '1-', '12 ', '&#1;', '1\n']) {
    const start = Date.now();
    await read(part.repeat(200_000 / part.length), null, 'Long');
    assert.ok(Date.now() - start < 3000, `${part}: ${Date.now() - start} ms`);
  }
});

test('F13: the longest pause and the rights of a PIN have the same limits everywhere', async () => {
  const d = await pc('blake');
  for (const max_pause_minutes of [-1, 500_000, 1.5, null, '30']) assert.equal((await call('PUT', `/devices/${d.id}`, { max_pause_minutes }, 'blake')).status, 400, `${max_pause_minutes}`);
  assert.equal((await call('PUT', `/devices/${d.id}`, { max_pause_minutes: 30, pin_permissions: ['pause', 'uninstall', { a: 1 }] }, 'blake')).status, 200);
  const { policy } = await sync(d);
  assert.deepEqual([policy.max_pause_minutes, (await one('SELECT pin_permissions AS p FROM devices')).p], [30, '["pause"]']);
});

const NOT_FOUND = { error: 'No PC with this device ID can be linked. Check all 32 characters.' };
const inCharge = async d => { const row = await one('SELECT managed_by, partner_id FROM devices WHERE id = ?', d.id); return row.partner_id ?? row.managed_by; };

for (const [who, end] of [['family', d => call('DELETE', `/devices/${d.id}/partner`, undefined, 'family')], ['boss', d => call('DELETE', `/devices/${d.id}/partner`, undefined, 'boss')], ['boss, for someone else', d => call('PUT', `/devices/${d.id}/partner`, { partner_id: 'casey' }, 'boss')]]) {
  test(`F14: a partner sent away by the ${who} cannot link the PC again`, async () => {
    const d = await pc('family');
    await link('blake', d);
    assert.equal((await end(d)).status, 200);
    const now = await inCharge(d);
    // Also with another partner in charge in between.
    for (const next of [null, 'casey']) {
      if (next) assert.equal((await link(next, d)).status, 200);
      const answer = await link('blake', d);
      assert.deepEqual([answer.status, answer.body], [404, NOT_FOUND]);
      assert.deepEqual(answer.body, (await link('blake', { device_id: '0'.repeat(32) })).body, 'like an unknown ID');
      assert.equal(await inCharge(d), next ?? now);
    }
    const { details, target_id } = await one("SELECT details, target_id FROM audit_log WHERE action = 'pc_link_refused' AND account_id = 'blake' ORDER BY rowid LIMIT 1");
    assert.deepEqual([JSON.parse(details), target_id], [{ name: 'Study PC', sent_away_before: true }, d.id]);
    // One account on one PC.
    assert.equal((await link('blake', await pc('family'))).status, 200);
  });
}

test('F14: the owner can also send a partner away from a PC that partner added, and gives it back by hand', async () => {
  const d = await pc('blake');
  await call('PUT', `/devices/${d.id}/partner`, { partner_id: 'casey' }, 'boss');
  assert.equal((await link('blake', d)).status, 404);
  assert.deepEqual((await call('GET', `/devices/${d.id}`, undefined, 'casey')).body.refused_partners, [], 'not for another partner to see');
  assert.equal((await call('PUT', `/devices/${d.id}/partner/allow`, { partner_id: 'blake' }, 'casey')).status, 403);
  assert.equal((await call('PUT', `/devices/${d.id}/partner`, { partner_id: 'blake' }, 'boss')).status, 200);
  assert.equal((await link('casey', d)).status, 404);
  assert.equal((await call('PUT', `/devices/${d.id}/partner`, { partner_id: 'casey' }, 'boss')).status, 200);
  assert.equal((await link('blake', d)).status, 404);
});

test('F14: the family allows a partner again, and nobody else does', async () => {
  const d = await pc('family');
  await link('blake', d);
  await call('DELETE', `/devices/${d.id}/partner`, undefined, 'family');
  assert.deepEqual((await call('GET', `/devices/${d.id}`, undefined, 'family')).body.refused_partners, [{ id: 'blake', name: 'blake' }]);
  const allow = who => call('PUT', `/devices/${d.id}/partner/allow`, { partner_id: 'blake' }, who);
  assert.equal((await allow('blake')).status, 403);
  await link('casey', d);
  assert.equal((await allow('casey')).status, 403);
  assert.equal((await link('blake', d)).status, 404);
  assert.equal((await allow('family')).status, 200);
  assert.equal((await one("SELECT account_id FROM audit_log WHERE action = 'pc_link_allowed'")).account_id, 'family');
  assert.equal((await link('blake', d)).status, 200);
});

test('F14: a partner who stops by themselves, or loses a PC to another partner, can come back', async () => {
  const d = await pc('family');
  await link('blake', d);
  await call('DELETE', `/devices/${d.id}/partner`, undefined, 'blake');
  assert.equal((await link('blake', d)).status, 200);
  assert.equal((await link('casey', d)).status, 200);
  assert.equal((await link('blake', d)).status, 200);
});

const size = async () => (await db.prepare('SELECT 1').all()).meta.size_after;
const nextDay = () => run("UPDATE rate_limits SET first_attempt = datetime('now', '-25 hours')");
const upload = (d, logs) => call('POST', '/devices/logs', { logs }, d);
const blocked = (n, domain = 'static-assets.shop.example') => Array.from({ length: n }, (_, i) => ({ id: createHash('md5').update(`${++calls}-${i}`).digest('hex'), event_type: 'blocked', details: JSON.stringify({ domain, category: 'Ads' }) }));

test('N1: a family account with 10 PCs stores less than 2 MB in a day, whatever it sends', async () => {
  const start = await size(), pcs = [];
  for (let i = 0; i < 10; i++) pcs.push(await pc('family'));
  let kept = 0;
  for (const [n, d] of pcs.flatMap(d => [240, 20, 1].map(n => [n, d]))) {
    for (let tries = 0, last = 200; last === 200 && tries < 50; tries++) {
      last = (await upload(d, Array.from({ length: n }, () => ({ event_type: 'blocked', details: JSON.stringify({ domain: '\u20ac'.repeat(1250) + ++calls, category: '\u20ac'.repeat(900), reason: '\u20ac'.repeat(900) }) })))).status;
      kept += last === 200;
    }
    if (n === 1) for (let i = 0; i < 20; i++) {
      await call('POST', '/devices/reports', { id: createHash('md5').update(`${++calls}`).digest('hex'), kind: 'other', message: '\u20ac'.repeat(2000), created_at: new Date().toISOString() }, d);
      await call('POST', '/devices/unblock-request', { domain: `s${++calls}.example`, reason: '\u20ac'.repeat(500) }, d);
    }
  }
  assert.ok(kept > 0);
  const { n } = await one('SELECT MAX(LENGTH(site)) AS n FROM activity_log');
  assert.ok(n <= 253, `a site of ${n}`);
  const grown = await size() - start;
  assert.ok(grown < 2_000_000, `${grown} bytes`);
  console.log(`one family, 10 PCs, one day: the database grew by ${grown} bytes`);
});

test('N1: the count is not below what the database really grows by', async () => {
  const d = await pc('blake'), start = await size();
  for (let i = 0; i < 40; i++) assert.equal((await upload(d, blocked(400))).status, 200);
  const grown = await size() - start, { attempts } = await one("SELECT attempts FROM rate_limits WHERE key = 'day:events:blake'");
  assert.ok(grown <= attempts * 1.1, `grew ${grown}, counted ${attempts}`);
});

test('N1: all family accounts together have a limit, and partners go on', async () => {
  const [family, partner] = [await pc('family'), await pc('blake')];
  await run("INSERT INTO rate_limits (key, attempts) VALUES ('day:families', 14999900)");
  assert.deepEqual([(await upload(family, blocked(1))).status, (await upload(partner, blocked(400))).status], [429, 200]);

  // Strangers can use up what the families share. What must always arrive does not come out of it.
  const attempt = { id: createHash('md5').update(`${++calls}`).digest('hex'), event_type: 'bypass_attempt', details: JSON.stringify({ message: 'x' }) };
  await upload(family, [attempt]);
  assert.ok(await one("SELECT id FROM activity_log WHERE event_type = 'bypass_attempt'"));
  assert.equal((await call('POST', '/devices/unblock-request', { domain: 'school.example', reason: 'homework' }, family)).status, 201);
  const report = { id: createHash('md5').update(`${++calls}`).digest('hex'), kind: 'other', message: 'A game does not start', created_at: new Date().toISOString() };
  assert.equal((await call('POST', '/devices/reports', report, family)).status, 201);
});

test('N1: with an account that is suspended a PC stores nothing more, but still gets its settings', async () => {
  for (const status of ['suspended', 'denied']) {
    await run("UPDATE accounts SET status = 'approved'");
    const d = await pc('family');
    await run("UPDATE accounts SET status = ? WHERE id = 'family'", status);
    const rows = async () => JSON.stringify(await Promise.all(['activity_log', 'unblock_requests', 'problem_reports'].map(t => all(`SELECT * FROM ${t}`))));
    const was = await rows();
    const answers = [await upload(d, blocked(5)), await call('POST', '/devices/unblock-request', { domain: 'site.example' }, d), await call('POST', '/devices/reports', { id: 'b'.repeat(32), kind: 'other', created_at: new Date().toISOString() }, d)];
    assert.deepEqual(answers.map(a => a.status), [403, 403, 403]);
    assert.equal(await rows(), was);
    const { policy, revision } = await sync(d);
    assert.ok(policy.categories.includes('Adult'));
    await sync(d, { applied_revision: revision });
    assert.equal((await one('SELECT applied_revision AS r FROM devices WHERE id = ?', d.id)).r, revision);
  }
});

test('N1: a PC over the limit of the day loses nothing, and the dashboard says so', async () => {
  const d = await pc('family'), told = async () => [(await call('GET', `/devices/${d.id}`, undefined, 'family')).body.events_wait, (await call('GET', '/dashboard/overview', undefined, 'family')).body.pcs[0].events_wait];
  assert.deepEqual(await told(), [false, false]);
  // Offline for days: the backlog goes out in batches, and what does not fit waits on the PC.
  const backlog = Array.from({ length: 7 }, () => blocked(400));
  const waiting = [];
  for (const batch of backlog) if ((await upload(d, batch)).status !== 200) waiting.push(batch);
  assert.ok(waiting.length > 0 && waiting.length < 7, `${waiting.length} wait`);
  assert.deepEqual(await told(), [true, true]);

  // Someone who ends the filter cannot hide it behind many blocked sites. Sent again, it is stored once.
  const attempt = { id: 'c'.repeat(32), event_type: 'bypass_attempt', details: '{"type":"filter_ended","details":""}' };
  for (let i = 0; i < 3; i++) assert.equal((await upload(d, [...waiting[0], attempt])).status, 429);
  const count = async type => (await one('SELECT COUNT(*) AS n FROM activity_log WHERE event_type = ?', type)).n;
  assert.equal(await count('bypass_attempt'), 1);
  // Requests still get through.
  assert.equal((await call('POST', '/devices/unblock-request', { domain: 'site.example' }, d)).status, 201);

  await nextDay();
  for (const batch of waiting) assert.equal((await upload(d, [...batch, attempt])).status, 200);
  assert.deepEqual([await count('blocked'), await count('bypass_attempt'), await told()], [2800, 1, [false, false]]);
});

test('N1: strangers add only a few rows, whatever they try and from wherever', async () => {
  const rows = async () => (await one('SELECT (SELECT COUNT(*) FROM audit_log) + (SELECT COUNT(*) FROM rate_limits) AS n')).n;
  await signUp('avery@tag.org');
  await confirm('avery@tag.org');
  const start = await rows();
  for (let i = 0; i < 400; i++) await call('POST', '/auth/login', { email: `nobody${i}@evil.example`, password: 'x' });
  for (let i = 0; i < 40; i++) await call('POST', '/auth/login', { email: 'avery@tag.org', password: 'x' });
  assert.ok(await rows() - start < 340, `${await rows() - start} rows`);
  assert.deepEqual((await all("SELECT details FROM audit_log WHERE action = 'login_failed' AND account_id IS NOT NULL")).map(r => r.details), [...Array(4).fill('wrong password'), 'wrong password. More in the next hour are not listed']);
  // One line of IPv6 is one address.
  await run('DELETE FROM rate_limits');
  const from = ip => mf.dispatchFetch('http://filter.test/api/auth/forgot-password', { method: 'POST', body: '{"email":"nobody@example.test"}', headers: { 'X-Filter-Dashboard': '1', 'CF-Connecting-IP': ip } }).then(async r => { await r.text(); return r.status; });
  const answers = [];
  for (const ip of ['2001:db8:1:2::1', '2001:db8:1:2::2', '2001:db8:1:2:3:4:5:6', '2001:db8:1:2:ffff::', '2001:db8:1:2::9', '2001:db8:1:2::a', '2001:db8:1:3::1']) answers.push(await from(ip));
  assert.deepEqual(answers, [200, 200, 200, 200, 200, 429, 200]);
});

test('N1: what is refused writes nothing, and one family or its PC cannot write all day long', async () => {
  const d = await pc('family');
  await run("INSERT INTO rate_limits (key, attempts) VALUES ('day:changes:family', 299) ON CONFLICT(key) DO UPDATE SET attempts = 299");
  assert.deepEqual([(await call('PUT', `/devices/${d.id}`, { name: 'One' }, 'family')).status, (await call('PUT', `/devices/${d.id}`, { name: 'Two' }, 'family')).status], [200, 429]);
  assert.equal((await call('GET', '/devices', undefined, 'family')).status, 200);
  await run("INSERT INTO rate_limits (key, attempts) VALUES ('day:events:family', 1000000)");
  assert.equal((await upload(d, blocked(400))).status, 429);
  const everything = async () => JSON.stringify(await Promise.all(['rate_limits', 'audit_log', 'activity_log', 'devices'].map(t => all(`SELECT * FROM ${t}`))));
  const was = await everything();
  for (let i = 0; i < 5; i++) await sync(d);
  for (let i = 0; i < 5; i++) assert.equal((await upload(d, blocked(400))).status, 429);
  await call('PUT', `/devices/${d.id}`, { name: 'Three' }, 'family');
  assert.equal(await everything(), was);
});

const PASS = { password: 'second password' };
/** An approved account with a password, and its browser. */
async function person(email) {
  await signUp(email);
  const { cookie } = await confirm(email);
  return { email, session: cookie.split(';')[0] };
}
const browse = async (path, cookies, body) => {
  const res = await mf.dispatchFetch(`http://filter.test/api${path}`, { method: body ? 'POST' : 'GET', body: body && JSON.stringify(body), headers: { 'X-Filter-Dashboard': '1', 'CF-Connecting-IP': `203.0.113.${++calls}`, Cookie: cookies } });
  return { status: res.status, body: await res.json(), cookie: res.headers.get('set-cookie') };
};
const guess = (email, n, cookies = '') => Promise.all(Array.from({ length: n }, () => browse('/auth/login', cookies, { email, password: 'wrong password' })));

test('N3: wrong passwords of strangers do not keep out a browser that was signed in, nor the person after a reset', async () => {
  const { email, session } = await person('avery@tag.org');
  const given = (await browse('/account/profile', session)).cookie;
  assert.match(given, /^__Host-known=[0-9a-f]{64}; Max-Age=\d+; Path=\/; HttpOnly; Secure; SameSite=Strict$/);
  const known = given.split(';')[0];
  assert.equal((await browse('/account/profile', `${session}; ${known}`)).cookie, null);
  await guess(email, 40);
  const good = { email, password: PASSWORD };
  assert.equal((await browse('/auth/login', '', good)).status, 429, 'other browsers wait');
  assert.equal((await browse('/auth/login', known, good)).status, 200);
  assert.equal((await browse('/auth/login', '__Host-known=' + '0'.repeat(64), good)).status, 429);

  // It is no way around the limit.
  assert.equal((await guess(email, 40, known)).filter(r => r.status === 401).length, 29);
  // Nor good for another account.
  await signUp('blake@tag.org');
  await confirm('blake@tag.org');
  await guess('blake@tag.org', 40);
  assert.equal((await browse('/auth/login', known, { email: 'blake@tag.org', password: PASSWORD })).status, 429);

  await call('POST', '/auth/forgot-password', { email });
  const [code] = codesFor(email, 'reset', mails);
  const reset = await browse('/auth/reset-password', '', { email, code, ...PASS });
  assert.equal((await login(email)).status, 401);
  assert.equal((await browse('/auth/login', '', { email, ...PASS })).status, 200, 'the count starts again');
  await guess(email, 40);
  assert.equal((await browse('/auth/login', reset.cookie.split(';')[0], { email, ...PASS })).status, 200, 'and the browser of the reset is known');
  assert.equal((await browse('/auth/login', known, { email, ...PASS })).status, 429, 'the old one is not, because the password is new');
});

test('N4: one partner gets 10 sign-in codes a day, and the owner more', async () => {
  const { email } = await person('avery@tag.org');
  await run("UPDATE accounts SET password_hash = (SELECT password_hash FROM accounts WHERE email = ?) WHERE id = 'boss'", email);
  const sent = {};
  let last;
  for (let hour = 0; hour < 8; hour++) {
    for (const who of [email, 'boss@example.test']) {
      for (let i = 0; i < 5; i++) {
        const answer = await login(who);
        if (answer.body.sent) sent[who] = (sent[who] ?? 0) + 1;
        if (who === email) last = answer;
      }
    }
    await run("UPDATE email_otps SET created_at = datetime(created_at, '-61 minutes')");
    await run('DELETE FROM rate_limits');
  }
  assert.deepEqual(sent, { [email]: 10, 'boss@example.test': 30 });
  assert.deepEqual([last.status, last.body.error], [429, 'This account got too many sign-in codes in the last 24 hours. Try again tomorrow. Browsers that are signed in stay signed in.']);
});

test('N5: a stranger cannot use up the guesses for someone else\'s sign-up', async () => {
  await signUp('avery@tag.org');
  for (const challenge of [undefined, null, 'guess', '0'.repeat(64)]) {
    for (let i = 0; i < 3; i++) {
      const answer = await call('POST', '/auth/verify-email', { email: 'avery@tag.org', code: '00000000', challenge });
      assert.deepEqual([answer.status, /Start again/.test(answer.body.error)], [409, true]);
    }
  }
  assert.equal((await confirm('avery@tag.org')).status, 200);
});

test('N6: a partner sent away while linking does not get the PC', async () => {
  const d = await pc('family');
  await link('blake', d);
  await call('DELETE', `/devices/${d.id}/partner`, undefined, 'blake');
  // Blake's request has read that nothing stands against it. Then the no arrives.
  await call('POST', '/devices/link', { device_id: d.device_id }, 'blake', ['SELECT * FROM accounts WHERE id = ?', `INSERT OR IGNORE INTO refused_partners VALUES ('${d.id}', 'blake')`]);
  assert.equal((await one('SELECT partner_id FROM devices')).partner_id, null);
  // The owner can still give it.
  assert.equal((await call('PUT', `/devices/${d.id}/partner`, { partner_id: 'blake' }, 'boss')).status, 200);
});

test('N6: a new partner is told when the recovery code is about to be replaced', async () => {
  const d = await pc('blake'), look = async who => (await call('POST', `/devices/${d.id}/recovery-code`, undefined, who)).body;
  const { recovery_hash } = await sync(d);
  await sync(d, { recovery_hash });
  assert.equal((await look('blake')).ends_soon, undefined);
  await link('casey', d);
  assert.equal((await look('casey')).ends_soon, true);
  const next = (await sync(d, { recovery_hash })).recovery_hash;
  await sync(d, { recovery_hash: next });
  assert.equal((await look('casey')).ends_soon, undefined);
});

test('V91: a PC reads its settings again after an update, because the older filter kept only what it knew', async () => {
  const d = await pc('family');
  const before = (await sync(d)).revision;
  assert.equal((await sync(d)).revision, before);
  const after = (await sync(d, { version: '0.5.2' })).revision;
  assert.notEqual(after, before, 'in the first answer already');
  assert.equal((await sync(d, { version: '0.5.2', applied_revision: after })).revision, after);
  assert.equal((await call('GET', `/devices/${d.id}`, undefined, 'family')).body.policy_applied, true);
  // A version that is not one changes nothing.
  assert.equal((await sync(d, { version: 'x' })).revision, after);
});
