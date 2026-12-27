// IT partners: who is approved without the owner, and who is in charge of which PC.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { codesFor, mailbox } from './mailbox.mjs';
import { Miniflare } from 'miniflare';

const root = new URL('..', import.meta.url);
const PASSWORD = 'first password';
const NOT_FOUND = 'No PC with this device ID can be linked. Check all 32 characters.';
let mf, db;

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  mf = new Miniflare({ modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23', ...mailbox, d1Databases: ['DB'] });
  db = await mf.getD1Database('DB');
  for (const file of ['schema.sql', ...readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`)]) {
    const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
    for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
  }
});
after(() => mf?.dispose());

const hash = text => createHash('sha256').update(text).digest('hex');
beforeEach(async () => {
  for (const table of ['audit_log', 'devices', 'accounts', 'rate_limits']) await db.prepare(`DELETE FROM ${table}`).run();
  for (const [id, name, role] of [['boss', 'Owner', 'super_admin'], ['family', 'Avery Lane', 'user'], ['blake', 'Blake Rivera', 'it_partner'], ['casey', 'Casey Morgan', 'it_partner'], ['other', 'Other Family', 'user']]) {
    await db.prepare("INSERT INTO accounts (id, email, password_hash, name, role, status) VALUES (?, ?, 'x', ?, ?, 'approved')").bind(id, `${id}@example.test`, name, role).run();
    await db.prepare("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, datetime('now', '+1 hour'))").bind(hash(`${id}-session`), id).run();
  }
});

let calls = 0;
async function call(method, path, body, who, ip = `203.0.113.${++calls}`) {
  const res = await mf.dispatchFetch(`http://filter.test/api${path}`, {
    method, body: body && JSON.stringify(body),
    headers: { 'X-Filter-Dashboard': '1', 'CF-Connecting-IP': ip, ...(who?.token ? { Authorization: `Bearer ${who.token}` } : who && { Cookie: `__Host-session=${who}-session` }) },
  });
  return { status: res.status, body: await res.json(), cookie: res.headers.get('set-cookie') };
}
/** An installed PC of this account. */
async function pc(who, name = 'Study PC') {
  const { body } = await call('POST', '/devices', { name }, who);
  const { device_token } = (await call('POST', '/devices/activate', { activation_key: body.activation_key })).body;
  const mine = { id: body.id, device_id: body.device_id, token: device_token };
  await call('POST', '/devices/sync', { version: '0.5.1' }, mine);
  return mine;
}
const link = (who, device_id, more) => call('POST', '/devices/link', { device_id, ...more }, who);
const row = d => db.prepare('SELECT * FROM devices WHERE id = ?').bind(d.id).first();
const audit = async like => (await db.prepare('SELECT account_id, action, target_id, details FROM audit_log WHERE action LIKE ? ORDER BY rowid').bind(like).all()).results;
const notices = async who => (await call('GET', '/notices', undefined, who)).body.map(n => n.message);

/** Signs up with an address and enters the code. */
async function confirm(email, more = {}) {
  const made = await call('POST', '/auth/register', { email, password: PASSWORD, name: 'Avery Lane', ...more });
  if (made.status !== 201) return { made };
  const code = codesFor(email.toLowerCase(), 'verify_email')[0];
  const answer = await call('POST', '/auth/verify-email', { email, code, challenge: made.body.challenge });
  return { made, answer, account: await db.prepare('SELECT * FROM accounts WHERE id = ?').bind(made.body.id).first() };
}

test('a partner at tag.org is approved when the emailed code is confirmed, and not at sign-up', async () => {
  const { made, answer, account } = await confirm('Avery.Lane@TAG.org');
  assert.equal(made.body.status, 'pending_verification');
  assert.deepEqual([account.email, account.role, account.status, answer.body.account.status], ['avery.lane@tag.org', 'it_partner', 'approved', 'approved']);
  assert.deepEqual((await audit('partner_approved_by_address')).map(a => [a.target_id, a.details]), [[account.id, 'avery.lane@tag.org']]);
  const listed = (await call('GET', '/partners?status=approved', undefined, 'boss')).body;
  assert.deepEqual(listed.map(p => [p.email, p.by_address]).sort(), [['avery.lane@tag.org', 1], ['blake@example.test', 0], ['casey@example.test', 0]]);

  // The password alone gives no session, and the owner can suspend the account.
  const signedIn = await call('POST', '/auth/login', { email: account.email, password: PASSWORD });
  assert.deepEqual([signedIn.body.requires_otp, signedIn.cookie], [true, null]);
  assert.equal((await call('POST', '/auth/verify-login-otp', { email: account.email, code: '000000x', challenge: signedIn.body.challenge })).status, 401);
  assert.equal((await call('PUT', `/partners/${account.id}/suspend`, undefined, 'boss')).status, 200);
  assert.equal((await call('POST', '/auth/login', { email: account.email, password: PASSWORD })).status, 403);
});

test('no look-alike of tag.org is approved', async () => {
  const wrong = ['a@sub.tag.org', 'a@xtag.org', 'a@tag.org.example', 'a@tag.org.', 'a@tag.orgx', '"a@tag.org"@evil.example', 'a@evil.example,b@tag.org', 'a@evil.example, b@tag.org', 'b@tag.org,a@evil.example',
    '<a@evil.example>@tag.org', 'a b@tag.org', ' a@tag.org', 'a@tag.org ', 'a@evil.example@tag.org', '"a"@tag.org', 'a%evil.example@tag.org', 'a@t\u0430g.org', 'a@tag\u3002org', 'a@tag.org\u200b', '\u0430@tag.org', 'a\n@tag.org', '@tag.org'];
  await db.prepare('DELETE FROM accounts WHERE id NOT IN (?, ?)').bind('boss', 'family').run();
  for (const email of wrong) {
    const { made, account } = await confirm(email);
    if (made.status === 201) assert.equal(account.status, 'pending', JSON.stringify(email));
    assert.deepEqual(await audit('partner_approved_by_address'), [], JSON.stringify(email));
    for (const sql of ['DELETE FROM audit_log', "DELETE FROM accounts WHERE id NOT IN ('boss', 'family')"]) await db.prepare(sql).run();
  }
});

test('an address at tag.org changes nothing for a family or for someone the owner turned down', async () => {
  const { account } = await confirm('family@tag.org', { account_type: 'family' });
  assert.deepEqual([account.role, account.status, account.reviewed_at], ['user', 'approved', null]);

  const { body } = await call('POST', '/auth/register', { email: 'no@tag.org', password: PASSWORD, name: 'Blake Rivera' });
  const code = codesFor('no@tag.org', 'verify_email')[0];
  assert.equal((await call('PUT', `/partners/${body.id}/deny`, undefined, 'boss')).status, 200);
  assert.equal((await call('POST', '/auth/verify-email', { email: 'no@tag.org', code })).status, 400);
  // Even if the account were waiting for a code again.
  await db.prepare("UPDATE accounts SET status = 'pending_verification' WHERE id = ?").bind(body.id).run();
  assert.equal((await call('POST', '/auth/verify-email', { email: 'no@tag.org', code, challenge: body.challenge })).body.account.status, 'pending');
});

test('a partner links a family\'s PC by its whole ID, and the family keeps it and is told', async () => {
  const mine = await pc('family');
  const done = await link('blake', ` ${mine.device_id} `);
  assert.deepEqual([done.status, done.body], [200, { id: mine.id, name: 'Study PC' }]);
  const { managed_by, partner_id } = await row(mine);
  assert.deepEqual([managed_by, partner_id], ['family', 'blake']);
  const seen = async who => { const { body } = await call('GET', `/devices/${mine.id}`, undefined, who); return [body.partner, body.linked_to_me]; };
  assert.deepEqual([await seen('family'), await seen('blake')], [['Blake Rivera', false], ['Blake Rivera', true]]);
  assert.deepEqual(await notices('family'), ["Blake Rivera is now the IT partner for Study PC. Your IT partner can see this PC's activity and change its settings. You can end this on the page of the PC."]);
  assert.deepEqual((await audit('pc_%')).map(a => [a.account_id, a.action, JSON.parse(a.details)]), [['blake', 'pc_linked', { name: 'Study PC', from: null, to: 'blake@example.test' }]]);
  // Asking again after a lost answer changes nothing.
  assert.equal((await link('blake', mine.device_id)).status, 200);
  assert.equal((await audit('pc_%')).length, 1);
  assert.equal((await call('GET', '/devices', undefined, 'family')).body.length, 1);
});

/** Everything that is limited to the own PCs, as one list of numbers. */
async function sees(who, d) {
  const get = async path => (await call('GET', path, undefined, who)).body;
  const now = Math.floor(Date.now() / 1000);
  const [overview, stats, blocked, exported] = [await get('/dashboard/overview'), await get('/dashboard/stats'), await get(`/dashboard/blocked?edges=${now - 3600},${now + 60}`), await get('/logs/export?q=secret.example')];
  return [
    (await get('/devices')).length, overview.pcs.length, overview.requests.count, overview.reports.count,
    stats.total_devices, stats.active_devices, stats.blocked_today, stats.pending_unblocks,
    blocked.total[0], Object.keys(blocked.pcs).length, blocked.sites.length, blocked.categories.length,
    (await get('/logs?q=secret.example')).length, (await get(`/logs?q=secret.example&device_id=${d.id}`)).length, exported.logs.length, exported.total,
    (await get('/unblock-requests')).length, (await get('/reports')).length, (await get('/updates')).device_ids.length,
  ];
}
/** Every address about one PC that a manager can use. */
const ACTIONS = [['GET', ''], ['PUT', '', { name: 'Taken' }], ['PUT', '/pin', { pin: '123456' }], ['DELETE', '/pin'], ['POST', '/pause', { minutes: 5 }], ['DELETE', '/pause'], ['POST', '/uninstall-code'],
  ['POST', '/recovery-code'], ['GET', '/commands'], ['POST', '/commands', { line: 'status' }], ['GET', '/logs'], ['GET', '/unblock-requests'], ['DELETE', ''], ['POST', '/restore'], ['DELETE', '/partner']];

/** A PC with one blocked site, one request and one report. */
async function busyPc(who) {
  const d = await pc(who);
  await call('POST', '/devices/logs', { logs: [{ event_type: 'blocked', details: '{"domain":"secret.example","category":"Adult"}' }] }, d);
  d.request = (await call('POST', '/devices/unblock-request', { domain: 'secret.example' }, d)).body.id;
  d.report = 'a'.repeat(32);
  await call('POST', '/devices/reports', { id: d.report, kind: 'other', message: 'slow', created_at: new Date().toISOString() }, d);
  return d;
}
async function nothingFor(who, d) {
  assert.deepEqual(await sees(who, d), Array(19).fill(0), who);
  for (const [method, path, body] of ACTIONS) assert.equal((await call(method, `/devices/${d.id}${path}`, body, who)).status, 403, `${who} ${method} ${path}`);
  assert.equal((await call('PUT', `/unblock-requests/${d.request}`, { status: 'approved' }, who)).status, 403);
  assert.equal((await call('PUT', `/reports/${d.report}`, { done: true }, who)).status, 404);
  assert.equal((await call('POST', '/updates', { device_ids: [d.id] }, who)).body.count, 0);
}

test('the family and the partner in charge see a linked PC everywhere, and nobody else sees it anywhere', async () => {
  const mine = await busyPc('family');
  await nothingFor('blake', mine);
  await link('blake', mine.device_id);
  for (const who of ['family', 'blake', 'boss']) assert.deepEqual(await sees(who, mine), Array(19).fill(1), who);
  await nothingFor('casey', mine);
  await nothingFor('other', mine);
});

test('the partner in charge can do what a partner does, but not take the PC from the family\'s list', async () => {
  const mine = await busyPc('family');
  await link('blake', mine.device_id);
  for (const [method, path, body, status = 200] of [['PUT', '/pin', { pin: '432100', pin_permissions: ['pause'], max_pause_minutes: 30 }], ['PUT', '', { watch_only: true }], ['PUT', '', { watch_only: false }],
    ['POST', '/pause', { minutes: 5 }, 201], ['DELETE', '/pause'], ['POST', '/uninstall-code', undefined, 201], ['POST', '/recovery-code'], ['POST', '/commands', { line: 'status' }, 201],
    ['DELETE', '', undefined, 403], ['DELETE', '', { forever: true, name: 'Study PC' }, 403], ['POST', '/restore', undefined, 403]]) {
    assert.equal((await call(method, `/devices/${mine.id}${path}`, body, 'blake')).status, status, `${method} ${path}`);
  }
  assert.equal((await call('PUT', `/unblock-requests/${mine.request}`, { status: 'approved' }, 'blake')).status, 200);
  assert.equal((await call('PUT', `/reports/${mine.report}`, { done: true }, 'blake')).status, 200);
  assert.equal((await row(mine)).removed_at, null);
});

test('an unknown ID, a removed PC, the owner\'s PC and part of an ID get one answer, and the owner sees the try', async () => {
  const [mine, gone, owners] = [await pc('family'), await pc('family', 'Old PC'), await pc('boss', 'Owner PC')];
  await call('DELETE', `/devices/${gone.id}`, undefined, 'family');
  const ids = ['0'.repeat(32), gone.device_id, owners.device_id, mine.device_id.slice(0, 31), mine.device_id.slice(0, 16), `${mine.device_id}0`, `${mine.device_id.slice(0, 31)}%`, 'Study PC', mine.id, '', null, [mine.device_id], { a: 1 }];
  const before = JSON.stringify((await db.prepare('SELECT * FROM devices ORDER BY id').all()).results);
  for (const id of ids) {
    const answer = await link('blake', id, { take_over: true });
    assert.deepEqual([answer.status, answer.body], [404, { error: NOT_FOUND }], JSON.stringify(id));
  }
  assert.equal(JSON.stringify((await db.prepare('SELECT * FROM devices ORDER BY id').all()).results), before);
  const tries = await audit('pc_link_refused');
  assert.equal(tries.length, ids.length);
  assert.deepEqual(tries.slice(1, 3).map(t => [t.account_id, t.target_id, t.details]), [['blake', gone.id, '{"name":"Old PC"}'], ['blake', owners.id, '{"name":"Owner PC"}']]);
});

test('wrong tries are limited per address and per account', async () => {
  const mine = await pc('family');
  for (let i = 0; i < 5; i++) assert.equal((await call('POST', '/devices/link', { device_id: '0'.repeat(32) }, 'blake', '198.51.100.9')).status, 404);
  assert.equal((await call('POST', '/devices/link', { device_id: mine.device_id }, 'casey', '198.51.100.9')).status, 429, 'the address');
  for (let i = 0; i < 25; i++) assert.equal((await link('blake', '0'.repeat(32))).status, 404);
  assert.equal((await link('blake', mine.device_id)).status, 429, 'the account, from any address');
  assert.equal((await link('casey', mine.device_id)).status, 200);
});

test('a family cannot link a PC, and a suspended partner loses linked PCs at once', async () => {
  const mine = await busyPc('family');
  for (const who of ['other', 'family', 'boss']) assert.equal((await link(who, mine.device_id, { take_over: true })).status, 403, who);
  assert.equal((await call('POST', '/devices/link', { device_id: mine.device_id })).status, 401);
  assert.equal((await row(mine)).partner_id, null);

  await link('blake', mine.device_id);
  await call('PUT', '/partners/blake/suspend', undefined, 'boss');
  for (const path of ['/devices', `/devices/${mine.id}`, '/logs', '/unblock-requests', '/reports', '/notices']) assert.equal((await call('GET', path, undefined, 'blake')).status, 403, path);
  assert.equal((await link('blake', mine.device_id)).status, 403);
  assert.equal((await call('GET', `/devices/${mine.id}`, undefined, 'family')).status, 200);
});

/** Leaves behind everything a partner can: a PIN, a pause, codes and a waiting command. */
async function leave(who, d) {
  await call('PUT', `/devices/${d.id}/pin`, { pin: '432100', pin_permissions: ['pause'], max_pause_minutes: 30 }, who);
  await call('POST', `/devices/${d.id}/pause`, { minutes: 60 }, who);
  await call('POST', `/devices/${d.id}/commands`, { line: 'restart-pc' }, who);
  const has = (await call('POST', '/devices/sync', { version: '0.5.1' }, d)).body.recovery_hash;
  await call('POST', '/devices/sync', { version: '0.5.1', recovery_hash: has }, d);
  const recovery = (await call('POST', `/devices/${d.id}/recovery-code`, undefined, who)).body;
  assert.equal(recovery.confirmed, true);
  return { has, uninstall: (await call('POST', `/devices/${d.id}/uninstall-code`, undefined, who)).body.code };
}
async function nothingLeft(d, { has, uninstall }) {
  const { body } = await call('POST', '/devices/sync', { version: '0.5.1', recovery_hash: has, take_commands: true }, d);
  assert.deepEqual([body.policy.pin_hash, body.policy.pin_permissions, body.policy.max_pause_minutes, body.commands], [null, [], 0, []]);
  assert.deepEqual([typeof body.pause.id, body.pause.expires_at], ['string', null], 'the PC is told to end the pause');
  assert.notEqual(body.recovery_hash, has, 'the PC gets a new recovery code');
  assert.equal((await call('POST', '/devices/uninstall', { code: uninstall }, d)).status, 403);
}

test('ending a link stops everything the partner left, and keeps settings and allowed sites', async () => {
  const mine = await busyPc('family');
  await link('blake', mine.device_id);
  await call('PUT', `/unblock-requests/${mine.request}`, { status: 'approved', minutes: 1440 }, 'blake');
  const { site_ends } = (await call('POST', '/devices/sync', {}, mine)).body.policy;
  const { settings_revision } = (await call('GET', `/devices/${mine.id}`, undefined, 'blake')).body;
  await call('PUT', `/devices/${mine.id}`, { settings: { blacklisted_domains: ['bet.example'] }, settings_revision }, 'blake');
  const left = await leave('blake', mine);
  assert.equal((await call('DELETE', `/devices/${mine.id}/partner`, undefined, 'family')).status, 200);
  await nothingLeft(mine, left);
  const { policy } = (await call('POST', '/devices/sync', {}, mine)).body;
  assert.deepEqual([policy.blacklisted_domains, policy.whitelisted_domains], [['bet.example'], ['secret.example']]);
  assert.deepEqual([policy.site_ends, site_ends.length], [site_ends, 1], 'with the same end');
  assert.equal((await call('GET', `/devices/${mine.id}`, undefined, 'blake')).status, 403);
  assert.equal((await call('GET', `/devices/${mine.id}`, undefined, 'family')).body.partner, null);
  assert.deepEqual((await audit('pc_link_ended')).map(a => [a.account_id, JSON.parse(a.details)]), [['family', { name: 'Study PC', from: 'blake@example.test', to: null }]]);
  assert.deepEqual(await notices('blake'), ['You are no longer in charge of Study PC.']);
  assert.equal((await call('DELETE', `/devices/${mine.id}/partner`, undefined, 'family')).status, 409);
});

test('a PIN and a pause from the owner stay when a link ends', async () => {
  const mine = await pc('family');
  await call('PUT', `/devices/${mine.id}/pin`, { pin: '432100', pin_permissions: ['pause'], max_pause_minutes: 30 }, 'boss');
  await link('blake', mine.device_id);
  await call('POST', `/devices/${mine.id}/pause`, { minutes: 60 }, 'boss');
  await call('DELETE', `/devices/${mine.id}/partner`, undefined, 'blake');
  const { policy, pause } = (await call('POST', '/devices/sync', {}, mine)).body;
  assert.deepEqual([!!policy.pin_hash, policy.max_pause_minutes, !!pause.expires_at], [true, 30, true]);
});

for (const [whose, start] of [['a family\'s PC', async () => { const d = await busyPc('family'); await link('blake', d.device_id); return d; }], ['a PC the earlier partner added', () => busyPc('blake')]]) {
  test(`another partner takes over ${whose} after one question, and the earlier one loses everything`, async () => {
    const mine = await start();
    const left = await leave('blake', mine);
    const before = JSON.stringify(await row(mine));
    const asked = await link('casey', mine.device_id);
    assert.deepEqual([asked.status, asked.body], [409, { error: 'This PC is looked after by another IT partner. Take it over?', taken: true }], 'without a name');
    assert.equal(JSON.stringify(await row(mine)), before);

    assert.equal((await link('casey', mine.device_id, { take_over: true })).status, 200);
    await nothingLeft(mine, left);
    await nothingFor('blake', mine);
    assert.equal((await sees('casey', mine)).every(n => n === 1), true);
    const family = whose.startsWith('a family');
    assert.equal((await call('GET', `/devices/${mine.id}`, undefined, 'family')).status, family ? 200 : 403);
    assert.deepEqual((await audit('pc_taken_over')).map(a => [a.account_id, a.target_id, JSON.parse(a.details)]), [['casey', mine.id, { name: 'Study PC', from: 'blake@example.test', to: 'casey@example.test' }]]);
    assert.deepEqual([(await notices('blake'))[0], (await notices('boss'))[0]], ['You are no longer in charge of Study PC. Another IT partner has it now.', 'Casey Morgan took over Study PC from Blake Rivera.']);
    assert.equal((await notices('family')).length, family ? 2 : 0);

    // The owner gives it back.
    assert.equal((await call('PUT', `/devices/${mine.id}/partner`, { partner_id: 'blake' }, 'casey')).status, 403);
    for (const partner_id of ['family', 'boss', 'nobody', null]) assert.equal((await call('PUT', `/devices/${mine.id}/partner`, { partner_id }, 'boss')).status, 400);
    assert.equal((await call('PUT', `/devices/${mine.id}/partner`, { partner_id: 'blake' }, 'boss')).status, 200);
    assert.equal((await sees('blake', mine)).every(n => n === 1), true);
    assert.equal((await call('GET', `/devices/${mine.id}`, undefined, 'casey')).status, 403);
  });
}

test('of two partners at the same moment one gets the PC, and the other is asked', async () => {
  for (let round = 0; round < 8; round++) {
    const mine = await pc('family', `PC ${round}`);
    const both = await Promise.all(['blake', 'casey'].map(who => link(who, mine.device_id)));
    assert.deepEqual(both.map(b => b.status).sort(), [200, 409], `round ${round}`);
    const winner = both[0].status === 200 ? 'blake' : 'casey';
    assert.equal((await row(mine)).partner_id, winner);
    const { results } = await db.prepare("SELECT details FROM activity_log WHERE device_id = ? AND event_type = 'partner_linked'").bind(mine.id).all();
    assert.equal(results.length, 1);
    assert.equal((await db.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE action LIKE 'pc_%' AND target_id = ?").bind(mine.id).first('n')), 1);
    assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM notices WHERE account_id = ? AND message LIKE ?').bind('family', `%PC ${round}.%`).first('n')), 1);
  }
});

test('emails about a change stay within the day\'s share, and the notice comes all the same', async () => {
  const mine = await pc('family');
  await link('blake', mine.device_id);
  const mailed = who => db.prepare('SELECT COUNT(*) AS n FROM notices WHERE account_id = ? AND mailed_at IS NOT NULL').bind(who).first('n');
  assert.equal(await mailed('family'), 1);
  await link('casey', mine.device_id, { take_over: true });
  assert.deepEqual([await mailed('family'), await mailed('blake'), await mailed('boss')], [2, 1, 0]);
  await db.prepare(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 18)
    INSERT INTO email_otps (id, account_id, code, purpose, expires_at) SELECT 'm' || i, 'other', '000000', 'verify_email', '2000-01-01' FROM n`).run();
  assert.equal((await call('POST', '/auth/register', { email: 'late@example.test', password: PASSWORD, name: 'Late', account_type: 'family' })).status, 429, 'they count like other emails');
  await link('blake', mine.device_id, { take_over: true });
  assert.deepEqual([await mailed('family'), (await notices('family')).length], [2, 3]);
});

test('a notice is shown until its own reader puts it away', async () => {
  const mine = await pc('family');
  await link('blake', mine.device_id);
  const [{ id }] = (await call('GET', '/notices', undefined, 'family')).body;
  assert.equal((await call('PUT', `/notices/${id}`, undefined, 'other')).status, 404);
  assert.equal((await notices('family')).length, 1);
  assert.equal((await call('PUT', `/notices/${id}`, undefined, 'family')).status, 200);
  assert.deepEqual(await notices('family'), []);
  assert.equal((await call('GET', '/notices')).status, 401);
});

test('no query about own PCs goes around the shared rule', () => {
  for (const file of readdirSync(new URL('src/', root))) {
    const text = readFileSync(new URL(`src/${file}`, root), 'utf8');
    const own = [...text.matchAll(/.*managed_by (?:=|!==|===) (?:\?(?!\d)|account\.id|auth\.account\.id).*/g)].map(m => m[0].trim());
    // Adding the same PC twice, the partner's own write, and the family's own list are about who added it.
    const allowed = { 'middleware.ts': 1, 'devices.ts': 2, 'pin.ts': 1 }[file] ?? 0;
    assert.equal(own.length, allowed, `${file}:\n${own.join('\n')}`);
  }
});
