// Codes in the database: whoever reads it, for example a backup, must not be able to use them.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';
import { codesFor, mailbox } from './mailbox.mjs';

const root = new URL('..', import.meta.url);
const PASSWORD = 'first password';
let mf, db, calls = 0, people = 0;

/** The real Worker. The header X-Secret stands for a server with another secret, or with none when it is empty. */
const ENTRY = `
import worker from './src/index.ts';
export default {
  fetch: (request, env) => worker.fetch(request, request.headers.has('X-Secret') ? { ...env, JWT_SECRET: request.headers.get('X-Secret') } : env),
  scheduled: (event, env) => worker.scheduled(event, env),
};`;

before(async () => {
  const out = await build({
    stdin: { contents: ENTRY, resolveDir: root.pathname.replace(/^\/([A-Za-z]:)/, '$1'), loader: 'ts' },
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

const run = (sql, ...params) => db.prepare(sql).bind(...params).run();
const one = (sql, ...params) => db.prepare(sql).bind(...params).first();
const sha = (text, as = 'hex') => createHash('sha256').update(text).digest(as);

beforeEach(async () => {
  for (const table of ['audit_log', 'devices', 'accounts', 'rate_limits']) await run(`DELETE FROM ${table}`);
  await run("INSERT INTO accounts (id, email, password_hash, name, status) VALUES ('blake', 'blake@example.test', 'x', 'Blake Rivera', 'approved')");
  await run("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, 'blake', datetime('now', '+1 hour'))", sha('blake-session'));
});

async function call(path, body, token, secret) {
  const res = await mf.dispatchFetch(`http://filter.test/api${path}`, {
    method: 'POST', body: JSON.stringify(body ?? {}),
    headers: { 'X-Filter-Dashboard': '1', 'CF-Connecting-IP': `203.0.113.${++calls}`, Cookie: '__Host-session=blake-session', ...(token && { Authorization: `Bearer ${token}` }), ...(secret !== undefined && { 'X-Secret': secret }) },
  });
  return { status: res.status, body: await res.json() };
}
async function person() {
  const email = `person${++people}@example.test`;
  const { body } = await call('/auth/register', { email, password: PASSWORD, name: 'Avery Lane' });
  await run("UPDATE accounts SET status = 'approved' WHERE id = ?", body.id);
  return { id: body.id, email };
}
const signIn = async ({ email }) => (await call('/auth/login', { email, password: PASSWORD })).body.challenge;
const enter = ({ email }, challenge, code) => call('/auth/verify-login-otp', { email, challenge, code });
async function pc() {
  const { body } = await call('/devices', { name: 'Study PC' });
  return { id: body.id, token: (await call('/devices/activate', { activation_key: body.activation_key })).body.device_token };
}
const recover = async (d, recovery_hash, secret) => (await call('/devices/sync', { version: '0.5.1', recovery_hash }, d.token, secret)).body.recovery_hash;
/** A PC that has confirmed its recovery code. */
async function ready() {
  const d = await pc();
  d.has = await recover(d, null);
  await recover(d, d.has);
  return d;
}
const show = (d, secret) => call(`/devices/${d.id}/recovery-code`, undefined, undefined, secret);
const uninstallCode = async d => (await call(`/devices/${d.id}/uninstall-code`)).body.code;
const redeem = (d, code) => call('/devices/uninstall', { code }, d.token);
const stored = d => one('SELECT recovery_code AS now, recovery_next_code AS next FROM devices WHERE id = ?', d.id);
const cleanUp = async () => (await mf.getWorker()).scheduled({ cron: '17 * * * *' });

test('no code can be read from the database, or found by trying all plain hashes', async () => {
  const who = await person(), d = await ready();
  const challenge = await signIn(who);
  await call('/auth/forgot-password', { email: who.email });
  const codes = [...['verify_email', 'login', 'reset'].map(purpose => codesFor(who.email, purpose)[0]), await uninstallCode(d), (await show(d)).body.code.replaceAll('-', '')];
  await recover(d, null);
  assert.deepEqual(codes.map(code => code.length), [6, 6, 8, 8, 20]);

  let all = '';
  const { results: tables } = await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_cf%' ESCAPE '\\'").all();
  for (const { name } of tables) all += JSON.stringify((await db.prepare(`SELECT * FROM "${name}"`).all()).results);
  const rows = [who.id, d.id, ...(await db.prepare('SELECT id FROM email_otps UNION SELECT id FROM password_resets UNION SELECT id FROM uninstall_challenges').all()).results.map(r => r.id)];
  for (const code of codes) {
    // As a value of its own: six digits can also be part of an id or a hash.
    assert.ok(!all.includes(`"${code}"`), 'the code itself');
    for (const text of [code, ...rows.flatMap(id => [`${id}${code}`, `${id}:${code}`, `${code}${id}`, `${code}:${id}`])]) {
      for (const as of ['hex', 'base64']) assert.ok(!all.includes(sha(text, as)), 'a plain hash of it');
    }
  }

  assert.equal((await enter(who, challenge, codes[1])).status, 200);
  assert.equal((await call('/auth/reset-password', { email: who.email, code: codes[2], password: 'second password' })).status, 200);
  assert.equal((await redeem(d, codes[3])).status, 200);
});

test('a stored code fits only its own row, purpose and PC', async () => {
  const [one_, two] = [await person(), await person()];
  await signIn(one_);
  const challenge = await signIn(two);
  await run("UPDATE email_otps SET code = (SELECT code FROM email_otps WHERE account_id = ? AND purpose = 'login') WHERE account_id = ? AND purpose = 'login'", one_.id, two.id);
  assert.equal((await enter(two, challenge, codesFor(one_.email, 'login')[0])).status, 401);

  const [a, b] = [await ready(), await ready()];
  await run('UPDATE devices SET recovery_code = (SELECT recovery_code FROM devices WHERE id = ?) WHERE id = ?', a.id, b.id);
  assert.deepEqual([(await show(a)).status, (await show(b)).status], [200, 409]);
});

test('codes that the server before stored as they are go on working, and are gone after that', async () => {
  const who = await person(), d = await ready();
  const challenge = await signIn(who);
  await run("UPDATE email_otps SET code = '123456' WHERE account_id = ? AND purpose = 'login'", who.id);
  assert.equal((await enter(who, challenge, '654321')).status, 401);
  assert.equal((await enter(who, challenge, '123456')).status, 200);
  assert.equal((await enter(who, challenge, '123456')).status, 401);
  assert.equal((await one("SELECT code FROM email_otps WHERE account_id = ? AND purpose = 'login'", who.id)).code, '');

  await run("INSERT INTO password_resets (id, account_id, code, expires_at) VALUES ('old', ?, '12345678', ?)", who.id, new Date(Date.now() + 60000).toISOString());
  assert.equal((await call('/auth/reset-password', { email: who.email, code: '12345678', password: 'second password' })).status, 200);

  await run("INSERT INTO uninstall_challenges (id, device_id, challenge_code, response_code, expires_at) VALUES ('old', ?, '12345678', '', ?)", d.id, new Date(Date.now() + 60000).toISOString());
  assert.equal((await redeem(d, '87654321')).status, 403);
  assert.equal((await redeem(d, '12345678')).status, 200);
  assert.equal((await redeem(d, '12345678')).status, 403);
  assert.equal((await one("SELECT challenge_code AS code FROM uninstall_challenges WHERE id = 'old'")).code, '');
});

test('recovery codes from before are encrypted when shown, and all others by the hourly job', async () => {
  const [looked, waiting, none] = [await ready(), await ready(), await pc()];
  const NOW = 'ABCDEFGHJKMNPQRSTVWX', NEXT = '0123456789ABCDEFGHJK';
  for (const d of [looked, waiting]) await run('UPDATE devices SET recovery_code = ?, recovery_next_code = ? WHERE id = ?', NOW, NEXT, d.id);
  assert.equal((await show(looked)).body.code, 'ABCD-EFGH-JKMN-PQRS-TVWX');
  assert.match(Object.values(await stored(looked)).join(' '), /^v1:\S+ v1:\S+$/);
  assert.deepEqual(await stored(waiting), { now: NOW, next: NEXT });

  await cleanUp();
  const sealed = await stored(waiting);
  assert.match(Object.values(sealed).join(' '), /^v1:\S+ v1:\S+$/);
  assert.deepEqual(await stored(none), { now: null, next: null });
  await cleanUp();
  assert.deepEqual(await stored(waiting), sealed, 'once');
  assert.equal((await show(waiting)).body.code, 'ABCD-EFGH-JKMN-PQRS-TVWX');
  await run('UPDATE devices SET recovery_code = NULL WHERE id = ?', waiting.id);
  assert.equal((await show(waiting)).body.code, '0123-4567-89AB-CDEF-GHJK');
});

test('the hourly job empties codes that were used or have ended, and keeps the rows for the mail limit', async () => {
  const who = await person();
  const add = (id, used, minutes) => run("INSERT INTO email_otps (id, account_id, code, purpose, expires_at, used) VALUES (?, ?, '123456', 'login', ?, ?)", id, who.id, new Date(Date.now() + minutes * 60000).toISOString(), used);
  await add('open', 0, 5);
  await add('used', 1, 5);
  await add('ended', 0, -5);
  await cleanUp();
  const { results } = await db.prepare("SELECT id, code FROM email_otps WHERE id IN ('open', 'used', 'ended') ORDER BY id").all();
  assert.deepEqual(results, [{ id: 'ended', code: '' }, { id: 'open', code: '123456' }, { id: 'used', code: '' }]);
});

test('with another secret a recovery code is replaced at the next sync, and nothing is lost if the old secret comes back', async () => {
  const d = await ready(), other = 'another secret';
  const { code } = (await show(d)).body;
  const refused = await show(d, other);
  assert.equal(refused.status, 409);
  assert.match(refused.body.error, /can no longer read this code\. The PC gets a new one the next time it is online/);
  assert.equal((await one("SELECT COUNT(*) AS n FROM audit_log WHERE action = 'recovery_code_shown'")).n, 1, 'only what was really shown');
  assert.equal((await show(d)).body.code, code);

  const next = await recover(d, d.has, other);
  assert.notEqual(next, d.has);
  assert.equal(await recover(d, next, other), next);
  const now = await show(d, other);
  assert.ok(now.status === 200 && now.body.confirmed && now.body.code !== code);
});

test('without the secret no code is stored or sent, and PCs still get their settings', async () => {
  const who = await person(), d = await pc();
  const login = await call('/auth/login', { email: who.email, password: PASSWORD }, undefined, '');
  assert.equal(login.status, 500);
  assert.deepEqual([codesFor(who.email, 'login'), (await one("SELECT COUNT(*) AS n FROM email_otps WHERE account_id = ? AND purpose = 'login'", who.id)).n], [[], 0]);
  assert.equal((await call(`/devices/${d.id}/uninstall-code`, undefined, undefined, '')).status, 500);
  const synced = await call('/devices/sync', { version: '0.5.1', recovery_hash: null }, d.token, '');
  assert.deepEqual([synced.status, synced.body.recovery_hash, !!synced.body.policy], [200, null, true]);
});
