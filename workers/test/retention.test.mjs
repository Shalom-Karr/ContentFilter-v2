// History stays. The hourly clean-up deletes only what no longer works.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';

const root = new URL('..', import.meta.url);
const MINUTE = 60_000, DAY = 24 * 60 * MINUTE;
let mf, db;

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  mf = new Miniflare({ modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23', bindings: { JWT_SECRET: 'only for these tests' }, d1Databases: ['DB'] });
  db = await mf.getD1Database('DB');
  for (const file of ['schema.sql', ...readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`)]) {
    const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
    for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
  }
});
after(() => mf?.dispose());

beforeEach(async () => {
  for (const table of ['audit_log', 'devices', 'accounts', 'rate_limits']) await db.prepare(`DELETE FROM ${table}`).run();
  await add('accounts', { id: 'avery', email: 'avery@example.test', password_hash: 'x', name: 'Avery Lane', status: 'approved', created_at: sql(2000 * DAY) });
  await add('devices', { id: 'pc', device_id: 'dev-pc', name: 'Study PC', managed_by: 'avery', token_hash: createHash('sha256').update('pc-token').digest('hex'),
    settings: '{"safe_search":true}', last_heartbeat: sql(2000 * DAY), created_at: sql(2000 * DAY) });
});

/** The two ways a time is written in the database. */
const iso = ago => new Date(Date.now() - ago).toISOString();
const sql = ago => iso(ago).slice(0, 19).replace('T', ' ');

const add = (table, row) => db.prepare(`INSERT INTO ${table} (${Object.keys(row)}) VALUES (${Object.keys(row).map(() => '?')})`).bind(...Object.values(row)).run();
const cleanUp = async () => (await mf.getWorker()).scheduled({ cron: '17 * * * *' });
const left = async (table, id = 'id') => (await db.prepare(`SELECT ${id} AS id FROM ${table} ORDER BY 1`).all()).results.map(r => r.id);

/** Adds a row a minute younger and one a minute older than the limit, cleans up twice, and expects only the younger. */
async function edge(table, limit, row, id = 'id') {
  await add(table, { [id]: 'younger', ...row(limit - MINUTE) });
  await add(table, { [id]: 'older', ...row(limit + MINUTE) });
  for (const run of ['first', 'second']) {
    await cleanUp();
    assert.deepEqual(await left(table, id), ['younger'], `${table}, ${run} run`);
  }
}

test('history stays, however old, until the PC is deleted for good', async () => {
  const old = sql(1500 * DAY);
  const history = {
    activity_log: { event_type: 'blocked', created_at: old },
    device_pauses: { started_at: old, expires_at: iso(1500 * DAY) },
    unblock_requests: { domain: 'news.example', status: 'denied', created_at: old, reviewed_at: old },
    problem_reports: { kind: 'other', created_at: old, received_at: old, done_at: old },
    device_commands: { command: 'status', created_by: 'avery', created_at: old, sent_at: old, output: 'on' },
  };
  for (const [table, row] of Object.entries(history)) for (const id of ['one', 'two']) await add(table, { id, device_id: 'pc', ...row });
  await add('audit_log', { id: 'entry', account_id: 'avery', action: 'settings_changed', target_type: 'device', target_id: 'pc', created_at: old });
  await cleanUp();
  for (const table of Object.keys(history)) assert.deepEqual(await left(table), ['one', 'two'], table);
  assert.deepEqual(await left('audit_log'), ['entry']);

  await add('sessions', { token_hash: createHash('sha256').update('s').digest('hex'), account_id: 'avery', expires_at: sql(-60 * MINUTE) });
  const remove = body => mf.dispatchFetch('http://filter.test/api/devices/pc', { method: 'DELETE', headers: { Cookie: '__Host-session=s', 'X-Filter-Dashboard': '1' }, body: JSON.stringify(body) }).then(r => r.json());
  assert.deepEqual(await remove({}), { success: true, removed: true });
  for (const table of Object.keys(history)) assert.deepEqual(await left(table), ['one', 'two'], table);
  assert.deepEqual(await remove({ forever: true, name: 'Study PC' }), { success: true, removed: false });
  for (const table of Object.keys(history)) assert.deepEqual(await left(table), [], table);
  assert.equal((await left('audit_log')).length, 3, 'the audit log keeps the old entry, and says who removed and deleted the PC');
});

test('sessions and codes go when they have ended', async () => {
  await edge('sessions', 0, ago => ({ account_id: 'avery', expires_at: sql(ago) }), 'token_hash');
  await edge('uninstall_challenges', 0, ago => ({ device_id: 'pc', challenge_code: '12345678', response_code: '', expires_at: iso(ago) }));
  for (const table of ['email_otps', 'password_resets']) {
    await edge(table, 2 * DAY, ago => ({ account_id: 'avery', code: '123456', ...(table === 'email_otps' && { purpose: 'login' }), expires_at: iso(ago), created_at: sql(ago) }));
  }
});

test('counts of wrong tries go after an hour, and a lock when it ends', async () => {
  await edge('rate_limits', 60 * MINUTE, ago => ({ first_attempt: sql(ago) }), 'key');
  await db.prepare('DELETE FROM rate_limits').run();
  await edge('rate_limits', 0, ago => ({ first_attempt: sql(20 * MINUTE), locked_until: iso(ago) }), 'key');
});

test('accounts, PCs and their settings stay', async () => {
  await add('accounts', { id: 'blake', email: 'blake@example.test', password_hash: 'x', name: 'Blake Rivera', status: 'denied', created_at: sql(2000 * DAY) });
  await add('devices', { id: 'removed', device_id: 'dev-removed', name: 'Office PC', managed_by: 'avery', created_at: sql(2000 * DAY), removed_at: sql(1000 * DAY) });
  const rows = async () => [await db.prepare('SELECT * FROM accounts ORDER BY id').all(), await db.prepare('SELECT * FROM devices ORDER BY id').all()].map(r => r.results);
  const before = await rows();
  await cleanUp();
  assert.deepEqual(await rows(), before);
  assert.deepEqual(before.map(r => r.length), [2, 2]);
});

test('an event with a time that is wrong gets the time it arrived, so it can be found', async () => {
  const right = sql(5 * DAY);
  const times = { ahead: '2099-01-01 00:00:00', none: 'yesterday', missing: undefined, right };
  const res = await mf.dispatchFetch('http://filter.test/api/devices/logs', {
    method: 'POST', headers: { Authorization: 'Bearer pc-token' },
    body: JSON.stringify({ logs: Object.entries(times).map(([event_type, timestamp]) => ({ event_type, timestamp })) }),
  });
  assert.equal(res.status, 200);
  const { results } = await db.prepare('SELECT event_type, created_at, at FROM activity_log').all();
  assert.equal(results.length, 4);
  for (const { event_type, created_at, at } of results) {
    if (event_type === 'right') assert.equal(created_at, right);
    else assert.ok(Math.abs(Date.parse(`${at}Z`) - Date.now()) < MINUTE, `${event_type}: ${at}`);
  }
});

test('the privacy page says that history is kept, and names no end for it', () => {
  const page = readFileSync(new URL('../dashboard/privacy.html', root), 'utf8');
  assert.match(page, /This history is kept\..*until the PC is deleted for good/);
  assert.match(page, /The audit log stays\./);
  assert.doesNotMatch(page, /90 days|365/);
});
