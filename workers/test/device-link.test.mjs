import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, pbkdf2Sync } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';

const root = new URL('..', import.meta.url);
let mf, db;

/** The cookie of an account that signed in before the tests started. */
const as = account => ({ Cookie: `__Host-session=${account}-session` });

async function call(method, path, token, body) {
  const res = await mf.dispatchFetch(`http://filter.test/api${path}`, {
    method,
    headers: { 'Content-Type': 'application/json', 'X-Filter-Dashboard': '1', ...(typeof token === 'string' ? { Authorization: `Bearer ${token}` } : token) },
    body: body && JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

async function newDevice(name) {
  const created = await call('POST', '/devices', as('owner'), { name });
  assert.equal(created.status, 201);
  const activated = await call('POST', '/devices/activate', null, { activation_key: created.body.activation_key });
  assert.equal(activated.status, 200);
  return { id: created.body.id, key: created.body.activation_key, token: activated.body.device_token };
}

// The page's script has no exports: it is loaded with a plain <script> tag.
async function loadPresets() {
  const code = readFileSync(new URL('../dashboard/presets.js', root), 'utf8');
  return new Function(`${code}; return { PRESETS };`)();
}

/** As the page does it: says which settings it had read. */
async function save(id, body) {
  const { settings_revision } = (await call('GET', `/devices/${id}`, as('owner'))).body;
  return call('PUT', `/devices/${id}`, as('owner'), { settings_revision, ...body });
}

const sync = (token, applied_revision) => call('POST', '/devices/sync', token, { applied_revision });

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  mf = new Miniflare({
    modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23',
    d1Databases: ['DB'],
  });
  db = await mf.getD1Database('DB');
  const migrations = readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`);
  for (const file of ['schema.sql', ...migrations]) {
    const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
    for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
  }
  for (const id of ['owner', 'stranger']) {
    await db.prepare("INSERT INTO accounts (id, email, password_hash, name, status) VALUES (?, ?, 'x', ?, 'approved')")
      .bind(id, `${id}@example.test`, id).run();
    await db.prepare("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, datetime('now', '+1 hour'))")
      .bind(createHash('sha256').update(`${id}-session`).digest('hex'), id).run();
  }
});

after(() => mf?.dispose());

test('activation key works once and yields a usable token', async () => {
  const d = await newDevice('activation');
  assert.equal((await call('POST', '/devices/activate', null, { activation_key: d.key })).status, 404);
  assert.equal((await sync(d.token)).status, 200);
  assert.equal((await sync('wrong')).status, 401);
  assert.equal((await call('POST', '/devices/sync', null, {})).status, 401);
});

test('a PC counts as filtering only after it said so, not when its key was used', async () => {
  const d = await newDevice('not-installed');
  const shown = async () => (await call('GET', `/devices/${d.id}`, as('owner'))).body;
  const active = async () => (await call('GET', '/dashboard/stats', as('owner'))).body.active_devices;
  const others = await active();
  assert.deepEqual([(await shown()).last_heartbeat, (await shown()).applied_revision], [null, null]);
  const { revision } = (await sync(d.token)).body;
  assert.equal(await active(), others + 1);
  assert.equal((await shown()).applied_revision, null);
  await sync(d.token, revision);
  assert.equal((await shown()).applied_revision, revision);
});

test('ending the filter three times within five minutes raises an alert for its manager only', async () => {
  const d = await newDevice('kept-ending');
  const at = seconds => new Date(Date.now() - seconds * 1000).toISOString().slice(0, 19).replace('T', ' ');
  const report = (type, ...times) => call('POST', '/devices/logs', d.token, {
    logs: times.map(seconds => ({ event_type: 'bypass_attempt', details: JSON.stringify({ type, details: 'exit code 1' }), timestamp: at(seconds) })),
  });
  const alerts = async who => (await call('GET', '/dashboard/stats', as(who))).body.alerts.filter(a => a.device_id === d.id);
  await report('filter_ended', 2000, 1000, 600);
  await report('dns_changed', 590, 580, 570);
  assert.equal((await alerts('owner')).length, 0, 'too far apart, or something else');
  await report('filter_ended', 400, 310);
  const [alert] = await alerts('owner');
  assert.deepEqual([alert.name, alert.last_at], ['kept-ending', at(310)]);
  assert.equal((await alerts('stranger')).length, 0);
});

test('two changes at the same moment cannot undo each other', async () => {
  const d = await newDevice('two-tabs');
  const { settings_revision } = (await call('GET', `/devices/${d.id}`, as('owner'))).body;
  const put = body => call('PUT', `/devices/${d.id}`, as('owner'), body);
  const both = await Promise.all([
    put({ settings_revision, settings: { blacklisted_domains: ['a.example'] } }),
    put({ settings_revision, settings: { blocked_apps: ['b.exe'] } }),
  ]);
  assert.deepEqual(both.map(r => r.status).sort(), [200, 409]);
  // The one that lost reads again and saves on top of the other. The answer to a save is enough for the next.
  const { settings } = (await call('GET', `/devices/${d.id}`, as('owner'))).body;
  const again = await save(d.id, { settings: { ...settings, blacklisted_domains: ['a.example'], blocked_apps: ['b.exe'] } });
  assert.equal(again.status, 200);
  const next = await put({ settings_revision: again.body.settings_revision, settings: { ...settings, blacklisted_domains: ['a.example'], blocked_apps: ['b.exe', 'c.exe'] } });
  assert.equal(next.status, 200);
  const { policy } = (await sync(d.token)).body;
  assert.deepEqual([policy.blacklisted_domains, policy.blocked_apps], [['a.example'], ['b.exe', 'c.exe']]);
  assert.equal((await put({ settings: {} })).status, 409, 'a page that does not say what it had read');
});

test('a new device gets the default categories', async () => {
  const d = await newDevice('defaults');
  assert.deepEqual((await sync(d.token)).body.policy.categories, ['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy', 'Dating', 'Violence']);
});

test('a dashboard change reaches the device and is confirmed back', async () => {
  const d = await newDevice('policy');
  const first = (await sync(d.token)).body.revision;
  assert.equal((await sync(d.token, first)).body.revision, first);

  await save(d.id, {
    settings: { categories: ['Adult', 'NotACategory'], blacklisted_domains: ['https://GitHub.com/x', '*.example.org'] },
  });
  const next = (await sync(d.token, first)).body;
  assert.notEqual(next.revision, first);
  assert.deepEqual(next.policy.categories, ['Adult']);
  assert.deepEqual(next.policy.blacklisted_domains, ['github.com', 'example.org']);

  assert.equal((await call('GET', `/devices/${d.id}`, as('owner'))).body.policy_applied, false);
  await sync(d.token, next.revision);
  const seen = (await call('GET', `/devices/${d.id}`, as('owner'))).body;
  assert.equal(seen.policy_applied, true);
  assert.equal(seen.token_hash, undefined);
  assert.equal(seen.pin_hash, undefined);
});

test('safe search, schedules and apps reach the device in a usable form', async () => {
  const d = await newDevice('controls');
  const fresh = (await sync(d.token)).body.policy;
  assert.equal(fresh.safe_search, true);
  assert.deepEqual([fresh.schedules, fresh.utc_offset_minutes], [[], 0]);

  await save(d.id, {
    settings: {
      safe_search: false, timezone: 'Asia/Kolkata', categories: ['Dating', 'OffHours'],
      schedules: [{ days: [0, 6, 9], start: 1320, end: 360 }, { days: [1], start: 60, end: 60 }, { days: [1], start: -1, end: 5000 }, null],
      blocked_apps: [' Discord ', 'C:\\Games\\Steam.EXE', 'steam.exe', ''],
    },
  });
  const { policy } = (await sync(d.token)).body;
  assert.equal(policy.safe_search, false);
  assert.equal(policy.utc_offset_minutes, 330);
  assert.deepEqual(policy.categories, ['Dating']);
  assert.deepEqual(policy.schedules, [{ days: [0, 6], start: 1320, end: 360 }]);
  assert.deepEqual(policy.blocked_apps, ['discord.exe', 'steam.exe']);

  await save(d.id, { settings: { timezone: 'Not/AZone' } });
  assert.equal((await sync(d.token)).body.policy.utc_offset_minutes, 0);
});

test('page checking is off until asked for, and its rules are cleaned up', async () => {
  const d = await newDevice('inspect');
  assert.equal((await sync(d.token)).body.policy.inspect_https, false);
  await save(d.id, {
    settings: {
      inspect_https: true, blocked_files: ['video', 'everything'], private_sites: ['https://Clinic.example/login'],
      blocked_pages: ['https://www.News.example//Games/', 'news.example/g%61mes', 'news.example', 'not a page', 'a.example/watch?v=X1'],
    },
  });
  const { policy } = (await sync(d.token)).body;
  assert.equal(policy.inspect_https, true);
  assert.deepEqual(policy.blocked_files, ['video']);
  assert.deepEqual(policy.private_sites, ['clinic.example']);
  assert.deepEqual(policy.blocked_pages, ['news.example/games', 'a.example/watch?v=x1']);
});

test('the dashboard sees the version and can ask for an update', async () => {
  const d = await newDevice('version');
  await call('POST', '/devices/sync', d.token, { version: '0.5.0' });
  await call('POST', '/devices/sync', d.token, { version: '<b>9</b>' });
  assert.equal((await call('GET', `/devices/${d.id}`, as('owner'))).body.agent_version, '0.5.0');
  assert.equal((await sync(d.token)).body.policy.update_requested, null);
  const { requested_at } = (await call('POST', '/updates', as('owner'), { device_ids: [d.id] })).body;
  assert.equal((await sync(d.token)).body.policy.update_requested, requested_at);
});

test('pause and resume reach the device as distinct commands', async () => {
  const d = await newDevice('pause');
  assert.equal((await sync(d.token)).body.pause, null);
  assert.equal((await call('POST', `/devices/${d.id}/pause`, as('owner'), { minutes: 15 })).status, 201);
  const paused = (await sync(d.token)).body.pause;
  assert.ok(Date.parse(paused.expires_at) > Date.now());
  assert.equal((await call('DELETE', `/devices/${d.id}/pause`, as('owner'))).status, 200);
  const resumed = (await sync(d.token)).body.pause;
  assert.equal(resumed.expires_at, null);
  assert.notEqual(resumed.id, paused.id);
  assert.equal((await call('POST', `/devices/${d.id}/pause`, as('owner'), { minutes: 0 })).status, 400);
});

test('a dashboard PIN reaches the device in the format the agent verifies', async () => {
  const d = await newDevice('pin');
  assert.equal((await call('PUT', `/devices/${d.id}/pin`, as('owner'), { pin: '1234', pin_permissions: ['pause'] })).status, 200);
  const { policy } = (await sync(d.token)).body;
  const [scheme, salt, hash] = policy.pin_hash.split(':');
  assert.equal(scheme, 'sha512');
  assert.equal(hash, pbkdf2Sync('1234', Buffer.from(salt, 'base64'), 100000, 64, 'sha512').toString('base64'));
  assert.deepEqual(policy.pin_permissions, ['pause']);
});

test('another partner cannot control the device', async () => {
  const d = await newDevice('ownership');
  assert.equal((await call('POST', `/devices/${d.id}/pause`, as('stranger'), { minutes: 15 })).status, 403);
  assert.equal((await call('DELETE', `/devices/${d.id}/pause`, as('stranger'))).status, 403);
  assert.equal((await call('PUT', `/devices/${d.id}/pin`, as('stranger'), { pin: '1234' })).status, 403);
});

test('an approved unblock request becomes an allowed domain', async () => {
  const d = await newDevice('unblock');
  const asked = await call('POST', '/devices/unblock-request', d.token, { domain: 'blocked.example', reason: 'homework' });
  assert.equal(asked.status, 201);
  assert.equal((await call('POST', '/devices/unblock-request', d.token, { domain: 'blocked.example' })).body.id, asked.body.id);
  assert.equal((await call('POST', '/devices/unblock-request', d.token, { domain: 'not a domain' })).status, 400);
  await call('PUT', `/unblock-requests/${asked.body.id}`, as('owner'), { status: 'approved' });
  assert.deepEqual((await sync(d.token)).body.policy.whitelisted_domains, ['blocked.example']);
});

test('device logs are visible in the dashboard', async () => {
  const d = await newDevice('logs');
  await call('POST', '/devices/logs', d.token, { logs: [{ event_type: 'blocked', details: '{"domain":"bad.example"}', timestamp: '2026-01-01 00:00:00' }] });
  const logs = (await call('GET', `/devices/${d.id}/logs`, as('owner'))).body;
  assert.ok(logs.some(l => l.event_type === 'blocked' && l.details.includes('bad.example')));
  const between = async (from, before) => (await call('GET', `/logs?device_id=${d.id}&event_type=blocked&from=${from}&before=${before}`, as('owner'))).body.length;
  assert.equal(await between('2025-12-31T00:00:00.000Z', '2026-01-01T00:00:00.000Z'), 0);
  assert.equal(await between('2026-01-01T00:00:00.000Z', '2026-01-02T00:00:00.000Z'), 1);
});

const redeem = (d, code) => call('POST', '/devices/uninstall', d.token, { code });
const uninstallCode = async d => (await call('POST', `/devices/${d.id}/uninstall-code`, as('owner'))).body.code;

test('an uninstall code works once, on its own device only', async () => {
  const d = await newDevice('uninstall');
  const other = await newDevice('uninstall-other');
  assert.equal((await call('POST', `/devices/${d.id}/uninstall-code`, as('stranger'))).status, 403);
  const code = await uninstallCode(d);
  assert.equal((await redeem(other, code)).status, 403);
  assert.equal((await redeem(d, undefined)).status, 403);
  assert.equal((await redeem(d, code)).status, 200);
  assert.equal((await redeem(d, code)).status, 403);
});

test('a newer uninstall code replaces the old one, and codes expire', async () => {
  const d = await newDevice('uninstall-expiry');
  const old = await uninstallCode(d);
  const code = await uninstallCode(d);
  assert.equal((await redeem(d, old)).status, 403);
  await db.prepare('UPDATE uninstall_challenges SET expires_at = ? WHERE device_id = ?').bind(new Date(Date.now() - 1000).toISOString(), d.id).run();
  assert.equal((await redeem(d, code)).status, 403);
});

test('guessing uninstall codes locks the device out', async () => {
  const d = await newDevice('uninstall-guess');
  const code = await uninstallCode(d);
  for (let i = 0; i < 5; i++) assert.equal((await redeem(d, 'wrong')).status, 403);
  assert.equal((await redeem(d, code)).status, 429);
});

test('an unknown API route is a 404, not the block page', async () => {
  assert.equal((await call('GET', '/devices/x/settings')).status, 404);
});

test('remote commands come from a fixed list, run once, and answer only their owner', async () => {
  const d = await newDevice('console');
  const other = await newDevice('console-other');
  const path = `/devices/${d.id}/commands`;
  const take = token => call('POST', '/devices/sync', token, { take_commands: true });

  assert.equal((await call('POST', path, as('owner'), { line: 'powershell whoami' })).status, 400);
  assert.equal((await call('POST', path, as('owner'), { line: 'check' })).status, 400);
  assert.equal((await call('POST', path, as('owner'), { line: 'check a.example&calc' })).status, 400);
  assert.equal((await call('POST', path, as('stranger'), { line: 'status' })).status, 403);
  assert.equal((await call('GET', path, as('stranger'))).status, 403);
  assert.equal((await call('POST', path, null, { line: 'status' })).status, 401);

  assert.equal((await call('POST', path, as('owner'), { line: ' Check https://Example.com/x ' })).status, 201);
  assert.equal((await call('POST', path, as('owner'), { line: 'restart-pc' })).status, 201);
  assert.deepEqual((await sync(d.token)).body.commands, []);
  assert.deepEqual((await take(other.token)).body.commands, []);
  const taken = (await take(d.token)).body.commands;
  assert.deepEqual(taken.map(c => [c.command, c.argument]), [['check', 'example.com'], ['restart-pc', '']]);
  assert.deepEqual((await take(d.token)).body.commands, []);

  const answer = `/devices/commands/${taken[0].id}`;
  assert.equal((await call('POST', answer, other.token, { output: 'forged' })).status, 404);
  assert.equal((await call('POST', answer, d.token, { output: 'allowed' })).status, 200);
  assert.equal((await call('POST', answer, d.token, { output: 'again' })).status, 404);
  const seen = (await call('GET', path, as('owner'))).body;
  assert.deepEqual(seen.map(c => [c.state, c.output]), [['done', 'allowed'], ['running', null]]);

  await call('POST', path, as('owner'), { line: 'restart-pc' });
  await db.prepare("UPDATE device_commands SET created_at = datetime('now', '-11 minutes') WHERE sent_at IS NULL").run();
  assert.deepEqual((await take(d.token)).body.commands, []);
  assert.equal((await call('GET', path, as('owner'))).body.at(-1).state, 'expired');
});

test('one request updates many PCs, but only the account\'s own', async () => {
  const [a, b, c] = [await newDevice('up-a'), await newDevice('up-b'), await newDevice('up-c')];
  const asked = async d => (await sync(d.token)).body.policy.update_requested;
  const ask = (who, body) => call('POST', '/updates', as(who), body);
  await save(a.id, { settings: { blacklisted_domains: ['x.example'] } });
  assert.equal(await asked(a), null);

  assert.deepEqual((await ask('stranger', { device_ids: [a.id] })).body.count, 0);
  assert.equal(await asked(a), null);
  assert.equal((await ask('owner', { device_ids: [] })).status, 400);
  assert.equal((await call('POST', '/updates', a.token, {})).status, 401);

  const first = (await ask('owner', { device_ids: [a.id, b.id] })).body;
  assert.equal(first.count, 2);
  assert.deepEqual([await asked(a), await asked(b), await asked(c)], [first.requested_at, first.requested_at, null]);
  assert.deepEqual((await sync(a.token)).body.policy.blacklisted_domains, ['x.example']);

  await save(a.id, { settings: { blacklisted_domains: [] } });
  assert.equal(await asked(a), first.requested_at);

  const state = async () => (await call('GET', '/devices', as('owner'))).body.find(d => d.id === a.id).update_state;
  await call('POST', '/devices/logs', a.token, { logs: [{ event_type: 'updating', details: '1' }, { event_type: 'updated', details: '2' }, { event_type: 'pause' }] });
  assert.equal((await state()).event, 'updated');
  assert.ok((await ask('owner', {})).body.count >= 3);
  assert.equal(await state(), null);
  assert.notEqual(await asked(c), null);
});

test('watch-only is off unless the manager turns it on, and the change is recorded', async () => {
  const d = await newDevice('watch');
  assert.equal((await sync(d.token)).body.policy.watch_only, false);
  const put = (body, token = as('owner')) => call('PUT', `/devices/${d.id}`, token, body);
  const report = body => call('POST', '/devices/sync', d.token, body);
  const wanted = async () => (await sync(d.token)).body.policy.watch_only;
  assert.equal((await put({ watch_only: true })).status, 409, 'version unknown');
  await report({ version: '0.4.0' });
  assert.equal((await put({ watch_only: true })).status, 409, 'too old');
  await report({ version: '0.5.0' });
  assert.equal((await put({ watch_only: true }, as('stranger'))).status, 403);
  assert.equal((await put({ watch_only: true }, d.token)).status, 401);
  assert.equal(await wanted(), false);

  await put({ watch_only: true });
  await put({ watch_only: true });
  assert.equal(await wanted(), true);
  // A page opened earlier sends the settings it knows. That must not switch the mode either way.
  await save(d.id, { settings: { categories: ['Adult'], watch_only: false } });
  assert.equal(await wanted(), true);
  await save(d.id, { watch_only: false, settings: { categories: ['Adult', 'Drugs'] } });
  await save(d.id, { settings: { categories: ['Adult'], watch_only: true } });
  assert.equal(await wanted(), false);
  assert.deepEqual((await sync(d.token)).body.policy.categories, ['Adult']);

  const shown = async () => (await call('GET', `/devices/${d.id}`, as('owner'))).body.unprotected;
  assert.equal(await shown(), 0);
  await report({ unprotected: true });
  await report({});
  await report({ unprotected: null });
  assert.equal(await shown(), 1, 'stays until the PC says it blocks again');
  await report({ unprotected: false });
  assert.equal(await shown(), 0);
  const { results } = await db.prepare('SELECT action FROM audit_log WHERE target_id = ? ORDER BY rowid').bind(d.id).all();
  assert.deepEqual(results.map(r => r.action), ['watch_only_on', 'watch_only_off']);
});

test('a problem report is stored once and only its manager sees it', async () => {
  const d = await newDevice('reports');
  const report = { id: 'ab'.repeat(16), kind: 'should_open', domain: 'news.example', message: 'It is for school', version: '0.5.0', created_at: '2026-12-01T10:00:00Z' };
  const send = (body, token = d.token) => call('POST', '/devices/reports', token, body);
  assert.equal((await send(report, null)).status, 401);
  assert.equal((await send({ ...report, id: '../x' })).status, 400);
  assert.equal((await send({ ...report, kind: 'x' })).status, 400);
  assert.equal((await send({ ...report, created_at: 'soon' })).status, 400);
  assert.equal((await send(report)).status, 201);
  assert.equal((await send(report)).status, 201);

  const mine = async who => (await call('GET', '/reports', as(who))).body.filter(r => r.device_id === d.id);
  const [seen, ...more] = await mine('owner');
  assert.equal(more.length, 0);
  assert.deepEqual([seen.device_name, seen.domain, seen.message, seen.done_at], ['reports', 'news.example', 'It is for school', null]);
  assert.equal((await mine('stranger')).length, 0);
  assert.equal((await call('PUT', `/reports/${report.id}`, as('stranger'), { done: true })).status, 404);
  assert.equal((await call('PUT', `/reports/${report.id}`, as('owner'), { done: true })).status, 200);
  assert.ok((await mine('owner'))[0].done_at);

  for (let i = 1; i < 20; i++) assert.equal((await send({ ...report, id: String(i).padStart(32, '0') })).status, 201);
  assert.equal((await send({ ...report, id: 'f'.repeat(32) })).status, 429);
});

test('presets use only categories and hours the PC understands', async () => {
  const { PRESETS } = await loadPresets();
  assert.deepEqual(Object.keys(PRESETS), ['child', 'teen', 'adult', 'work']);
  for (const [name, preset] of Object.entries(PRESETS)) {
    const settings = { ...preset.settings, timezone: 'America/New_York' };
    const d = await call('POST', '/devices', as('owner'), { name, settings });
    const { token } = await db.prepare('SELECT activation_key AS key FROM devices WHERE id = ?').bind(d.body.id).first()
      .then(r => call('POST', '/devices/activate', null, { activation_key: r.key })).then(r => ({ token: r.body.device_token }));
    const { policy } = (await sync(token)).body;
    assert.deepEqual(policy.categories, preset.settings.categories, name);
    assert.deepEqual(policy.schedules, preset.settings.schedules, name);
    assert.equal(policy.safe_search, preset.settings.safe_search, name);
    assert.equal(policy.whitelist_only, name === 'child', name);
    assert.ok(['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy', 'Dating', 'Violence'].every(c => policy.categories.includes(c)), `${name} is not weaker than the default`);
  }
});

test('log pages are counted and filtered on the server, with sane limits', async () => {
  const d = await newDevice('paging');
  const logs = Array.from({ length: 5 }, (_, i) => ({ event_type: i < 3 ? 'blocked' : 'service', details: String(i) }));
  await call('POST', '/devices/logs', d.token, { logs });
  for (const path of [`/devices/${d.id}/logs?`, `/logs?device_id=${d.id}&`]) {
    const get = async q => {
      const res = await mf.dispatchFetch(`http://filter.test/api${path}${q}`, { headers: as('owner') });
      return [(await res.json()).length, Number(res.headers.get('X-Total-Count'))];
    };
    assert.deepEqual(await get('event_type=blocked&limit=2'), [2, 3]);
    assert.deepEqual(await get('event_type=blocked&limit=2&offset=2'), [1, 3]);
    assert.deepEqual(await get('event_type=service&limit=-1&offset=x'), [2, 2]);
  }
  assert.equal((await call('GET', `/devices/${d.id}/logs`, as('stranger'))).status, 403);
});

test('a PIN can only pause, and the work and call switches reach the PC', async () => {
  const d = await newDevice('switches');
  await call('PUT', `/devices/${d.id}/pin`, as('owner'), { pin: '1234', pin_permissions: ['pause', 'uninstall', 'whitelist'] });
  const before = (await sync(d.token)).body.policy;
  assert.deepEqual([before.pin_permissions, before.allow_work_tools, before.strict_udp], [['pause'], false, false]);
  await save(d.id, { settings: { allow_work_tools: true, strict_udp: true } });
  const after = (await sync(d.token)).body.policy;
  assert.deepEqual([after.allow_work_tools, after.strict_udp], [true, true]);
  assert.equal((await call('PUT', `/devices/${d.id}/pin`, as('owner'), { max_pause_minutes: -5 })).status, 400);
  // The list may arrive as text. Text that is not a list is refused, and what was stored stays.
  assert.equal((await call('PUT', `/devices/${d.id}/pin`, as('owner'), { pin_permissions: 'pause' })).status, 400);
  assert.equal((await call('PUT', `/devices/${d.id}/pin`, as('owner'), { pin_permissions: '["pause","uninstall"]' })).status, 200);
  assert.deepEqual((await sync(d.token)).body.policy.pin_permissions, ['pause']);
});
