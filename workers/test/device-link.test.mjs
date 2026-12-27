import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, pbkdf2Sync } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { Miniflare } from 'miniflare';

const root = new URL('..', import.meta.url);
const SECRET = 'only for these tests';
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
  return new Function(`${code}; return { PRESETS, CATEGORIES, MODES };`)();
}

const LOCKED = ['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy', 'Dating', 'Violence'];
const without = (...off) => LOCKED.filter(c => !off.includes(c));

/** As the page does it: says which settings it had read. */
async function save(id, body, who = 'owner') {
  const { settings_revision } = (await call('GET', `/devices/${id}`, as(who))).body;
  return call('PUT', `/devices/${id}`, as(who), { settings_revision, ...body });
}

const sync = (token, applied_revision) => call('POST', '/devices/sync', token, { applied_revision });

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  mf = new Miniflare({
    modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23',
    bindings: { JWT_SECRET: SECRET }, d1Databases: ['DB'],
  });
  db = await mf.getD1Database('DB');
  const migrations = readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`);
  for (const file of ['schema.sql', ...migrations]) {
    const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
    for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
  }
  for (const id of ['owner', 'stranger', 'partner', 'chief']) {
    await db.prepare("INSERT INTO accounts (id, email, password_hash, name, status) VALUES (?, ?, 'x', ?, 'approved')")
      .bind(id, `${id}@example.test`, id).run();
    await db.prepare("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, datetime('now', '+1 hour'))")
      .bind(createHash('sha256').update(`${id}-session`).digest('hex'), id).run();
  }
  await db.prepare("UPDATE accounts SET role = 'super_admin' WHERE id = 'chief'").run();
  // Tests that are not about locked categories switch them freely. 'partner' has them all locked.
  await db.prepare("UPDATE accounts SET unlocked_categories = ? WHERE id = 'owner'").bind(JSON.stringify(LOCKED)).run();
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
  const now = Date.now();
  const at = seconds => new Date(now - seconds * 1000).toISOString().slice(0, 19).replace('T', ' ');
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

test('the start page counts the last day, however the PC writes its times, and only the own PCs', async () => {
  const d = await newDevice('last-day');
  const seen = async who => (await call('GET', '/dashboard/stats', as(who))).body;
  const [mine, all, others] = [await seen('owner'), await seen('chief'), await seen('stranger')];
  const ago = minutes => new Date(Date.now() - minutes * 60000).toISOString();
  const logs = [ago(1438), ago(1438).slice(0, 19).replace('T', ' '), ago(1442), ago(1442).slice(0, 19).replace('T', ' ')];
  await call('POST', '/devices/logs', d.token, { logs: logs.map(timestamp => ({ event_type: 'blocked', timestamp })) });
  assert.deepEqual([(await seen('owner')).blocked_today - mine.blocked_today, (await seen('chief')).blocked_today - all.blocked_today], [2, 2]);
  assert.equal((await seen('stranger')).blocked_today, others.blocked_today);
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

test('hours say what opens in them, and a PC that does not know the choice never gets one it would not keep', async () => {
  const row = opens => ({ days: [1], start: 960, end: 1080, ...(opens && { opens }) });
  const d = await newDevice('hours');
  const change = (mode, ...schedules) => save(d.id, { settings: { mode, schedules } });
  const at = version => call('POST', '/devices/sync', d.token, { version });
  assert.equal((await change('all', row('list'), row('nothing'), row())).status, 200, 'not installed yet: setup brings the newest version');
  assert.deepEqual((await sync(d.token)).body.policy.schedules, [row('list'), row('nothing'), row()]);
  for (const wrong of ['everything', '', null, true, ['list']]) {
    assert.deepEqual([(await change('all', row(), { ...row(), opens: wrong })).status, (await call('POST', '/devices', as('owner'), { name: 'x', settings: { schedules: [{ ...row(), opens: wrong }] } })).status], [400, 400], String(wrong));
  }

  // What each released filter does in such hours, whatever was chosen.
  const does = { '0.4.0': { sites: 'list', kinds: 'list', all: 'list' }, '0.5.0': { sites: 'nothing', kinds: 'nothing', all: 'list' } };
  for (const [version, modes] of Object.entries(does)) {
    await at(version);
    for (const [mode, opens] of Object.entries(modes)) {
      assert.equal((await change(mode, row(), row(opens))).status, 200, `${version} ${mode} ${opens}`);
      const refused = await change(mode, row(opens === 'list' ? 'nothing' : 'list'));
      assert.deepEqual([refused.status, refused.body.error], [409, 'Needs filter version 0.5.1 for these hours. Update this PC first.'], `${version} ${mode}`);
    }
  }
  // Another mode would open the list, though "nothing" was chosen.
  assert.equal((await change('kinds', row('nothing'))).status, 200);
  assert.equal((await change('all', row('nothing'))).status, 409);
  await at('0.5.1');
  assert.equal((await change('all', row('nothing'))).status, 200);
  // The update was undone. Other changes still go through.
  await at('0.5.0');
  assert.equal((await save(d.id, { settings: { mode: 'all', schedules: [row('nothing')], safe_search: false } })).status, 200);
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
  assert.equal((await call('PUT', `/devices/${d.id}/pin`, as('owner'), { pin: '123456', pin_permissions: ['pause'] })).status, 200);
  const { policy } = (await sync(d.token)).body;
  const [scheme, salt, hash] = policy.pin_hash.split(':');
  assert.equal(scheme, 'sha512');
  assert.equal(hash, pbkdf2Sync('123456', Buffer.from(salt, 'base64'), 100000, 64, 'sha512').toString('base64'));
  assert.deepEqual(policy.pin_permissions, ['pause']);
});

test('another partner cannot control the device', async () => {
  const d = await newDevice('ownership');
  assert.equal((await call('POST', `/devices/${d.id}/pause`, as('stranger'), { minutes: 15 })).status, 403);
  assert.equal((await call('DELETE', `/devices/${d.id}/pause`, as('stranger'))).status, 403);
  assert.equal((await call('PUT', `/devices/${d.id}/pin`, as('stranger'), { pin: '123456' })).status, 403);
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

/** Asks for a site as the PC does. Without `minutes` it is a filter before 0.5.2. */
const askFor = async (d, domain, minutes) => (await call('POST', '/devices/unblock-request', d.token, { domain, minutes })).body.id;
const answer = (id, status, minutes, who = 'owner') => call('PUT', `/unblock-requests/${id}`, as(who), { status, minutes });
const requestRow = id => db.prepare('SELECT * FROM unblock_requests WHERE id = ?').bind(id).first();
const endsIn = async (id, seconds) => db.prepare("UPDATE unblock_requests SET open_until = strftime('%Y-%m-%dT%H:%M:%SZ', 'now', ?) WHERE id = ?").bind(`${seconds} seconds`, id).run();
const minutesLeft = until => Math.round((Date.parse(until) - Date.now()) / 60000);

test('a site is asked for and opened for one of five times only', async () => {
  const d = await newDevice('five-times');
  for (const minutes of [15, 60, 1440, 10080, 0]) {
    const id = await askFor(d, `t${minutes}.example`, minutes);
    assert.equal((await requestRow(id)).asked_minutes, minutes);
  }
  for (const minutes of [30, -15, 61, 1.5, '60', 'always', null, true, [60], 1e9]) {
    assert.equal((await call('POST', '/devices/unblock-request', d.token, { domain: 'wrong.example', minutes })).status, 400, `asked ${minutes}`);
    const id = await askFor(d, 't60.example', 60);
    assert.equal((await answer(id, 'approved', minutes)).status, 400, `approved ${minutes}`);
    assert.equal((await requestRow(id)).status, 'pending');
  }
});

test('the time counts from the approval, is the one the manager chose, and ends by itself', async () => {
  const d = await newDevice('for-a-time');
  const id = await askFor(d, 'hour.example', 10080);
  await db.prepare("UPDATE unblock_requests SET created_at = datetime('now', '-3 days') WHERE id = ?").bind(id).run();
  const before = (await sync(d.token)).body;
  assert.ok(Math.abs(Date.parse(before.time) - Date.now()) < 5000);
  assert.deepEqual([before.policy.whitelisted_domains, before.policy.site_ends], [[], []]);

  assert.equal((await answer(id, 'approved', 15)).status, 200);
  const open = (await sync(d.token)).body;
  const { open_until } = await requestRow(id);
  assert.equal(minutesLeft(open_until), 15, 'shorter than asked, and not from the request');
  assert.deepEqual([open.policy.whitelisted_domains, open.policy.site_ends], [['hour.example'], [{ site: 'hour.example', until: open_until }]]);
  assert.notEqual(open.revision, before.revision);
  await new Promise(done => setTimeout(done, 1100));
  assert.equal((await sync(d.token)).body.revision, open.revision, 'a sync in between changes nothing');
  assert.deepEqual((await call('GET', `/devices/${d.id}`, as('owner'))).body.approved_sites, [{ id, domain: 'hour.example', open_until }]);

  // Exactly at the end. A filter that knows no ends reads only the list, so it closes the site with this answer.
  await endsIn(id, '+0');
  const ended = (await sync(d.token)).body;
  assert.deepEqual([ended.policy.whitelisted_domains, ended.policy.site_ends, ended.revision], [[], [], before.revision]);
  assert.deepEqual((await call('GET', `/devices/${d.id}`, as('owner'))).body.approved_sites, []);
  assert.equal((await answer(id, 'revoked')).status, 409);
  assert.equal((await requestRow(id)).status, 'approved', 'it ended, nobody closed it');
});

test('an approval from before has no end, and a filter that asks for no time gets one only from the manager', async () => {
  const d = await newDevice('no-end');
  // As the server before 0.5.2 writes them.
  await db.prepare("INSERT INTO unblock_requests (id, device_id, domain, reason) SELECT 'before', ?, 'before.example', ''").bind(d.id).run();
  await db.prepare("UPDATE unblock_requests SET status = 'approved', reviewed_by = 'owner', reviewed_at = datetime('now', '-1 year') WHERE id = 'before'").run();
  const [plain, timed] = [await askFor(d, 'plain.example'), await askFor(d, 'timed.example')];
  assert.equal((await requestRow(plain)).asked_minutes, null);
  await answer(plain, 'approved');
  await answer(timed, 'approved', 60);
  const { policy } = (await sync(d.token)).body;
  assert.deepEqual(policy.whitelisted_domains, ['before.example', 'plain.example', 'timed.example']);
  assert.deepEqual(policy.site_ends.map(end => end.site), ['timed.example']);
});

test('the newer wish counts while a request waits, and changing it has a limit', async () => {
  const d = await newDevice('wishes');
  const id = await askFor(d, 'wish.example', 0);
  assert.equal(await askFor(d, 'wish.example', 15), id);
  assert.equal(await askFor(d, 'wish.example'), id);
  assert.equal((await requestRow(id)).asked_minutes, 15, 'a filter that says no time changes nothing');
  let last;
  for (let i = 0; i < 20; i++) last = await call('POST', '/devices/unblock-request', d.token, { domain: 'wish.example', minutes: i % 2 ? 15 : 60 });
  assert.equal(last.status, 429);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM unblock_requests WHERE device_id = ?').bind(d.id).first()).n, 1);
  // Without a time in the answer, as from a page that was open before the update: what was asked for.
  const other = await askFor(d, 'other.example', 60);
  await answer(other, 'approved');
  assert.equal(minutesLeft((await requestRow(other)).open_until), 60);
});

test('of two answers at the same moment the first counts', async () => {
  const d = await newDevice('two-answers');
  await save(d.id, { settings: { blacklisted_domains: ['twice.example'] } });
  for (let i = 0; i < 5; i++) {
    const id = await askFor(d, 'twice.example', 60);
    const answers = await Promise.all([answer(id, 'approved', 15), answer(id, 'denied'), answer(id, 'approved', 60)]);
    assert.deepEqual(answers.map(a => a.status).sort(), [200, 409, 409]);
    const row = await requestRow(id), first = answers.findIndex(a => a.status === 200);
    assert.deepEqual([row.status, row.open_until && minutesLeft(row.open_until)], [['approved', 15], ['denied', null], ['approved', 60]][first]);
    assert.equal((await answer(id, 'approved', 0)).status, 409, 'nor a later one');
    assert.equal((await requestRow(id)).open_until, row.open_until);
  }
  assert.deepEqual((await sync(d.token)).body.policy.blacklisted_domains, ['twice.example'], 'an answer that did not count changes no list');
});

test('a blocked site that opens for a time is blocked again afterwards', async () => {
  const d = await newDevice('blocked-again');
  await save(d.id, { settings: { blacklisted_domains: ['games.example', 'news.example'] } });
  const games = await askFor(d, 'games.example', 60);
  await answer(games, 'approved', 60);
  await answer(await askFor(d, 'news.example', 0), 'approved', 0);
  const lists = async () => { const { policy } = (await sync(d.token)).body; return [policy.whitelisted_domains, policy.blacklisted_domains]; };
  assert.deepEqual(await lists(), [['games.example', 'news.example'], ['games.example']]);
  await endsIn(games, '-1');
  assert.deepEqual(await lists(), [['news.example'], ['games.example']]);
});

test('a site can be asked for again while it is open, and the longest approval counts until it is ended', async () => {
  const d = await newDevice('again');
  const site = async () => { const { policy } = (await sync(d.token)).body; return [policy.whitelisted_domains.length, policy.site_ends.map(end => minutesLeft(end.until))]; };
  const first = await askFor(d, 'again.example', 1440);
  await answer(first, 'approved', 1440);
  const ended = await askFor(d, 'again.example', 15);
  assert.notEqual(ended, first);
  await answer(ended, 'approved', 15);
  assert.deepEqual(await site(), [1, [1440]]);
  await endsIn(ended, '-1');
  const longer = await askFor(d, 'again.example', 10080);
  await answer(longer, 'approved', 10080);
  assert.deepEqual(await site(), [1, [10080]]);

  assert.equal((await answer(longer, 'revoked')).status, 200);
  assert.deepEqual(await site(), [0, []], 'closed early, with every approval for this site');
  assert.deepEqual(await Promise.all([first, ended, longer].map(async id => (await requestRow(id)).status)), ['revoked', 'approved', 'revoked'], 'the one that was over stays as it was');

  // Someone who also puts the site on the list means always.
  await answer(await askFor(d, 'again.example', 15), 'approved', 15);
  await save(d.id, { settings: { whitelisted_domains: ['again.example'] } });
  assert.deepEqual(await site(), [1, []]);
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

/** What a PC says about its recovery code, and the hash it is told to keep. */
const recover = async (d, recovery_hash, recovery_used = false) => (await call('POST', '/devices/sync', d.token, { recovery_hash, recovery_used })).body.recovery_hash;
const showCode = (d, who = 'owner') => call('POST', `/devices/${d.id}/recovery-code`, as(who));
/** As agent/src/config/recovery.rs checks it. */
function fits(code, stored) {
  const [scheme, salt, hash] = stored.split(':');
  return scheme === 'sha512' && hash === pbkdf2Sync(code.replaceAll('-', ''), Buffer.from(salt, 'base64'), 100000, 64, 'sha512').toString('base64');
}

test('a PC gets the hash of its recovery code, and only its manager sees the code', async () => {
  const d = await newDevice('recovery'), other = await newDevice('recovery-other');
  const page = async () => (await call('GET', `/devices/${d.id}`, as('owner'))).body;
  assert.deepEqual([(await showCode(d)).status, (await page()).recovery_ready], [409, false]);
  assert.equal((await audited(d.id)).some(r => r.action === 'recovery_code_shown'), false);

  const hash = await recover(d, null);
  assert.equal(await recover(d, null), hash, 'the answer got lost');
  const early = (await showCode(d)).body;
  assert.ok(!early.confirmed && fits(early.code, hash));
  assert.equal(await recover(d, hash), hash);
  const { status, body } = await showCode(d);
  assert.deepEqual([status, body], [200, { code: early.code, confirmed: true }]);
  assert.match(body.code, /^([0-9A-HJKMNP-TV-Z]{4}-){4}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.notEqual(await recover(other, null), hash);

  assert.equal((await showCode(d, 'stranger')).status, 403);
  assert.equal((await call('POST', `/devices/${d.id}/recovery-code`, d.token)).status, 401);
  assert.equal((await call('POST', `/devices/${d.id}/recovery-code`)).status, 401);
  const seen = await page();
  assert.equal(seen.recovery_ready, true);
  assert.doesNotMatch(JSON.stringify([seen, (await call('GET', '/devices?limit=200', as('owner'))).body]), new RegExp(`${body.code.replaceAll('-', '')}|recovery_(code|hash|next|shown)`));
  const rows = (await audited(d.id)).filter(r => r.action === 'recovery_code_shown');
  assert.equal(rows.length, 2);
  assert.doesNotMatch(JSON.stringify(rows), new RegExp(body.code.slice(0, 9)));

  await call('DELETE', `/devices/${d.id}`, as('owner'));
  assert.equal((await showCode(d)).body.code, body.code, 'a removed PC can still be helped');
});

test('a PC that is updated from 0.4.0 keeps its settings and gets a recovery code at its next sync', async () => {
  const d = await newDevice('recovery-update');
  await save(d.id, { settings: { blacklisted_domains: ['news.example'], safe_search: false } });
  const old = (await call('POST', '/devices/sync', d.token, { version: '0.4.0' })).body;
  const now = (await call('POST', '/devices/sync', d.token, { version: '0.5.0', applied_revision: old.revision, recovery_hash: null, recovery_used: false })).body;
  assert.deepEqual(now.policy, old.policy);
  // A new revision, so that the PC takes over what the older filter did not know.
  assert.notEqual(now.revision, old.revision);
  assert.deepEqual([now.policy.blacklisted_domains, now.policy.safe_search], [['news.example'], false]);
  await recover(d, now.recovery_hash);
  const { code, confirmed } = (await showCode(d)).body;
  assert.ok(confirmed && fits(code, now.recovery_hash));
});

test('a used recovery code is replaced, and the page never shows one the PC may not have', async () => {
  const d = await newDevice('recovery-used');
  const first = await recover(d, null);
  await recover(d, first);
  const { code } = (await showCode(d)).body;
  const second = await recover(d, first, true);
  assert.notEqual(second, first);
  assert.equal(await recover(d, first, true), second, 'the PC did not get it yet, and is told the same again');
  assert.deepEqual((await showCode(d)).body, { code, confirmed: true });
  assert.equal(await recover(d, second), second);
  const now = (await showCode(d)).body;
  assert.ok(now.confirmed && now.code !== code && fits(now.code, second));
  const events = (await call('GET', `/devices/${d.id}/logs?event_type=uninstall_authorized`, as('owner'))).body;
  assert.deepEqual(events.map(e => JSON.parse(e.details).message), ['With the recovery code']);
  // A PC that lost its hash, or was set up from an old copy, gets a new one.
  const third = await recover(d, null);
  assert.ok(third && third !== second);
});

test('a recovery code that was looked at is replaced after an hour, once the PC is online', async () => {
  const d = await newDevice('recovery-shown');
  const first = await recover(d, null);
  await recover(d, first);
  await showCode(d);
  const looked = minutes => db.prepare('UPDATE devices SET recovery_shown_at = ? WHERE id = ?').bind(new Date(Date.now() - minutes * 60000).toISOString(), d.id).run();
  await looked(59);
  assert.equal(await recover(d, first), first);
  await looked(61);
  const second = await recover(d, first);
  assert.notEqual(second, first);
  assert.equal(await recover(d, second), second);
  assert.equal(await recover(d, second), second, 'replaced once, not at every sync');
});

test('a partner cannot turn a locked category off, and a super admin can', async () => {
  const add = (settings, who = 'partner') => call('POST', '/devices', as(who), { name: 'Study PC', settings });
  for (const c of LOCKED) {
    const { status, body } = await add({ categories: without(c) });
    assert.equal(status, 403, c);
    assert.equal(body.error, `Locked. Only the owner can turn this off: ${c === 'Proxy' ? 'VPNs and proxies' : c}.`);
  }
  for (const categories of [[], null, 'Adult']) assert.equal((await add({ categories })).status, 403);
  assert.equal((await add({ categories: without('Adult') }, 'chief')).status, 201);
  assert.equal((await add({ categories: [...LOCKED, 'Gaming'] })).status, 201);

  // A PC without a saved list uses the defaults, so they are on.
  const { id } = (await add()).body;
  const put = (categories, who = 'partner', more = {}) => save(id, { settings: { categories, ...more } }, who);
  const shown = async (who = 'partner') => (await call('GET', `/devices/${id}`, as(who))).body;
  assert.deepEqual([(await shown()).locked_categories, (await shown('chief')).locked_categories], [LOCKED, []]);
  const refused = await put(without('Adult', 'Drugs'), 'partner', { safe_search: false });
  assert.deepEqual([refused.status, refused.body.error], [403, 'Locked. Only the owner can turn this off: Adult, Drugs.']);
  assert.deepEqual([(await shown()).settings.categories, (await shown()).settings.safe_search], [LOCKED, undefined], 'nothing of it is saved');
  assert.equal((await put([...LOCKED, 'Gaming'])).status, 200);
  assert.equal((await put(LOCKED)).status, 200, 'the others are not locked');
  assert.equal((await save(id, { settings: { safe_search: false } })).status, 403, 'not their PC');
  assert.equal((await save(id, { settings: { safe_search: false } }, 'partner')).status, 200, 'without a list the defaults stay on');

  // The super admin turned one off. The partner can still save, and turn it on, but not off again.
  assert.equal((await put(without('Dating'), 'chief')).status, 200);
  assert.deepEqual((await shown()).locked_categories, without('Dating'));
  assert.equal((await put(without('Dating'), 'partner', { safe_search: false })).status, 200);
  assert.equal((await put(LOCKED)).status, 200);
  assert.equal((await put(without('Dating'))).status, 403);
});

test('a super admin chooses which categories a partner can turn off', async () => {
  const allow = (unlocked, who = 'chief', id = 'partner') => call('PUT', `/partners/${id}/categories`, as(who), { unlocked });
  const mine = async () => (await call('GET', '/account/profile', as('partner'))).body.locked_categories;
  const { id } = (await call('POST', '/devices', as('partner'), { name: 'Office PC' })).body;
  const put = categories => save(id, { settings: { categories } }, 'partner');
  assert.deepEqual(await mine(), LOCKED);
  assert.deepEqual((await call('GET', '/account/profile', as('chief'))).body.locked_categories, []);

  assert.equal((await allow(LOCKED, 'partner')).status, 403);
  assert.equal((await allow([], 'chief', 'chief')).status, 400, 'not a partner');
  assert.equal((await allow([], 'chief', 'nobody')).status, 404);
  for (const wrong of [['Adult', 'Everything'], ['Gaming'], 'Adult', undefined, [['Adult']]]) assert.equal((await allow(wrong)).status, 400, String(wrong));
  assert.deepEqual(await mine(), LOCKED);

  assert.equal((await allow(['Drugs', 'Dating', 'Drugs'])).status, 200);
  assert.deepEqual(await mine(), without('Drugs', 'Dating'));
  const listed = (await call('GET', '/partners?status=approved', as('chief'))).body.find(p => p.id === 'partner');
  assert.deepEqual(listed.unlocked_categories, ['Drugs', 'Dating']);
  assert.equal((await put(without('Dating'))).status, 200);
  assert.equal((await put(without('Dating', 'Adult'))).status, 403);

  // Taking it back turns nothing on, and no more can be turned off.
  assert.equal((await allow([])).status, 200);
  assert.deepEqual((await call('GET', `/devices/${id}`, as('partner'))).body.settings.categories, without('Dating'));
  assert.equal((await put(without('Dating', 'Drugs'))).status, 403);
  assert.equal((await put(without('Dating'))).status, 200);
  assert.deepEqual((await audited('partner')).map(r => [r.action, r.details]), [
    ['partner_categories_changed', 'partner@example.test can turn off: Drugs, Dating'],
    ['partner_categories_changed', 'partner@example.test can turn off: none'],
  ]);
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
  // Only a PC with a running filter can update.
  for (const d of [a, b, c]) await call('POST', '/devices/sync', d.token, { version: '0.5.0' });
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
  const { results } = await db.prepare("SELECT action FROM audit_log WHERE target_id = ? AND action LIKE 'watch_only%' ORDER BY rowid").bind(d.id).all();
  assert.deepEqual(results.map(r => r.action), ['watch_only_on', 'watch_only_off']);
});

test('watch-only turned on again counts as confirmed only when the PC says it blocks nothing', async () => {
  const d = await newDevice('watch-again');
  const report = body => call('POST', '/devices/sync', d.token, { version: '0.5.0', problems: [], ...body });
  const turn = watch_only => call('PUT', `/devices/${d.id}`, as('owner'), { watch_only });
  const confirmed = async () => (await call('GET', `/devices/${d.id}`, as('owner'))).body.policy_applied;
  await report({});
  await turn(true);
  const { revision } = (await report({})).body;
  await report({ applied_revision: revision, unprotected: true });
  assert.equal(await confirmed(), true);

  // The PC cannot reach us any more and ends the mode. Meanwhile the manager turns it off and on.
  await turn(false);
  await turn(true);
  assert.equal(await confirmed(), false, 'the PC has said nothing since');
  assert.equal((await report({ applied_revision: revision, unprotected: false })).body.revision, revision);
  assert.equal(await confirmed(), false, 'the same revision, but it blocks');
  await report({ applied_revision: revision, unprotected: true });
  assert.equal(await confirmed(), true);
  // Saying it twice asks for nothing new.
  await turn(true);
  assert.equal(await confirmed(), true);
});

test('full internet block is off unless turned on, checked on the server, and never together with watch-only', async () => {
  const d = await newDevice('full-block');
  await call('POST', '/devices/sync', d.token, { version: '0.5.0' });
  const policy = async () => (await sync(d.token)).body.policy;
  assert.deepEqual([(await policy()).full_block, (await policy()).allowed_programs], [false, []]);

  const names = ['C:\\Office\\WinWord.EXE', 'winword', 'notepad.exe'];
  assert.equal((await save(d.id, { settings: { full_block: true, allowed_programs: names } })).status, 200);
  assert.deepEqual([(await policy()).full_block, (await policy()).allowed_programs], [true, ['winword.exe', 'notepad.exe']]);
  const list = (await call('GET', '/devices', as('owner'))).body;
  assert.equal(list.find(row => row.id === d.id).full_block, true);

  for (const settings of [{ full_block: 'yes' }, { allowed_programs: 'winword.exe' }, { allowed_programs: ['a?b.exe'] }, { allowed_programs: [''] },
    { allowed_programs: [7] }, { allowed_programs: Array.from({ length: 201 }, (_, n) => `p${n}.exe`) }]) {
    assert.equal((await save(d.id, { settings })).status, 400, JSON.stringify(settings).slice(0, 60));
  }
  const put = body => call('PUT', `/devices/${d.id}`, as('owner'), body);
  assert.equal((await put({ watch_only: true })).status, 400, 'watch-only while the block is on');
  assert.deepEqual([(await policy()).full_block, (await policy()).watch_only], [true, false]);
  await save(d.id, { settings: { full_block: false } });
  assert.equal((await put({ watch_only: true })).status, 200);
  assert.equal((await save(d.id, { settings: { full_block: true } })).status, 400, 'the block while watch-only is on');
  assert.equal((await call('POST', '/devices', as('owner'), { name: 'Both', settings: { full_block: true, watch_only: true } })).status, 400);

  // Two changes at the same moment can still leave both. The stricter one counts.
  await db.prepare(`UPDATE devices SET settings = '{"full_block":true,"watch_only":true}' WHERE id = ?`).bind(d.id).run();
  assert.deepEqual([(await policy()).full_block, (await policy()).watch_only], [true, false]);
  const { results } = await db.prepare("SELECT action FROM audit_log WHERE target_id = ? AND action LIKE 'full_block%' ORDER BY rowid").bind(d.id).all();
  assert.deepEqual(results.map(r => r.action), ['full_block_on', 'full_block_off']);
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

test('the server, the dashboard and the agent know the same categories', async () => {
  const read = path => readFileSync(new URL(path, import.meta.url), 'utf8');
  const { CATEGORIES } = await loadPresets();
  const names = Object.keys(CATEGORIES);
  const enumText = read('../../agent/src/config/mod.rs').match(/pub enum FilterCategory \{([^}]*)\}/)[1].replace(/\/\/.*/g, '');
  const reasons = ['OffHours', 'NotListed', 'BlockedByManager', 'Unknown', 'FullBlock'];
  assert.deepEqual([...names].sort(), enumText.match(/\w+/g).filter(name => !reasons.includes(name)).sort());
  const d = await newDevice('every category');
  await save(d.id, { settings: { categories: names } });
  assert.deepEqual((await sync(d.token)).body.policy.categories, names);
});

test('settings with the old category for video and music block both, also after saving again', async () => {
  const d = await newDevice('video and music');
  await save(d.id, { settings: { categories: ['Streaming', 'Adult', 'Music'] } });
  assert.deepEqual((await sync(d.token)).body.policy.categories, ['Videos', 'Music', 'Adult']);
  const { settings } = (await call('GET', `/devices/${d.id}`, as('owner'))).body;
  await save(d.id, { settings });
  assert.deepEqual((await sync(d.token)).body.policy.categories, ['Videos', 'Music', 'Adult']);
});

test('the server, the dashboard and the agent know the same modes', async () => {
  const { MODES } = await loadPresets();
  const enumText = readFileSync(new URL('../../agent/src/config/mod.rs', import.meta.url), 'utf8').match(/pub enum Mode \{([^}]*)\}/)[1];
  assert.deepEqual(Object.keys(MODES), enumText.replace(/\/\/.*/g, '').match(/\b[A-Z]\w+/g).map(name => name.toLowerCase()));
  for (const mode of Object.keys(MODES)) {
    const d = await newDevice(`mode ${mode}`);
    await save(d.id, { settings: { mode, whitelist_only: mode === 'all' } });
    const { policy } = (await sync(d.token)).body;
    assert.deepEqual([policy.mode, policy.whitelist_only], [mode, mode !== 'all'], 'an older filter is too strict, never open');
  }
});

test('settings from before there were modes keep their meaning, and a blocked kind is never allowed', async () => {
  const d = await newDevice('before modes');
  const now = async settings => { await save(d.id, { settings }); return (await sync(d.token)).body.policy; };
  assert.equal((await now({})).mode, 'all');
  assert.equal((await now({ whitelist_only: true })).mode, 'sites');
  assert.equal((await call('GET', `/devices/${d.id}`, as('owner'))).body.settings.mode, 'sites');
  assert.equal((await now({ mode: 'open', whitelist_only: true })).mode, 'sites', 'a mode nobody knows');
  const kinds = await now({ mode: 'kinds', categories: ['Adult', 'News'], allowed_categories: ['Education', 'News', 'Education', 'Nonsense'] });
  assert.deepEqual([kinds.categories, kinds.allowed_categories], [['Adult', 'News'], ['Education']]);
});

test('a partner cannot allow a locked category, unless the owner already did', async () => {
  const settings = { mode: 'kinds', categories: without('Dating'), allowed_categories: ['News', 'Dating'] };
  const refused = await call('POST', '/devices', as('partner'), { name: 'kinds', settings: { ...settings, categories: LOCKED, allowed_categories: ['News'] } });
  assert.equal(refused.status, 201, 'what is not locked can be allowed');
  const { id } = refused.body;
  await db.prepare('UPDATE devices SET settings = ? WHERE id = ?').bind(JSON.stringify({ mode: 'kinds', categories: without('Dating') }), id).run();
  const put = async next => call('PUT', `/devices/${id}`, as('partner'), {
    settings: next, settings_revision: (await call('GET', `/devices/${id}`, as('partner'))).body.settings_revision });
  const answer = await put(settings);
  assert.deepEqual([answer.status, answer.body.error], [403, 'Locked. Only the owner can allow this: Dating.']);
  await db.prepare('UPDATE devices SET settings = ? WHERE id = ?').bind(JSON.stringify(settings), id).run();
  assert.equal((await put({ ...settings, safe_search: false })).status, 200);
});

test('the work preset opens work sites that a list of social media, videos or dating names', async () => {
  const { PRESETS } = await loadPresets();
  const { settings, sites } = PRESETS.work;
  for (const site of ['linkedin.com', 'licdn.com', 'slack.com', 'teams.microsoft.com', 'zoom.us', 'youtube.com', 'whatsapp.com']) assert.ok(sites.includes(site), site);
  for (const open of ['Webmail', 'Ai', 'FileSharing', 'RemoteControl', 'News', 'Shopping', 'Money', 'Chat', 'Jobs']) assert.ok(!settings.categories.includes(open), open);
  for (const closed of ['SocialMedia', 'Videos', 'Gaming', 'Dating', 'Adult', 'Gambling']) assert.ok(settings.categories.includes(closed), closed);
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
    assert.deepEqual([policy.strict_udp, policy.only_installed], name === 'child' ? [true, true] : [false, false], name);
    assert.equal(policy.mode, { child: 'sites', teen: 'kinds', adult: 'all', work: 'all' }[name], name);
    assert.deepEqual(policy.allowed_categories, preset.settings.allowed_categories, `${name} allows nothing that it also blocks`);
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
  await call('PUT', `/devices/${d.id}/pin`, as('owner'), { pin: '123456', pin_permissions: ['pause', 'uninstall', 'whitelist'] });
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

test('only installed programs go online: the choice reaches the PC, an older PC is refused, and nonsense too', async () => {
  const d = await newDevice('programs'), policy = async () => (await sync(d.token)).body.policy;
  assert.deepEqual([(await policy()).only_installed, (await policy()).online_programs], [false, []], 'off on every PC until someone turns it on');
  const chat = { program: 'chat.exe', publisher: 'Chat Company Inc.' };
  for (const version of ['0.4.0', '0.5.0', '0.5.1']) {
    await call('POST', '/devices/sync', d.token, { version });
    const refused = await save(d.id, { settings: { only_installed: true } });
    assert.deepEqual([refused.status, refused.body.error], [409, 'Needs filter version 0.5.2. Update this PC first.'], version);
    assert.equal((await save(d.id, { settings: { online_programs: [chat] } })).status, 200, 'a list alone changes nothing there');
  }
  await call('POST', '/devices/sync', d.token, { version: '0.5.2' });
  assert.equal((await save(d.id, { settings: { only_installed: true, online_programs: [chat, { ...chat, program: 'CHAT.EXE' }, { ...chat, extra: 1 }] } })).status, 200);
  assert.deepEqual([(await policy()).only_installed, (await policy()).online_programs], [true, [chat]]);

  for (const settings of [
    { only_installed: 'yes' }, { online_programs: 'chat.exe' }, { online_programs: ['chat.exe'] }, { online_programs: [{ program: 'chat.exe' }] },
    { online_programs: [{ program: 'C:\\chat.exe', publisher: 'x' }] }, { online_programs: [{ program: '', publisher: 'x' }] }, { online_programs: [{ program: 'chat.exe', publisher: '' }] },
    { online_programs: [{ program: 'chat.exe', publisher: 'x'.repeat(201) }] }, { online_programs: Array.from({ length: 201 }, (_, i) => ({ program: `${i}.exe`, publisher: 'x' })) },
  ]) {
    const why = JSON.stringify(settings).slice(0, 80);
    assert.equal((await save(d.id, { settings })).status, 400, why);
    assert.equal((await call('POST', '/devices', as('owner'), { name: 'wrong', settings })).status, 400, why);
  }
  // Stored by some other way, it still does not reach the PC.
  await db.prepare(`UPDATE devices SET settings = '{"only_installed":"yes","online_programs":[{"program":"a.exe"},7,null]}' WHERE id = ?`).bind(d.id).run();
  assert.deepEqual([(await policy()).only_installed, (await policy()).online_programs], [false, []]);
});

test('a PC can say that the rules for programs are not in place', async () => {
  const d = await newDevice('programs-problem');
  await call('POST', '/devices/sync', d.token, { version: '0.5.2', problems: ['programs', 'made up'] });
  assert.deepEqual((await call('GET', `/devices/${d.id}`, as('owner'))).body.reported.problems, ['programs']);
});

const audited = async id => (await db.prepare('SELECT action, details FROM audit_log WHERE target_id = ? ORDER BY rowid').bind(id).all()).results;

test('setup that was closed after using its key can go on with the token it chose', async () => {
  const { body: created } = await call('POST', '/devices', as('owner'), { name: 'half-installed' });
  const device_token = 'a1'.repeat(32), ask = more => call('POST', '/devices/activate', null, { activation_key: created.activation_key, ...more });
  const first = await ask({ device_token });
  assert.equal(first.body.device_token, device_token);
  assert.deepEqual(await ask({ device_token }), first);
  assert.equal((await ask({ device_token: 'b2'.repeat(32) })).status, 404, 'the key itself still works once');
  assert.equal((await ask({ device_token: 'short' })).status, 404);
  assert.equal((await sync(device_token)).status, 200);
});

test('an event sent twice counts once', async () => {
  const [d, other] = [await newDevice('twice'), await newDevice('twice-other')];
  const id = 'cd'.repeat(16), send = (token, logs) => call('POST', '/devices/logs', token, { logs });
  for (let i = 0; i < 2; i++) assert.equal((await send(d.token, [{ id, event_type: 'blocked', details: '{"domain":"x.example"}' }])).body.received, 1);
  await send(other.token, [{ id, event_type: 'blocked' }]);
  await send(d.token, [{ event_type: 'blocked' }, { event_type: 'blocked' }]);
  const count = async x => (await call('GET', `/devices/${x.id}/logs?event_type=blocked`, as('owner'))).body.length;
  assert.deepEqual([await count(d), await count(other)], [3, 1]);
});

test('a restart does not swallow the commands behind it', async () => {
  const d = await newDevice('restart-queue');
  const take = async () => (await call('POST', '/devices/sync', d.token, { take_commands: true })).body.commands.map(c => c.command);
  for (const line of ['status', 'restart-filter', 'network', 'restart-pc', 'events']) await call('POST', `/devices/${d.id}/commands`, as('owner'), { line });
  assert.deepEqual([await take(), await take(), await take(), await take()], [['status', 'restart-filter'], ['network', 'restart-pc'], ['events'], []]);
});

test('PINs and longest pauses follow one rule everywhere', async () => {
  const d = await newDevice('pin-rule');
  const set = async body => (await call('PUT', `/devices/${d.id}/pin`, as('owner'), body)).status;
  const add = async body => (await call('POST', '/devices', as('owner'), { name: 'pin-rule-2', ...body })).status;
  for (const [pin, good] of [['123', 0], ['1234', 0], ['12345', 0], ['123456', 1], ['12345678', 1], ['123456789', 0], ['12a4', 0]]) {
    assert.deepEqual([await set({ pin }), await add({ pin })], good ? [200, 201] : [400, 400], pin);
  }
  for (const [max_pause_minutes, good] of [[-1, 0], [0, 1], [1, 1], [120, 1], [121, 1], [1440, 1], [1441, 0], [1.5, 0]]) {
    assert.deepEqual([await set({ max_pause_minutes }), await add({ max_pause_minutes })], good ? [200, 201] : [400, 400], String(max_pause_minutes));
  }
});

test('a PC without a filter cannot be paused, and old filters cannot get settings they do not know', async () => {
  const d = await newDevice('old');
  const pause = () => call('POST', `/devices/${d.id}/pause`, as('owner'), { minutes: 15 });
  assert.equal((await pause()).status, 409);
  await call('POST', '/devices/sync', d.token, { version: '0.4.0' });
  assert.equal((await pause()).status, 201);
  assert.equal((await save(d.id, { settings: { strict_udp: true } })).status, 409);
  assert.equal((await save(d.id, { settings: { allow_work_tools: true } })).status, 409);
  assert.equal((await save(d.id, { settings: { safe_search: false } })).status, 200);
  await call('POST', '/devices/sync', d.token, { version: '0.5.0' });
  assert.equal((await save(d.id, { settings: { strict_udp: true } })).status, 200);
});

test('the audit log says who changed what on a PC, without secrets', async () => {
  const d = await newDevice('audited');
  await sync(d.token);
  await save(d.id, { settings: { blacklisted_domains: ['x.example'] } });
  await call('PUT', `/devices/${d.id}/pin`, as('owner'), { pin: '482100' });
  const { code } = (await call('POST', `/devices/${d.id}/uninstall-code`, as('owner'))).body;
  await call('DELETE', `/devices/${d.id}`, as('owner'));
  await call('POST', `/devices/${d.id}/restore`, as('owner'));
  const rows = await audited(d.id);
  assert.deepEqual(rows.map(r => r.action), ['device_added', 'settings_changed', 'pin_changed', 'uninstall_code_created', 'device_removed', 'device_restored']);
  const change = JSON.parse(rows[1].details);
  assert.deepEqual([change.name, change.changed], ['audited', ['blacklisted_domains']]);
  assert.match(change.revision, /^[0-9a-f]{12}$/);
  assert.doesNotMatch(JSON.stringify(rows), new RegExp(`482100|${code}`));
});

test('removing a PC keeps it linked, and only its manager can delete it for good', async () => {
  const d = await newDevice('retired');
  const remove = (who, body) => call('DELETE', `/devices/${d.id}`, as(who), body);
  const listed = async (path = '/devices') => (await call('GET', path, as('owner'))).body.some(x => x.id === d.id);
  assert.equal((await remove('stranger')).status, 403);
  assert.equal((await call('POST', `/devices/${d.id}/restore`, as('stranger'))).status, 403);
  assert.equal((await remove('owner', { forever: true, name: 'retired' })).status, 409, 'not in one step');
  assert.equal((await remove('owner')).status, 200);
  assert.deepEqual([await listed(), await listed('/devices?removed=1')], [false, true]);
  assert.equal((await sync(d.token)).status, 200);
  assert.equal((await call('POST', `/devices/${d.id}/uninstall-code`, as('owner'))).status, 201);
  assert.equal((await remove('owner', { forever: true, name: 'other' })).status, 400);
  assert.equal((await remove('owner', { forever: true, name: 'retired' })).status, 200);
  assert.equal((await sync(d.token)).status, 401);
});

test('the list of PCs comes in pages and without their settings', async () => {
  const devices = await call('GET', '/devices?limit=2', as('owner'));
  assert.equal(devices.body.length, 2);
  assert.equal(devices.body[0].settings, undefined);
  assert.equal(devices.body[0].token_hash, undefined);
});

test('only partner accounts can be denied, suspended or activated, and every decision is recorded', async () => {
  for (const [id, role, status] of [['boss', 'super_admin', 'approved'], ['boss2', 'super_admin', 'approved'], ['helper', 'it_partner', 'pending']]) {
    await db.prepare("INSERT INTO accounts (id, email, password_hash, name, role, status) VALUES (?, ?, 'x', 'Casey Morgan', ?, ?)").bind(id, `${id}@example.test`, role, status).run();
  }
  await db.prepare("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, 'boss', datetime('now', '+1 hour'))")
    .bind(createHash('sha256').update('boss-session').digest('hex')).run();
  const put = (id, what) => call('PUT', `/partners/${id}/${what}`, as('boss'));
  const status = async id => (await db.prepare('SELECT status FROM accounts WHERE id = ?').bind(id).first()).status;
  for (const what of ['approve', 'deny', 'suspend', 'activate']) assert.equal((await put('boss2', what)).status, 400, what);
  assert.equal(await status('boss2'), 'approved');
  for (const [what, now] of [['approve', 'approved'], ['suspend', 'suspended'], ['activate', 'approved'], ['deny', 'denied']]) {
    assert.equal((await put('helper', what)).status, 200);
    assert.equal(await status('helper'), now);
  }
  assert.deepEqual((await audited('helper')).map(r => r.action), ['partner_approved', 'partner_suspended', 'partner_activated', 'partner_denied']);
});

test('one PC cannot flood the server with requests or events', async () => {
  const d = await newDevice('flood');
  const ask = domain => call('POST', '/devices/unblock-request', d.token, { domain });
  for (let i = 0; i < 20; i++) assert.equal((await ask(`site${i}.example`)).status, 201);
  assert.equal((await ask('one-more.example')).status, 429);
  assert.equal((await ask('site3.example')).status, 200, 'one that is already waiting is not a new one');

  const send = logs => call('POST', '/devices/logs', d.token, { logs });
  const event = { event_type: 'blocked', details: 'x'.repeat(9000) };
  assert.equal((await send(Array(400).fill({ event_type: 'blocked' }))).status, 200, 'what the agent sends at most');
  assert.equal((await send(Array(1001).fill({ event_type: 'blocked' }))).status, 413);
  assert.equal((await send(Array(300).fill(event))).status, 413);
  assert.equal((await send([{ event_type: 5 }])).status, 400);
  assert.equal((await send([event])).status, 200);
  const { n } = await db.prepare('SELECT MAX(LENGTH(details)) AS n FROM activity_log WHERE device_id = ?').bind(d.id).first();
  assert.equal(n, 4000);
});

test('only a super admin is told who manages a PC: the name, or the email address without one', async () => {
  const d = await newDevice('managed');
  const seen = async who => (await call('GET', '/devices?limit=200', as(who))).body.find(row => row.id === d.id);
  assert.deepEqual([(await seen('chief')).manager, (await seen('chief')).managed_by], ['owner', 'owner']);
  assert.equal('manager' in await seen('owner'), false);
  await db.prepare("UPDATE accounts SET name = ' ' WHERE id = 'owner'").run();
  assert.equal((await seen('chief')).manager, 'owner@example.test');
  await db.prepare("UPDATE accounts SET name = 'owner' WHERE id = 'owner'").run();
});
