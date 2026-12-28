// The overview and the activity search: the API, and the real pages in Chrome against the real Worker and database.
import { test, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { Miniflare, Response } from 'miniflare';
import { chromium } from 'playwright-core';

const root = new URL('..', import.meta.url);
const dashboard = new URL('../dashboard/', root);
const TYPES = { html: 'text/html', js: 'text/javascript', css: 'text/css' };
let mf, db, base, browser, context, errors = [], count = 0;

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  mf = new Miniflare({
    modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23', d1Databases: ['DB'], port: 0,
    serviceBindings: {
      ASSETS: request => {
        const name = new URL(request.url).pathname.slice(1);
        const file = new URL(name, dashboard);
        return existsSync(file) && name ? new Response(readFileSync(file), { headers: { 'Content-Type': TYPES[name.split('.').pop()] ?? 'application/octet-stream' } })
          : new Response('', { status: 404 });
      },
    },
  });
  base = `http://localhost:${(await mf.ready).port}`;
  db = await mf.getD1Database('DB');
  for (const file of ['schema.sql', ...readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`)]) {
    const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
    for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
  }
  browser = await chromium.launch({ channel: 'chrome' });
});
after(async () => { await browser?.close(); await mf?.dispose(); });
afterEach(async () => {
  await context?.close();
  context = null;
  assert.deepEqual(errors.splice(0), []);
});

const hash = text => createHash('sha256').update(text).digest('hex');

/** A manager with a session. Each test has its own, so it sees only its own PCs. */
async function manager(role = 'it_partner') {
  const id = `m${++count}`;
  await db.prepare("INSERT INTO accounts (id, email, password_hash, name, status, role) VALUES (?, ?, 'x', 'Avery Lane', 'approved', ?)").bind(id, `${id}@example.test`, role).run();
  await db.prepare("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, datetime('now', '+1 hour'))").bind(hash(`${id}-session`), id).run();
  return id;
}

/** A PC that was seen now and has its settings. `more` replaces columns. */
async function pc(who, name, more = {}) {
  const id = `pc${++count}`;
  const row = { id, device_id: `dev-${id}`, name, managed_by: who, token_hash: hash(`${id}-token`), agent_version: '0.5.0', applied_revision: 'r', last_heartbeat: ago(0), ...more };
  await db.prepare(`INSERT INTO devices (${Object.keys(row)}) VALUES (${Object.keys(row).map(() => '?')})`).bind(...Object.values(row)).run();
  return id;
}

async function api(who, path, method = 'GET', body) {
  const res = await fetch(`${base}/api${path}`, { method, body: body && JSON.stringify(body), headers: { 'X-Filter-Dashboard': '1', Cookie: `__Host-session=${who}-session` } });
  return { status: res.status, body: await res.json(), total: Number(res.headers.get('X-Total-Count')) };
}

/** Through the real upload, as a PC does it. */
async function upload(id, ...logs) {
  const res = await fetch(`${base}/api/devices/logs`, { method: 'POST', headers: { Authorization: `Bearer ${id}-token` }, body: JSON.stringify({ logs }) });
  assert.equal(res.status, 200);
}
const site = (domain, category = 'Adult', timestamp = ago(1), event_type = 'blocked') => ({ event_type, timestamp, details: JSON.stringify({ domain, category }) });
/** SQLite's way to write a time, which is what a PC sends. */
const ago = minutes => new Date(Date.now() - minutes * 60000).toISOString().slice(0, 19).replace('T', ' ');
const seconds = minutesAgo => Math.floor(Date.now() / 1000) - minutesAgo * 60;

async function open(who, address, width = 1366) {
  context ??= await browser.newContext({ viewport: { width, height: 900 }, acceptDownloads: true });
  await context.addCookies([{ name: '__Host-session', value: `${who}-session`, url: base.replace('http:', 'https:'), secure: true, httpOnly: true, sameSite: 'Strict' }]);
  context.setDefaultTimeout(8000);
  const page = await context.newPage();
  page.on('pageerror', e => errors.push(String(e)));
  await page.goto(`${base}/admin/${address}`);
  return page;
}
/** Like waitForFunction, which the pages' own policy forbids. */
async function until(page, check, arg) {
  for (const end = Date.now() + 8000; !await page.evaluate(check, arg);) {
    if (Date.now() > end) throw new Error(`Never happened: ${check}`);
    await page.waitForTimeout(50);
  }
}
const rows = page => page.locator('#log-list .log-what').allTextContents();
const settle = async page => { await page.waitForLoadState('networkidle'); await until(page, () => document.getElementById('log-list').getAttribute('aria-busy') === 'false'); };

test('no number, name or event of another partner comes out', async () => {
  const [avery, blake, owner] = [await manager(), await manager(), await manager('super_admin')];
  const id = await pc(avery, 'Private PC');
  await upload(id, site('secret.example'));
  await db.prepare("INSERT INTO unblock_requests (id, device_id, domain) VALUES (?, ?, 'secret.example')").bind(`q-${id}`, id).run();
  await db.prepare("INSERT INTO problem_reports (id, device_id, kind, created_at) VALUES (?, ?, 'other', ?)").bind(`r-${id}`, id, ago(1)).run();
  const see = async who => {
    const all = await api(who, '/dashboard/overview');
    const blocked = (await api(who, `/dashboard/blocked?edges=${seconds(60)},${seconds(-1)}`)).body;
    const logs = await api(who, '/logs?q=secret.example'), direct = await api(who, `/logs?device_id=${id}`), file = await api(who, `/logs/export?device_id=${id}`);
    return [all.body.pcs.filter(p => p.id === id).length, all.body.requests.count, all.body.reports.count, blocked.total[0], Object.keys(blocked.pcs).length, blocked.sites.length, blocked.categories.length,
      logs.body.length, logs.total, direct.body.length, direct.total, file.body.logs.length, file.body.total];
  };
  assert.deepEqual(await see(blake), Array(13).fill(0));
  assert.deepEqual(await see(avery), Array(13).fill(1));
  assert.deepEqual(await see(owner), Array(13).fill(1));
  for (const path of ['/dashboard/overview', '/dashboard/blocked', '/logs', '/logs/export']) assert.equal((await fetch(`${base}/api${path}`)).status, 401, path);
});

test('blocked lookups are counted between the asked times, in whichever format the PC wrote them', async () => {
  const who = await manager(), a = await pc(who, 'Study PC'), b = await pc(who, 'Office PC');
  const day = Date.UTC(2026, 4, 1) / 1000, at = s => new Date((day + s) * 1000).toISOString();
  await upload(a, site('one.example', 'Adult', at(0)), site('one.example', 'Adult', at(0).slice(0, 19).replace('T', ' ')), site('two.example', 'Gaming', at(3599)),
    site('two.example', 'Gaming', at(3600)), site('late.example', 'Adult', at(7200)), site('watch.example', 'Adult', at(10), 'would_block'), { event_type: 'pause', details: 'Paused', timestamp: at(20) });
  await upload(b, site('one.example', 'BlockedByManager', at(4000).slice(0, 19).replace('T', ' ')), { event_type: 'blocked', details: 'not JSON', timestamp: at(5) });
  const { body } = await api(who, `/dashboard/blocked?edges=${day},${day + 3600},${day + 7200}`);
  assert.deepEqual(body.total, [4, 2]);
  assert.deepEqual(body.pcs, { [a]: [3, 1], [b]: [1, 1] });
  assert.deepEqual(body.sites, [{ site: 'one.example', n: 3 }, { site: 'two.example', n: 2 }]);
  assert.deepEqual(body.categories, [{ category: 'Adult', n: 2 }, { category: 'Gaming', n: 2 }, { category: null, n: 1 }, { category: 'BlockedByManager', n: 1 }].sort((x, y) => y.n - x.n || (x.category ?? '').localeCompare(y.category ?? '')));
});

test('nobody can ask for more than 31 days at once', async () => {
  const who = await manager(), now = seconds(0), day = 86400;
  const status = async path => (await api(who, path)).status;
  const edges = (n, step) => Array.from({ length: n }, (_, i) => now - (n - 1 - i) * step).join();
  assert.equal(await status(`/dashboard/blocked?edges=${edges(32, day)}`), 200);
  for (const bad of [edges(33, 60), edges(2, 32 * day), '', '5', '5,x', `${now},${now - 60}`, '1,1e99']) assert.equal(await status(`/dashboard/blocked?edges=${bad}`), 400, bad);
  const iso = daysAgo => new Date((now - daysAgo * day) * 1000).toISOString();
  for (const path of ['/logs', '/logs/export']) {
    assert.equal(await status(`${path}?from=${iso(100)}&before=${iso(70)}`), 200);
    for (const bad of [`from=${iso(40)}`, `from=${iso(100)}&before=${iso(60)}`, 'from=soon']) assert.equal(await status(`${path}?${bad}`), 400, bad);
  }
});

test('the activity can be searched by text, several kinds and several reasons, newest first', async () => {
  const who = await manager(), id = await pc(who, 'Study PC');
  await upload(id, site('Games.example', 'Gaming', ago(50)), site('100%.example', 'Adult', ago(40)), site('bets.example', 'Gambling', new Date(Date.now() - 45 * 60000).toISOString()),
    { event_type: 'app_blocked', details: '{"app":"game.exe","reason":"on the list"}', timestamp: ago(30) }, { event_type: 'pause', details: 'Paused', timestamp: ago(20) },
    { event_type: 'would_block', details: '{"domain":"maybe.example","reason":"Adult"}', timestamp: ago(10) }, site('old.example', 'Adult', ago(35 * 1440)));
  const found = async q => (await api(who, `/logs?${q}`)).body.map(l => l.site ?? l.event_type);
  assert.deepEqual(await found(''), ['maybe.example', 'pause', 'game.exe', '100%.example', 'bets.example', 'Games.example']);
  assert.deepEqual(await found('q=GAME'), ['game.exe', 'Games.example']);
  assert.deepEqual(await found('q=%25'), ['100%.example'], 'a % is not a wildcard');
  assert.deepEqual(await found('event_type=pause,app_blocked'), ['pause', 'game.exe']);
  assert.deepEqual(await found('category=Adult,Gaming'), ['maybe.example', '100%.example', 'Games.example'], 'a program is not in a category');
  assert.deepEqual(await found(`q=${'x'.repeat(200)}`), [], 'a long text is allowed');
  const page = await api(who, '/logs?limit=2&offset=4');
  assert.deepEqual([page.body.length, page.total], [2, 6]);
});

test('counting stops at ten thousand, and the pages still come in order', async () => {
  const who = await manager(), id = await pc(who, 'Busy PC');
  await db.prepare(`WITH RECURSIVE c(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM c WHERE i < 10049)
    INSERT INTO activity_log (id, device_id, event_type, details, created_at) SELECT ?1 || ':' || i, ?1, 'blocked', json_object('domain', 's' || i), datetime('now', '-' || i || ' seconds') FROM c`).bind(id).run();
  const { body, total } = await api(who, '/logs?limit=2&offset=9000');
  assert.deepEqual([body.map(l => l.site), total], [['s9000', 's9001'], 10001]);
  const file = (await api(who, '/logs/export')).body;
  assert.deepEqual([file.logs.length, file.total, file.logs[0].site], [5000, 10001, 's0']);
});

test('the overview names what needs attention first, with a way to each', async () => {
  const who = await manager();
  const ids = {
    watch: await pc(who, 'Watching PC', { unprotected: 1 }),
    ended: await pc(who, 'Fought PC'),
    problem: await pc(who, 'Broken PC', { reported: '{"paused_until":null,"problems":["firewall"]}' }),
    update: await pc(who, 'Old PC', { update_state: '{"event":"update_failed"}' }),
    paused: await pc(who, 'Paused PC', { reported: JSON.stringify({ paused_until: new Date(Date.now() + 3600000).toISOString(), problems: [] }) }),
  };
  const away = [await pc(who, 'Away 1', { last_heartbeat: ago(2000) }), await pc(who, 'Away 2 <i>x</i>', { last_heartbeat: ago(3000) })];
  await pc(who, 'Fine PC');
  await pc(who, 'Resting PC', { last_heartbeat: ago(600) });
  await pc(who, 'Gone PC', { unprotected: 1, removed_at: ago(5) });
  await upload(ids.ended, ...[5, 4, 3].map(m => ({ event_type: 'bypass_attempt', details: '{"type":"filter_ended"}', timestamp: ago(m) })));
  await db.prepare("INSERT INTO unblock_requests (id, device_id, domain) VALUES (?, ?, 'x.example')").bind(`q-${who}`, ids.watch).run();
  await db.prepare("INSERT INTO problem_reports (id, device_id, kind, created_at) VALUES (?, ?, 'other', ?)").bind(`r-${who}`, ids.watch, ago(1)).run();

  const page = await open(who, 'index.html');
  await until(page, () => document.querySelectorAll('#attention li').length === 8);
  const items = await page.locator('#attention > li').evaluateAll(list => list.map(li => [li.querySelector('.badge').textContent, li.querySelector('strong').textContent, [...li.querySelectorAll('a')].map(a => a.getAttribute('href').replace('/admin/', ''))]));
  const link = id => `devices.html?pc=${id}`;
  assert.deepEqual(items, [
    ['Not protected', 'Watching PC', [link(ids.watch)]],
    ['Filter ended by force', 'Fought PC', [link(ids.ended)]],
    ['Has a problem', 'Broken PC', [link(ids.problem)]],
    ['Update failed', 'Old PC', [link(ids.update)]],
    ['Paused', 'Paused PC', [link(ids.paused)]],
    ['Not seen for a day', '2 PCs', away.map(link)],
    ['Site requests', '1 waiting', ['unblock-requests.html']],
    ['Problem reports', '1 open', ['reports.html']],
  ]);
  assert.match(await page.locator('#attention').textContent(), /Away 2 <i>x<\/i>/);
  assert.equal(await page.locator('#pc-list tr').count(), 9, 'a removed PC is not listed');
});

test('what could not be loaded is never shown as fine or as zero', async () => {
  const who = await manager(), id = await pc(who, 'Study PC');
  await upload(id, site('one.example'));
  const page = await open(who, 'login.html');
  let broken = ['overview', 'blocked', 'stats'];
  await page.route(url => url.pathname.startsWith('/api/dashboard/'), route => broken.some(b => route.request().url().includes(b)) ? route.fulfill({ status: 503, json: { error: 'Database is away' } }) : route.fallback());
  await page.goto(`${base}/admin/index.html`);
  await page.locator('#blocked-failed').waitFor({ state: 'visible' });
  await until(page, () => /could not be loaded. Database is away/.test(document.getElementById('attention').textContent));
  assert.deepEqual([await page.isVisible('#blocked'), await page.locator('#pc-list').innerText()], [false, 'Your PCs could not be loaded.']);

  // The alerts come with the other numbers. Without them nobody can say that all is well.
  broken = ['blocked', 'stats'];
  await page.click('#attention [data-action=loadOverview]');
  await until(page, () => /Study PC/.test(document.getElementById('pc-list').textContent));
  assert.doesNotMatch(await page.textContent('#attention'), /All good|could not/);
  assert.equal(await page.locator('#pc-list .number').textContent(), '--');
  broken = [];
  await page.click('[data-action=loadStats]');
  await page.click('[data-action=loadBlocked]');
  await until(page, () => /All good/.test(document.getElementById('attention').textContent) && document.querySelector('#pc-list .number').textContent === '1');
  assert.equal(await page.isVisible('#blocked-failed'), false);
});

test('the chart, its table and the lists say the same, for the time that was picked last', async () => {
  const who = await manager(), id = await pc(who, 'Study PC');
  await upload(id, site('one.example'), site('<img src=x>', 'Gaming'), site('one.example', 'Adult', ago(10 * 1440)));
  const page = await open(who, 'index.html');
  await until(page, () => /^2 in the last 7 days/.test(document.getElementById('chart-total').textContent));
  assert.match(await page.locator('#top-sites').textContent(), /<img src=x>/);

  // A slow answer for 30 days does not replace the one for 24 hours.
  let free;
  const held = new Promise(done => { free = done; });
  await page.route(url => url.pathname === '/api/dashboard/blocked' && url.search.split(',').length === 31, async route => { const answer = await route.fetch(); await held; await route.fulfill({ response: answer }); });
  await page.click('[data-arg="30d"]');
  await page.click('[data-arg="24h"]');
  await until(page, () => /24 hours/.test(document.getElementById('chart-total').textContent));
  free();
  await page.waitForTimeout(300);
  assert.match(await page.textContent('#chart-total'), /^2 in the last 24 hours/);
  const sum = () => page.locator('#chart tbody td:nth-child(2)').allTextContents().then(all => [all.length, all.reduce((a, n) => a + Number(n), 0)]);
  assert.equal((await sum())[1], 2);
  await page.click('[data-arg="30d"]');
  await until(page, () => /^3 in the last 30 days/.test(document.getElementById('chart-total').textContent));
  assert.deepEqual(await sum(), [30, 3]);

  await page.locator('#chart svg').focus();
  await page.keyboard.press('End');
  assert.match(await page.locator('#chart [role=status]').textContent(), /: 2$/);
  assert.equal(await page.locator('.chart-tip strong').textContent(), '2');
  // Many categories: the small ones are one row, and nothing gets lost.
  await upload(id, ...['Malware', 'Gambling', 'Drugs', 'Violence', 'Dating', 'Proxy', 'SocialMedia', 'Chat', 'Streaming'].map(c => site('many.example', c)));
  await page.click('[data-arg="7d"]');
  await until(page, () => /^11 in/.test(document.getElementById('chart-total').textContent));
  const shares = await page.locator('#top-categories .rank-count').allTextContents();
  assert.deepEqual([shares.length, shares.reduce((a, n) => a + Number(n), 0), await page.locator('#top-categories .rank-name').last().textContent()], [10, 11, 'All others']);
  await page.locator('#top-sites a', { hasText: 'one.example' }).click();
  await settle(page);
  assert.deepEqual(await rows(page), ['one.example']);
});

test('a blocked page that someone opened is found with its address, its time and the reason', async () => {
  const who = await manager(), id = await pc(who, 'Study PC');
  const opened = (page, at) => ({ event_type: 'page_blocked', details: JSON.stringify({ domain: 'games.example', page, reason: 'Gaming' }), timestamp: at });
  await upload(id, site('games.example', 'Gaming', ago(3)), opened('/chess/<img src=x>', ago(2)), opened(`/${'x'.repeat(900)}`, ago(1)));
  const page = await open(who, 'logs.html');
  await settle(page);
  const [long, ...others] = await rows(page);
  assert.match(long, /^games\.example\/x{100,199}\W+$/);
  assert.deepEqual(others, ['games.example/chess/<img src=x>', 'games.example']);
  await page.selectOption('#filter-event', 'page_blocked');
  await settle(page);
  assert.equal((await rows(page)).length, 2);
  await page.locator('#log-list button').nth(1).click();
  const entry = await page.locator('#entry').textContent(); // innerText is empty until the window has faded in.
  for (const part of ['Tried a blocked page', 'games.example/chess/<img src=x>', 'Games', new Date(ago(2)).toLocaleDateString()]) assert.ok(entry.includes(part), `${part}: ${entry}`);
  assert.equal(await page.inputValue('#allow-site'), 'games.example');
  if (process.env.SHOTS) for (const width of [1366, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.screenshot({ path: `${process.env.SHOTS}/page-blocked-${width}.png` });
  }
});

test('the filters are in the address, and Back takes the last one away', async () => {
  const who = await manager(), id = await pc(who, 'Study PC'), other = await pc(who, 'Office PC');
  await upload(id, site('games.example', 'Gaming', ago(3)), site('adult.example', 'Adult', ago(2)), { event_type: 'app_blocked', details: '{"app":"game.exe"}', timestamp: ago(1) }, { event_type: 'pause', details: 'Paused', timestamp: ago(4) });
  await upload(other, site('games.example', 'Gaming', ago(5)));
  const page = await open(who, 'logs.html');
  await settle(page);
  await page.locator(`#filter-pc option[value=${id}]`).waitFor({ state: 'attached' });
  await page.selectOption('#filter-pc', id);
  await page.selectOption('#filter-event', 'blocked');
  await page.selectOption('#filter-event', 'app_blocked');
  await settle(page);
  assert.deepEqual(await rows(page), ['game.exe', 'adult.example', 'games.example']);
  await page.fill('#filter-q', 'game');
  await page.keyboard.press('Enter');
  await settle(page);
  assert.deepEqual(await rows(page), ['game.exe', 'games.example']);

  const copy = await open(who, `logs.html${new URL(page.url()).search}`);
  await settle(copy);
  assert.deepEqual(await rows(copy), ['game.exe', 'games.example']);
  assert.deepEqual(await copy.locator('.chip').allInnerTexts(), ['"game"', 'Study PC', 'Site blocked', 'Program closed']);

  await page.goBack();
  await settle(page);
  assert.equal((await rows(page)).length, 3);
  await page.locator('.chip', { hasText: 'Program closed' }).click();
  await settle(page);
  assert.deepEqual(await rows(page), ['adult.example', 'games.example']);
  await page.click('[data-action=clearFilters]');
  await settle(page);
  assert.equal((await rows(page)).length, 5);
});

test('a blocked site can be allowed from its entry, on that PC only, and nothing else changes', async () => {
  const who = await manager(), settings = '{"whitelisted_domains":["kept.example"],"strict_udp":true}';
  const id = await pc(who, 'Study PC', { settings }), other = await pc(who, 'Office PC', { settings });
  await upload(id, site('www.club.example', 'Gaming'), { event_type: 'pause', details: 'Paused', timestamp: ago(9) });
  const stored = async of => JSON.parse((await db.prepare('SELECT settings FROM devices WHERE id = ?').bind(of).first()).settings);
  const page = await open(who, 'logs.html');
  await settle(page);
  await page.locator('#log-list button').last().click();
  await page.locator('#entry').waitFor({ state: 'visible' });
  assert.equal(await page.isVisible('#entry-allow'), false, 'a pause has no site to allow');
  await page.keyboard.press('Escape');
  await page.locator('#log-list button').first().focus();
  await page.keyboard.press('Enter');
  assert.equal(await page.inputValue('#allow-site'), 'club.example');

  // Someone else saves between reading and saving here.
  let first = true;
  await page.route(url => url.pathname === `/api/devices/${id}`, async route => {
    if (route.request().method() === 'PUT' && first) {
      first = false;
      await db.prepare("UPDATE devices SET settings = json_set(settings, '$.safe_search', json('false')) WHERE id = ?").bind(id).run();
    }
    return route.fallback();
  });
  await page.click('#allow-btn');
  await page.locator('.toast-success', { hasText: 'club.example is allowed on Study PC' }).waitFor();
  const now = await stored(id);
  assert.deepEqual([now.whitelisted_domains, now.strict_udp, now.safe_search], [['kept.example', 'club.example'], true, false]);
  assert.deepEqual(await stored(other), JSON.parse(settings));
});

test('new entries appear by themselves until that is stopped', async () => {
  const who = await manager(), id = await pc(who, 'Study PC');
  await upload(id, site('first.example', 'Adult', ago(3)));
  const page = await open(who, 'logs.html');
  await settle(page);
  await upload(id, site('second.example', 'Adult', ago(1)), site('before.example', 'Adult', ago(5)));
  await page.evaluate(() => lookForNew());
  assert.deepEqual(await rows(page), ['second.example', 'first.example', 'before.example']);
  assert.equal(await page.textContent('#log-count'), '3 entries');
  await page.evaluate(() => lookForNew());
  assert.equal((await rows(page)).length, 3, 'nothing twice');
  await page.click('#live-btn');
  await upload(id, site('third.example'));
  await page.evaluate(() => lookForNew());
  assert.equal((await rows(page)).length, 3);
  await page.click('#live-btn');
  await until(page, () => /third/.test(document.getElementById('log-list').textContent));
});

test('the file has what is filtered, and nothing in it runs in a spreadsheet', async () => {
  const who = await manager(), id = await pc(who, '=1+1');
  await upload(id, ...['=HYPERLINK("http://x.example")', '+1', '-1', '@SUM(1)', '\t=1', ' =1', 'plain.exe', 'a","b'].map((app, i) => ({ event_type: 'app_blocked', details: JSON.stringify({ app }), timestamp: ago(i) })), site('left.example', 'Adult', ago(9)));
  const page = await open(who, 'logs.html?kind=app_blocked');
  await settle(page);
  const [download] = await Promise.all([page.waitForEvent('download'), page.click('#export-btn')]);
  assert.match(download.suggestedFilename(), /^activity-\d{4}-\d\d-\d\d\.csv$/);
  const lines = readFileSync(await download.path(), 'utf8').replace('\uFEFF', '').split('\r\n').map(line => [...line.matchAll(/"((?:[^"]|"")*)"(?:,|$)/g)].map(m => m[1].replace(/""/g, '"')));
  assert.equal(lines.length, 9);
  assert.deepEqual(lines[0], ['Time', 'PC', 'What happened', 'Site or program', 'Why', 'Details']);
  assert.ok(lines.slice(1).every(l => l[1] === "'=1+1"));
  assert.deepEqual(lines.slice(1).map(l => l[3]), [`'=HYPERLINK("http://x.example")`, "'+1", "'-1", "'@SUM(1)", "'\t=1", "' =1", 'plain.exe', 'a","b']);
});

test('the overview and the activity fit a phone, also with entries', async () => {
  const who = await manager(), id = await pc(who, 'A PC with quite a long name in the office on the second floor');
  await pc(who, 'Watching', { unprotected: 1 });
  await upload(id, site(`${'long-'.repeat(12)}name.example`), { event_type: 'bypass_attempt', details: JSON.stringify({ type: 'dns_changed', details: 'x'.repeat(200) }), timestamp: ago(2) });
  for (const address of ['index.html', 'logs.html?range=custom&from=2026-01-01&to=2026-01-02', 'logs.html?q=long&kind=blocked,app_blocked,pause']) {
    const page = await open(who, address, 390);
    await page.waitForLoadState('networkidle');
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390, address);
    // A card cuts off what is too wide, so the page itself stays narrow.
    assert.deepEqual(await page.evaluate(() => [...document.querySelectorAll('.content *')]
      .filter(el => el.getBoundingClientRect().right > 390 && !el.closest('.sr-only, thead')).map(el => el.outerHTML.slice(0, 80))), [], address);
  }
});
