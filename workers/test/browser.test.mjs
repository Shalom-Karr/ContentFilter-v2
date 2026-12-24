// The real pages in Chrome, against the real Worker and database. Answers are held back and reordered on purpose.
import { test, before, after, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { Miniflare, Response } from 'miniflare';
import { chromium } from 'playwright-core';

const root = new URL('..', import.meta.url);
const dashboard = new URL('../dashboard/', root);
const TYPES = { html: 'text/html', js: 'text/javascript', css: 'text/css' };
let mf, db, base, browser, context, page, errors, count = 0;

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

// Each test has its own manager, so it sees only its own PCs.
beforeEach(async () => {
  const manager = `m${++count}`;
  await db.prepare("INSERT INTO accounts (id, email, password_hash, name, status) VALUES (?, ?, 'x', 'Avery Lane', 'approved')").bind(manager, `${manager}@example.test`).run();
  await db.prepare("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, datetime('now', '+1 hour'))")
    .bind(createHash('sha256').update(`${manager}-session`).digest('hex'), manager).run();
  context = await browser.newContext({ viewport: { width: 1366, height: 900 } });
  await context.addCookies([{ name: '__Host-session', value: `${manager}-session`, url: base.replace('http:', 'https:'), secure: true, httpOnly: true, sameSite: 'Strict' }]);
  context.setDefaultTimeout(8000);
  errors = [];
  page = await tab();
});
afterEach(async () => {
  await context.close();
  assert.deepEqual(errors, []);
});

async function tab() {
  const opened = await context.newPage();
  opened.on('pageerror', e => errors.push(String(e)));
  opened.on('dialog', d => d.accept(d.type() === 'prompt' ? opened.typed : undefined));
  return opened;
}

const api = async (path, body, token, method = 'POST') => {
  const res = await fetch(`${base}/api${path}`, {
    method, body: body && JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', 'X-Filter-Dashboard': '1', ...(token ? { Authorization: `Bearer ${token}` } : { Cookie: `__Host-session=m${count}-session` }) },
  });
  return { status: res.status, body: await res.json() };
};
const stored = async id => JSON.parse((await db.prepare('SELECT settings FROM devices WHERE id = ?').bind(id).first()).settings);

/** A PC that has its settings and says so. */
async function pc(name, settings = {}, version = '0.5.0') {
  const { id, activation_key } = (await api('/devices', { name, settings })).body;
  const token = (await api('/devices/activate', { activation_key })).body.device_token;
  const report = async (more = {}) => {
    const { revision } = (await api('/devices/sync', { version }, token)).body;
    await api('/devices/sync', { version, applied_revision: revision, ...more }, token);
  };
  await report();
  return { id, name, token, report };
}

const open = async (d, on = page) => {
  await on.locator('#device-list tr', { hasText: d.name }).locator('td').nth(1).click();
  await until(name => document.getElementById('detail-name').textContent === name, d.name, on);
};
const flip = (id, on = page) => on.locator(`#${id}`).evaluate(box => box.click());
const text = (id, on = page) => on.locator(`#${id}`).textContent();
/** Like waitForFunction, which the pages' own policy forbids. */
async function until(check, arg, on = page) {
  for (const end = Date.now() + 8000; !await on.evaluate(check, arg);) {
    if (Date.now() > end) throw new Error(`Never happened: ${check}`);
    await on.waitForTimeout(50);
  }
}
/** Waits until the pages have asked everything they wanted to ask. */
const quiet = async (on = page) => { await on.waitForLoadState('networkidle'); await on.waitForTimeout(150); };

/** Holds back the answers to matching requests. The server has already done the work. */
async function hold(method, path, on = page) {
  let free;
  const gate = new Promise(done => { free = done; });
  let seen;
  const reached = new Promise(done => { seen = done; });
  const matches = url => path instanceof RegExp ? path.test(url.pathname) : url.pathname === `/api${path}`;
  await on.route(matches, async route => {
    if (route.request().method() !== method) return route.fallback();
    const answer = await route.fetch();
    seen();
    await gate;
    await route.fulfill({ response: answer }).catch(() => {});
  });
  return { reached, free: async () => { free(); await on.waitForTimeout(250); } };
}

test('a slow save on one PC never touches the next one', async () => {
  const a = await pc('Study PC', { safe_search: true });
  const b = await pc('Office PC', { safe_search: false, whitelist_only: true, blocked_apps: ['example.exe'] });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  const save = await hold('PUT', `/devices/${a.id}`);
  await page.fill('#bl-input', 'example.test');
  await page.click('[data-arg=blacklist][data-action=addDomain]');
  await save.reached;
  await open(b);
  await save.free();
  await flip('strict-udp');
  await quiet();
  assert.deepEqual((await stored(a.id)).blacklisted_domains, ['example.test']);
  const now = await stored(b.id);
  assert.deepEqual([now.safe_search, now.whitelist_only, now.blocked_apps, now.blacklisted_domains, now.strict_udp], [false, true, ['example.exe'], undefined, true]);
  assert.doesNotMatch(await text('blacklist'), /example\.test/);
});

test('slow answers about one PC never show under another name', async () => {
  const a = await pc('Study PC'), b = await pc('Office PC');
  await api('/devices/logs', { logs: [{ event_type: 'blocked', details: '{"domain":"only-on-a.example"}' }] }, a.token);
  await page.goto(`${base}/admin/devices.html`);
  const logs = await hold('GET', `/devices/${a.id}/logs`), code = await hold('POST', `/devices/${a.id}/uninstall-code`);
  await open(a);
  await page.click('[data-action=getUninstallCode]');
  await Promise.all([logs.reached, code.reached]);
  await open(b);
  await logs.free();
  await code.free();
  assert.doesNotMatch(await text('device-logs'), /only-on-a/);
  assert.equal(await page.isVisible('#uninstall-code'), false);

  // The last one chosen stays open, however late the first one answers.
  const first = await hold('GET', `/devices/${a.id}`);
  await page.locator('#device-list tr', { hasText: a.name }).locator('td').nth(1).click();
  await first.reached;
  assert.equal(await page.locator('#device-detail').evaluate(panel => panel.inert), true, 'nothing of the old PC can be clicked meanwhile');
  await open(b);
  await first.free();
  assert.equal(await text('detail-name'), 'Office PC');

  // Closed stays closed.
  const late = await hold('GET', `/devices/${b.id}`);
  await page.locator('#device-list tr', { hasText: b.name }).locator('td').nth(1).click();
  await late.reached;
  await page.evaluate(() => closeDetail());
  await late.free();
  assert.equal(await page.isVisible('#device-detail'), false);
});

test('what was typed for one PC is gone on the next', async () => {
  const a = await pc('Study PC'), b = await pc('Office PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await page.fill('#pin-input', '4321');
  await page.fill('#wl-input', 'typed.example');
  await open(b);
  assert.deepEqual([await page.inputValue('#pin-input'), await page.inputValue('#wl-input')], ['', '']);
});

test('switches clicked one right after the other are all saved', async () => {
  const a = await pc('Study PC', { safe_search: true });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await page.evaluate(() => ['safe-search', 'whitelist-only', 'strict-udp', 'allow-work-tools', 'safe-search', 'safe-search'].forEach(id => document.getElementById(id).click()));
  await quiet();
  const now = await stored(a.id);
  assert.deepEqual([now.safe_search, now.whitelist_only, now.strict_udp, now.allow_work_tools], [false, true, true, true]);
});

test('a second tab shows a change made in the first, and does not undo it', async () => {
  const a = await pc('Study PC', { safe_search: true });
  const other = await tab();
  for (const on of [page, other]) {
    await on.goto(`${base}/admin/devices.html`);
    await open(a, on);
  }
  await flip('safe-search');
  await quiet();
  await other.evaluate(() => refreshDeviceState());
  assert.equal(await other.isChecked('#safe-search'), false);
  await flip('strict-udp', other);
  await quiet(other);
  const now = await stored(a.id);
  assert.deepEqual([now.safe_search, now.strict_udp], [false, true]);
});

test('a refused change does not come back with the next one', async () => {
  const a = await pc('Study PC', { blacklisted_domains: ['stays.example'] });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  let broken = true;
  await page.route(url => url.pathname === `/api/devices/${a.id}`, route =>
    broken && route.request().method() === 'PUT' ? route.fulfill({ status: 500, json: { error: 'Broken' } }) : route.fallback());
  await page.fill('#bl-input', 'refused.example');
  await page.click('[data-arg=blacklist][data-action=addDomain]');
  await quiet();
  await page.locator('#blacklist button').click();
  await quiet();
  await page.locator('#cat-grid input[data-arg=Gaming]').evaluate(box => box.click());
  await quiet();
  assert.equal(await page.isChecked('#cat-grid input[data-arg=Gaming]'), false, 'the switch goes back');
  broken = false;
  await flip('strict-udp');
  await quiet();
  const now = await stored(a.id);
  assert.deepEqual([now.blacklisted_domains, now.categories.includes('Gaming'), now.strict_udp], [['stays.example'], false, true]);
});

test('a site is either allowed or blocked, and an approval can be ended', async () => {
  const a = await pc('Study PC');
  const ask = async domain => (await api('/devices/unblock-request', { domain }, a.token)).body.id;
  await api(`/unblock-requests/${await ask('games.example')}`, { status: 'approved' }, null, 'PUT');
  await api(`/unblock-requests/${await ask('news.example')}`, { status: 'approved' }, null, 'PUT');
  const policy = async () => (await api('/devices/sync', {}, a.token)).body.policy;
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  assert.match(await text('approved'), /games\.example.*news\.example/s);

  // Blocking it ends the approval, on the page and on the PC.
  await page.fill('#bl-input', 'games.example');
  await page.click('[data-arg=blacklist][data-action=addDomain]');
  await until(() => !document.getElementById('approved').textContent.includes('games.example'));
  assert.deepEqual([(await policy()).whitelisted_domains, (await policy()).blacklisted_domains], [['news.example'], ['games.example']]);

  // Blocking only a part of an allowed site does nothing on the PC, and the page says so.
  await page.fill('#bl-input', 'video.news.example');
  await page.click('[data-arg=blacklist][data-action=addDomain]');
  await until(() => /Not blocked: news\.example is allowed/.test(document.getElementById('blacklist').textContent));
  await page.locator('#approved button').click();
  await until(() => !/Not blocked/.test(document.getElementById('blacklist').textContent));
  assert.deepEqual((await policy()).whitelisted_domains, []);
});

test('a single page is not taken for a whole site', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await page.fill('#bl-input', 'https://example.test/one-page');
  await page.click('[data-arg=blacklist][data-action=addDomain]');
  await page.locator('.toast-error', { hasText: 'one page' }).waitFor();
  assert.equal((await stored(a.id)).blacklisted_domains, undefined);
  await page.fill('#bl-input', 'HTTPS://Example.test/');
  await page.click('[data-arg=blacklist][data-action=addDomain]');
  await until(() => document.querySelector('#blacklist .domain')?.textContent === 'example.test');
});

test('a removed PC can still be uninstalled, put back, or deleted by name', async () => {
  const a = await pc('Study PC');
  await api('/devices/logs', { logs: [{ event_type: 'blocked' }] }, a.token);
  const kept = async () => (await db.prepare('SELECT COUNT(*) AS n FROM activity_log WHERE device_id = ?').bind(a.id).first()).n;
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await page.click('#remove-btn');
  await until(() => /No devices/.test(document.getElementById('device-list').textContent));
  assert.ok(await kept() > 0);
  assert.equal((await api('/devices/sync', {}, a.token)).status, 200, 'the PC keeps its rules');

  await page.click('#toggle-removed');
  await open(a);
  await page.click('[data-action=getUninstallCode]');
  await page.locator('#uninstall-code').waitFor({ state: 'visible' });
  assert.equal((await api('/devices/uninstall', { code: await text('uninstall-code') }, a.token)).status, 200);

  await page.click('[data-action=restoreDevice]');
  await until(() => /No removed PCs/.test(document.getElementById('device-list').textContent));
  await page.click('#toggle-removed');
  await open(a);
  await page.click('#remove-btn');
  await until(() => /No devices/.test(document.getElementById('device-list').textContent));
  await page.click('#toggle-removed');
  await open(a);
  page.typed = 'Another PC';
  await page.click('[data-action=deleteForever]');
  await page.locator('.toast-error', { hasText: 'not the name' }).waitFor();
  assert.ok(await kept() > 0);
  page.typed = 'Study PC';
  await page.click('[data-action=deleteForever]');
  await until(() => /No removed PCs/.test(document.getElementById('device-list').textContent));
  assert.equal(await kept(), 0);
});

test('a mistake or a lost answer in setup does not add a second PC', async () => {
  const rows = async () => (await db.prepare('SELECT name, pin_hash IS NOT NULL AS pin, max_pause_minutes AS longest FROM devices WHERE managed_by = ?').bind(`m${count}`).all()).results;
  await page.goto(`${base}/admin/setup.html`);
  await page.locator('.preset').first().waitFor();
  await page.fill('#device-name', 'Study Laptop');
  await page.fill('#device-pin', '12');
  await page.click('#register-btn');
  await page.locator('.toast-error', { hasText: '4 to 8 digits' }).waitFor();
  assert.deepEqual(await rows(), []);

  await page.fill('#device-pin', '1234');
  await page.fill('#max-pause', '0');
  let lost = true;
  await page.route(url => url.pathname === '/api/devices', async route => {
    if (!lost) return route.fallback();
    lost = false;
    await route.fetch();
    await route.abort();
  });
  await page.click('#register-btn');
  await page.locator('.toast-error', { hasText: 'could not be reached' }).waitFor();
  await page.click('#register-btn');
  await page.locator('#step-2').waitFor({ state: 'visible' });
  assert.deepEqual(await rows(), [{ name: 'Study Laptop', pin: 1, longest: 0 }]);
  assert.match(await text('activation-key-display'), /^[0-9a-f]{32}$/);
});

test('an update asks exactly the PCs that were counted, and a failed one stays visibly chosen', async () => {
  const a = await pc('Study PC');
  await pc('Office PC');
  // Its key was used, but no filter ever reported from it.
  const { activation_key } = (await api('/devices', { name: 'Half set up' })).body;
  await api('/devices/activate', { activation_key });
  await page.goto(`${base}/admin/devices.html`);
  const sent = [];
  let broken = true;
  await page.route(url => url.pathname === '/api/updates', route => {
    if (route.request().method() === 'POST') sent.push(route.request().postDataJSON().device_ids);
    return broken && route.request().method() === 'POST' ? route.fulfill({ status: 503, json: { error: 'Busy' } }) : route.fallback();
  });
  const box = page.locator(`.pick[data-arg="${a.id}"]`);
  await box.check();
  await page.click('#update-many');
  await page.locator('.toast-error', { hasText: 'Busy' }).waitFor();
  assert.deepEqual([await box.isChecked(), await text('update-many')], [true, 'Update 1 chosen PC']);
  await box.uncheck();
  broken = false;
  const question = page.waitForEvent('dialog');
  await page.click('#update-many');
  assert.equal((await question).message(), 'Update all 2 PCs now?');
  await page.locator('.toast-success', { hasText: '2 PCs asked' }).waitFor();
  assert.deepEqual([sent[0], sent[1].length], [[a.id], 2]);
});

test('every waiting request and report can be reached, oldest request first', async () => {
  const a = await pc('Study PC');
  const add = (table, columns, rows) => db.batch(rows.map(values => db.prepare(`INSERT INTO ${table} (${columns}) VALUES (${values.map(() => '?').join()})`).bind(...values)));
  const at = i => new Date(Date.UTC(2026, 0, 1, 0, i)).toISOString();
  await add('unblock_requests', 'id, device_id, domain, created_at', Array.from({ length: 57 }, (_, i) => [`${a.id}-q${i}`, a.id, `site${i}.example`, at(i)]));
  await add('problem_reports', 'id, device_id, kind, domain, created_at', Array.from({ length: 211 }, (_, i) => [`${a.id}-r${i}`, a.id, 'other', `report${i}.example`, at(i)]));

  await page.goto(`${base}/admin/unblock-requests.html`);
  await until(() => document.querySelectorAll('#pending-list tr').length === 50);
  assert.match(await text('pending-list'), /^\s*Study PC\s*site0\.example/);
  await page.click('#pending-pagination button:text-is("2")');
  await until(() => document.querySelectorAll('#pending-list tr').length === 7);
  // Deciding the last ones of the last page goes back to the page before.
  for (let left = 7; left > 0; left--) {
    await page.locator('#pending-list [data-action=deny]').first().click();
    await until(n => document.querySelectorAll('#pending-list tr').length === n, left > 1 ? left - 1 : 50);
  }

  await page.goto(`${base}/admin/reports.html`);
  const seen = new Set();
  for (let n = 1; n <= 5; n++) {
    if (n > 1) await page.click(`#report-pagination button:text-is("${n}")`);
    await until(n => document.querySelector('#report-pagination .active')?.textContent === String(n), n);
    await quiet();
    for (const name of await page.locator('.report strong').allTextContents()) seen.add(name);
  }
  assert.equal(seen.size, 211);
});

test('numbers that could not be loaded are not shown as zero', async () => {
  await pc('Study PC');
  let broken = true;
  await page.route(url => url.pathname === '/api/dashboard/stats', route => broken ? route.fulfill({ status: 503, json: { error: 'Database is away' } }) : route.fallback());
  await page.goto(`${base}/admin/index.html`);
  await page.locator('#stats-failed').waitFor({ state: 'visible' });
  assert.deepEqual(await page.locator('.stat-card .value').allTextContents(), ['--', '--', '--', '--']);
  broken = false;
  await page.click('[data-action=loadStats]');
  await until(() => document.getElementById('stat-total').textContent === '1');
  assert.equal(await page.isVisible('#stats-failed'), false);
});

test('the status names what the PC itself said', async () => {
  const a = await pc('Study PC');
  const inAnHour = new Date(Date.now() + 3600000).toISOString();
  const shown = async () => {
    await page.evaluate(() => refreshDeviceState());
    return [await text('filter-state'), await text('policy-state')].join(' | ');
  };
  await page.goto(`${base}/admin/devices.html`);
  await a.report({ problems: [], paused_until: null });
  await open(a);
  assert.equal(await shown(), 'Filter on | This PC has your latest changes.');
  await a.report({ problems: ['firewall'], paused_until: null });
  assert.equal(await shown(), 'On, with a problem | This PC has your latest changes, but the firewall rules are not in place yet.');
  await a.report({ problems: [], paused_until: inAnHour });
  assert.match(await shown(), /^Paused until .* \| Paused on the PC with the PIN\.$/);
  await a.report({ problems: [], paused_until: null });
  await page.click('#pause-btn');
  await until(() => document.getElementById('filter-state').textContent === 'Pause not confirmed yet');
  await a.report({ problems: [], paused_until: inAnHour });
  assert.match(await shown(), /^Paused until .* \| This PC has your latest changes\.$/);

  // Off while the whole pause went by.
  await db.prepare("UPDATE device_pauses SET started_at = datetime('now', '-60 minutes'), expires_at = ? WHERE device_id = ?").bind(new Date(Date.now() - 1800000).toISOString(), a.id).run();
  await db.prepare("UPDATE devices SET last_heartbeat = datetime('now', '-2 hours') WHERE id = ?").bind(a.id).run();
  assert.match(await shown(), /^Offline \| .*The last pause ended before this PC got it\.$/);
  await page.evaluate(() => loadDevices());
  assert.match(await text('device-list'), /Offline/);
});

test('an open list notices that a PC went away', async () => {
  const a = await pc('Study PC');
  await page.clock.install();
  await page.goto(`${base}/admin/devices.html`);
  await page.locator('#device-list .badge-green', { hasText: 'Online' }).waitFor();
  await page.route(url => url.pathname === '/api/devices', route => route.abort());
  await page.clock.runFor(6 * 60000);
  await page.locator('#device-list .badge-muted', { hasText: 'Offline' }).waitFor();
  assert.match(await text('device-list'), new RegExp(a.name));
});

test('switches an old filter does not know cannot be turned on', async () => {
  const a = await pc('Study PC', {}, '0.4.0');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  assert.deepEqual([await page.isDisabled('#strict-udp'), await page.isDisabled('#allow-work-tools'), await page.isDisabled('#safe-search')], [true, true, false]);
  assert.match(await page.locator('label', { has: page.locator('#strict-udp') }).innerText(), /Needs filter version 0\.5\.0/);
});

test('presets keep the sites a person allowed, and say what changes', async () => {
  const a = await pc('Study PC', { whitelisted_domains: ['nasa.gov', 'club.example'] });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  const choose = async name => {
    await page.click('[data-action=openPresets]');
    await page.click(`.preset[data-preset=${name}]`);
    const note = await page.locator('[data-sites-note]').textContent();
    await page.click('#preset-save');
    await page.locator('#preset-modal.open').waitFor({ state: 'detached' });
    await quiet();
    return [note, (await stored(a.id)).whitelisted_domains];
  };
  const [note, child] = await choose('child');
  assert.match(note, /nasa\.gov, club\.example/);
  assert.ok(child.length > 20);
  const [back, teen] = await choose('teen');
  assert.match(back, /taken out/);
  assert.deepEqual(teen, ['nasa.gov', 'club.example']);
  assert.deepEqual(new Set((await choose('child'))[1]), new Set(child));
});

test('the bedtime hint says what the PC does in each mode', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  assert.match(await text('schedule-hint'), /still open/);
  await flip('whitelist-only');
  await until(() => /No site opens/.test(document.getElementById('schedule-hint').textContent));
});

test('a PC can be opened, changed and closed with the keyboard alone', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  const name = page.locator(`#device-list button[data-arg="${a.id}"]`);
  await name.focus();
  await page.keyboard.press('Enter');
  await until(() => document.activeElement.id === 'detail-name' && document.activeElement.textContent === 'Study PC');
  await page.locator('[data-action=openPresets]').focus();
  await page.keyboard.press('Enter');
  for (let i = 0; i < 60; i++) {
    await page.keyboard.press('Tab');
    assert.ok(await page.evaluate(() => document.activeElement === document.body || !!document.activeElement.closest('#preset-modal')), 'the keyboard stays in the window');
  }
  await page.keyboard.press('Escape');
  assert.equal(await page.evaluate(() => document.activeElement.dataset.action), 'openPresets');
  await page.locator('#safe-search').focus();
  await page.keyboard.press('Space');
  await quiet();
  assert.equal((await stored(a.id)).safe_search, false);
  await page.locator('[data-action=closeDetail]').focus();
  await page.keyboard.press('Enter');
  assert.equal(await page.evaluate(() => document.activeElement.dataset.arg), a.id);
});

test('no page is wider than a phone', async () => {
  const a = await pc('Study PC', { blacklisted_domains: ['news.example'], whitelisted_domains: ['news.example'] });
  await page.setViewportSize({ width: 390, height: 844 });
  for (const name of ['index', 'devices', 'setup', 'reports', 'unblock-requests', 'logs']) {
    await page.goto(`${base}/admin/${name}.html`);
    await quiet();
    if (name === 'devices') await open(a);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390, name);
  }
});
