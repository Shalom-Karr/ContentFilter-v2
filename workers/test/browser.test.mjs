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
  opened.asked = [];
  opened.on('dialog', d => {
    opened.asked.push(d.message());
    return opened.refuse ? d.dismiss() : d.accept(d.type() === 'prompt' ? opened.typed : undefined);
  });
  return opened;
}

const api = async (path, body, token, method = 'POST') => {
  const res = await fetch(`${base}/api${path}`, {
    method, body: body && JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', 'X-Filter-Dashboard': '1', ...(token ? { Authorization: `Bearer ${token}` } : { Cookie: `__Host-session=m${count}-session` }) },
  });
  return { status: res.status, body: await res.json() };
};
/** Miniflare's own connection may have been closed after a few idle seconds. Then `call` runs once more, so twice must do no harm. */
const again = call => call().catch(e => {
  if (e.message !== 'fetch failed' && e.code !== 'ECONNRESET') throw e;
  return call();
});
const stored = async id => JSON.parse((await again(() => db.prepare('SELECT settings FROM devices WHERE id = ?').bind(id).first())).settings);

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
  if (await on.isVisible('#all-pcs')) await on.click('#all-pcs');
  await on.locator('#device-list tr', { hasText: d.name }).locator('td').nth(1).click();
  await until(name => document.getElementById('detail-name').textContent === name, d.name, on);
};
/** Goes to one tab of the open PC. */
const part = (name, on = page) => on.click(`#pc-tabs a[href="#${name}"]`);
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
  const b = await pc('Office PC', { safe_search: false, mode: 'sites', blocked_apps: ['example.exe'] });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('sites');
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
  assert.deepEqual([now.safe_search, now.mode, now.blocked_apps, now.blacklisted_domains, now.strict_udp], [false, 'sites', ['example.exe'], undefined, true]);
  assert.doesNotMatch(await text('blacklist'), /example\.test/);
});

test('slow answers about one PC never show under another name', async () => {
  const a = await pc('Study PC'), b = await pc('Office PC');
  await api('/devices/logs', { logs: [{ event_type: 'blocked', details: '{"domain":"only-on-a.example"}' }] }, a.token);
  await page.goto(`${base}/admin/devices.html`);
  const logs = await hold('GET', `/devices/${a.id}/logs`), code = await hold('POST', `/devices/${a.id}/uninstall-code`);
  await open(a);
  await part('tools');
  await page.click('[data-action=getUninstallCode]');
  await Promise.all([logs.reached, code.reached]);
  await open(b);
  await logs.free();
  await code.free();
  assert.doesNotMatch(await text('device-logs'), /only-on-a/);
  await part('tools');
  assert.equal(await page.isVisible('#uninstall-code'), false);

  // The last one chosen stays open, however late the first one answers.
  const first = await hold('GET', `/devices/${a.id}`);
  await page.click('#all-pcs');
  await page.locator('#device-list tr', { hasText: a.name }).locator('td').nth(1).click();
  await first.reached;
  assert.equal(await page.locator('#device-detail').evaluate(panel => panel.inert), true, 'nothing of the old PC can be clicked meanwhile');
  await open(b);
  await first.free();
  assert.equal(await text('detail-name'), 'Office PC');

  // Closed stays closed.
  const late = await hold('GET', `/devices/${b.id}`);
  await page.click('#all-pcs');
  await page.locator('#device-list tr', { hasText: b.name }).locator('td').nth(1).click();
  await late.reached;
  await page.click('#all-pcs');
  await late.free();
  assert.equal(await page.isVisible('#device-detail'), false);
});

test('what was typed for one PC is gone on the next', async () => {
  const a = await pc('Study PC'), b = await pc('Office PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('pin');
  await page.fill('#pin-input', '4321');
  await part('sites');
  await page.fill('#wl-input', 'typed.example');
  await open(b);
  assert.deepEqual([await page.inputValue('#pin-input'), await page.inputValue('#wl-input')], ['', '']);
});

test('switches clicked one right after the other are all saved', async () => {
  const a = await pc('Study PC', { safe_search: true });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await page.evaluate(() => ['safe-search', 'inspect-https', 'strict-udp', 'allow-work-tools', 'safe-search', 'safe-search'].forEach(id => document.getElementById(id).click()));
  await quiet();
  const now = await stored(a.id);
  assert.deepEqual([now.safe_search, now.inspect_https, now.strict_udp, now.allow_work_tools], [false, true, true, true]);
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
  await part('sites');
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
  await part('sites');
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
  await part('sites');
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
  await part('tools');
  await page.click('#remove-btn');
  await until(() => /No devices/.test(document.getElementById('device-list').textContent));
  assert.ok(await kept() > 0);
  assert.equal((await api('/devices/sync', {}, a.token)).status, 200, 'the PC keeps its rules');

  await page.click('#toggle-removed');
  await open(a);
  await part('tools');
  await page.click('[data-action=getUninstallCode]');
  await page.locator('#uninstall-code').waitFor({ state: 'visible' });
  assert.equal((await api('/devices/uninstall', { code: await text('uninstall-code') }, a.token)).status, 200);

  await page.click('[data-action=restoreDevice]');
  await until(() => /No removed PCs/.test(document.getElementById('device-list').textContent));
  await page.click('#toggle-removed');
  await open(a);
  await part('tools');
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

test('the recovery code is shown for its own PC only, and says when it may not work', async () => {
  const a = await pc('Study PC'), b = await pc('Office PC');
  await api('/devices', { name: 'New PC' });
  const says = async (d, recovery_hash) => (await api('/devices/sync', { version: '0.5.0', recovery_hash }, d.token)).body.recovery_hash;
  const hash = await says(a, null);
  await page.goto(`${base}/admin/devices.html`);
  await open({ name: 'New PC' });
  await part('tools');
  assert.deepEqual([await page.isDisabled('#recovery-btn'), await page.isVisible('#recovery-missing')], [true, true]);

  await open(a);
  await part('tools');
  assert.deepEqual([await page.isDisabled('#recovery-btn'), await page.isVisible('#recovery-missing')], [false, false]);
  await page.click('#recovery-btn');
  await page.locator('#recovery-unconfirmed').waitFor({ state: 'visible' });
  await says(a, hash);
  await page.click('#recovery-btn');
  await page.locator('#recovery-unconfirmed').waitFor({ state: 'hidden' });
  assert.match(await text('recovery-code'), /^(\w{4}-){4}\w{4}$/);
  for (const [width, height] of [[1366, 900], [390, 844]]) {
    await page.setViewportSize({ width, height });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    // The menu slides away.
    await page.waitForTimeout(400);
    await page.locator('#recovery-code').scrollIntoViewIfNeeded();
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/recovery-${width}.png` });
  }

  // A slow answer does not show under the next PC.
  await page.setViewportSize({ width: 1366, height: 900 });
  const late = await hold('POST', `/devices/${a.id}/recovery-code`);
  await page.click('#recovery-btn');
  await late.reached;
  await open(b);
  await part('tools');
  await late.free();
  assert.equal(await page.isVisible('#recovery-code'), false);
});

const LOCKED = ['Adult', 'Gambling', 'Malware', 'Drugs', 'Proxy', 'Dating', 'Violence'];
/** The switches that are locked, all of them on. */
const lockedIn = (box, name) => page.locator(`${box} .cat-item:has(.locked)`).evaluateAll((items, name) => items.map(item => {
  const input = item.querySelector('input, select');
  if (!(input.checked || input.value === 'block') || !input.disabled || !item.querySelector('svg') || !item.textContent.includes('Locked. Only the owner can turn this off.')) throw new Error(item.textContent);
  return input.dataset[name];
}), name);
async function shot(name) {
  for (const [width, height] of [[1366, 900], [390, 844]]) {
    await page.setViewportSize({ width, height });
    await page.waitForTimeout(400);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/${name}-${width}.png` });
  }
  await page.setViewportSize({ width: 1366, height: 900 });
}

test('a partner sees the locked categories as on, and cannot turn them off', async () => {
  await page.goto(`${base}/admin/setup.html`);
  await page.locator('#preset-box .locked').first().waitFor();
  assert.deepEqual((await lockedIn('#preset-box', 'category')).sort(), [...LOCKED].sort());
  // Not even a preset without them turns the locked ones off.
  await page.evaluate(() => { PRESETS.adult.settings.categories = []; });
  for (const preset of ['child', 'teen', 'adult', 'work']) {
    await page.click(`[data-preset=${preset}]`);
    assert.equal((await lockedIn('#preset-box', 'category')).length, 7, preset);
  }
  await page.locator('#preset-box .cat-grid').scrollIntoViewIfNeeded();
  await shot('setup-locked');
  await page.fill('#device-name', 'Study PC');
  await page.click('#register-btn');
  await page.locator('#step-2').waitFor();
  const { id } = await db.prepare("SELECT id FROM devices WHERE managed_by = ? ORDER BY created_at DESC").bind(`m${count}`).first();
  const { categories } = await stored(id);
  assert.ok(LOCKED.every(c => categories.includes(c)));

  await page.goto(`${base}/admin/devices.html`);
  await open({ name: 'Study PC' });
  await part('blocking');
  assert.deepEqual((await lockedIn('#cat-grid', 'arg')).sort(), [...LOCKED].sort());
  await page.locator('#cat-grid').scrollIntoViewIfNeeded();
  await shot('pc-locked');
  // Someone who removes the lock in the page still gets the server's answer, and the switch goes back.
  await page.locator('#cat-grid input[data-arg=Adult]').evaluate(input => { input.disabled = false; input.click(); });
  await page.locator('.toast-error', { hasText: 'Locked. Only the owner can turn this off: Adult.' }).waitFor();
  assert.equal((await lockedIn('#cat-grid', 'arg')).length, 7);
  assert.ok((await stored(id)).categories.includes('Adult'));

  // One that is off can be turned on, and is locked from then on.
  await db.prepare('UPDATE devices SET settings = ? WHERE id = ?').bind(JSON.stringify({ categories: LOCKED.filter(c => c !== 'Drugs') }), id).run();
  await page.reload();
  await open({ name: 'Study PC' });
  await part('blocking');
  assert.equal((await lockedIn('#cat-grid', 'arg')).length, 6);
  await page.locator('#cat-grid input[data-arg=Drugs]').evaluate(input => input.click());
  await until(() => document.querySelectorAll('#cat-grid .locked').length === 7);
  await page.click('[data-action=openPresets]');
  assert.equal((await lockedIn('#preset-box', 'category')).length, 7);
});

test('a super admin has no locks, and chooses with the keyboard what a partner can turn off', async () => {
  await db.prepare("UPDATE accounts SET role = 'super_admin' WHERE id = ?").bind(`m${count}`).run();
  await db.prepare("INSERT INTO accounts (id, email, password_hash, name, status) VALUES ('blake', 'blake@example.test', 'x', 'Blake Rivera', 'approved')").run();
  const d = await pc('Owner PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(d);
  assert.deepEqual([await page.locator('#cat-grid input').count(), await page.locator('#cat-grid .locked').count()], [36, 0]);
  await page.locator('#cat-grid input[data-arg=Dating]').evaluate(input => input.click());
  await quiet();
  assert.equal((await stored(d.id)).categories.includes('Dating'), false);

  await page.goto(`${base}/admin/partners.html`);
  await page.click('[data-tab=active]');
  const button = page.locator('[data-action=openCategories][data-arg=blake]');
  await button.focus();
  await page.keyboard.press('Enter');
  await page.locator('#categories-modal.open').waitFor();
  assert.match(await text('categories-partner'), /Blake Rivera/);
  assert.match(await text('categories-modal'), /Turned on means this partner can switch the category off\./);
  const on = () => page.locator('#categories-list input:checked').evaluateAll(all => all.map(input => input.value));
  assert.deepEqual([await page.locator('#categories-list input').count(), await on()], [7, []]);
  for (let i = 0; !await page.evaluate(() => document.activeElement.value === 'Drugs'); i++) {
    assert.ok(i < 12, 'the switches can be reached with Tab');
    await page.keyboard.press('Tab');
  }
  await page.keyboard.press('Space');
  await shot('partner-categories');
  await page.locator('#categories-save').focus();
  await page.keyboard.press('Enter');
  await page.locator('#categories-modal.open').waitFor({ state: 'detached' });
  const { unlocked_categories } = await db.prepare("SELECT unlocked_categories FROM accounts WHERE id = 'blake'").first();
  assert.equal(unlocked_categories, '["Drugs"]');
  assert.equal(await page.evaluate(() => document.activeElement.dataset.arg), 'blake');
  await page.keyboard.press('Enter');
  assert.deepEqual(await on(), ['Drugs']);
  await page.keyboard.press('Escape');
});

test('an address can name the PC to open', async () => {
  const d = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html?pc=${d.id}`);
  await until(() => document.getElementById('detail-name').textContent === 'Study PC');
  await page.goto(`${base}/admin/devices.html?pc=../account/profile`);
  await page.locator('.toast-error', { hasText: 'The PC could not be opened. Device not found' }).waitFor();
  await page.locator('#device-list tr', { hasText: 'Study PC' }).waitFor();
  assert.equal(await page.isVisible('#device-detail'), false);
});

test('setup and the page of the PC say the same about a PC with a problem', async () => {
  await page.goto(`${base}/admin/setup.html`);
  await page.locator('#preset-box .cat-grid').waitFor();
  await page.fill('#device-name', 'Study PC');
  await page.click('#register-btn');
  await page.locator('#step-3').waitFor();
  const token = (await api('/devices/activate', { activation_key: await text('activation-key-display') })).body.device_token;
  const report = async problems => {
    const { revision } = (await api('/devices/sync', { version: '0.5.0' }, token)).body;
    await api('/devices/sync', { version: '0.5.0', applied_revision: revision, unprotected: false, problems }, token);
    await page.click('[data-action=checkConnection]');
    await quiet();
    return text('verify-status');
  };
  const bad = await report(['firewall']);
  assert.match(bad, /On, with a problem/);
  assert.match(bad, /the firewall rules are not in place yet/);
  assert.doesNotMatch(bad, /filtering is active|Connected/);
  for (const [width, height] of [[1366, 900], [390, 844]]) {
    await page.setViewportSize({ width, height });
    await page.waitForTimeout(400);
    await page.locator('#verify-status').scrollIntoViewIfNeeded();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/setup-problem-${width}.png` });
  }
  const other = await tab();
  await other.goto(`${base}/admin/devices.html`);
  await open({ name: 'Study PC' }, other);
  assert.equal(await text('filter-state', other), 'On, with a problem');
  // It goes on asking, so the warning ends when the problem does.
  assert.match(await report([]), /Connected!.*filtering is active/s);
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
  const add = (table, columns, rows) => again(() => db.batch(rows.map(values => db.prepare(`INSERT OR IGNORE INTO ${table} (${columns}) VALUES (${values.map(() => '?').join()})`).bind(...values))));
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
  assert.match(await shown(), /^Filter on/);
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
  await part('blocking');
  assert.deepEqual([await page.isDisabled('#strict-udp'), await page.isDisabled('#allow-work-tools'), await page.isDisabled('#safe-search')], [true, true, false]);
  assert.match(await page.locator('label', { has: page.locator('#strict-udp') }).innerText(), /Needs filter version 0\.5\.0/);
});

test('full internet block says what stops, and keeps the list of programs', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('blocking');
  const settled = () => stored(a.id);
  const program = name => page.locator(`#program-choices input[data-arg="${name}"]`).evaluate(box => box.click());

  page.refuse = true;
  await flip('full-block');
  await quiet();
  assert.deepEqual([(await settled()).full_block, await page.isChecked('#full-block')], [undefined, false], 'the question was answered with no');
  page.refuse = false;
  await flip('full-block');
  await until(() => document.getElementById('full-block-state').textContent.includes('not confirmed yet'));
  assert.match(page.asked.at(-1), /Study PC[^]*websites, email[^]*No program is closed/);
  assert.equal((await settled()).full_block, true);
  assert.match(await text('programs-hint'), /nothing is closed, only the internet is blocked/);
  await a.report();
  await until(() => document.getElementById('full-block-state').textContent === 'Full Internet Block');
  await until(() => document.querySelector('#device-list').textContent.includes('Full Internet Block'));
  assert.deepEqual([await page.isDisabled('#watch-only'), await text('watch-only-hint')], [true, 'Turn off Full Internet Block first.']);

  await page.click('[data-action=openPresets]');
  await page.click('.preset[data-preset=adult]');
  await page.click('#preset-save');
  await page.locator('#preset-modal.open').waitFor({ state: 'detached' });
  await quiet();
  assert.deepEqual([(await settled()).mode, (await settled()).full_block], ['all', true], 'a preset must not open the internet');

  // The first program makes the others close, so it asks once more.
  await program('Outlook');
  await quiet();
  assert.match(page.asked.at(-1), /every program that is not on your list is closed/);
  const questions = page.asked.length;
  await program('Word');
  await page.fill('#program-input', 'C:\\Tools\\Drawing');
  await page.click('[data-action=addProgram] button');
  await quiet();
  assert.equal(page.asked.length, questions);
  assert.deepEqual((await settled()).allowed_programs, ['outlook.exe', 'olk.exe', 'winword.exe', 'drawing.exe']);
  assert.deepEqual([await text('program-count'), await page.locator('#other-programs .text').textContent()], ['(3)', 'drawing.exe']);
  await program('Outlook');
  await page.click('#other-programs button');
  await quiet();
  assert.deepEqual((await settled()).allowed_programs, ['winword.exe']);

  await flip('full-block');
  await quiet();
  assert.deepEqual([(await settled()).full_block, (await settled()).allowed_programs], [false, ['winword.exe']], 'the list stays for the next time');
  assert.equal(await page.isVisible('#full-block-state'), false);
  await flip('full-block');
  await quiet();
  assert.match(page.asked.at(-1), /Every program that is not on your list is closed right away/);
});

test('full internet block and watch-only mode cannot both be turned on', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await flip('watch-only');
  await until(() => document.getElementById('full-block').disabled);
  assert.equal(await text('full-block-hint'), 'Turn off Watch-only mode first.');
  await flip('watch-only');
  await until(() => !document.getElementById('full-block').disabled);
});

test('presets keep the sites a person allowed, and say what changes', async () => {
  const a = await pc('Study PC', { whitelisted_domains: ['nasa.gov', 'club.example'] });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('blocking');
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
  const [back, adult] = await choose('adult');
  assert.match(back, /taken out/);
  assert.deepEqual(adult, ['nasa.gov', 'club.example']);
  const teen = (await choose('teen'))[1];
  assert.ok(teen.includes('www.google.com') && teen.includes('club.example') && !teen.includes('starfall.com'));
  assert.deepEqual(new Set((await choose('child'))[1]), new Set(child));
});

test('the bedtime hint says what the PC does in each mode', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('blocking');
  assert.match(await text('schedule-hint'), /still open/);
  await page.click('#site-mode [value=sites]');
  await page.click('[data-action=changeMode]');
  await until(() => /No site opens/.test(document.getElementById('schedule-hint').textContent));
});

test('the way sites open is chosen with the keyboard, says what it does, and changes only when confirmed', async () => {
  const a = await pc('Study PC', { categories: LOCKED, whitelisted_domains: ['club.example'] });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('blocking');
  await page.locator('#site-mode input:checked').focus();
  await page.keyboard.press('ArrowUp');
  assert.match(await text('mode-effect'), /not allowed any kind yet, so only the 1 site on your list will open/);
  await page.keyboard.press('ArrowUp');
  assert.match(await text('mode-effect'), /^Only the 1 site on your list will open/);
  await page.click('[data-action=keepMode]');
  await quiet();
  assert.equal((await stored(a.id)).mode, undefined);
  assert.equal(await page.locator('#site-mode input:checked').getAttribute('value'), 'all');

  await page.keyboard.press('ArrowUp');
  await page.keyboard.press('Tab');
  await page.keyboard.press('Enter');
  await page.locator('#cat-grid.kinds').waitFor();
  assert.equal(await text('kinds-title'), 'Kinds of sites');
  assert.deepEqual((await lockedIn('#cat-grid', 'arg')).sort(), [...LOCKED].sort());
  const news = page.locator('#cat-grid select[data-arg=News]');
  await news.selectOption('allow');
  await page.locator('#cat-grid select[data-arg=Gaming]').selectOption('block');
  await quiet();
  let now = await stored(a.id);
  assert.deepEqual([now.mode, now.allowed_categories, now.categories.includes('Gaming')], ['kinds', ['News'], true]);
  await page.locator('#kinds-title').evaluate(title => title.scrollIntoView());
  await shot('mode-kinds');
  await news.selectOption('block');
  await quiet();
  now = await stored(a.id);
  assert.deepEqual([now.allowed_categories, now.categories.includes('News')], [[], true]);

  await page.click('#site-mode [value=sites]');
  await page.click('[data-action=changeMode]');
  await page.locator('#kinds').waitFor({ state: 'hidden' });
  await quiet();
  now = await stored(a.id);
  assert.deepEqual([now.mode, now.categories.includes('Gaming')], ['sites', true], 'the kinds are kept for later');
  await page.locator('#site-mode').scrollIntoViewIfNeeded();
  await shot('mode-sites');
});

test('a partner is not offered to allow a locked kind that is off', async () => {
  const a = await pc('Study PC');
  await db.prepare('UPDATE devices SET settings = ? WHERE id = ?')
    .bind(JSON.stringify({ mode: 'kinds', categories: LOCKED.filter(c => c !== 'Dating'), allowed_categories: ['News'] }), a.id).run();
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('blocking');
  const choices = kind => page.locator(`#cat-grid select[data-arg=${kind}] option`).allTextContents();
  assert.deepEqual([await choices('Dating'), await choices('News')], [['Not chosen', 'Blocked'], ['Not chosen', 'Allowed', 'Blocked']]);
});

test('a preset shows everything it sets, and every part can be changed before saving', async () => {
  const a = await pc('Study PC', { whitelist_only: true, whitelisted_domains: ['club.example'] });
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('blocking');
  await page.click('[data-action=openPresets]');
  const chosen = () => page.locator('#preset-box [name=mode]:checked').getAttribute('value');
  assert.equal(await chosen(), 'sites', 'settings from before there were modes');
  await page.click('.preset[data-preset=teen]');
  assert.equal(await chosen(), 'kinds');
  assert.equal(await page.locator('[data-category=Education]').inputValue(), 'allow');
  assert.match(await page.locator('[data-mode-effect]').textContent(), /8 kinds you allow and the 12 sites on your list/);
  await page.locator('#preset-box [data-kinds]').evaluate(kinds => kinds.scrollIntoView());
  await shot('preset-teen');
  await page.locator('[data-category=Shopping]').selectOption('block');
  assert.match(await page.locator('[data-mode-effect]').textContent(), /7 kinds/);
  await page.click('#preset-save');
  await page.locator('#preset-modal.open').waitFor({ state: 'detached' });
  await quiet();
  let now = await stored(a.id);
  assert.deepEqual([now.mode, now.whitelist_only, now.allowed_categories.includes('Shopping'), now.categories.includes('Shopping'), now.schedules.length], ['kinds', undefined, false, true, 1]);

  await page.click('[data-action=openPresets]');
  await page.click('.preset[data-preset=work]');
  assert.equal(await chosen(), 'all');
  assert.equal(await page.locator('[data-category=SocialMedia]').isChecked(), true);
  await shot('preset-work');
  await page.click('#preset-save');
  await page.locator('#preset-modal.open').waitFor({ state: 'detached' });
  await quiet();
  now = await stored(a.id);
  assert.ok(now.whitelisted_domains.includes('linkedin.com') && now.whitelisted_domains.includes('club.example') && !now.whitelisted_domains.includes('duckduckgo.com'));
  assert.deepEqual([now.mode, now.allowed_categories, now.schedules], ['all', [], []]);
});

test('a PC can be opened, changed and closed with the keyboard alone', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  const name = page.locator(`#device-list button[data-arg="${a.id}"]`);
  await name.focus();
  await page.keyboard.press('Enter');
  await until(() => document.activeElement.id === 'detail-name' && document.activeElement.textContent === 'Study PC');
  await page.locator('#pc-tabs a[href="#blocking"]').focus();
  await page.keyboard.press('Enter');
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

const TABS = ['overview', 'blocking', 'sites', 'hours', 'pin', 'activity', 'tools'];
const shownTabs = () => page.locator('[data-tab]:visible').evaluateAll(all => all.map(tab => tab.dataset.tab));

test('a PC has its own address for every tab, and Back goes the same way back', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  assert.deepEqual([await shownTabs(), await page.isVisible('#pc-list')], [['overview'], false]);
  for (const tab of TABS) {
    await part(tab);
    await until(tab => !document.querySelector(`[data-tab=${tab}]`).hidden, tab);
    assert.deepEqual(await shownTabs(), [tab]);
    assert.deepEqual(await page.locator('#pc-tabs [aria-current=page]').evaluateAll(all => all.map(link => link.getAttribute('href'))), [`#${tab}`]);
  }
  assert.equal(new URL(page.url()).search + new URL(page.url()).hash, `?pc=${a.id}#tools`);
  await page.reload();
  await until(() => document.getElementById('detail-name').textContent === 'Study PC');
  assert.deepEqual(await shownTabs(), ['tools']);
  await page.goBack();
  await until(() => !document.querySelector('[data-tab=activity]').hidden);
  assert.equal(await text('detail-name'), 'Study PC');

  // What is not a tab is the first one, and leaving takes the PC out of the address.
  await page.goto(`${base}/admin/devices.html?pc=${a.id}#nothing`);
  await until(() => document.getElementById('detail-name').textContent === 'Study PC');
  assert.deepEqual(await shownTabs(), ['overview']);
  await page.click('#all-pcs');
  await page.locator('#device-list tr', { hasText: 'Study PC' }).waitFor();
  assert.deepEqual([new URL(page.url()).search, await page.isVisible('#device-detail')], ['', false]);
});

test('Back from a PC shows the list, and Forward the PC again', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await page.goBack();
  await page.locator('#pc-list').waitFor();
  assert.equal(await page.isVisible('#device-detail'), false);
  await page.goForward();
  await until(() => document.getElementById('detail-name').textContent === 'Study PC' && !document.getElementById('device-detail').inert);
  assert.equal(await page.isVisible('#pc-list'), false);
});

test('what is typed stays when another tab is opened', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('sites');
  await page.fill('#wl-input', 'club.example');
  await part('hours');
  await part('sites');
  assert.equal(await page.inputValue('#wl-input'), 'club.example');
});

test('the overview of a PC says what is set now, and what happened last', async () => {
  const a = await pc('Study PC', { categories: LOCKED, blacklisted_domains: ['bad.example'], blocked_apps: ['<b>game</b>.exe'] });
  await api('/devices/logs', { logs: Array.from({ length: 7 }, (_, i) => ({ event_type: 'blocked', details: JSON.stringify({ domain: `site${i}.example` }) })) }, a.token);
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await until(() => document.querySelectorAll('#last-logs .badge').length === 5);
  assert.match(await text('summary'), /Everything except what I block.*Gambling.*0 allowed, 1 blocked.*Internet all day.*<b>game<\/b>\.exe/s);
  await part('sites');
  await page.fill('#wl-input', 'club.example');
  await page.click('[data-arg=whitelist][data-action=addDomain]');
  await until(() => /club\.example/.test(document.getElementById('whitelist').textContent));
  // Someone at the PC goes on meanwhile.
  await api('/devices/logs', { logs: [{ event_type: 'blocked', details: '{"domain":"new.example"}' }] }, a.token);
  await part('overview');
  await until(() => /1 allowed, 1 blocked/.test(document.getElementById('summary').textContent) && /new\.example/.test(document.getElementById('last-logs').textContent));
  await page.locator('#summary a', { hasText: 'Change' }).nth(2).click();
  await until(() => !document.querySelector('[data-tab=hours]').hidden);
  await part('activity');
  assert.equal(await page.getAttribute('#all-activity', 'href'), `/admin/logs.html?pc=${a.id}`);
});

test('the pause is explained where the PIN is set, and the warning stays on every tab', async () => {
  const a = await pc('Study PC', {}, '0.5.0');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('pin');
  assert.match(await page.locator('[data-tab=pin]').innerText(), /needs a PIN that the person there does not have\. Pause the filter for them from this page, or give them the PIN\./);
  assert.equal(await page.isVisible('#pause-btn'), true);
  await part('blocking');
  await flip('watch-only');
  for (const tab of TABS) {
    await part(tab);
    await page.locator('#not-protected').waitFor({ state: 'visible' });
  }
});

test('the hours form is in line, and its clock can be seen in both themes', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  await part('hours');
  const middles = await page.locator('.schedule-add input[type=time], .schedule-add button').evaluateAll(all => all.map(el => { const box = el.getBoundingClientRect(); return box.top + box.height / 2; }));
  assert.equal(middles.length, 3);
  assert.ok(Math.max(...middles) - Math.min(...middles) <= 1, String(middles));
  const scheme = theme => page.evaluate(theme => { document.documentElement.dataset.theme = theme; return getComputedStyle(document.getElementById('schedule-start')).colorScheme; }, theme);
  assert.equal(await scheme('dark'), 'dark');
  assert.notEqual(await scheme('light'), 'dark');
});

test('Full Internet Block comes first on its tab, and the overview says it is on', async () => {
  const a = await pc('Study PC');
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  assert.doesNotMatch(await text('summary'), /Full Internet Block/);
  await part('blocking');
  assert.deepEqual((await page.locator('[data-tab=blocking] h3').allTextContents()).slice(0, 3), ['Full Internet Block', 'Presets', 'How sites open']);
  await flip('full-block');
  await quiet();
  await part('overview');
  await until(() => /^Full Internet Block is on/.test(document.querySelector('#summary strong').textContent));
});

test('every tab fits 1366 and 390 px, and a phone picks it from a list', async () => {
  const a = await pc('A PC with quite a long name in the office on the second floor', { mode: 'kinds', categories: LOCKED, allowed_categories: ['News', 'Education'], inspect_https: true, full_block: true, allowed_programs: ['winword.exe', 'a-program-with-quite-a-long-name-from-the-office.exe'],
    whitelisted_domains: [`${'long-'.repeat(11)}name.example`], blocked_apps: ['game.exe'], schedules: [{ days: [0, 1, 2, 3, 4], start: 1320, end: 360 }] });
  await api('/devices/logs', { logs: [{ event_type: 'blocked', details: JSON.stringify({ domain: `${'long-'.repeat(11)}name.example`, category: 'Adult' }) }] }, a.token);
  await page.goto(`${base}/admin/devices.html`);
  await open(a);
  for (const width of [1366, 390]) {
    await page.setViewportSize({ width, height: 900 });
    await page.waitForTimeout(400);
    assert.deepEqual([await page.isVisible('#pc-tabs'), await page.isVisible('#pc-tab')], [width === 1366, width === 390]);
    for (const tab of TABS) {
      if (width === 390) await page.selectOption('#pc-tab', tab); else await part(tab);
      await until(tab => !document.querySelector(`[data-tab=${tab}]`).hidden, tab);
      await quiet();
      assert.equal(await page.inputValue('#pc-tab'), tab);
      // A card cuts off what is too wide, so the page itself stays narrow. A table scrolls in its own box.
      assert.deepEqual(await page.evaluate(() => [document.documentElement.scrollWidth, [...document.querySelectorAll('.content *')]
        .filter(el => el.getBoundingClientRect().right > innerWidth && !el.closest('.table-wrap thead')).map(el => el.outerHTML.slice(0, 80))]), [width, []], `${tab} ${width}`);
      if (process.env.SHOTS) for (const theme of ['dark', 'light']) {
        await page.evaluate(theme => { document.documentElement.dataset.theme = theme; }, theme);
        await page.screenshot({ path: `${process.env.SHOTS}/tab-${tab}-${width}-${theme}.png`, fullPage: true });
      }
    }
  }
});

test('a database call is repeated once after a closed connection, and never after another error', async () => {
  const fails = (...errors) => { const call = async () => { call.runs++; if (errors.length) throw errors.shift(); return 'done'; }; call.runs = 0; return call; };
  const closed = () => new TypeError('fetch failed'), reset = () => Object.assign(new Error('read ECONNRESET'), { code: 'ECONNRESET' });
  for (const error of [closed, reset]) {
    const call = fails(error());
    assert.deepEqual([await again(call), call.runs], ['done', 2]);
  }
  const twice = fails(closed(), closed()), other = fails(new Error('D1_ERROR: no such table'));
  await assert.rejects(again(twice), /fetch failed/);
  await assert.rejects(again(other), /no such table/);
  assert.deepEqual([twice.runs, other.runs], [2, 1]);
});

test('a super admin sees the name of the manager of a PC, not an account id', async () => {
  const a = await pc('Study PC');
  await db.prepare("UPDATE accounts SET name = ' ', email = 'casey.morgan.with.a.long.address@example.test' WHERE id = ?").bind(`m${count}`).run();
  await db.prepare("INSERT INTO accounts (id, email, password_hash, name, status) VALUES ('managing-blake', 'managing-blake@example.test', 'x', 'Blake <b>Rivera</b>', 'approved')").run();
  await db.prepare("INSERT INTO devices (id, device_id, name, managed_by) VALUES ('of-blake', 'of-blake', 'Office PC', 'managing-blake')").run();
  await page.goto(`${base}/admin/devices.html`);
  const cell = id => page.locator(`#device-list tr[data-arg="${id}"] td[data-role=super_admin]`);
  await cell(a.id).waitFor({ state: 'attached' });
  assert.equal(await cell(a.id).isVisible(), false, 'a partner has no such column');
  await db.prepare("UPDATE accounts SET role = 'super_admin' WHERE id = ?").bind(`m${count}`).run();
  for (const [width, height] of [[1366, 900], [390, 844]]) {
    await page.setViewportSize({ width, height });
    await page.reload();
    await cell('of-blake').waitFor();
    assert.deepEqual([await cell('of-blake').innerText(), await cell(a.id).innerText()], ['Blake <b>Rivera</b>', 'casey.morgan.with.a.long.address@example.test']);
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
    if (width === 390) await cell('of-blake').scrollIntoViewIfNeeded();
    if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/managed-by-${width}.png` });
  }
});

test('setup tells the manager to keep the PIN', async () => {
  await page.goto(`${base}/admin/setup.html`);
  const hint = page.locator('.form-group:has(#device-pin) small');
  await hint.waitFor();
  assert.equal(await hint.innerText(), 'Pauses the filter at the PC. The person there does not have it; they ask you for a pause.');
  await shot('setup-pin');
});
