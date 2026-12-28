import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import vm from 'node:vm';
import { randomUUID } from 'node:crypto';

const dir = new URL('../../dashboard/', import.meta.url);
const read = name => readFileSync(new URL(name, dir), 'utf8');
const files = readdirSync(dir);
const pages = files.filter(f => f.endsWith('.html'));
const scripts = files.filter(f => f.endsWith('.js'));
const scriptsOf = page => [...read(page).matchAll(/<script src="\/admin\/([^"]+)"><\/script>/g)].map(m => m[1]);

/** Stands in for a page element: keeps what is written to it, and any other use of it does nothing. */
function element(own = {}) {
  const props = { value: '', textContent: '', innerHTML: '', dataset: {}, hidden: false, ...own };
  return new Proxy(function () {}, {
    get(_, key) {
      if (key in props) return props[key];
      if (key === 'then') return undefined;
      if (key === Symbol.iterator) return [][Symbol.iterator];
      if (key === Symbol.toPrimitive) return () => '';
      return element();
    },
    set(_, key, value) { props[key] = value; return true; },
    apply: () => element(),
  });
}

/** Runs a page's own scripts. `answer(method, path, body)` plays the server. */
async function open(page, answer = () => ({ status: 401 })) {
  const byId = {}, calls = [], listeners = {};
  // Only elements that are really in the page, or in what its scripts draw, can be found.
  const markup = [page, ...scriptsOf(page)].map(read).join('');
  const exists = id => new RegExp(`\\bid="${id}"`).test(markup) || new RegExp(`id="[\\w-]*\\$\\{`).test(markup);
  const location = { href: '', pathname: `/admin/${page}`, hash: '', search: '' };
  const document = element({
    getElementById: id => exists(id) ? (byId[id] ??= element()) : null,
    addEventListener: (type, run) => { listeners[type] = run; },
    querySelector: selector => selector === '.toast-container' ? null : element(),
    querySelectorAll: () => [],
    cookie: '',
  });
  const context = vm.createContext({
    document, location, URL, URLSearchParams, console, crypto: { randomUUID },
    window: { location }, localStorage: element(), navigator: element(), history: element(), confirm: () => true,
    setInterval: () => 0, clearInterval() {}, setTimeout: () => 0,
    fetch: async (url, opts = {}) => {
      calls.push({ url, method: opts.method ?? 'GET', headers: opts.headers ?? {}, body: opts.body && JSON.parse(opts.body) });
      const { status = 200, body = {}, headers = {} } = answer(opts.method, url.replace('/api', '')) ?? {};
      return { ok: status < 400, status, json: async () => body, headers: new Headers(headers) };
    },
  });
  for (const name of scriptsOf(page)) vm.runInContext(read(name), context, { filename: name });
  await new Promise(setImmediate);
  const run = code => vm.runInContext(code, context);
  return {
    calls, location, listeners, run,
    el: id => document.getElementById(id),
    act: (name, arg, el = element()) => { context.args = [arg, el]; return run(`ACTIONS[${JSON.stringify(name)}](...args)`); },
  };
}

const owner = { id: 'a1', email: 'avery@example.test', name: 'Avery Lane', role: 'super_admin', status: 'approved' };
const server = routes => (method, path) => path === '/account/profile' ? { body: owner }
  : routes[`${method} ${path.split('?')[0]}`] ?? { body: [] };

test('the pages work under a policy without inline scripts', () => {
  for (const page of pages) {
    const html = read(page);
    for (const [tag, attributes, body] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)) {
      assert.match(attributes, /^ src="\/admin\/[a-z-]+\.js"$/, `${page}: ${tag.slice(0, 80)}`);
      assert.equal(body, '', page);
    }
    assert.doesNotMatch(html, /<(?:iframe|object|embed|base)\b/i, page);
  }
  for (const name of [...pages, ...scripts]) {
    const text = read(name);
    // Markup, also inside scripts. `button.onclick = ` in a script is a property and allowed.
    assert.doesNotMatch(text, /[\s"'`]on[a-z]+\s*=\s*\\?["'`$]/i, `${name}: inline handler`);
    assert.doesNotMatch(text, /document\.write|javascript:|\beval\(|new Function|set(?:Timeout|Interval)\(\s*["'`]/i, name);
  }
});

test('every local file a page asks for exists', () => {
  const routes = ['/', '/account', '/download', '/privacy', '/admin/'];
  for (const name of [...pages, ...scripts]) {
    for (const [, link] of read(name).matchAll(/(?:href|src)="([^"#]+)"|location\.href = '([^']+)'/g).map(m => [m[0], m[1] ?? m[2]])) {
      if (/^(https:\/\/|mailto:)/.test(link) || routes.includes(link)) continue;
      assert.match(link, /^\/admin\//, `${name}: ${link} must work from every address`);
      assert.ok(existsSync(new URL(link.slice('/admin/'.length), dir)), `${name}: ${link}`);
    }
  }
});

test('the house on the front page opens what the presets open', () => {
  const { HOUSE, PRESETS, kinds } = vm.runInNewContext(`${read('home.js').split('const SKY')[0]}\n${read('presets.js')}\n({ HOUSE, PRESETS, kinds: Object.keys(CATEGORIES) })`, { Icons: {}, API: {}, Intl });
  const windows = [...read('home.html').matchAll(/<li class="window( shut)?" data-kind="(\w+)"/g)].map(([, shut, kind]) => ({ kind, shut: !!shut }));
  assert.equal(windows.length, 12);
  assert.deepEqual(Object.keys(HOUSE), Object.keys(PRESETS));
  for (const [name, { settings }] of Object.entries(PRESETS)) {
    // The list of a child holds learning sites only.
    const opens = kind => settings.mode === 'sites' ? kind === 'Education' : settings.mode === 'kinds' ? settings.allowed_categories.includes(kind) : !settings.categories.includes(kind);
    for (const { kind, shut } of windows) {
      assert.ok(kinds.includes(kind), kind);
      assert.equal(HOUSE[name].opens.includes(kind), opens(kind), `${name}: ${kind}`);
      if (name === 'teen') assert.equal(shut, !opens(kind), `before the script runs: ${kind}`);
    }
    const hours = settings.schedules[0];
    assert.deepEqual([...HOUSE[name].closed ?? []], hours ? [hours.start / 60, hours.end / 60] : [], name);
  }
});

test('the privacy page can be reached from every public page and from the dashboard', () => {
  for (const name of ['home.html', 'download.html', 'login.html', 'register.html', 'index-block.html', 'app.js']) {
    assert.match(read(name), /href="(?:https:\/\/filter\.shalomkarr\.com)?\/privacy"/, name);
  }
});

test('the pages name the contact address and the automatic domains the server has', () => {
  const source = name => readFileSync(new URL(`../src/${name}`, import.meta.url), 'utf8');
  const [, contact] = source('email.ts').match(/CONTACT = '([^']+)'/);
  for (const name of [...pages, ...scripts]) {
    // Every address that is written down. The reply button takes its address from the mail.
    for (const [, address] of read(name).matchAll(/mailto:(?!\$\{)([^"?]+)/g)) assert.equal(address, contact, name);
  }
  for (const name of ['register.html', 'privacy.html']) assert.ok(read(name).includes(`mailto:${contact}`), name);
  assert.doesNotMatch(read('privacy.html'), /issues/);

  const domains = [...source('auth.ts').match(/AUTO_PARTNER_DOMAINS = \[([^\]]*)\]/)[1].matchAll(/'([^']+)'/g)].map(m => m[1]);
  assert.ok(domains.length > 0);
  const [, named] = read('register.html').match(/Addresses at (.+?) are approved automatically once the emailed code is confirmed/);
  assert.deepEqual(named.split(/, | and /), domains);
});

test('the download page says what Microsoft Defender may do', () => {
  assert.match(read('download.html'), /Microsoft Defender may remove the setup program\.[^]*kept working[^]*do not switch Defender off/);
});

test('the download, sign-up and start pages say that this is a beta test', () => {
  for (const name of ['download.html', 'register.html', 'index.html']) {
    assert.match(read(name), /<p class="beta"><strong>Beta testing\.<\/strong>[^<]*can miss sites or block wrong ones[^<]*Windows 11 only[^<]*Do not rely on it alone\.<\/p>/, name);
  }
});

test('every page loads, and every button on it has something to do', async () => {
  for (const page of pages.filter(p => scriptsOf(p).includes('app.js'))) {
    const { run } = await open(page);
    const known = run('Object.keys(ACTIONS)');
    const named = [page, ...scriptsOf(page)].flatMap(name => [...read(name).matchAll(/data-action="([^"]*)"/g)].map(m => [name, m[1]]));
    assert.ok(named.length > 0, page);
    for (const [name, value] of named) {
      for (const action of value.startsWith('${') ? value.match(/'(\w+)'/g).map(a => a.slice(1, -1)) : [value]) {
        assert.ok(known.includes(action), `${page}: ${name} uses "${action}"`);
      }
    }
  }
});

test('scripts never hold the session, and remove what older versions stored', async () => {
  for (const name of [...pages, ...scripts]) {
    const text = read(name);
    if (name !== 'app.js') assert.doesNotMatch(text, /sk_token|sk_user|document\.cookie|localStorage|sessionStorage|\bfetch\('\/api/, name);
    assert.doesNotMatch(text, /Authorization|Bearer|data\.token/, name);
  }
  assert.equal(read('app.js').match(/sk_token/g).length, 1);
  assert.doesNotMatch(read('app.js'), /(?:getItem|setItem)\('sk_(?!theme)/);
  const { run } = await open('awaiting.html');
  assert.match(run('document.cookie'), /^sk_user=;expires=Thu, 01 Jan 1970/);
});

test('changes carry the header the server asks for', async () => {
  const { run, calls } = await open('awaiting.html', () => ({}));
  await run("API.get('/x')");
  await run("API.post('/x', { a: 1 })");
  await run("API.put('/x')");
  await run("API.delete('/x')");
  assert.deepEqual(calls.map(c => [c.method, c.headers['X-Filter-Dashboard']]), [['GET', undefined], ['POST', '1'], ['PUT', '1'], ['DELETE', '1']]);
  assert.deepEqual(calls[1].body, { a: 1 });
});

test('without a session every page with a sidebar opens the sign-in page', async () => {
  for (const page of pages.filter(p => /class="layout"/.test(read(p)))) {
    const { location, calls } = await open(page);
    assert.equal(location.href, '/admin/login.html', page);
    assert.deepEqual(calls.map(c => c.url), ['/api/account/profile'], page);
  }
});

test('signing out asks the server, and says so when it did not work', async () => {
  const good = await open('awaiting.html', () => ({}));
  await good.act('logout');
  assert.deepEqual([good.calls[0].method, good.calls[0].url, good.location.href], ['POST', '/api/auth/logout', '/admin/login.html']);
  const bad = await open('awaiting.html', () => ({ status: 500, body: { error: 'Broken' } }));
  await bad.act('logout');
  assert.equal(bad.location.href, '');
});

test('a click on a tick box in a row does not open the row', async () => {
  const { run, listeners } = await open('awaiting.html');
  run("let opened = 0; registerActions({ open: () => opened++ })");
  const row = { matches: () => false, dataset: { action: 'open' } };
  const click = inLabel => listeners.click({ type: 'click', target: { closest: s => s === '[data-action]' ? row : inLabel } });
  click(null);
  click({});
  assert.equal(run('opened'), 1);
});

test('partners show their number of PCs, and messages use real words', async () => {
  const page = await open('partners.html', server({ 'GET /partners': { body: [{ id: 'p1', name: 'Blake <b>', email: 'b@example.test', device_count: 3 }] } }));
  assert.match(page.el('list-active').innerHTML, /<td>3<\/td>/);
  assert.match(page.el('list-active').innerHTML, /Blake &#60;b&#62;/);
  page.run("let said = []; ToastManager.success = text => said.push(text)");
  for (const action of ['approve', 'deny', 'suspend', 'activate']) await page.act(action, 'p1');
  assert.deepEqual([...page.run('said')], ['Partner approved', 'Partner denied', 'Partner suspended', 'Partner reactivated']);
});

test('the server filters the logs, and says how many pages there are', async () => {
  const page = await open('logs.html', server({ 'GET /logs': { body: [], headers: { 'X-Total-Count': '120' } } }));
  page.run("let pager; renderPagination = (_, page, pages, go) => { pager = { page, pages, go } }");
  page.el('filter-event').value = 'blocked';
  page.act('applyFilters');
  await new Promise(setImmediate);
  assert.equal(page.run('pager.pages'), 3);
  // A filter that was picked but not applied must not leak into the next page.
  page.el('filter-event').value = 'pause';
  page.run('pager.go(3)');
  await new Promise(setImmediate);
  assert.equal(page.calls.at(-1).url, '/api/logs?limit=50&offset=100&event_type=blocked');
  assert.equal(page.run('pager.page'), 3);
});

test('the server makes the device ID', async () => {
  const page = await open('devices.html', server({}));
  page.el('new-device-name').value = 'Office PC';
  await page.act('addDevice');
  const { request_id, ...asked } = page.calls.find(c => c.method === 'POST').body;
  assert.deepEqual(asked, { name: 'Office PC' });
  assert.match(request_id, /^[0-9a-f-]{36}$/);
  for (const name of scripts) assert.doesNotMatch(read(name), /getRandomValues|Math\.random/, name);
});

test('the new switches save one setting and keep the others', async () => {
  const page = await open('devices.html', server({ 'GET /devices/d1': { body: { id: 'd1', settings: { safe_search: true } } } }));
  await page.act('selectDevice', 'd1');
  await page.act('toggleSetting', 'allow_work_tools', { checked: true });
  await page.act('toggleSetting', 'strict_udp', { checked: true });
  assert.deepEqual(page.calls.filter(c => c.method === 'PUT').map(c => c.body.settings), [
    { safe_search: true, allow_work_tools: true },
    { safe_search: true, allow_work_tools: true, strict_udp: true },
  ]);
});

test('a change made elsewhere in the meantime is kept, and this one is saved on top of it', async () => {
  // What the server holds. The other tab adds b.example after this page was read.
  let stored = { blacklisted_domains: ['a.example'] }, revision = 1;
  const base = server({});
  let page;
  page = await open('devices.html', (method, path) => {
    if (path !== '/devices/d1') return base(method, path);
    if (method !== 'PUT') return { body: { id: 'd1', settings: stored, settings_revision: revision } };
    const body = page.calls.at(-1).body;
    if (body.settings_revision !== revision) return { status: 409, body: { error: 'Changed' } };
    stored = body.settings;
    return { body: { success: true, settings_revision: ++revision } };
  });
  await page.act('selectDevice', 'd1');
  stored = { blacklisted_domains: ['a.example', 'b.example'], safe_search: false };
  revision++;
  page.el('bl-input').value = 'c.example';
  await page.act('addDomain', 'blacklist');
  assert.deepEqual(stored, { blacklisted_domains: ['a.example', 'b.example', 'c.example'], safe_search: false });
  assert.match(page.el('blacklist').innerHTML, /b\.example/);
  await page.act('removeDomain', 'blacklist', { dataset: { domain: 'a.example' } });
  await page.act('toggleCategory', 'Drugs', { checked: true });
  await page.act('toggleInspection', undefined, { checked: true });
  await page.act('toggleSetting', 'safe_search', { checked: true });
  assert.deepEqual(stored, { blacklisted_domains: ['b.example', 'c.example'], safe_search: true, inspect_https: true, categories: ['Drugs'] });
});

test('no page says a PC is filtering before the PC said so', async () => {
  const now = new Date().toISOString();
  const badge = async device => {
    const page = await open('devices.html', server({ 'GET /devices/d1': { body: { id: 'd1', settings: {}, ...device } } }));
    await page.act('selectDevice', 'd1');
    return page.el('filter-state').textContent;
  };
  assert.equal(await badge({}), 'Not installed yet');
  assert.equal(await badge({ last_heartbeat: now }), 'Not confirmed yet');
  assert.equal(await badge({ last_heartbeat: now, applied_revision: 'r' }), 'Filter on');
  assert.equal(await badge({ last_heartbeat: '2020-01-01T00:00:00Z', applied_revision: 'r' }), 'Offline');

  const setup = async device => {
    const page = await open('setup.html', server({ 'GET /devices/d1': { body: { id: 'd1', ...device } } }));
    await page.run("checkConnection('d1')");
    return page.el('verify-status').innerHTML;
  };
  assert.doesNotMatch(await setup({ last_heartbeat: now }), /filtering is active/);
  assert.doesNotMatch(await setup({ last_heartbeat: now, applied_revision: 'r', unprotected: 1 }), /filtering is active/);
  assert.match(await setup({ last_heartbeat: now, applied_revision: 'r', unprotected: 0 }), /filtering is active/);
});

test('a code that could not be sent again is not called sent', async () => {
  const answer = (status, sent) => (method, path) => path === '/auth/login' ? { body: { requires_otp: true, email: 'casey@example.test', challenge: 'c1' } }
    : { status, body: status < 400 ? { success: true, sent } : { error: 'Too many codes were sent. Try again in an hour.' } };
  for (const [status, message, sent] of [
    [429, 'Too many codes were sent. Try again in an hour.'],
    [200, 'A new code was sent.', true],
    [200, 'The code could not be emailed. Wait a minute, then press Resend code.', false],
    [200, 'If this address is waiting for a code, a new one is on its way.'],
  ]) {
    const page = await open('login.html', answer(status, sent));
    page.run("let said = ''; say = text => { said = text }");
    await page.act('signIn');
    await page.act('resendCode');
    assert.equal(page.run('said'), message);
    assert.deepEqual(page.calls.at(-1).body, { email: 'casey@example.test', purpose: 'login', challenge: 'c1' });
  }
});

test('reasons from a PC are shown in plain words', () => {
  const context = vm.createContext({});
  vm.runInContext(read('events.js'), context);
  const shown = reason => context.eventDetails(JSON.stringify({ domain: 'example.com', reason }));
  assert.equal(shown('NotListed'), 'example.com: not an allowed site');
  assert.equal(shown('Unknown'), 'example.com: a site we do not know');
  assert.equal(shown('BlockedByManager'), 'example.com: blocked by you');
  assert.equal(shown('Adult'), 'example.com: Adult');
});
