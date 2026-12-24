// Support mail: the real Worker and pages, against a local stand-in for Resend. Nothing here reaches the internet.
import { test, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { build } from 'esbuild';
import { Miniflare, Response } from 'miniflare';
import { chromium } from 'playwright-core';

const root = new URL('..', import.meta.url);
const dashboard = new URL('../dashboard/', root);
const TYPES = { html: 'text/html', js: 'text/javascript', css: 'text/css' };
const SUPPORT = 'support@filter.shalomkarr.com';
const ROUTES = ['/mail/received', `/mail/received/${id(1)}`, '/mail/sent'];
let mf, bare, db, base, browser, asked, answer;

function id(n) { return `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`; }
const json = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const received = (n, more = {}) => ({
  id: id(n), to: [SUPPORT], from: `person${n}@example.test`, created_at: '2026-12-20T10:00:00.000Z', subject: `Question ${n}`,
  cc: [], bcc: [], reply_to: [], attachments: [], ...more,
});
const sent = (n, more = {}) => ({
  id: id(n), to: ['blake@example.test'], from: `ShalomKarr Filter <${SUPPORT}>`, created_at: '2026-12-20 10:00:00.123456+00',
  subject: 'Login verification code - ShalomKarr Filter', cc: null, bcc: null, reply_to: null, last_event: 'delivered', ...more,
});
const list = (data, has_more = false) => json({ object: 'list', has_more, data });

before(async () => {
  const out = await build({
    entryPoints: [new URL('src/index.ts', root).pathname.replace(/^\/([A-Za-z]:)/, '$1')],
    bundle: true, format: 'esm', write: false, target: 'es2022',
  });
  const options = {
    modules: true, script: out.outputFiles[0].text, compatibilityDate: '2024-09-23', d1Databases: ['DB'], port: 0,
    outboundService: request => {
      asked.push({ url: request.url, method: request.method, key: request.headers.get('Authorization'), agent: request.headers.get('User-Agent') });
      return answer(new URL(request.url));
    },
    serviceBindings: {
      ASSETS: request => {
        const name = new URL(request.url).pathname.slice(1);
        const file = new URL(name, dashboard);
        return existsSync(file) && name ? new Response(readFileSync(file), { headers: { 'Content-Type': TYPES[name.split('.').pop()] ?? 'application/octet-stream' } })
          : new Response('', { status: 404 });
      },
    },
  };
  mf = new Miniflare({ ...options, bindings: { RESEND_READ_KEY: 're_made_up' } });
  bare = new Miniflare(options);
  base = `http://localhost:${(await mf.ready).port}`;
  for (const server of [mf, bare]) {
    db = await server.getD1Database('DB');
    for (const file of ['schema.sql', ...readdirSync(new URL('migrations/', root)).sort().map(f => `migrations/${f}`)]) {
      const sql = readFileSync(new URL(file, root), 'utf8').replace(/^--.*$/gm, '');
      for (const stmt of sql.split(';').map(s => s.trim()).filter(Boolean)) await db.prepare(stmt).run();
    }
    for (const [who, role, status] of [['owner', 'super_admin', 'approved'], ['partner', 'it_partner', 'approved'], ['family', 'user', 'approved'], ['gone', 'super_admin', 'suspended']]) {
      await db.prepare("INSERT INTO accounts (id, email, password_hash, name, role, status) VALUES (?, ?, 'x', 'Avery Lane', ?, ?)").bind(who, `${who}@example.test`, role, status).run();
      await db.prepare("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, datetime('now', '+1 hour'))")
        .bind(createHash('sha256').update(`${who}-session`).digest('hex'), who).run();
    }
  }
  db = await mf.getD1Database('DB');
  browser = await chromium.launch({ channel: 'chrome' });
});
after(async () => { await browser?.close(); await mf?.dispose(); await bare?.dispose(); });
beforeEach(() => { asked = []; answer = () => list([]); });

async function get(path, who = 'owner', server = mf) {
  const res = await server.dispatchFetch(`http://filter.test/api${path}`, { headers: who ? { Cookie: `__Host-session=${who}-session` } : {} });
  const text = await res.text();
  return { status: res.status, text, body: JSON.parse(text) };
}

test('only the super admin gets mail, and nobody else makes the server ask Resend', async () => {
  answer = url => url.pathname.endsWith(id(1)) ? json(received(1, { text: 'Hello' })) : list([]);
  for (const path of ROUTES) {
    for (const [who, status] of [[null, 401], ['nobody', 401], ['partner', 403], ['family', 403], ['gone', 403]]) {
      assert.equal((await get(path, who)).status, status, `${path} ${who}`);
      // The same without a key: whether it is set is not for others to know.
      assert.equal((await get(path, who, bare)).status, status, `${path} ${who}`);
    }
  }
  assert.deepEqual(asked, []);
  for (const path of ROUTES) assert.equal((await get(path)).status, 200, path);
  assert.deepEqual([...new Set(asked.map(a => `${a.method} ${a.key} ${a.agent}`))], ['GET Bearer re_made_up shalomkarr-filter']);
});

test('without the key nothing is asked, and the answer says so', async () => {
  for (const path of ROUTES) assert.deepEqual((await get(path, 'owner', bare)).body, { needs_key: true });
  assert.deepEqual(asked, []);
});

test('codes in sent mail never leave the server, and its body is never asked for', async () => {
  answer = () => list([
    sent(1, { subject: 'Your code is 123456', html: 'code 87654321', text: 'code 87654321' }),
    sent(2, { subject: '12\u200b345678 and 1234567, but 12345 and 2026' }),
    sent(3, { subject: `${'x'.repeat(195)} 654321` }),
    sent(4, { from: 'Another product <hello@example.test>', subject: 'Not ours' }),
  ]);
  const { text, body } = await get('/mail/sent');
  assert.doesNotMatch(text, /\d{6}(?!Z)/);
  assert.doesNotMatch(text, /6543|html|87654/);
  assert.deepEqual(body.mail.map(m => m.subject).slice(0, 2), ['Your code is ••••••', '•••••• and ••••••, but 12345 and 2026']);
  assert.deepEqual(body.mail[0], { to: ['blake@example.test'], subject: 'Your code is ••••••', created_at: '2026-12-20T10:00:00.123Z', state: 'delivered' });
  assert.equal(body.mail.length, 3);

  // There is no address for one sent mail, and the one for received mail does not lead to it.
  assert.equal((await get(`/mail/sent/${id(1)}`)).status, 404);
  await get(`/mail/received/${id(1)}`);
  await get(`/mail/received/${encodeURIComponent(`../${id(1)}`)}`);
  for (const { url } of asked) assert.match(new URL(url).pathname, /^\/emails(\/receiving(\/[0-9a-f-]{36})?)?$/);
});

test('a code quoted in received mail is hidden too', async () => {
  const mail = received(1, { subject: 'Re: 123456', text: 'I got this:\n> 87654321\nCall 555-0142', attachments: [{ filename: '123456.txt', size: 3 }] });
  answer = url => url.pathname.endsWith(id(1)) ? json(mail) : url.pathname.endsWith(id(2)) ? json({ ...mail, text: null, html: '<p>8765<b>4321</b></p>' }) : list([mail]);
  for (const path of ['/mail/received', `/mail/received/${id(1)}`, `/mail/received/${id(2)}`]) assert.doesNotMatch((await get(path)).text, /123456|8765|4321/, path);
  assert.equal((await get(`/mail/received/${id(1)}`)).body.text, 'I got this:\n> ••••••\nCall 555-0142');
});

test('only mail to the support address is listed or opened', async () => {
  const mails = [received(1), received(2, { to: ['someone@else.test'] }), received(3, { to: [], cc: ['Support <Support@Filter.ShalomKarr.com>'] }), received(4, { to: [`x${SUPPORT}`] })];
  answer = url => url.pathname === '/emails/receiving' ? list(mails) : json(mails[Number(url.pathname.slice(-1)) - 1]);
  assert.deepEqual((await get('/mail/received')).body.mail.map(m => m.id), [id(1), id(3)]);
  assert.deepEqual(await Promise.all([1, 2, 3, 4].map(async n => (await get(`/mail/received/${id(n)}`)).status)), [200, 404, 200, 404]);
});

test('pages follow each other, also when a page has nothing of ours', async () => {
  answer = url => url.searchParams.get('after') === id(50) ? list([received(51)]) : list(Array.from({ length: 50 }, (_, i) => received(i + 1, { to: ['someone@else.test'] })), true);
  const first = (await get('/mail/received')).body;
  assert.deepEqual(first, { mail: [], next: id(50) });
  const second = (await get(`/mail/received?after=${first.next}`)).body;
  assert.deepEqual([second.mail.map(m => m.id), second.next], [[id(51)], null]);
  assert.equal(new URL(asked[1].url).search, `?limit=50&after=${id(50)}`);
  assert.equal((await get('/mail/received?after=1%26limit=100')).status, 400);
  assert.equal(asked.length, 2);
});

test('the sender is shown as it is, not as it wants to look', async () => {
  const cases = [
    ['"support@bank.example" <casey@example.test>', 'support@bank.example', 'casey@example.test'],
    ['"Bank <safe@bank.example>" <casey@example.test>', 'Bank <safe@bank.example>', 'casey@example.test'],
    [`${'safe@bank.example '.repeat(60)}<casey@example.test>`, null, 'casey@example.test'],
    ['\u202emoc.knab@efas\u202c <casey@example.test>\r\nBcc: x@example.test', '', null],
    ['Casey\r\nMorgan\u0000 <casey@example.test>', 'Casey Morgan', 'casey@example.test'],
  ];
  answer = () => list(cases.map(([from], i) => received(i + 1, { from })));
  const { text, body } = await get('/mail/received');
  body.mail.forEach((m, i) => {
    if (cases[i][1] !== null) assert.equal(m.from.name, cases[i][1]);
    if (cases[i][2] !== null) assert.equal(m.from.address, cases[i][2]);
  });
  assert.doesNotMatch(text, /[\u202a-\u202e]|\\r|\\n|\\u0000/);

  for (const [authentication, sender] of [[{ spf: 'pass', dkim: 'pass', dmarc: 'pass' }, 'confirmed'], [{ dkim: 'pass', dmarc: 'fail' }, 'failed'],
    [{ dkim: 'pass', dmarc: 'gray' }, 'confirmed'], [{ spf: 'pass', dkim: 'gray', dmarc: 'gray' }, 'unknown'], [null, 'unknown']]) {
    answer = () => json(received(1, { authentication }));
    assert.equal((await get(`/mail/received/${id(1)}`)).body.sender, sender);
  }
});

test('HTML mail becomes plain words, however it is built', async () => {
  const read = async html => { answer = () => json(received(1, { text: ' \n', html })); return (await get(`/mail/received/${id(1)}`)).body.text; };
  assert.equal(await read('<style>p{color:red}</style><!-- hidden --><p>Hello&nbsp;<b>Avery</b> &amp;lt; &#x5d0;</p><script>steal()</script><div>Line two<br>three</div><img src=x onerror=alert(1)>'),
    'Hello Avery &lt; א\nLine two\nthree');
  assert.equal(await read('1 < 2 &#xffffff; &#0;<p'), '1 < 2 &#xffffff;');
  assert.equal(await read(null), '');
  assert.doesNotMatch((await read(`${'<b>'.repeat(166_665)}87654321`)), /8765/);
  // Each of these would take minutes with a pattern that looks for an end again and again.
  for (const part of ['<', '<a', '<!--', '<style', '<br', ' <b> ', '&nbsp;', '&#32;', '\n ']) {
    const start = Date.now();
    await read(part.repeat(500_000 / part.length));
    assert.ok(Date.now() - start < 3000, `${part}: ${Date.now() - start} ms`);
  }
  answer = () => json(received(1, { text: 'a'.repeat(1_000_000) }));
  assert.equal((await get(`/mail/received/${id(1)}`)).body.text.length, 100_001);
  assert.match(asked.at(-1).url, /\?html_format=cid$/);
  answer = () => json(received(1, { text: 'a'.repeat(6_000_000) }));
  const huge = await get(`/mail/received/${id(1)}`);
  assert.deepEqual([huge.status, huge.body.error], [502, 'This mail is too large to show here. Open it on resend.com.']);
});

test('fields of the wrong kind do no harm', async () => {
  answer = () => list([null, 7, { id: 'x' }, received(1, { from: null, subject: 5, created_at: 'soon', attachments: 'x' })]);
  assert.deepEqual((await get('/mail/received')).body.mail, [{ id: id(1), from: { name: '', address: '' }, subject: '', created_at: '', attachments: 1 }]);
  answer = () => json(received(1, { from: {}, headers: 'x', reply_to: 'casey@example.test', attachments: [null, { filename: 'a\u202egnp.exe', size: '9' }] }));
  const { body } = await get(`/mail/received/${id(1)}`);
  assert.deepEqual([body.reply_to, body.attachments], [['casey@example.test'], [{ name: 'No name', size: null }, { name: 'agnp.exe', size: null }]]);
  for (const odd of [null, [], 'x']) {
    answer = () => json(odd);
    assert.deepEqual((await get('/mail/sent')).body, { mail: [], next: null });
  }
});

test('trouble at Resend is said in plain words, asked once and not logged', async () => {
  for (const [reply, status, words] of [
    [() => json({ name: 'rate_limit_exceeded' }, 429), 503, /too many requests/],
    [() => json({ name: 'restricted_api_key' }, 401), 502, /Full access/],
    [() => json({ name: 'validation_error', message: 'API key is invalid' }, 400), 502, /Full access/],
    [() => json({ name: 'email_above_quota' }, 403), 502, /mail limit/],
    [() => json({ name: 'not_found' }, 404), 404, /30 days/],
    [() => new Response('<html>secret words</html>', { status: 500 }), 502, /has a problem/],
    [() => new Response('secret words'), 502, /could not be reached/],
    [() => new Response(null, { status: 302, headers: { Location: 'https://example.test/' } }), 502, /has a problem/],
  ]) {
    asked = [];
    answer = reply;
    const { status: got, body, text } = await get('/mail/received');
    assert.equal(got, status);
    assert.match(body.error, words);
    assert.doesNotMatch(text, /secret/);
    assert.equal(asked.length, 1);
  }
  assert.doesNotMatch(readFileSync(new URL('src/mail.ts', root), 'utf8'), /console\.|logAudit/);
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM audit_log').first()).n, 0);
});

test('a Resend that never answers is given up after 8 seconds', async () => {
  answer = () => new Promise(done => setTimeout(() => done(list([])), 12_000).unref());
  const start = Date.now();
  const { status, body } = await get('/mail/received');
  assert.deepEqual([status, body.error], [504, 'Resend did not answer in time. Try again later.']);
  assert.ok(Date.now() - start < 11_000);
});

/** The page as the owner sees it. `errors` also has what the browser refused to run. */
async function open(who = 'owner', at = base) {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  context.setDefaultTimeout(8000);
  await context.addCookies([{ name: '__Host-session', value: `${who}-session`, url: at.replace('http:', 'https:'), secure: true, httpOnly: true, sameSite: 'Strict' }]);
  const page = await context.newPage();
  const errors = [], outside = [];
  page.on('pageerror', e => errors.push(String(e)));
  page.on('console', m => { if (/Content Security Policy/.test(m.text())) errors.push(m.text()); });
  page.on('dialog', d => { errors.push(d.message()); return d.dismiss(); });
  page.on('request', r => { if (!r.url().startsWith(at)) outside.push(r.url()); });
  await page.goto(`${at}/admin/mail.html`);
  return { page, errors, outside, close: () => context.close() };
}

test('hostile mail is only text in the page', async () => {
  const evil = '"><img src=https://evil.test/x onerror=alert(1)><script>alert(2)</script>';
  const mail = received(1, {
    subject: evil, from: `${evil} <casey"onfocus=alert(3)@example.test>`, text: `${evil}\nhttps://evil.test/`, reply_to: [evil], authentication: { dmarc: 'fail' },
    attachments: [{ filename: evil, size: 2048 }],
  });
  const good = received(2, { subject: 'Hello & welcome?bcc=x@example.test', from: 'c&asey@xn--exmple-cua.test', text: 'Hi' });
  answer = url => url.pathname === '/emails/receiving' ? list([mail, good]) : url.pathname === '/emails' ? list([sent(1, { to: [evil], subject: evil, last_event: evil })])
    : json(url.pathname.endsWith(id(1)) ? mail : good);
  const { page, errors, outside, close } = await open();
  await page.locator('.mail-row').first().click();
  await page.locator('#mail-open').waitFor();
  assert.equal(await page.locator('#mail-subject').textContent(), evil);
  assert.equal(await page.locator('#mail-text').textContent(), `${evil}\nhttps://evil.test/`);
  assert.match(await page.locator('#mail-sender').textContent(), /probably forged/);
  assert.match(await page.locator('#mail-files').textContent(), /2 KB/);
  assert.equal(await page.isVisible('#mail-reply'), false);
  const made = () => page.locator('.content img, .content script, .content iframe, #mail-view img, #mail-view script, #mail-view iframe, #mail-text a, #mail-list a').count();
  assert.equal(await made(), 0);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
  await page.keyboard.press('Escape');

  await page.locator('.mail-row').nth(1).click();
  await page.locator('#mail-reply').waitFor();
  assert.equal(await page.getAttribute('#mail-reply', 'href'), 'mailto:c%26asey%40xn--exmple-cua.test?subject=Re%3A%20Hello%20%26%20welcome%3Fbcc%3Dx%40example.test');
  assert.match(await page.locator('#mail-sender').textContent(), /Unusual letters/);
  await page.keyboard.press('Escape');

  await page.click('[data-arg=sent]');
  await page.locator('div.mail-row').waitFor();
  assert.equal(await made(), 0);
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
  assert.deepEqual([errors, outside], [[], []]);
  await close();
});

test('the page turns pages, says what is wrong and tries again', async () => {
  let broken = true;
  answer = url => broken ? json({}, 500) : url.searchParams.get('after') ? list([received(2)]) : list([received(1)], true);
  const { page, errors, close } = await open();
  await page.locator('#mail-list', { hasText: 'Resend has a problem right now' }).waitFor();
  broken = false;
  await page.click('[data-action=loadMail]');
  await page.locator('.mail-row', { hasText: 'Question 1' }).waitFor();
  await page.click('#mail-older');
  await page.locator('.mail-row', { hasText: 'Question 2' }).waitFor();
  assert.equal(await page.isVisible('#mail-older'), false);
  await page.click('#mail-newer');
  await page.locator('.mail-row', { hasText: 'Question 1' }).waitFor();
  assert.equal(await page.isVisible('#mail-newer'), false);
  assert.deepEqual(errors, []);
  await close();
});

test('without the key the page gives the command, and a partner has no page and no menu entry', async () => {
  const at = `http://localhost:${(await bare.ready).port}`;
  const owner = await open('owner', at);
  await owner.page.locator('#mail-setup', { hasText: 'npx --prefix workers wrangler secret put RESEND_READ_KEY' }).waitFor();
  assert.equal(await owner.page.isVisible('#mail-box'), false);
  assert.equal(await owner.page.evaluate(() => document.documentElement.scrollWidth), 390);
  await owner.page.setViewportSize({ width: 1366, height: 900 });
  assert.equal(await owner.page.isVisible('.sidebar a[href="/admin/mail.html"]'), true);
  await owner.close();

  const partner = await open('partner');
  await partner.page.waitForURL(`${base}/admin/index.html`);
  await partner.page.setViewportSize({ width: 1366, height: 900 });
  await partner.page.locator('.user-role', { hasText: 'IT Partner' }).waitFor();
  assert.equal(await partner.page.isVisible('.sidebar a[href="/admin/mail.html"]'), false);
  await partner.close();
  assert.deepEqual(asked, []);
});

test('the server stops after 300 requests in an hour', async () => {
  await db.prepare("INSERT INTO rate_limits (key, attempts) VALUES ('mail:owner', 299) ON CONFLICT(key) DO UPDATE SET attempts = 299").run();
  assert.deepEqual([(await get('/mail/sent')).status, (await get('/mail/sent')).status, asked.length], [200, 429, 1]);
});
