const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const source = (name) => fs.readFileSync(path.join(__dirname, name), 'utf8');
const settle = () => new Promise((done) => setTimeout(done, 5));

/** Runs one of our scripts with a pretend browser and filter. `status` null means the filter is off. */
function load(script, { status = {}, tab } = {}) {
  const calls = { requests: [], events: {}, alarms: [], badge: null, elements: {} };
  const event = (name) => ({ addListener: (run) => { calls.events[name] = run; } });
  const chrome = {
    runtime: { onInstalled: event('installed'), onStartup: event('startup') },
    alarms: { onAlarm: event('alarm'), create: (name, when) => calls.alarms.push(when.periodInMinutes) },
    action: { setBadgeText: ({ text, ...rest }) => { calls.badge = text; assert.deepStrictEqual(rest, {}); }, setBadgeBackgroundColor() {} },
    tabs: { query: async () => [tab], create() {} },
  };
  const element = (id) => ({
    disabled: source('popup.html').includes(`id="${id}" disabled`),
    style: {},
    addEventListener(name, run) { this[name] = run; },
  });
  const document = { getElementById: (id) => (calls.elements[id] ??= element(id)) };
  const fetch = async (url, options) => {
    calls.requests.push({ url, body: options && JSON.parse(options.body) });
    if (!status) throw new Error('refused');
    return { ok: true, json: async () => status };
  };
  vm.runInNewContext(source(script), { chrome, document, fetch, URL });
  return calls;
}

test('the badge shows the state of the PC, checked once a minute and not on page loads', async () => {
  for (const [status, badge] of [[{ paused: false }, ''], [{ paused: true }, 'P'], [{ paused: true, watch_only: true }, '!'], [null, '!']]) {
    const calls = load('background.js', { status });
    assert.deepStrictEqual(Object.keys(calls.events).sort(), ['alarm', 'installed', 'startup']);
    assert.deepStrictEqual(calls.alarms, [1]);
    assert.strictEqual(calls.requests.length, 0);
    await calls.events.alarm();
    assert.strictEqual(calls.requests.length, 1);
    assert.strictEqual(calls.badge, badge);
  }
});

const blockPageTitle = /<title>(.*)<\/title>/.exec(source('../agent/src/blockpage/page.html'))[1];
const blockedTab = { url: 'https://bet.example/play', title: blockPageTitle };

test('only a site showing the block page can be asked for', async () => {
  const { elements, requests } = load('popup.js', { tab: blockedTab });
  await settle();
  assert.strictEqual(elements.unblockBtn.disabled, false);
  assert.strictEqual(elements.howLongRow.hidden, false);
  assert.match(source('popup.html'), /<option value="60" selected>1 hour</);
  elements.howLong.value = '1440';
  await elements.unblockBtn.click();
  assert.strictEqual(requests.at(-1).url, 'http://127.0.0.1/api/request-unblock');
  assert.strictEqual(requests.at(-1).body.domain, 'bet.example');
  assert.strictEqual(requests.at(-1).body.minutes, 1440);

  for (const tab of [{ url: 'https://news.example/', title: 'News' }, { url: 'chrome://newtab/', title: blockPageTitle }, {}]) {
    const other = load('popup.js', { tab });
    await settle();
    assert.strictEqual(other.elements.unblockBtn.disabled, true, tab.url);
    await other.elements.unblockBtn.click();
    assert.strictEqual(other.requests.length, 1);
  }
});

test('a site is only called blocked or not blocked when the filter says so', async () => {
  const news = { url: 'https://news.example/', title: 'News' };
  const notKnown = 'Not known if this site is blocked';
  for (const [status, tab, text, disabled] of [
    [{ blocked: false }, news, 'This site is not blocked', true],
    [{ blocked: false }, blockedTab, 'This site is not blocked', true],
    [{ blocked: true }, { url: 'https://news.example/' }, undefined, false],
    [{ blocked: null }, news, notKnown, true],
    [{}, news, notKnown, true],
    [{ blocked: null }, { url: 'chrome://newtab/', title: 'New tab' }, notKnown, true],
    [null, news, notKnown, true],
  ]) {
    const { elements, requests } = load('popup.js', { status, tab });
    await settle();
    const about = JSON.stringify([status, tab]);
    assert.strictEqual(elements.unblockBtn.textContent, text, about);
    assert.strictEqual(elements.unblockBtn.disabled, disabled, about);
    const site = tab.url.startsWith('https:') ? `?site=${new URL(tab.url).hostname}` : '';
    assert.strictEqual(requests[0].url, `http://127.0.0.1/api/pause-status${site}`);
  }
});

test('nothing can be asked for while the filter is not running', async () => {
  const { elements } = load('popup.js', { status: null, tab: blockedTab });
  await settle();
  assert.strictEqual(elements.unblockBtn.disabled, true);
  assert.strictEqual(elements.statusText.textContent, 'Filter not running');
});
