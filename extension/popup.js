const FILTER_API = 'http://127.0.0.1';

const dot = document.getElementById('statusDot');
const statusText = document.getElementById('statusText');
const domainEl = document.getElementById('currentDomain');
const unblockBtn = document.getElementById('unblockBtn');
const howLong = document.getElementById('howLong');
const howLongRow = document.getElementById('howLongRow');
const dashboardBtn = document.getElementById('dashboardBtn');
const messageEl = document.getElementById('message');

// Same as in agent/src/blockpage/page.html.
const BLOCK_PAGE_TITLE = 'Site Blocked - ShalomKarr Filter';

const NOT_KNOWN = 'Not known if this site is blocked';

let blockedDomain = '';

async function init() {
  let site = '';
  let showsBlockPage = false;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.url) {
    const { protocol, hostname } = new URL(tab.url);
    domainEl.textContent = hostname || 'N/A';
    if (/^https?:$/.test(protocol)) site = hostname;
    showsBlockPage = tab.title === BLOCK_PAGE_TITLE;
  }

  // Check filter status
  try {
    const resp = await fetch(`${FILTER_API}/api/pause-status${site && `?site=${encodeURIComponent(site)}`}`);
    if (resp.ok) {
      const data = await resp.json();
      if (data.watch_only) {
        dot.className = 'dot error';
        statusText.textContent = 'Not protected: watch-only';
      } else if (data.paused) {
        dot.className = 'dot paused';
        statusText.textContent = 'Paused';
      } else {
        dot.className = 'dot active';
        statusText.textContent = 'Active';
      }
      // shortcut: when the filter does not know, the title is enough. A site could copy it, which only lets
      // someone ask for a site that is open. Drop it if a request ever does more than ask.
      if (data.blocked ?? showsBlockPage) blockedDomain = site;
      unblockBtn.disabled = howLongRow.hidden = !blockedDomain;
      if (!blockedDomain) unblockBtn.textContent = data.blocked === false ? 'This site is not blocked' : NOT_KNOWN;
    } else {
      throw new Error('API error');
    }
  } catch {
    dot.className = 'dot error';
    statusText.textContent = 'Filter not running';
    unblockBtn.textContent = NOT_KNOWN;
  }
}

unblockBtn.addEventListener('click', async () => {
  if (!blockedDomain) return;
  unblockBtn.disabled = howLong.disabled = true;
  unblockBtn.textContent = 'Sending...';

  try {
    const resp = await fetch(`${FILTER_API}/api/request-unblock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: blockedDomain, reason: 'Requested via browser extension', minutes: Number(howLong.value) }),
    });
    if (resp.ok) {
      messageEl.style.display = 'block';
      messageEl.textContent = 'Unblock request sent to admin';
      unblockBtn.textContent = 'Request Sent';
    } else {
      throw new Error('Request failed');
    }
  } catch {
    messageEl.style.display = 'block';
    messageEl.style.color = '#ef4444';
    messageEl.textContent = 'Failed to send request';
    unblockBtn.textContent = 'Request Unblock';
    unblockBtn.disabled = howLong.disabled = false;
  }
});

dashboardBtn.addEventListener('click', () => {
  chrome.tabs.create({ url: 'https://filter.shalomkarr.com/admin/' });
});

init();
