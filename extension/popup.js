const FILTER_API = 'http://127.0.0.1';

const dot = document.getElementById('statusDot');
const statusText = document.getElementById('statusText');
const domainEl = document.getElementById('currentDomain');
const unblockBtn = document.getElementById('unblockBtn');
const dashboardBtn = document.getElementById('dashboardBtn');
const messageEl = document.getElementById('message');

// Same as in agent/src/blockpage/page.html.
const BLOCK_PAGE_TITLE = 'Site Blocked - ShalomKarr Filter';

let blockedDomain = '';

async function init() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && tab.url) {
    const { protocol, hostname } = new URL(tab.url);
    domainEl.textContent = hostname || 'N/A';
    // shortcut: a site could copy this title, which only lets someone ask for a site that is open.
    // Needs an answer from the filter if a request ever does more than ask.
    if (/^https?:$/.test(protocol) && tab.title === BLOCK_PAGE_TITLE) blockedDomain = hostname;
  }

  // Check filter status
  try {
    const resp = await fetch(`${FILTER_API}/api/pause-status`);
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
      unblockBtn.disabled = !blockedDomain;
      if (!blockedDomain) unblockBtn.textContent = 'This site is not blocked';
    } else {
      throw new Error('API error');
    }
  } catch {
    dot.className = 'dot error';
    statusText.textContent = 'Filter not running';
  }
}

unblockBtn.addEventListener('click', async () => {
  if (!blockedDomain) return;
  unblockBtn.disabled = true;
  unblockBtn.textContent = 'Sending...';

  try {
    const resp = await fetch(`${FILTER_API}/api/request-unblock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: blockedDomain, reason: 'Requested via browser extension' }),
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
    unblockBtn.disabled = false;
  }
});

dashboardBtn.addEventListener('click', () => {
  chrome.tabs.create({ url: 'https://filter.shalomkarr.com/admin/' });
});

init();
