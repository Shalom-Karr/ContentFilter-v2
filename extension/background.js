const STATUS_URL = 'http://127.0.0.1/api/pause-status';

// One badge for the whole PC: nothing when the filter is on, P when paused, ! when it does not protect.
async function updateBadge() {
  let text = '!';
  try {
    const resp = await fetch(STATUS_URL);
    if (resp.ok) {
      const data = await resp.json();
      text = data.watch_only ? '!' : data.paused ? 'P' : '';
    }
  } catch {
    // The filter is not running.
  }
  chrome.action.setBadgeText({ text });
  chrome.action.setBadgeBackgroundColor({ color: text === 'P' ? '#f59e0b' : '#ef4444' });
}

chrome.runtime.onInstalled.addListener(updateBadge);
chrome.runtime.onStartup.addListener(updateBadge);
chrome.alarms.onAlarm.addListener(updateBadge);
chrome.alarms.create('badge', { periodInMinutes: 1 });
