const FILTER_API = 'http://127.0.0.1';

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status !== 'complete' || !tab.url) return;

  try {
    const url = new URL(tab.url);
    const domain = url.hostname;

    const resp = await fetch(`${FILTER_API}/api/pause-status`);
    if (resp.ok) {
      const data = await resp.json();
      const badge = data.watch_only ? '!' : data.paused ? 'P' : '';
      const color = data.watch_only ? '#ef4444' : data.paused ? '#f59e0b' : '#10b981';
      chrome.action.setBadgeText({ tabId, text: badge });
      chrome.action.setBadgeBackgroundColor({ tabId, color });
    }
  } catch {
    chrome.action.setBadgeText({ tabId, text: '!' });
    chrome.action.setBadgeBackgroundColor({ tabId, color: '#ef4444' });
  }
});
