const LOG_LIMIT = 50;
/** The server stops counting here. */
const MOST_COUNTED = 10000;
const LIVE_SECONDS = 15;

/** What can be picked under "What happened". */
const KINDS = {
  Blocked: ['page_blocked', 'blocked', 'app_blocked', 'program_refused', 'would_block', 'would_block_app', 'would_block_net'],
  'Attempts to get around the filter': ['bypass_attempt', 'uninstall_attempt'],
  'Filter on or off': ['pause', 'resume', 'watch_only_on', 'watch_only_off', 'full_block_on', 'full_block_off', 'uninstall_authorized'],
  Updates: ['updating', 'updated', 'update_failed', 'update_rejected', 'update_unconfirmed', 'update_check'],
  'Other': ['policy_applied', 'device_activated', 'remote_command', 'events_dropped', 'settings_restored', 'settings_unreadable', 'lists_rejected'],
};
const BLOCKING = ['page_blocked', 'blocked', 'would_block'];

/** The filters in use. They are also in the address, so a view can be bookmarked or sent to someone. */
let filters = { q: '', range: '', from: '', to: '', pc: '', kind: [], category: [] };
let pcNames = {};
let logPage = 1, logRequest = 0, logList = [], logTotal = 0;
let live = true;
let entry = null;

registerActions({
  applyFilters, toggleLive, exportCsv, openEntry, allowSite,
  removeFilter: name => changeFilters({ [name]: '' }),
  removeKind: kind => changeFilters({ kind: filters.kind.filter(k => k !== kind) }),
  removeCategory: category => changeFilters({ category: filters.category.filter(c => c !== category) }),
  clearFilters: () => changeFilters({ q: '', range: '', from: '', to: '', pc: '', kind: [], category: [] }),
});

(async () => {
  if (!await initPage('Activity')) return;
  const option = (value, text) => `<option value="${escapeHtml(value)}">${escapeHtml(text)}</option>`;
  document.getElementById('filter-event').innerHTML = option('', 'Everything') + Object.entries(KINDS)
    .map(([group, kinds]) => `<optgroup label="${escapeHtml(group)}">${kinds.map(k => option(k, eventName(k))).join('')}</optgroup>`).join('');
  document.getElementById('filter-category').innerHTML = option('', 'Any reason')
    + [...Object.keys(CATEGORIES), 'BlockedByManager', 'NotListed', 'Unknown', 'OffHours'].map(c => option(c, categoryName(c))).join('');
  readAddress();
  loadLogs();
  loadPcs();
})();

async function loadPcs() {
  try {
    const { pcs } = await API.get('/dashboard/overview');
    pcNames = Object.fromEntries(pcs.map(pc => [pc.id, pc.name]));
    document.getElementById('filter-pc').innerHTML = '<option value="">All PCs</option>'
      + pcs.map(pc => `<option value="${escapeHtml(pc.id)}">${escapeHtml(pc.name)}</option>`).join('');
    showFilters();
  } catch { /* the other filters still work */ }
}

function readAddress() {
  const address = new URLSearchParams(location.search);
  const get = name => address.get(name) || '';
  const list = name => get(name).split(',').filter(Boolean);
  filters = { q: get('q'), range: ['24h', '7d', 'custom'].includes(get('range')) ? get('range') : '', from: get('from'), to: get('to'), pc: get('pc'), kind: list('kind'), category: list('category') };
  showFilters();
}

function showFilters() {
  const { q, range, from, to, pc, kind, category } = filters;
  const values = { q, range, pc, start: from, end: to, event: '', category: '' };
  for (const [name, value] of Object.entries(values)) document.getElementById(`filter-${name}`).value = value;
  document.getElementById('filter-dates').hidden = range !== 'custom';
  const chip = (action, arg, text) => `<button class="chip" ${action} data-arg="${escapeHtml(arg)}" aria-label="Remove filter ${escapeHtml(text)}">${escapeHtml(text)} ${Icons.x}</button>`;
  const chips = [
    q && chip('data-action="removeFilter"', 'q', `"${q}"`),
    pc && chip('data-action="removeFilter"', 'pc', pcNames[pc] || 'One PC'),
    ...kind.map(k => chip('data-action="removeKind"', k, eventName(k))),
    ...category.map(c => chip('data-action="removeCategory"', c, categoryName(c))),
  ].filter(Boolean);
  document.getElementById('chips').innerHTML = chips.join('') + (chips.length ? '<button class="link-btn" data-action="clearFilters">Clear all filters</button>' : '');
}

function changeFilters(change) {
  Object.assign(filters, change);
  const address = new URLSearchParams();
  for (const [name, value] of Object.entries(filters)) if (value.length) address.set(name, String(value));
  history.pushState(null, '', `${location.pathname}${String(address) && `?${address}`}`);
  showFilters();
  logPage = 1;
  loadLogs();
}
window.onpopstate = () => { readAddress(); logPage = 1; loadLogs(); };

/** Takes over what the form says. A picked kind or reason is added to those already there. */
function applyFilters() {
  const value = name => document.getElementById(`filter-${name}`).value;
  const add = (list, picked) => picked && !list.includes(picked) ? [...list, picked] : list;
  const range = value('range');
  changeFilters({
    q: value('q').trim(), range, pc: value('pc'),
    from: range === 'custom' ? value('start') : '', to: range === 'custom' ? value('end') : '',
    kind: add(filters.kind, value('event')), category: add(filters.category, value('category')),
  });
}

/** The filters as the server wants them. */
function query() {
  const { q, range, from, to, pc, kind, category } = filters;
  const params = new URLSearchParams();
  if (pc) params.set('device_id', pc);
  if (kind.length) params.set('event_type', kind.join());
  if (category.length) params.set('category', category.join());
  if (q) params.set('q', q);
  // Days as this browser's time zone sees them; the last day is included.
  const day = (text, more) => {
    const [y, m, d] = text.split('-').map(Number);
    return y ? new Date(y, m - 1, d + more).toISOString() : '';
  };
  const hours = { '24h': 24, '7d': 168 }[range];
  const start = hours ? new Date(Date.now() - hours * 3600000).toISOString() : day(from, 0), before = day(to, 1);
  if (start) params.set('from', start);
  if (before) params.set('before', before);
  return params;
}

async function loadLogs() {
  const request = ++logRequest;
  const tbody = document.getElementById('log-list');
  tbody.setAttribute('aria-busy', 'true');
  try {
    const { list, total } = await API.page(`/logs?limit=${LOG_LIMIT}&offset=${(logPage - 1) * LOG_LIMIT}&${query()}`);
    if (request !== logRequest) return;
    logList = list;
    logTotal = total;
    renderPagination(document.getElementById('log-pagination'), logPage, Math.ceil(Math.min(total, MOST_COUNTED) / LOG_LIMIT), page => {
      logPage = page;
      loadLogs();
    });
    renderLogs();
  } catch (e) {
    if (request !== logRequest) return;
    logList = [];
    logTotal = null;
    document.getElementById('log-pagination').innerHTML = '';
    renderLogs(`The activity could not be loaded. ${e.message}`);
  }
  tbody.setAttribute('aria-busy', 'false');
}

const BADGES = { page_blocked: 'red', blocked: 'red', app_blocked: 'red', bypass_attempt: 'red', uninstall_attempt: 'red', update_failed: 'yellow', update_unconfirmed: 'red', pause: 'yellow', watch_only_on: 'yellow', allowed: 'green' };
const badge = type => `<span class="badge badge-${BADGES[type] || 'muted'}">${escapeHtml(eventName(type))}</span>`;
/** The part of a blocked address after the site's name. A PC sends it from 0.5.3 on. */
function pageOf(l) {
  if (l.event_type !== 'page_blocked') return '';
  try { return String(JSON.parse(l.details).page || ''); } catch { return ''; }
}
const what = l => (l.category && l.site && l.site + pageOf(l)) || eventDetails(l.details) || 'No details';

function renderLogs(problem) {
  const tbody = document.getElementById('log-list');
  const focused = document.activeElement?.closest?.('#log-list button')?.dataset?.arg;
  document.getElementById('log-count').textContent = logTotal === null ? '' : logTotal > MOST_COUNTED
    ? `More than ${count(MOST_COUNTED)} entries. The newest ${count(MOST_COUNTED)} are here; pick a shorter time to see others.`
    : `${count(logTotal)} ${logTotal === 1 ? 'entry' : 'entries'}`;
  document.getElementById('export-btn').disabled = !logList.length;
  tbody.innerHTML = logList.map(l => `<tr class="clickable" data-action="openEntry" data-arg="${escapeHtml(l.id)}">
      <td class="when">${formatDate(l.created_at)}</td>
      <td>${escapeHtml(l.device_name || '--')}</td>
      <td>${badge(l.event_type)}</td>
      <td><button class="link-btn log-what" data-action="openEntry" data-arg="${escapeHtml(l.id)}">${escapeHtml(truncate(what(l), 160))}</button></td>
      <td>${l.category ? escapeHtml(categoryName(l.category)) : ''}</td>
    </tr>`).join('') || `<tr><td colspan="5" class="empty-state">${escapeHtml(problem || 'Nothing found. Try a longer time or fewer filters.')}</td></tr>`;
  if (focused) [...tbody.querySelectorAll('button')].find(b => b.dataset.arg === focused)?.focus();
}

/** Whether new entries could belong on the page that is shown. */
const canBeNew = () => logPage === 1 && logTotal !== null && !(filters.range === 'custom' && filters.to);

function toggleLive() {
  live = !live;
  document.getElementById('live-btn').textContent = live ? 'Stop live refresh' : 'Start live refresh';
  if (live) loadLogs();
}

/** Asks only for the last minutes and puts what is new on top, so an open page costs the server little. */
async function lookForNew() {
  if (!live || document.hidden || !canBeNew()) return;
  const request = logRequest, params = query();
  // Entries arrive some time after they happened.
  params.set('from', new Date(Math.max(Date.now() - 600000, Date.parse(params.get('from')) || 0)).toISOString());
  let recent;
  try { recent = await API.get(`/logs?limit=${LOG_LIMIT}&count=0&${params}`); } catch { return; /* the next one asks again */ }
  if (request !== logRequest || !live) return;
  const known = new Set(logList.map(l => l.id)), oldest = logList.length === LOG_LIMIT ? parseDate(logList.at(-1).created_at) : 0;
  const added = recent.filter(l => !known.has(l.id) && parseDate(l.created_at) >= oldest);
  if (!added.length) return;
  logList = [...added, ...logList].sort((a, b) => parseDate(b.created_at) - parseDate(a.created_at)).slice(0, LOG_LIMIT);
  logTotal += added.length;
  renderLogs();
}
setInterval(lookForNew, LIVE_SECONDS * 1000);

function openEntry(id) {
  entry = logList.find(l => l.id === id);
  if (!entry) return;
  const { created_at, device_id, device_name, event_type, category, site, details } = entry;
  const pc = device_name || 'this PC';
  const rows = [
    ['Time', escapeHtml(parseDate(created_at).toLocaleString())],
    ['PC', escapeHtml(pc)],
    ['What happened', badge(event_type)],
    site && [category ? 'Site' : 'Program', escapeHtml(site)],
    pageOf(entry) && ['Page', escapeHtml(site + pageOf(entry))],
    category && ['Why', escapeHtml(categoryName(category))],
    !category && details && ['Details', escapeHtml(eventDetails(details))],
  ].filter(Boolean);
  document.getElementById('entry').innerHTML = rows.map(([name, value]) => `<dt>${name}</dt><dd>${value}</dd>`).join('');
  const canAllow = BLOCKING.includes(event_type) && !!category && !!site;
  document.getElementById('entry-allow').hidden = !canAllow;
  document.getElementById('allow-label').textContent = `Open this site on ${pc}`;
  document.getElementById('allow-site').value = canAllow ? String(site).replace(/^www\./, '') : '';
  document.getElementById('allow-hint').textContent = category === 'Malware'
    ? 'This site is on a list of dangerous sites. Allow it only if you are sure. Everything under this name opens too.'
    : `Everything under this name opens too. ${category === 'OffHours' ? 'It then also opens at the hours when only the sites on your list open. ' : ''}You can take it back on the PC's page, under Whitelist.`;
  document.getElementById('entry-links').innerHTML = `${site ? `<a class="btn btn-outline" href="/admin/logs.html?${escapeHtml(new URLSearchParams({ q: site }))}">Show all for this ${category ? 'site' : 'program'}</a>` : ''}
    <a class="btn btn-outline" href="/admin/devices.html?pc=${encodeURIComponent(device_id)}">Open this PC</a>`;
  openModal('entry-modal');
}

async function allowSite() {
  const { device_id, device_name } = entry;
  let site;
  try { site = siteOf(document.getElementById('allow-site').value); } catch (e) { return ToastManager.error(e.message); }
  const button = document.getElementById('allow-btn');
  setLoading(button, true);
  try {
    for (let tries = 1; ; tries++) {
      const { settings, settings_revision } = await API.get(`/devices/${device_id}`);
      const allowed = settings.whitelisted_domains || [];
      if (allowed.includes(site)) {
        ToastManager.info(`${site} is already allowed on ${device_name}.`);
        break;
      }
      try {
        await API.put(`/devices/${device_id}`, { settings: { ...settings, whitelisted_domains: [...allowed, site] }, settings_revision });
        ToastManager.success(`${site} is allowed on ${device_name}. An online PC has this within about 30 seconds.`);
        break;
      } catch (e) {
        // Someone else changed the settings in between: read them again and add the site to those.
        if (e.status !== 409 || tries === 3) throw e;
      }
    }
    closeModal('entry-modal');
  } catch (e) { ToastManager.error(`Nothing was changed. ${e.message}`); }
  setLoading(button, false);
}

/** One field of a CSV file. A spreadsheet would run text that starts like a formula, so such text gets a ' in front. */
function csvField(value) {
  const text = String(value ?? '').replace(/\0/g, '');
  return `"${(/^\s*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20]|^[\t\r\n]/.test(text) ? `'${text}` : text).replace(/"/g, '""')}"`;
}

async function exportCsv() {
  const button = document.getElementById('export-btn');
  setLoading(button, true);
  try {
    const { logs, total } = await API.get(`/logs/export?${query()}`);
    const localTime = time => {
      const t = parseDate(time);
      return Number.isNaN(t.getTime()) ? time : new Date(t - t.getTimezoneOffset() * 60000).toISOString().slice(0, 19).replace('T', ' ');
    };
    const rows = [['Time', 'PC', 'What happened', 'Site or program', 'Why', 'Details'],
      ...logs.map(l => [localTime(l.created_at), l.device_name, eventName(l.event_type), l.site, l.category && categoryName(l.category), l.site ? pageOf(l) : eventDetails(l.details)])];
    // Excel reads other alphabets only with this mark at the start.
    const file = new Blob(['\uFEFF', rows.map(row => row.map(csvField).join()).join('\r\n')], { type: 'text/csv' });
    const link = document.createElement('a');
    link.href = URL.createObjectURL(file);
    link.download = `activity-${localTime(new Date().toISOString()).slice(0, 10)}.csv`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 60000);
    if (logs.length < total) ToastManager.info(`The file has the newest ${count(logs.length)} entries. Pick a shorter time to get the others.`);
  } catch (e) { ToastManager.error(`The file could not be made. ${e.message}`); }
  setLoading(button, false);
}
