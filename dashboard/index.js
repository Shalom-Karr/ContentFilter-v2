let statsLoadedAt = null;
/** What the server last said. Null means it is not known now, which is not the same as nothing. */
let overview = null, alerts = null, blocked = null;
let overviewLoadedAt = null, overviewProblem = '';
let range = '7d', blockedRequest = 0, allPcs = false;
const FEW_PCS = 10, TOP_CATEGORIES = 9;

registerActions({
  loadStats, loadOverview, setRange,
  loadBlocked: () => loadBlocked(),
  showAllPcs: () => { allPcs = true; renderPcs(); document.querySelector('#pc-list a')?.focus(); },
  dismissNotice,
  approvePartner: (id, btn) => decidePartner(id, btn, 'approve', 'approved'),
  denyPartner: (id, btn) => decidePartner(id, btn, 'deny', 'denied'),
});

(async () => {
  if (!await initPage('Dashboard')) return;
  loadBlocked();
  await Promise.all([loadStats(), loadOverview()]);

  try {
    const logs = await API.get('/logs?limit=10&count=0');
    const list = Array.isArray(logs) ? logs : (logs.items || []);
    const tbody = document.getElementById('recent-logs');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No recent activity</td></tr>';
    } else {
      tbody.innerHTML = list.map(l => {
        const badge = l.event_type === 'blocked' ? 'badge-red' : l.event_type === 'allowed' ? 'badge-green' : 'badge-muted';
        return `<tr>
          <td>${timeAgo(l.created_at)}</td>
          <td>${escapeHtml(l.device_name || l.device_id || '--')}</td>
          <td><span class="badge ${badge}">${escapeHtml(eventName(l.event_type))}</span></td>
          <td>${escapeHtml(eventDetails(l.details))}</td>
        </tr>`;
      }).join('');
    }
  } catch {
    document.getElementById('recent-logs').innerHTML = '<tr><td colspan="4" class="empty-state">Failed to load logs</td></tr>';
  }

  if (isSuperAdmin()) {
    try {
      const partners = await API.get('/partners?status=pending');
      const list = Array.isArray(partners) ? partners : (partners.items || []);
      const tbody = document.getElementById('pending-partners');
      if (!list.length) {
        tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No pending applications</td></tr>';
      } else {
        tbody.innerHTML = list.map(p => `
          <tr>
            <td>${escapeHtml(p.name)}</td>
            <td>${escapeHtml(p.organization || '--')}</td>
            <td>${timeAgo(p.created_at)}</td>
            <td>
              <button class="btn btn-sm btn-primary" data-action="approvePartner" data-arg="${escapeHtml(p.id)}">Approve</button>
              <button class="btn btn-sm btn-outline" data-action="denyPartner" data-arg="${escapeHtml(p.id)}">Deny</button>
            </td>
          </tr>`).join('');
      }
    } catch {
      document.getElementById('pending-partners').innerHTML = '<tr><td colspan="4" class="empty-state">Failed to load</td></tr>';
    }
  }
})();

async function loadStats() {
  try {
    const stats = await API.get('/dashboard/stats');
    alerts = stats.alerts || [];
    document.getElementById('stat-total').textContent = count(stats.total_devices ?? 0);
    document.getElementById('stat-active').textContent = count(stats.active_devices ?? 0);
    document.getElementById('stat-blocked').textContent = count(stats.blocked_today ?? 0);
    document.getElementById('stat-unblock').textContent = count(stats.pending_unblocks ?? 0);
    document.getElementById('stats-failed').style.display = 'none';
    statsLoadedAt = new Date();
  } catch (e) {
    alerts = null;
    // A number that could not be read is not zero.
    document.querySelectorAll('.stat-card .value').forEach(el => { el.textContent = '--'; });
    document.getElementById('stats-failed-text').textContent = `The numbers and alerts could not be loaded. ${e.message}`
      + (statsLoadedAt ? ` Last loaded at ${statsLoadedAt.toLocaleTimeString()}.` : '');
    document.getElementById('stats-failed').style.display = '';
  }
  renderAttention();
}

async function loadOverview() {
  try {
    [overview, notices] = await Promise.all([API.get('/dashboard/overview'), API.get('/notices')]);
    overviewLoadedAt = new Date();
    overviewProblem = '';
  } catch (e) {
    overview = null;
    overviewProblem = e.message;
  }
  renderAttention();
  renderPcs();
}

const later = time => !!time && parseDate(time) > new Date();
const clockTime = time => parseDate(time).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
const seenWithin = (pc, minutes) => !!pc.last_seen && Date.now() - parseDate(pc.last_seen) < minutes * 60000;

/** What a PC does now: colour, words, and how urgent it is. The words are those of the PC's own page. */
function pcNow(pc) {
  if (!pc.last_seen) return ['muted', 'Not installed yet', 5];
  if (pc.watch_only) return ['red', 'Not protected: watch-only', 0];
  if (!pc.confirmed) return ['muted', 'Not confirmed yet', 1];
  if (!seenWithin(pc, 5)) return ['muted', 'Offline', seenWithin(pc, 1440) ? 4 : 3];
  if (later(pc.paused_until)) return ['yellow', `Paused until ${clockTime(pc.paused_until)}`, 2];
  if (pc.problems.some(p => p !== 'settings_not_saved')) return ['yellow', 'On, with a problem', 1];
  return ['green', 'Filter on', 4];
}

const PC_PROBLEMS = {
  settings_not_saved: 'its settings could not be saved there', lists: 'it has no category lists yet, or not all of them',
  pages: 'page checking is not working', firewall: 'the firewall rules are not in place yet',
  programs: 'the rules that keep other programs offline are not in place yet',
};

/** Kinds of trouble, most urgent first: colour, badge, which PCs, and one sentence for one PC and for many. */
const TROUBLE = [
  ['red', 'Not protected', pc => pc.watch_only,
    () => 'Watch-only mode is on. Nothing is blocked there.', 'are in watch-only mode. Nothing is blocked there.'],
  ['red', 'Filter ended by force', pc => pc.ended,
    pc => `Ended at least 3 times within 5 minutes, last ${timeAgo(pc.ended)}. It starts again by itself. This needs an administrator account on the PC, so give the person using it a standard one.`,
    'had the filter ended by force at least 3 times within 5 minutes. It starts again by itself. Give the people using them a standard account, not an administrator one.'],
  ['red', 'Not confirmed', pc => pc.last_seen && !pc.watch_only && !pc.confirmed,
    () => 'It is connected, but has not said yet that it filters.', 'are connected, but have not said yet that they filter.'],
  ['yellow', 'Has a problem', pc => seenWithin(pc, 5) && pc.problems.length > 0,
    pc => `The filter is on, but ${pc.problems.map(p => PC_PROBLEMS[p] || p).join(', and ')}.`, 'have the filter on, but not everything works.'],
  ['yellow', 'Update failed', pc => ['update_failed', 'update_rejected', 'update_unconfirmed'].includes(pc.update),
    pc => pc.update === 'update_unconfirmed' ? 'It is not confirmed that the filter works. Check this PC.' : 'The version from before is still running.', 'could not be updated.'],
  ['yellow', 'Paused', pc => seenWithin(pc, 5) && !pc.watch_only && later(pc.paused_until),
    pc => `Nothing is blocked until ${clockTime(pc.paused_until)}.`, 'are paused. Nothing is blocked there now.'],
  ['muted', 'Events wait', pc => pc.events_wait,
    () => 'The limit for events today is reached. The filter works as before. The PC keeps the other events and sends them later.', 'have more events than can be stored today. The filter works as before. They keep the others and send them later.'],
  ['muted', 'Not seen for a day', pc => pc.last_seen && !seenWithin(pc, 1440),
    pc => `Last seen ${timeAgo(pc.last_seen)}. It may only be switched off.`, 'have not been seen for a day or longer. They may only be switched off.'],
];

const openPc = (id, text, look) => `<a href="/admin/devices.html?pc=${encodeURIComponent(id)}" class="${look}">${escapeHtml(text)}</a>`;

function attentionRow(color, badge, body, button) {
  return `<li><span class="badge badge-${color}">${escapeHtml(badge)}</span><div class="attention-text">${body}</div>${button}</li>`;
}

let notices = [];
async function dismissNotice(id, btn) {
  setLoading(btn, true);
  try {
    await API.put(`/notices/${id}`);
    notices = notices.filter(n => n.id !== id);
    renderAttention();
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(btn, false);
  }
}

function renderAttention() {
  const box = document.getElementById('attention');
  document.getElementById('attention-time').textContent = overviewLoadedAt ? `Updated ${overviewLoadedAt.toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}` : '';
  const open = [...box.querySelectorAll('details[open]')].map(d => d.dataset.kind);
  const rows = [];
  const pcs = (overview?.pcs || []).map(pc => ({ ...pc, ended: alerts?.find(a => a.device_id === pc.id)?.last_at }));
  for (const n of notices) {
    rows.push(attentionRow('blue', 'Change', `<span>${escapeHtml(n.message)} (${timeAgo(n.created_at)})</span>`, `<button class="btn btn-outline btn-sm" data-action="dismissNotice" data-arg="${escapeHtml(n.id)}">Got it</button>`));
  }
  for (const [color, badge, applies, one, many] of TROUBLE) {
    const found = pcs.filter(applies);
    if (found.length === 1) {
      rows.push(attentionRow(color, badge, `<strong>${escapeHtml(found[0].name)}</strong> <span>${escapeHtml(one(found[0]))}</span>`, openPc(found[0].id, 'Open this PC', 'btn btn-outline btn-sm')));
    } else if (found.length) {
      rows.push(attentionRow(color, badge, `<strong>${found.length} PCs</strong> <span>${escapeHtml(many)}</span>
        <details data-kind="${escapeHtml(badge)}" ${open.includes(badge) ? 'open' : ''}><summary>Show these PCs</summary><div class="attention-pcs">${found.map(pc => openPc(pc.id, pc.name, 'btn btn-outline btn-sm')).join('')}</div></details>`, ''));
    }
  }
  const { requests, reports } = overview || {};
  if (requests?.count) {
    rows.push(attentionRow('blue', 'Site requests', `<strong>${count(requests.count)} waiting</strong> <span>Someone asked you to open a site. The oldest is from ${timeAgo(requests.oldest)}.</span>`,
      '<a href="/admin/unblock-requests.html" class="btn btn-outline btn-sm">Answer requests</a>'));
  }
  if (reports?.count) {
    rows.push(attentionRow('blue', 'Problem reports', `<strong>${count(reports.count)} open</strong> <span>The oldest is from ${timeAgo(reports.oldest)}.</span>`,
      '<a href="/admin/reports.html" class="btn btn-outline btn-sm">Read reports</a>'));
  }

  if (!overview) {
    // Before the first answer there is nothing to say yet.
    if (!overviewProblem) return;
    rows.unshift(attentionRow('red', 'Not loaded', `<span>What needs your attention could not be loaded. ${escapeHtml(overviewProblem)}</span>`, '<button class="btn btn-outline btn-sm" data-action="loadOverview">Try again</button>'));
  } else if (!overview.pcs.length) {
    rows.push(attentionRow('blue', 'Start here', '<strong>No PC yet</strong> <span>Add the first PC you want to filter.</span>', '<a href="/admin/setup.html" class="btn btn-primary btn-sm">Add a PC</a>'));
  } else if (!rows.length && alerts) {
    const on = overview.pcs.filter(pc => pcNow(pc)[1] === 'Filter on').length;
    rows.push(attentionRow('green', 'All good', `<span>Nothing needs you now. The filter is on for ${on} of ${overview.pcs.length} ${overview.pcs.length === 1 ? 'PC' : 'PCs'}${on < overview.pcs.length ? '. The others are switched off or not set up yet' : ''}.</span>`, ''));
  }
  const html = rows.join('');
  if (box.dataset.shown === html) return;
  const focused = [...box.querySelectorAll('a, summary, button')].indexOf(document.activeElement);
  box.dataset.shown = html;
  box.innerHTML = html;
  if (focused >= 0) box.querySelectorAll('a, summary, button')[focused]?.focus();
}

function setRange(next) {
  range = next;
  document.querySelectorAll('[data-action=setRange]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.arg === range)));
  return loadBlocked();
}

/** Where each bar starts and ends, in seconds. Hours and days are those of the person looking. */
function rangeEdges() {
  const now = new Date(), edges = [], end = Math.floor(now / 1000) + 60;
  if (range === '24h') {
    const hour = new Date(now - 86400000);
    edges.push(Math.floor(hour / 1000));
    hour.setMinutes(60, 0, 0);
    for (let t = hour / 1000; t < end; t += 3600) edges.push(t);
  } else {
    const days = range === '7d' ? 7 : 30;
    for (let i = days - 1; i >= 0; i--) edges.push(new Date(now.getFullYear(), now.getMonth(), now.getDate() - i) / 1000);
  }
  return [...edges, end];
}

function rangeSlots(edges) {
  const hour = { hour: 'numeric' }, exact = { hour: 'numeric', minute: '2-digit' };
  return edges.slice(0, -1).map((start, i) => {
    const from = new Date(start * 1000), to = new Date(edges[i + 1] * 1000);
    if (range === '24h') return { short: from.toLocaleTimeString([], hour), long: `${from.toLocaleDateString([], { weekday: 'long' })}, ${from.toLocaleTimeString([], exact)} to ${to.toLocaleTimeString([], exact)}` };
    return { short: from.toLocaleDateString([], range === '7d' ? { weekday: 'short' } : { month: 'short', day: 'numeric' }), long: from.toLocaleDateString([], { weekday: 'long', month: 'long', day: 'numeric' }) };
  });
}

async function loadBlocked() {
  const request = ++blockedRequest, edges = rangeEdges(), slots = rangeSlots(edges);
  const box = document.getElementById('blocked'), failed = document.getElementById('blocked-failed');
  box.setAttribute('aria-busy', 'true');
  try {
    const answer = await API.get(`/dashboard/blocked?edges=${edges.join()}`);
    if (request !== blockedRequest) return;
    blocked = { ...answer, slots, range };
    failed.style.display = 'none';
  } catch (e) {
    if (request !== blockedRequest) return;
    blocked = null;
    document.getElementById('blocked-failed-text').textContent = `What was blocked could not be loaded. ${e.message}`;
    failed.style.display = '';
  }
  box.setAttribute('aria-busy', 'false');
  box.style.display = blocked ? '' : 'none';
  renderBlocked();
  renderPcs();
}

function renderBlocked() {
  if (!blocked) return;
  const { total, slots, sites, categories } = blocked;
  const all = total.reduce((sum, n) => sum + n, 0);
  const words = { '24h': 'the last 24 hours', '7d': 'the last 7 days', '30d': 'the last 30 days' }[blocked.range];
  document.getElementById('chart-total').textContent = `${count(all)} in ${words}`;
  const chart = document.getElementById('chart');
  if (all) barChart(chart, { values: total, slots, what: `Blocked lookups in ${words}, ${count(all)} in all` });
  else chart.innerHTML = `<p class="empty-state">Nothing was blocked in ${words}.</p>`;
  const search = more => new URLSearchParams({ range: blocked.range, kind: 'blocked', ...more });
  rankedBars(document.getElementById('top-sites'), sites.map(s => ({ name: s.site, n: s.n, search: search({ q: s.site }) })), 'No sites');
  const others = categories.slice(TOP_CATEGORIES).reduce((sum, c) => sum + c.n, 0);
  // Events without a category, and the smaller ones together, cannot be searched for by category.
  rankedBars(document.getElementById('top-categories'), [...categories.slice(0, TOP_CATEGORIES).map(c => ({ name: categoryName(c.category), n: c.n, search: search(c.category ? { category: c.category } : {}) })), ...(others ? [{ name: 'All others', n: others, search: search() }] : [])], 'No categories');
}

function renderPcs() {
  const body = document.getElementById('pc-list'), more = document.getElementById('pc-more');
  if (!overview) {
    if (overviewProblem) body.innerHTML = '<tr><td colspan="5" class="empty-state">Your PCs could not be loaded.</td></tr>';
    more.hidden = true;
    return;
  }
  const sum = pc => (blocked?.pcs[pc.id] || []).reduce((a, b) => a + b, 0);
  const list = overview.pcs.map(pc => ({ ...pc, now: pcNow(pc), sum: sum(pc) }))
    .sort((a, b) => a.now[2] - b.now[2] || b.sum - a.sum || a.name.localeCompare(b.name));
  const most = Math.max(1, ...Object.values(blocked?.pcs || {}).flat());
  body.innerHTML = list.slice(0, allPcs ? undefined : FEW_PCS).map(pc => `<tr>
    <td>${openPc(pc.id, pc.name || 'Unnamed', 'pc-name')}</td>
    <td><span class="badge badge-${pc.now[0]}">${escapeHtml(pc.now[1])}</span></td>
    <td class="wide-only">${pc.last_seen ? timeAgo(pc.last_seen) : 'Never'}</td>
    <td class="wide-only">${blocked ? sparkline(blocked.pcs[pc.id] || blocked.total.map(() => 0), most) : ''}</td>
    <td class="number">${blocked ? `<a href="/admin/logs.html?${escapeHtml(new URLSearchParams({ range: blocked.range, kind: 'blocked', pc: pc.id }))}">${count(pc.sum)}</a>` : '--'}</td>
  </tr>`).join('') || '<tr><td colspan="5" class="empty-state">No PCs yet</td></tr>';
  more.hidden = allPcs || list.length <= FEW_PCS;
  more.textContent = `Show all ${list.length} PCs`;
}

let chartWidth = 0;
window.onresize = () => {
  const { clientWidth } = document.getElementById('chart');
  // On a phone the address bar comes and goes, which is no reason to draw again.
  if (clientWidth !== chartWidth) renderBlocked();
  chartWidth = clientWidth;
};

// What PCs do now is asked every minute. The numbers cost the server far more, so they come every ten.
let minutes = 0;
setInterval(() => {
  if (document.hidden) return;
  loadOverview();
  if (++minutes % 10) return;
  loadStats();
  loadBlocked();
}, 60000);

async function decidePartner(id, btn, action, done) {
  setLoading(btn, true);
  try {
    await API.put(`/partners/${id}/${action}`);
    btn.closest('tr').remove();
    ToastManager.success(`Partner ${done}`);
  } catch (e) { ToastManager.error(e.message); setLoading(btn, false); }
}
