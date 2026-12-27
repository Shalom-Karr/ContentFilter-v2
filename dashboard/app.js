// Versions before 0.5.0 kept the session where scripts could read it. It is now a cookie only the server sees.
for (const name of ['sk_token', 'sk_user']) {
  localStorage.removeItem(name);
  document.cookie = `${name}=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/;SameSite=Strict;Secure`;
}

const API = {
  user: null,

  /** Gives the answer and its headers, or throws { status, message }. Never leaves the page. */
  async fetch(method, path, body) {
    const opts = { method, headers: {} };
    // The server refuses changes without this header, which other sites cannot send.
    if (method !== 'GET') opts.headers['X-Filter-Dashboard'] = '1';
    if (body) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch('/api' + path, opts)
      .catch(() => { throw { status: 0, message: 'The server could not be reached. Check your internet and try again.' }; });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw { status: res.status, message: data.error || 'Something went wrong. Try again.' };
    return { data, headers: res.headers };
  },

  async request(method, path, body) {
    return (await this.signedIn(this.fetch(method, path, body))).data;
  },

  /** One page of a list, and how many rows there are in all. */
  async page(path) {
    const { data, headers } = await this.signedIn(this.fetch('GET', path));
    return { list: data, total: Number(headers.get('X-Total-Count')) || 0 };
  },

  /** Without a session the sign-in page opens, and whoever was waiting for the answer waits until then. */
  signedIn(answer) {
    return answer.catch(e => {
      if (e.status !== 401) throw e;
      window.location.href = '/admin/login.html';
      return new Promise(() => {});
    });
  },

  get(path) { return this.request('GET', path); },
  post(path, body) { return this.request('POST', path, body); },
  put(path, body) { return this.request('PUT', path, body); },
  delete(path, body) { return this.request('DELETE', path, body); },

  async logout() {
    try {
      await this.post('/auth/logout');
      window.location.href = '/admin/login.html';
    } catch (e) {
      ToastManager.error(`You are still signed in. ${e.message}`);
    }
  }
};

// What buttons, switches and forms do. A page adds its own with registerActions(). In the HTML,
// data-action names the action and data-arg is passed to it, followed by the element.
const ACTIONS = {
  logout: () => API.logout(),
  openModal: id => openModal(id),
};
function registerActions(actions) { Object.assign(ACTIONS, actions); }

function runAction(event) {
  const el = event.target.closest('[data-action]');
  if (!el || event.type !== (el.matches('form') ? 'submit' : el.matches('input, select') ? 'change' : 'click')) return;
  // A click on a switch or tick box inside a clickable row is not a click on the row.
  if (event.type === 'click' && event.target.closest('label, input')) return;
  if (event.type === 'submit') event.preventDefault();
  if (Object.hasOwn(ACTIONS, el.dataset.action)) ACTIONS[el.dataset.action](el.dataset.arg, el);
}
['click', 'change', 'submit'].forEach(type => document.addEventListener(type, runAction));

const ROLES = { super_admin: 'Super Admin', it_partner: 'IT Partner', user: 'Family' };
function isSuperAdmin() { return API.user?.role === 'super_admin'; }
/** Pausing with a PIN and watch-only mode are for an IT partner or the owner to allow. */
function isFamily() { return API.user?.role === 'user'; }

function showUser() {
  document.body.classList.toggle('super-admin', isSuperAdmin());
  document.querySelectorAll('.user-name').forEach(el => el.textContent = API.user.name || API.user.email);
  document.querySelectorAll('.user-role').forEach(el => {
    el.textContent = ROLES[API.user.role];
    el.className = 'user-role badge ' + (isSuperAdmin() ? 'badge-blue' : 'badge-green');
  });
}

// Sidebar
function initSidebar() {
  // The server may drop ".html" from the address.
  const pageName = path => path.split('/').pop().replace('.html', '').replace(/^(admin)?$/, 'index');
  document.querySelectorAll('.sidebar-nav a').forEach(a => {
    if (pageName(a.getAttribute('href')) === pageName(window.location.pathname)) a.classList.add('active');
  });
  const menuBtn = document.querySelector('.menu-btn');
  const sidebar = document.querySelector('.sidebar');
  const overlay = document.querySelector('.sidebar-overlay');
  if (menuBtn) {
    menuBtn.addEventListener('click', () => {
      sidebar.classList.toggle('open');
      overlay.classList.toggle('open');
    });
  }
  if (overlay) {
    overlay.addEventListener('click', () => {
      sidebar.classList.remove('open');
      overlay.classList.remove('open');
    });
  }
}

// Theme
function initTheme() {
  const saved = localStorage.getItem('sk_theme');
  if (saved) document.documentElement.setAttribute('data-theme', saved);
  const btn = document.getElementById('theme-toggle');
  if (btn) {
    btn.addEventListener('click', () => {
      const current = document.documentElement.getAttribute('data-theme');
      const next = current === 'light' ? 'dark' : 'light';
      document.documentElement.setAttribute('data-theme', next === 'dark' ? '' : next);
      if (next === 'dark') document.documentElement.removeAttribute('data-theme');
      localStorage.setItem('sk_theme', next);
    });
  }
}

// Toasts
const ToastManager = {
  container: null,
  init() {
    if (document.querySelector('.toast-container')) return;
    this.container = document.createElement('div');
    this.container.className = 'toast-container';
    document.body.appendChild(this.container);
  },
  show(message, type = 'info', duration = 4000) {
    this.init();
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    this.container.appendChild(toast);
    setTimeout(() => { toast.style.opacity = '0'; setTimeout(() => toast.remove(), 300); }, duration);
  },
  success(msg) { this.show(msg, 'success'); },
  error(msg) { this.show(msg, 'error'); },
  info(msg) { this.show(msg, 'info'); }
};

// Modal. The page behind it is switched off, so the keyboard stays inside, and gets its place back at the end.
let modalOpenedFrom = null;
function openModal(id) {
  const overlay = document.getElementById(id);
  modalOpenedFrom = document.activeElement;
  overlay.classList.add('open');
  document.querySelector('.layout').inert = true;
  overlay.querySelector('.modal-body input, .modal-body button, .modal-body textarea, button')?.focus();
}
function closeModal(id) {
  document.getElementById(id).classList.remove('open');
  document.querySelector('.layout').inert = false;
  modalOpenedFrom?.focus();
}
function initModals() {
  document.querySelectorAll('.modal-overlay').forEach(overlay => {
    const dialog = overlay.querySelector('.modal');
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-label', overlay.querySelector('h3').textContent);
    overlay.addEventListener('click', e => {
      if (e.target === overlay) closeModal(overlay.id);
    });
  });
  document.addEventListener('keydown', e => {
    const open = e.key === 'Escape' && document.querySelector('.modal-overlay.open');
    if (open) closeModal(open.id);
  });
  document.querySelectorAll('[data-close-modal]').forEach(btn => {
    btn.addEventListener('click', () => {
      closeModal(btn.closest('.modal-overlay').id);
    });
  });
}

// Utility
function truncate(str, len = 12) {
  if (!str || str.length <= len) return str || '';
  return str.substring(0, len) + '...';
}

// The API returns SQLite times such as "2026-01-01 00:00:00", which are UTC but carry no zone.
function parseDate(dateStr) {
  return new Date(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(dateStr) ? dateStr.replace(' ', 'T') + 'Z' : dateStr);
}

function timeAgo(dateStr) {
  const diff = Date.now() - parseDate(dateStr).getTime();
  const mins = Math.floor(diff / 60000);
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  const days = Math.floor(hrs / 24);
  return `${days}d ago`;
}

function formatDate(dateStr) {
  return parseDate(dateStr).toLocaleDateString('en-US', {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
  });
}

const isOlder = (version, than) => !!version && version.localeCompare(than, undefined, { numeric: true }) < 0;

/** For how many minutes a site can be opened. The same as in workers/src/policy.ts. */
const OPEN_FOR = { 15: '15 minutes', 60: '1 hour', 1440: '1 day', 10080: '1 week', 0: 'Always' };
/** When a site closes again. The day is left out when it is today. */
function closingTime(time) {
  const date = parseDate(time), today = date.toDateString() === new Date().toDateString();
  return date.toLocaleString([], { ...(!today && { month: 'short', day: 'numeric' }), hour: 'numeric', minute: '2-digit' });
}
const CLOSES_ONLINE = 'This PC has an older filter. The site closes when the PC is online.';
/** Whether this PC cannot close a site by itself when its time is over. */
const closesOnline = version => isOlder(version, '0.5.2');

function parseSettings(d) {
  try { return typeof d.settings === 'string' ? JSON.parse(d.settings) : (d.settings || {}); } catch { return {}; }
}

function isOnline(d) {
  return !!d.last_heartbeat && Date.now() - parseDate(d.last_heartbeat).getTime() < 300000;
}

const PROBLEMS = {
  settings_not_saved: 'they could not be saved there, so a restart would bring the old ones back',
  lists: 'it has no category lists yet, or not all of them',
  pages: 'page checking is not working',
  firewall: 'the firewall rules are not in place yet',
  programs: 'the rules that keep other programs offline are not in place yet',
};

/** What this PC does now, by its own last report: [colour, badge, sentence, paused]. */
function pcState(d) {
  const later = time => !!time && parseDate(time) > new Date();
  const clockTime = time => parseDate(time).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  if (!d.last_heartbeat) {
    return ['muted', 'Not installed yet', d.installed
      ? 'The activation key was used, but the filter has not started on this PC yet.'
      : 'The filter has not been installed on this PC yet.', false];
  }
  const online = isOnline(d);
  const problems = d.reported?.problems || [];
  const missedPause = !d.policy_applied && d.paused_until && !later(d.paused_until) && parseDate(d.last_heartbeat) < parseDate(d.pause_asked_at);
  let text = d.policy_applied
    ? online ? 'This PC has your latest changes' : 'This PC is offline. It had your latest changes when it was last seen'
    : online ? 'Sending your changes to this PC…' : 'This PC is offline. It gets your changes when it reconnects.';
  if (d.policy_applied) text += problems.length ? `, but ${problems.map(p => PROBLEMS[p] || p).join(', and ')}.` : '.';
  if (d.events_wait) text += ' The limit for events today is reached. The PC keeps the others and sends them later.';
  if (missedPause) text += ' The last pause ended before this PC got it.';

  const asked = later(d.paused_until);
  // Versions before 0.5.0 do not report a pause. They have it once they have the latest changes.
  const paused = d.reported ? later(d.reported.paused_until) : asked && !!d.policy_applied;
  if (parseSettings(d).watch_only === true || d.unprotected) return ['red', 'Not protected: watch-only', text, asked || paused];
  if (!d.applied_revision) return ['muted', 'Not confirmed yet', text, asked];
  if (!online) return ['muted', 'Offline', text, asked || paused];
  if (paused) {
    const until = d.reported?.paused_until || d.paused_until;
    return ['yellow', `Paused until ${clockTime(until)}`, asked ? text : d.policy_applied ? 'Paused on the PC with the PIN.' : 'Waiting for this PC to resume…', true];
  }
  if (asked) return ['yellow', 'Pause not confirmed yet', `Waiting for this PC. The pause ends at ${clockTime(d.paused_until)} either way.`, true];
  if (problems.some(p => p !== 'settings_not_saved')) return ['yellow', 'On, with a problem', text, false];
  return ['green', 'Filter on', text, false];
}

// Quotes too: some of this text goes inside attributes.
function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
}

function setLoading(btn, loading) {
  if (loading) {
    btn.dataset.origHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>';
  } else {
    btn.disabled = false;
    btn.innerHTML = btn.dataset.origHtml;
  }
}

// Pagination helper
function renderPagination(container, page, totalPages, onChange) {
  container.innerHTML = '';
  if (totalPages <= 1) return;
  const prev = document.createElement('button');
  prev.textContent = 'Prev';
  prev.disabled = page <= 1;
  prev.addEventListener('click', () => onChange(page - 1));
  container.appendChild(prev);
  const start = Math.max(1, page - 2);
  const end = Math.min(totalPages, page + 2);
  for (let i = start; i <= end; i++) {
    const b = document.createElement('button');
    b.textContent = i;
    if (i === page) b.classList.add('active');
    b.addEventListener('click', () => onChange(i));
    container.appendChild(b);
  }
  const next = document.createElement('button');
  next.textContent = 'Next';
  next.disabled = page >= totalPages;
  next.addEventListener('click', () => onChange(page + 1));
  container.appendChild(next);
}

/** Loads one page of a list and draws its page buttons. Null when `go` went to another page instead. */
async function loadPage(path, limit, page, pager, go) {
  const { list, total } = await API.page(`${path}${path.includes('?') ? '&' : '?'}limit=${limit}&offset=${(page - 1) * limit}`);
  const pages = Math.max(1, Math.ceil(total / limit));
  // The last rows of the last page can be gone by now.
  if (page > pages) { go(pages); return null; }
  renderPagination(document.getElementById(pager), page, pages, go);
  return list;
}

/** The site in what someone typed. Throws in plain words when it is a single page or no site at all. */
function siteOf(text) {
  const typed = text.trim().replace(/^\*\./, '');
  let url;
  try { url = new URL(/^[a-z]+:\/\//i.test(typed) ? typed : `https://${typed}`); } catch { /* reported below */ }
  if (!url?.hostname.includes('.')) throw new Error(`"${text.trim()}" is not a site. Write it like example.com.`);
  if (url.pathname !== '/' || url.search) throw new Error(`"${text.trim()}" is one page. This list is for whole sites: write ${url.hostname}.`);
  return url.hostname.replace(/\.$/, '');
}

// SVG icons
const Icons = {
  shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  dashboard: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>`,
  monitor: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`,
  users: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/></svg>`,
  list: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>`,
  lock: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0110 0v4"/></svg>`,
  unlock: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 019.9-1"/></svg>`,
  settings: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 010 2.83 2 2 0 01-2.83 0l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z"/></svg>`,
  x: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>`,
  sun: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>`,
  clock: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>`,
  logout: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>`,
  menu: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="3" y1="12" x2="21" y2="12"/><line x1="3" y1="6" x2="21" y2="6"/><line x1="3" y1="18" x2="21" y2="18"/></svg>`,
  plus: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/></svg>`,
  trash: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a2 2 0 012-2h4a2 2 0 012 2v2"/></svg>`,
  alert: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9L1.8 18a2 2 0 001.7 3h17a2 2 0 001.7-3L13.7 3.9a2 2 0 00-3.4 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`,
  mail: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="16" rx="2"/><polyline points="22 7 12 13 2 7"/></svg>`,
  check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  xCircle: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`,
};

// Build sidebar HTML
function sidebarHTML() {
  return `
  <div class="sidebar" id="sidebar">
    <div class="sidebar-brand"><div class="brand">${Icons.shield} ShalomKarr Filter</div></div>
    <nav class="sidebar-nav">
      <a href="/admin/index.html">${Icons.dashboard} Dashboard</a>
      <a href="/admin/devices.html">${Icons.monitor} Devices</a>
      <a href="/admin/partners.html" data-role="super_admin">${Icons.users} Accounts</a>
      <a href="/admin/logs.html">${Icons.list} Activity</a>
      <a href="/admin/unblock-requests.html">${Icons.unlock} Unblock Requests</a>
      <a href="/admin/reports.html">${Icons.alert} Problem Reports</a>
      <a href="/admin/audit.html" data-role="super_admin">${Icons.shield} Audit Log</a>
      <a href="/admin/mail.html" data-role="super_admin">${Icons.mail} Support Mail</a>
      <a href="/admin/setup.html">${Icons.monitor} Setup Device</a>
      <a href="/account">${Icons.settings} My Account</a>
    </nav>
    <div class="sidebar-footer">ShalomKarr Filter v2 · <a href="/privacy">Privacy</a></div>
  </div>
  <div class="sidebar-overlay" id="sidebar-overlay"></div>`;
}

function topbarHTML() {
  return `
  <div class="topbar">
    <div class="topbar-left">
      <button class="menu-btn" id="menu-btn">${Icons.menu} Menu</button>
      <h1 class="page-title" id="page-title"></h1>
    </div>
    <div class="topbar-right">
      <button class="btn btn-ghost btn-sm" id="theme-toggle" title="Light or dark colours">${Icons.sun} Theme</button>
      <span class="user-name"></span>
      <span class="user-role badge badge-blue"></span>
      <button class="btn btn-ghost btn-sm" data-action="logout" title="Log out">${Icons.logout} Log out</button>
    </div>
  </div>`;
}

// Pages with a sidebar
const layoutMain = document.querySelector('.layout > .main');
if (layoutMain) {
  layoutMain.insertAdjacentHTML('beforebegin', sidebarHTML());
  layoutMain.insertAdjacentHTML('afterbegin', topbarHTML());
  initSidebar();
  initTheme();
  initModals();
}

/** Asks the server who is signed in. False when the page cannot be used. */
async function initPage(title) {
  document.getElementById('page-title').textContent = title;
  try {
    API.user = await API.get('/account/profile');
  } catch (e) {
    const card = document.createElement('div');
    card.className = 'card empty-state';
    card.textContent = e.message;
    document.querySelector('.content').replaceChildren(card);
    return false;
  }
  if (API.user.status === 'pending') {
    window.location.href = '/admin/awaiting.html';
    return false;
  }
  showUser();
  return true;
}
