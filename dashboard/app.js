function getCookie(name) {
  const m = document.cookie.match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
  return m ? decodeURIComponent(m[1]) : null;
}
function setCookie(name, value, days) {
  const d = new Date(); d.setTime(d.getTime() + days * 86400000);
  document.cookie = name + '=' + encodeURIComponent(value) + ';expires=' + d.toUTCString() + ';path=/;SameSite=Strict;Secure';
}
function deleteCookie(name) {
  document.cookie = name + '=;expires=Thu, 01 Jan 1970 00:00:00 GMT;path=/;SameSite=Strict;Secure';
}

const API = {
  base: '/api',
  token: localStorage.getItem('sk_token') || getCookie('sk_token'),
  user: null,

  headers() {
    const h = { 'Content-Type': 'application/json' };
    if (this.token) h['Authorization'] = `Bearer ${this.token}`;
    return h;
  },

  async request(method, path, body) {
    const opts = { method, headers: this.headers() };
    if (body) opts.body = JSON.stringify(body);
    const res = await fetch(this.base + path, opts);
    if (res.status === 401) {
      this.logout();
      return;
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw { status: res.status, message: data.error || res.statusText, data };
    return data;
  },

  get(path) { return this.request('GET', path); },
  post(path, body) { return this.request('POST', path, body); },
  put(path, body) { return this.request('PUT', path, body); },
  delete(path) { return this.request('DELETE', path); },

  setToken(token) {
    this.token = token;
    localStorage.setItem('sk_token', token);
    setCookie('sk_token', token, 7);
  },

  logout() {
    this.token = null;
    this.user = null;
    localStorage.removeItem('sk_token');
    localStorage.removeItem('sk_user');
    deleteCookie('sk_token');
    deleteCookie('sk_user');
    window.location.href = '/admin/login.html';
  },

  parseJWT(token) {
    try {
      const payload = token.split('.')[1];
      return JSON.parse(atob(payload.replace(/-/g, '+').replace(/_/g, '/')));
    } catch { return null; }
  },

  isExpired() {
    if (!this.token) return true;
    const p = this.parseJWT(this.token);
    return !p || (p.exp && p.exp * 1000 < Date.now());
  }
};

// Auth guard
function requireAuth() {
  if (!API.token) API.token = localStorage.getItem('sk_token') || getCookie('sk_token');
  if (!API.token || API.isExpired()) {
    API.logout();
    return false;
  }
  try {
    API.user = JSON.parse(localStorage.getItem('sk_user') || getCookie('sk_user'));
  } catch { /* ignore */ }
  return true;
}

// Role checks
function isSuperAdmin() { return API.user && API.user.role === 'super_admin'; }
function isApproved() { return API.user && API.user.status === 'approved'; }

function applyRoleGuards() {
  document.querySelectorAll('[data-role="super_admin"]').forEach(el => {
    el.style.display = isSuperAdmin() ? '' : 'none';
  });
  if (API.user) {
    document.querySelectorAll('.user-name').forEach(el => el.textContent = API.user.name || API.user.email);
    document.querySelectorAll('.user-role').forEach(el => {
      el.textContent = isSuperAdmin() ? 'Super Admin' : 'IT Partner';
      el.className = 'badge ' + (isSuperAdmin() ? 'badge-blue' : 'badge-green');
    });
  }
}

// Sidebar
function initSidebar() {
  const path = window.location.pathname;
  document.querySelectorAll('.sidebar-nav a').forEach(a => {
    if (a.getAttribute('href') === path.split('/').pop() || a.getAttribute('href') === path) {
      a.classList.add('active');
    }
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

// Modal
function openModal(id) {
  document.getElementById(id)?.classList.add('open');
}
function closeModal(id) {
  document.getElementById(id)?.classList.remove('open');
}
function initModals() {
  document.querySelectorAll('.modal-overlay').forEach(overlay => {
    overlay.addEventListener('click', e => {
      if (e.target === overlay) overlay.classList.remove('open');
    });
  });
  document.querySelectorAll('[data-close-modal]').forEach(btn => {
    btn.addEventListener('click', () => {
      btn.closest('.modal-overlay').classList.remove('open');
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

// Quotes too: some of this text goes inside attributes.
function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
}

function setLoading(btn, loading) {
  if (loading) {
    btn.dataset.origText = btn.textContent;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span>';
  } else {
    btn.disabled = false;
    btn.textContent = btn.dataset.origText || 'Submit';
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

// SVG icons
const Icons = {
  shield: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`,
  dashboard: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7"/><rect x="14" y="3" width="7" height="7"/><rect x="14" y="14" width="7" height="7"/><rect x="3" y="14" width="7" height="7"/></svg>`,
  monitor: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`,
  users: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/></svg>`,
  list: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/></svg>`,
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
  check: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  xCircle: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>`,
};

// Build sidebar HTML
function sidebarHTML() {
  return `
  <div class="sidebar" id="sidebar">
    <div class="sidebar-brand"><div class="brand">${Icons.shield} ShalomKarr Filter</div></div>
    <nav class="sidebar-nav">
      <a href="index.html">${Icons.dashboard} Dashboard</a>
      <a href="devices.html">${Icons.monitor} Devices</a>
      <a href="partners.html" data-role="super_admin">${Icons.users} Partners</a>
      <a href="logs.html">${Icons.list} Logs</a>
      <a href="unblock-requests.html">${Icons.unlock} Unblock Requests</a>
      <a href="reports.html">${Icons.alert} Problem Reports</a>
      <a href="audit.html" data-role="super_admin">${Icons.shield} Audit Log</a>
      <a href="setup.html">${Icons.monitor} Setup Device</a>
    </nav>
    <div class="sidebar-footer">ShalomKarr Filter v2</div>
  </div>
  <div class="sidebar-overlay" id="sidebar-overlay"></div>`;
}

function topbarHTML() {
  return `
  <div class="topbar">
    <div class="topbar-left">
      <button class="menu-btn" id="menu-btn">${Icons.menu}</button>
      <h1 class="page-title" id="page-title"></h1>
    </div>
    <div class="topbar-right">
      <button class="btn btn-ghost btn-sm" id="theme-toggle" title="Light or dark colours">${Icons.sun} Theme</button>
      <span class="user-name"></span>
      <span class="user-role badge badge-blue"></span>
      <button class="btn btn-ghost btn-sm" onclick="API.logout()" title="Log out">${Icons.logout} Log out</button>
    </div>
  </div>`;
}

// Init common page elements
function initPage(title) {
  if (!requireAuth()) return false;
  if (API.user && API.user.status === 'pending') {
    window.location.href = '/admin/awaiting.html';
    return false;
  }
  document.getElementById('page-title').textContent = title;
  applyRoleGuards();
  initSidebar();
  initTheme();
  initModals();
  return true;
}
