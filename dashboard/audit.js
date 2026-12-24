let auditOffset = 0;
const AUDIT_LIMIT = 50;

registerActions({ applyFilters });

(async () => {
  if (!await initPage('Audit Log')) return;
  if (!isSuperAdmin()) { window.location.href = '/admin/index.html'; return; }
  loadAudit();
})();

function applyFilters() {
  auditOffset = 0;
  loadAudit();
}

async function loadAudit() {
  const tbody = document.getElementById('audit-list');
  tbody.innerHTML = '<tr class="loading-row"><td colspan="5"><span class="spinner"></span></td></tr>';
  try {
    const action = document.getElementById('filter-action').value;
    let url = `/audit-logs?limit=${AUDIT_LIMIT}&offset=${auditOffset}`;
    if (action) url += `&action=${action}`;
    const logs = await API.get(url);
    const list = Array.isArray(logs) ? logs : (logs.items || []);
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No audit logs found</td></tr>';
      document.getElementById('audit-pagination').innerHTML = '';
      return;
    }
    tbody.innerHTML = list.map(l => {
      const actionBadge = badgeClass(l.action);
      return `<tr>
        <td style="white-space:nowrap">${formatDate(l.created_at)}</td>
        <td><span class="badge ${actionBadge}">${escapeHtml(l.action)}</span></td>
        <td>${escapeHtml(l.account_name || l.account_email || l.account_id || '--')}</td>
        <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(l.details || '')}">${escapeHtml(l.details || '--')}</td>
        <td>${escapeHtml(l.ip_address || '--')}</td>
      </tr>`;
    }).join('');
    const pag = document.getElementById('audit-pagination');
    pag.innerHTML = '';
    if (auditOffset > 0) {
      const prev = document.createElement('button');
      prev.textContent = 'Prev';
      prev.className = 'btn btn-outline btn-sm';
      prev.addEventListener('click', () => { auditOffset = Math.max(0, auditOffset - AUDIT_LIMIT); loadAudit(); });
      pag.appendChild(prev);
    }
    if (list.length === AUDIT_LIMIT) {
      const next = document.createElement('button');
      next.textContent = 'Next';
      next.className = 'btn btn-outline btn-sm';
      next.addEventListener('click', () => { auditOffset += AUDIT_LIMIT; loadAudit(); });
      pag.appendChild(next);
    }
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Failed to load audit logs</td></tr>';
  }
}

function badgeClass(action) {
  if (action.includes('failed') || action.includes('blocked')) return 'badge-red';
  if (action.includes('success') || action.includes('approved') || action.includes('sent')) return 'badge-green';
  if (action.includes('pending') || action.includes('otp') || action.includes('registered')) return 'badge-yellow';
  if (action.includes('denied') || action.includes('suspended')) return 'badge-red';
  return 'badge-muted';
}
