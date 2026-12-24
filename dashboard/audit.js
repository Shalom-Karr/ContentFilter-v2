let auditPage = 1;
let auditRequest = 0;
const AUDIT_LIMIT = 50;

registerActions({ applyFilters });

(async () => {
  if (!await initPage('Audit Log')) return;
  if (!isSuperAdmin()) { window.location.href = '/admin/index.html'; return; }
  loadAudit();
})();

function applyFilters() {
  auditPage = 1;
  loadAudit();
}

async function loadAudit() {
  const request = ++auditRequest;
  const tbody = document.getElementById('audit-list');
  tbody.innerHTML = '<tr class="loading-row"><td colspan="5"><span class="spinner"></span></td></tr>';
  try {
    const action = document.getElementById('filter-action').value;
    const list = await loadPage(`/audit-logs${action ? `?action=${action}` : ''}`, AUDIT_LIMIT, auditPage, 'audit-pagination', page => {
      auditPage = page;
      loadAudit();
    });
    if (!list || request !== auditRequest) return;
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No audit logs found</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(l => {
      const actionBadge = badgeClass(l.action);
      return `<tr>
        <td style="white-space:nowrap">${formatDate(l.created_at)}</td>
        <td><span class="badge ${actionBadge}">${escapeHtml(eventName(l.action))}</span></td>
        <td>${escapeHtml(l.account_name || l.account_email || l.account_id || '--')}</td>
        <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(eventDetails(l.details))}">${escapeHtml(eventDetails(l.details) || '--')}</td>
        <td>${escapeHtml(l.ip_address || '--')}</td>
      </tr>`;
    }).join('');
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
