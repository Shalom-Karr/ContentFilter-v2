let pendingPage = 1;
let historyPage = 1;
const PENDING_LIMIT = 50;
const HISTORY_LIMIT = 25;
const DECISIONS = { approved: ['badge-green', 'Approved'], denied: ['badge-red', 'Denied'], revoked: ['badge-muted', 'Approved, then closed again'] };

registerActions({
  approve: (id, btn) => decide(id, 'approved', btn),
  deny: (id, btn) => decide(id, 'denied', btn),
  revoke: (id, btn) => decide(id, 'revoked', btn),
});

(async () => {
  if (!await initPage('Unblock Requests')) return;
  loadPending();
  loadHistory();
})();

async function loadPending() {
  const tbody = document.getElementById('pending-list');
  try {
    const list = await loadPage('/unblock-requests?status=pending', PENDING_LIMIT, pendingPage, 'pending-pagination', page => {
      pendingPage = page;
      loadPending();
    });
    if (!list) return;
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No pending requests</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(r => `<tr>
      <td>${escapeHtml(r.device_name || r.device_id || '--')}</td>
      <td style="font-family:monospace">${escapeHtml(r.domain)}</td>
      <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(r.reason || '')}">${escapeHtml(r.reason || '--')}</td>
      <td>${formatDate(r.created_at)}</td>
      <td>
        <button class="btn btn-sm btn-primary" data-action="approve" data-arg="${escapeHtml(r.id)}">Approve</button>
        <button class="btn btn-sm btn-outline" data-action="deny" data-arg="${escapeHtml(r.id)}">Deny</button>
      </td>
    </tr>`).join('');
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Failed to load</td></tr>';
  }
}

async function loadHistory() {
  const tbody = document.getElementById('history-list');
  try {
    const list = await loadPage('/unblock-requests?status=decided', HISTORY_LIMIT, historyPage, 'history-pagination', page => {
      historyPage = page;
      loadHistory();
    });
    if (!list) return;
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No history</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(r => {
      const [badge, decision] = DECISIONS[r.status];
      return `<tr>
        <td>${escapeHtml(r.device_name || r.device_id || '--')}</td>
        <td style="font-family:monospace">${escapeHtml(r.domain)}</td>
        <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(r.reason || '--')}</td>
        <td><span class="badge ${badge}">${decision}</span>${r.status === 'approved' ? ` <button class="btn btn-sm btn-outline" data-action="revoke" data-arg="${escapeHtml(r.id)}">Close again</button>` : ''}</td>
        <td>${formatDate(r.reviewed_at || r.created_at)}</td>
      </tr>`;
    }).join('');
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Failed to load</td></tr>';
  }
}

async function decide(id, status, btn) {
  setLoading(btn, true);
  try {
    await API.put(`/unblock-requests/${id}`, { status });
    ToastManager.success(status === 'revoked' ? 'The site follows the normal rules again' : `Request ${status}`);
    loadPending();
    loadHistory();
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(btn, false);
  }
}
