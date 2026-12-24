let historyOffset = 0;
const HISTORY_LIMIT = 25;

registerActions({
  approve: (id, btn) => decide(id, 'approved', btn),
  deny: (id, btn) => decide(id, 'denied', btn),
});

(async () => {
  if (!await initPage('Unblock Requests')) return;
  loadPending();
  loadHistory();
})();

async function loadPending() {
  const tbody = document.getElementById('pending-list');
  try {
    const data = await API.get('/unblock-requests?status=pending');
    const list = Array.isArray(data) ? data : (data.items || []);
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
    const data = await API.get(`/unblock-requests?status=decided&limit=${HISTORY_LIMIT}&offset=${historyOffset}`);
    const list = Array.isArray(data) ? data : (data.items || []);
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No history</td></tr>';
      document.getElementById('history-pagination').innerHTML = '';
      return;
    }
    tbody.innerHTML = list.map(r => {
      const badge = r.status === 'approved' ? 'badge-green' : 'badge-red';
      return `<tr>
        <td>${escapeHtml(r.device_name || r.device_id || '--')}</td>
        <td style="font-family:monospace">${escapeHtml(r.domain)}</td>
        <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(r.reason || '--')}</td>
        <td><span class="badge ${badge}">${r.status === 'approved' ? 'Approved' : 'Denied'}</span></td>
        <td>${formatDate(r.reviewed_at || r.created_at)}</td>
      </tr>`;
    }).join('');
    const pag = document.getElementById('history-pagination');
    pag.innerHTML = '';
    if (historyOffset > 0) {
      const prev = document.createElement('button');
      prev.textContent = 'Prev';
      prev.addEventListener('click', () => { historyOffset = Math.max(0, historyOffset - HISTORY_LIMIT); loadHistory(); });
      pag.appendChild(prev);
    }
    if (list.length === HISTORY_LIMIT) {
      const next = document.createElement('button');
      next.textContent = 'Next';
      next.addEventListener('click', () => { historyOffset += HISTORY_LIMIT; loadHistory(); });
      pag.appendChild(next);
    }
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Failed to load</td></tr>';
  }
}

async function decide(id, status, btn) {
  setLoading(btn, true);
  try {
    await API.put(`/unblock-requests/${id}`, { status });
    ToastManager.success(`Request ${status}`);
    loadPending();
    loadHistory();
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(btn, false);
  }
}
