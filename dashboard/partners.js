const DONE = { approve: 'approved', deny: 'denied', suspend: 'suspended', activate: 'reactivated' };

registerActions(Object.fromEntries(Object.keys(DONE).map(action => [action, (id, btn) => actionPartner(id, action, btn)])));

(async () => {
  if (!await initPage('Partners')) return;
  if (!isSuperAdmin()) { window.location.href = '/admin/index.html'; return; }

  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById('panel-' + btn.dataset.tab).classList.add('active');
    });
  });

  loadPartners('pending');
  loadPartners('active');
  loadPartners('denied');
  loadPartners('suspended');
})();

async function loadPartners(status) {
  const apiStatus = status === 'active' ? 'approved' : status;
  const tbody = document.getElementById('list-' + status);
  try {
    const data = await API.get(`/partners?status=${apiStatus}`);
    const list = Array.isArray(data) ? data : (data.items || []);
    if (!list.length) {
      const cols = status === 'pending' ? 6 : status === 'denied' ? 4 : status === 'active' ? 5 : 4;
      tbody.innerHTML = `<tr><td colspan="${cols}" class="empty-state">No ${status} partners</td></tr>`;
      return;
    }
    switch (status) {
      case 'pending':
        tbody.innerHTML = list.map(p => `<tr>
          <td>${escapeHtml(p.name)}</td>
          <td>${escapeHtml(p.email)}</td>
          <td>${escapeHtml(p.organization || '--')}</td>
          <td style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(p.application_reason || '')}">${escapeHtml(p.application_reason || '--')}</td>
          <td>${formatDate(p.created_at)}</td>
          <td>
            <button class="btn btn-sm btn-primary" data-action="approve" data-arg="${escapeHtml(p.id)}">Approve</button>
            <button class="btn btn-sm btn-outline" data-action="deny" data-arg="${escapeHtml(p.id)}">Deny</button>
          </td>
        </tr>`).join('');
        break;
      case 'active':
        tbody.innerHTML = list.map(p => `<tr>
          <td>${escapeHtml(p.name)}</td>
          <td>${escapeHtml(p.email)}</td>
          <td>${Number(p.device_count) || 0}</td>
          <td><button class="btn btn-sm btn-outline" data-action="suspend" data-arg="${escapeHtml(p.id)}">Suspend</button></td>
          <td></td>
        </tr>`).join('');
        break;
      case 'denied':
        tbody.innerHTML = list.map(p => `<tr>
          <td>${escapeHtml(p.name)}</td>
          <td>${escapeHtml(p.email)}</td>
          <td>${escapeHtml(p.organization || '--')}</td>
          <td>${formatDate(p.reviewed_at || p.created_at)}</td>
        </tr>`).join('');
        break;
      case 'suspended':
        tbody.innerHTML = list.map(p => `<tr>
          <td>${escapeHtml(p.name)}</td>
          <td>${escapeHtml(p.email)}</td>
          <td>${Number(p.device_count) || 0}</td>
          <td><button class="btn btn-sm btn-primary" data-action="activate" data-arg="${escapeHtml(p.id)}">Reactivate</button></td>
        </tr>`).join('');
        break;
    }
  } catch {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Failed to load</td></tr>';
  }
}

async function actionPartner(id, action, btn) {
  setLoading(btn, true);
  try {
    await API.put(`/partners/${id}/${action}`);
    ToastManager.success(`Partner ${DONE[action]}`);
    ['pending', 'active', 'denied', 'suspended'].forEach(s => loadPartners(s));
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(btn, false);
  }
}
