const DONE = { approve: 'approved', deny: 'denied', suspend: 'suspended', activate: 'reactivated' };

let activePartners = [];
let families = [];
let familyPage = 1;
let openPartner = null;

registerActions({
  openCategories, saveCategories,
  suspendFamily: (id, btn) => decideFamily(id, 'suspend', btn),
  activateFamily: (id, btn) => decideFamily(id, 'activate', btn),
});
registerActions(Object.fromEntries(Object.keys(DONE).map(action => [action, (id, btn) => actionPartner(id, action, btn)])));

(async () => {
  if (!await initPage('Accounts')) return;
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
  loadFamilies();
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
        activePartners = list;
        tbody.innerHTML = list.map(p => `<tr>
          <td>${escapeHtml(p.name)}${p.by_address ? '<br><small>Approved by address</small>' : ''}</td>
          <td>${escapeHtml(p.email)}</td>
          <td>${Number(p.device_count) || 0}</td>
          <td><button class="btn btn-sm btn-outline" data-action="suspend" data-arg="${escapeHtml(p.id)}">Suspend</button></td>
          <td><button class="btn btn-sm btn-outline" data-action="openCategories" data-arg="${escapeHtml(p.id)}">Blocked categories</button></td>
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

const FAMILY_NOW = { approved: 'Active', suspended: 'Suspended', pending_verification: 'Email not confirmed' };

async function loadFamilies() {
  const tbody = document.getElementById('list-families');
  try {
    const list = await loadPage('/families', 50, familyPage, 'families-pagination', page => { familyPage = page; loadFamilies(); });
    if (!list) return;
    families = list;
    tbody.innerHTML = list.map(f => `<tr>
      <td>${escapeHtml(f.name)}</td>
      <td>${escapeHtml(f.email)}</td>
      <td>${Number(f.device_count) || 0}</td>
      <td>${formatDate(f.created_at)}</td>
      <td>${FAMILY_NOW[f.status] || escapeHtml(f.status)}</td>
      <td>${f.status === 'approved' ? `<button class="btn btn-sm btn-outline" data-action="suspendFamily" data-arg="${escapeHtml(f.id)}">Suspend</button>
        <button class="btn btn-sm btn-outline" data-action="openCategories" data-arg="${escapeHtml(f.id)}">Blocked categories</button>`
    : f.status === 'suspended' ? `<button class="btn btn-sm btn-primary" data-action="activateFamily" data-arg="${escapeHtml(f.id)}">Reactivate</button>` : ''}</td>
    </tr>`).join('') || '<tr><td colspan="6" class="empty-state">No families</td></tr>';
  } catch {
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">Failed to load</td></tr>';
  }
}

async function decideFamily(id, action, btn) {
  setLoading(btn, true);
  try {
    await API.put(`/partners/${id}/${action}`);
    ToastManager.success(`Family ${DONE[action]}`);
    loadFamilies();
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(btn, false);
  }
}

function openCategories(id) {
  openPartner = [...activePartners, ...families].find(p => p.id === id);
  document.getElementById('categories-partner').textContent = `${openPartner.name} (${openPartner.email})`;
  document.getElementById('categories-list').innerHTML = ALWAYS.map(c => `<div class="cat-item"><span>${CATEGORIES[c]}</span>
    <label class="toggle"><input type="checkbox" value="${c}" ${openPartner.unlocked_categories.includes(c) ? 'checked' : ''} aria-label="May switch off ${CATEGORIES[c]}"><span class="toggle-track"></span></label></div>`).join('');
  openModal('categories-modal');
}

async function saveCategories(_, btn) {
  const partner = openPartner;
  const unlocked = [...document.querySelectorAll('#categories-list input:checked')].map(input => input.value);
  setLoading(btn, true);
  try {
    partner.unlocked_categories = (await API.put(`/partners/${partner.id}/categories`, { unlocked })).unlocked_categories;
    ToastManager.success(`Saved for ${partner.name}`);
    if (openPartner === partner) closeModal('categories-modal');
  } catch (e) {
    ToastManager.error(e.message);
  }
  setLoading(btn, false);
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
