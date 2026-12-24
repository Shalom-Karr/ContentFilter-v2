let statsLoadedAt = null;

registerActions({
  loadStats,
  approvePartner: (id, btn) => decidePartner(id, btn, 'approve', 'approved'),
  denyPartner: (id, btn) => decidePartner(id, btn, 'deny', 'denied'),
});

(async () => {
  if (!await initPage('Dashboard')) return;
  await loadStats();

  try {
    const logs = await API.get('/logs?limit=10');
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
    document.getElementById('alerts').innerHTML = (stats.alerts || []).map(a => `
      <div class="card" style="margin-bottom:1.5rem;padding:1rem;border-color:var(--danger)">
        <span class="badge badge-red">Someone keeps ending the filter</span>
        <p style="margin-top:.5rem"><strong>${escapeHtml(a.name)}</strong>: ended by force at least 3 times within 5 minutes, last ${timeAgo(a.last_at)}. It starts again by itself. This needs an administrator account on the PC, so give the person using it a standard one.</p>
        <a href="/admin/logs.html" class="btn btn-outline btn-sm" style="margin-top:.75rem">See the log</a>
      </div>`).join('');
    document.getElementById('stat-total').textContent = stats.total_devices ?? 0;
    document.getElementById('stat-active').textContent = stats.active_devices ?? 0;
    document.getElementById('stat-blocked').textContent = stats.blocked_today ?? 0;
    document.getElementById('stat-unblock').textContent = stats.pending_unblocks ?? 0;
    document.getElementById('stats-failed').style.display = 'none';
    statsLoadedAt = new Date();
  } catch (e) {
    // A number that could not be read is not zero.
    document.querySelectorAll('.stat-card .value').forEach(el => { el.textContent = '--'; });
    document.getElementById('stats-failed-text').textContent = `The numbers and alerts could not be loaded. ${e.message}`
      + (statsLoadedAt ? ` Last loaded at ${statsLoadedAt.toLocaleTimeString()}.` : '');
    document.getElementById('stats-failed').style.display = '';
  }
}

async function decidePartner(id, btn, action, done) {
  setLoading(btn, true);
  try {
    await API.put(`/partners/${id}/${action}`);
    btn.closest('tr').remove();
    ToastManager.success(`Partner ${done}`);
  } catch (e) { ToastManager.error(e.message); setLoading(btn, false); }
}
