const KINDS = {
  should_open: ['Should open', 'badge-yellow'],
  should_block: ['Should be blocked', 'badge-red'],
  other: ['Other problem', 'badge-muted'],
};

const REPORT_LIMIT = 50;
let reportPage = 1;

async function loadReports() {
  const box = document.getElementById('reports');
  try {
    const list = await loadPage('/reports', REPORT_LIMIT, reportPage, 'report-pagination', page => {
      reportPage = page;
      loadReports();
    });
    if (!list) return;
    box.innerHTML = list.map(r => {
      const [kind, badge] = KINDS[r.kind] || KINDS.other;
      return `<article class="card report ${r.done_at ? 'done' : ''}">
        <div class="report-head"><span class="badge ${badge}">${kind}</span> <strong>${escapeHtml(r.domain || 'No site named')}</strong></div>
        ${r.message ? `<p>${escapeHtml(r.message)}</p>` : ''}
        <div class="report-foot"><small>${escapeHtml(r.device_name)}, ${escapeHtml(formatDate(r.created_at))}, filter ${escapeHtml(r.version)}</small>
          <button class="btn btn-outline btn-sm" data-action="${r.done_at ? 'reopen' : 'markDone'}" data-arg="${escapeHtml(r.id)}">${r.done_at ? 'Open again' : `${Icons.check} Mark as done`}</button></div>
      </article>`;
    }).join('') || '<div class="card empty-state">No reports yet. People send them with "Report a problem" on the block page, the status page or the tray menu.</div>';
  } catch (e) {
    box.innerHTML = '<div class="card empty-state">The reports could not be loaded. Reload the page to try again.</div>';
  }
}

async function setDone(id, button, done) {
  setLoading(button, true);
  try {
    await API.put(`/reports/${id}`, { done });
    loadReports();
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(button, false);
  }
}

registerActions({
  markDone: (id, button) => setDone(id, button, true),
  reopen: (id, button) => setDone(id, button, false),
});

(async () => {
  if (await initPage('Problem Reports')) loadReports();
})();
