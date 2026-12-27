let pendingPage = 1;
let historyPage = 1;
const PENDING_LIMIT = 50;
const HISTORY_LIMIT = 25;
const DECISIONS = { denied: ['badge-red', 'Denied'], revoked: ['badge-muted', 'Approved, then closed again'] };

/** The badge of an answered request, whether the site is open now, and a line about it. */
function decisionOf(r) {
  if (r.status !== 'approved') return [...DECISIONS[r.status], false, ''];
  if (!r.open_until) return ['badge-green', 'Open always', true, ''];
  const end = parseDate(r.open_until), older = closesOnline(r.agent_version);
  if (end > new Date()) return ['badge-green', `Open until ${closingTime(r.open_until)}`, true, older ? CLOSES_ONLINE : ''];
  // The PC closes it with its first contact after the end.
  const waits = older && !(r.last_heartbeat && parseDate(r.last_heartbeat) > end);
  return ['badge-muted', `Ended ${closingTime(r.open_until)}`, false, waits ? CLOSES_ONLINE : ''];
}

registerActions({
  // The time on the page is sent, also when nobody changed it: the wish can be a different one by now.
  approve: (id, btn) => decide(id, 'approved', btn, Number(btn.closest('tr').querySelector('select').value)),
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
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No pending requests</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(r => `<tr>
      <td>${escapeHtml(r.device_name || r.device_id || '--')}</td>
      <td style="font-family:monospace">${escapeHtml(r.domain)}</td>
      <td>${r.asked_minutes === null ? 'No time given' : r.asked_minutes ? `For ${OPEN_FOR[r.asked_minutes]}` : 'Always'}</td>
      <td>${escapeHtml(r.reason || '--')}</td>
      <td>${formatDate(r.created_at)}</td>
      <td><div class="answer">
        <select class="form-input" aria-label="How long ${escapeHtml(r.domain)} opens">${[15, 60, 1440, 10080, 0].map(m => `<option value="${m}" ${m === (r.asked_minutes ?? 0) ? 'selected' : ''}>${OPEN_FOR[m]}</option>`).join('')}</select>
        <button class="btn btn-sm btn-primary" data-action="approve" data-arg="${escapeHtml(r.id)}">Approve</button>
        <button class="btn btn-sm btn-outline" data-action="deny" data-arg="${escapeHtml(r.id)}">Deny</button>
      </div>${closesOnline(r.agent_version) ? '<small>Older filter: closes when the PC is online.</small>' : ''}</td>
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
      const [badge, decision, open, note] = decisionOf(r);
      return `<tr>
        <td>${escapeHtml(r.device_name || r.device_id || '--')}</td>
        <td style="font-family:monospace">${escapeHtml(r.domain)}</td>
        <td><div class="answer"><span class="badge ${badge}">${escapeHtml(decision)}</span>${open ? `<button class="btn btn-sm btn-outline" data-action="revoke" data-arg="${escapeHtml(r.id)}">Close now</button>` : ''}</div>${note && `<small>${note}</small>`}</td>
        <td>${escapeHtml(r.reason || '--')}</td>
        <td>${formatDate(r.reviewed_at || r.created_at)}</td>
      </tr>`;
    }).join('');
  } catch {
    tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Failed to load</td></tr>';
  }
}

async function decide(id, status, btn, minutes) {
  setLoading(btn, true);
  try {
    await API.put(`/unblock-requests/${id}`, { status, minutes });
    ToastManager.success(status === 'revoked' ? 'The site follows the normal rules again' : status === 'denied' ? 'Request denied' : minutes ? `The site opens for ${OPEN_FOR[minutes]}` : 'The site opens, with no end');
    loadPending();
    loadHistory();
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(btn, false);
  }
}
