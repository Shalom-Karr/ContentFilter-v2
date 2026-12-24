let logPage = 1;
let logFilters = '';
let logRequest = 0;
const LOG_LIMIT = 50;

registerActions({ applyFilters });

(async () => {
  if (!await initPage('Logs')) return;
  loadDeviceFilter();
  loadLogs();
})();

async function loadDeviceFilter() {
  try {
    const devices = await API.get('/devices?limit=200');
    const list = Array.isArray(devices) ? devices : (devices.items || []);
    const sel = document.getElementById('filter-device');
    list.forEach(d => {
      const opt = document.createElement('option');
      opt.value = d.id;
      opt.textContent = d.name || d.device_id || d.id;
      sel.appendChild(opt);
    });
  } catch { /* ignore */ }
}

function getFilterParams() {
  const params = new URLSearchParams();
  const device = document.getElementById('filter-device').value;
  const event = document.getElementById('filter-event').value;
  if (device) params.set('device_id', device);
  if (event) params.set('event_type', event);
  // Days as this browser's time zone sees them; the end day is included.
  const day = (id, days) => {
    const [y, m, d] = document.getElementById(id).value.split('-').map(Number);
    return y ? new Date(y, m - 1, d + days).toISOString() : '';
  };
  const from = day('filter-start', 0), before = day('filter-end', 1);
  if (from) params.set('from', from);
  if (before) params.set('before', before);
  return params.toString();
}

function applyFilters() {
  logPage = 1;
  logFilters = getFilterParams();
  loadLogs();
}

async function loadLogs() {
  const request = ++logRequest;
  const tbody = document.getElementById('log-list');
  tbody.innerHTML = '<tr class="loading-row"><td colspan="4"><span class="spinner"></span></td></tr>';
  try {
    const { list, total } = await API.page(`/logs?limit=${LOG_LIMIT}&offset=${(logPage - 1) * LOG_LIMIT}&${logFilters}`);
    if (request !== logRequest) return;
    renderPagination(document.getElementById('log-pagination'), logPage, Math.ceil(total / LOG_LIMIT), page => {
      logPage = page;
      loadLogs();
    });
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-state">No logs found</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(l => {
      let badge = 'badge-muted';
      if (l.event_type === 'blocked') badge = 'badge-red';
      else if (l.event_type === 'allowed') badge = 'badge-green';
      else if (l.event_type === 'pause') badge = 'badge-yellow';
      return `<tr>
        <td style="white-space:nowrap">${formatDate(l.created_at)}</td>
        <td>${escapeHtml(l.device_name || l.device_id || '--')}</td>
        <td><span class="badge ${badge}">${escapeHtml(eventName(l.event_type))}</span></td>
        <td>${escapeHtml(eventDetails(l.details))}</td>
      </tr>`;
    }).join('');
  } catch {
    tbody.innerHTML = '<tr><td colspan="4" class="empty-state">Failed to load logs</td></tr>';
  }
}
