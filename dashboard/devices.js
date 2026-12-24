const FILE_KINDS = { video: 'Video', audio: 'Music and audio', images: 'Pictures', programs: 'Programs' };
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MY_TIME_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone;
let currentDevice = null;
let allDevices = [];
const picked = new Set();

registerActions({
  updateMany, closeDetail, removeDevice, checkForUpdates, pauseFilter, resumeFilter, openPresets, savePreset, savePin,
  getUninstallCode, addDevice, copyActivationKey, addPage, addPrivateSite, addSchedule, addApp, runTypedCommand,
  runCommand, selectDevice, addDomain, toggleCategory, toggleFileKind, removeDomain, removePage, removePrivateSite,
  removeSchedule, removeApp, pick, pickAll,
  toggleSetting: (key, box) => saveSettings(() => ({ [key]: box.checked })),
  toggleInspection: (_, box) => changeInspection(() => ({ inspect_https: box.checked })),
  toggleWatchOnly: (_, box) => setWatchOnly(box.checked),
  endWatchOnly: () => setWatchOnly(false),
});

(async () => {
  if (await initPage('Devices')) loadDevices();
})();

async function loadDevices() {
  try {
    const devices = await API.get('/devices');
    const list = allDevices = Array.isArray(devices) ? devices : (devices.items || []);
    const tbody = document.getElementById('device-list');
    renderUpdateButton();
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No devices registered</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(d => {
      const online = isOnline(d);
      return `<tr class="clickable" data-action="selectDevice" data-arg="${escapeHtml(d.id)}">
        <td>${d.agent_version ? `<label class="pick-cell"><input type="checkbox" class="pick" aria-label="Choose ${escapeHtml(d.name || 'this PC')}" data-action="pick" data-arg="${escapeHtml(d.id)}" ${picked.has(d.id) ? 'checked' : ''}></label>` : ''}</td>
        <td>${escapeHtml(d.name || 'Unnamed')}</td>
        <td><span class="badge ${online ? 'badge-green' : 'badge-muted'}">${online ? 'Online' : 'Offline'}</span>${parseSettings(d).watch_only || d.unprotected ? ' <span class="badge badge-red">Not protected</span>' : ''}</td>
        <td>${escapeHtml(d.agent_version || 'Not installed')}<br><small style="color:var(--text-muted)" title="${escapeHtml(d.update_state?.details)}">${escapeHtml(updateStatus(d))}</small></td>
        <td style="font-family:monospace;font-size:.8125rem">${escapeHtml(truncate(d.device_id || d.id, 16))}</td>
        <td data-role="super_admin">${escapeHtml(d.managed_by || '--')}</td>
        <td>${d.last_heartbeat ? timeAgo(d.last_heartbeat) : 'Never'}</td>
      </tr>`;
    }).join('');
  } catch (e) {
    document.getElementById('device-list').innerHTML = '<tr><td colspan="7" class="empty-state">Failed to load devices</td></tr>';
  }
}

const UPDATE_STATUS = {
  updating: 'Updating…', updated: 'Updated', update_check: 'Already the newest',
  update_failed: 'Update failed, filter still on', update_rejected: 'Update refused, filter still on',
};

function updateStatus(d) {
  if (d.update_state) return UPDATE_STATUS[d.update_state.event] || '';
  if (!parseSettings(d).update_requested) return '';
  return isOnline(d) ? 'Update asked for…' : 'Updates when it is back online';
}

function pickable() {
  return allDevices.filter(d => d.agent_version);
}

function renderUpdateButton() {
  const ids = new Set(pickable().map(d => d.id));
  picked.forEach(id => ids.has(id) || picked.delete(id));
  const button = document.getElementById('update-many');
  button.style.display = ids.size ? '' : 'none';
  button.textContent = picked.size ? `Update ${picked.size} chosen ${picked.size === 1 ? 'PC' : 'PCs'}` : 'Update all PCs';
  document.getElementById('pick-all').checked = ids.size > 0 && picked.size === ids.size;
}

function pick(id, box) {
  box.checked ? picked.add(id) : picked.delete(id);
  renderUpdateButton();
}

function pickAll(_, { checked: on }) {
  pickable().forEach(d => on ? picked.add(d.id) : picked.delete(d.id));
  document.querySelectorAll('.pick').forEach(box => { box.checked = on; });
  renderUpdateButton();
}

async function askForUpdate(ids) {
  try {
    const { count } = await API.post('/updates', ids ? { device_ids: ids } : {});
    ToastManager.success(`${count} ${count === 1 ? 'PC' : 'PCs'} asked to update. PCs that are off update when they are back.`);
    loadDevices();
    return true;
  } catch (e) {
    ToastManager.error(e.message);
    return false;
  }
}

async function updateMany() {
  if (!picked.size && !confirm(`Update all ${pickable().length} PCs now?`)) return;
  if (await askForUpdate(picked.size ? [...picked] : null)) picked.clear();
  renderUpdateButton();
  document.querySelectorAll('.pick').forEach(box => { box.checked = false; });
}

// Only while an update is under way, so the list does not redraw for nothing.
setInterval(() => {
  const open = d => d.update_state ? d.update_state.event === 'updating' : !!parseSettings(d).update_requested && isOnline(d);
  if (!document.hidden && allDevices.some(open)) loadDevices();
}, 5000);

function isOnline(d) {
  return !!d.last_heartbeat && Date.now() - parseDate(d.last_heartbeat).getTime() < 300000;
}

function renderDeviceState(d) {
  const paused = d.paused_until && parseDate(d.paused_until) > new Date();
  const badge = document.getElementById('filter-state');
  const wanted = parseSettings(d).watch_only === true;
  const watching = wanted || !!d.unprotected;
  const [color, text] = !d.last_heartbeat ? ['muted', 'Not installed yet']
    : watching ? ['red', 'Not protected: watch-only']
    : !d.applied_revision ? ['muted', 'Not confirmed yet']
    : !isOnline(d) ? ['muted', 'Offline']
    : paused ? ['yellow', `Paused until ${parseDate(d.paused_until).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' })}`]
    : ['green', 'Filter on'];
  badge.className = `badge badge-${color}`;
  badge.textContent = text;
  document.getElementById('policy-state').textContent =
    !d.last_heartbeat ? 'The filter has not been installed on this PC yet.'
    : d.policy_applied ? 'This PC has your latest changes.'
    : isOnline(d) ? 'Sending your changes to this PC…'
    : 'This PC is offline. It gets your changes when it reconnects.';
  document.getElementById('not-protected').style.display = watching ? '' : 'none';
  document.getElementById('not-protected-text').textContent =
    !wanted ? 'Watch-only mode was turned off. This PC has not confirmed yet that it blocks again.'
    : d.unprotected ? 'Watch-only mode is on. Nothing is blocked. Sites and programs that would have been blocked are listed under Device Activity.'
    : 'Watch-only mode is turned on, but this PC has not confirmed it yet.';
  document.getElementById('watch-only-end').style.display = wanted ? '' : 'none';
  // Older versions do not know this mode and would keep blocking while this page says otherwise.
  const tooOld = (d.agent_version || '').localeCompare('0.5.0', undefined, { numeric: true }) < 0;
  const box = document.getElementById('watch-only');
  box.checked = wanted;
  box.disabled = tooOld && !wanted;
  document.getElementById('watch-only-hint').textContent = tooOld
    ? 'Needs filter version 0.5.0 on this PC.'
    : 'Blocks nothing, and lists the sites and programs that would have been blocked. For finding wrong blocks on a new PC.';
  document.getElementById('version-row').style.display = d.agent_version ? '' : 'none';
  document.getElementById('agent-version').textContent = `Filter version ${d.agent_version}`;
  document.getElementById('pause-controls').style.display = paused || watching ? 'none' : 'flex';
  document.getElementById('resume-btn').style.display = paused ? '' : 'none';
}

function checkForUpdates() {
  return askForUpdate([currentDevice.id]);
}

async function refreshDeviceState() {
  if (!currentDevice || document.hidden) return;
  const id = currentDevice.id;
  try {
    const d = await API.get(`/devices/${id}`);
    if (!currentDevice || currentDevice.id !== id) return;
    renderDeviceState(d);
  } catch { /* the next refresh retries */ }
}
setInterval(refreshDeviceState, 5000);

async function pauseFilter() {
  if (!currentDevice) return;
  const btn = document.getElementById('pause-btn');
  setLoading(btn, true);
  try {
    await API.post(`/devices/${currentDevice.id}/pause`, { minutes: Number(document.getElementById('pause-length').value) });
    await refreshDeviceState();
  } catch (e) { ToastManager.error(e.message); }
  setLoading(btn, false);
}

async function resumeFilter() {
  if (!currentDevice) return;
  const btn = document.getElementById('resume-btn');
  setLoading(btn, true);
  try {
    await API.delete(`/devices/${currentDevice.id}/pause`);
    await refreshDeviceState();
  } catch (e) { ToastManager.error(e.message); }
  setLoading(btn, false);
}

function parseSettings(d) {
  try { return typeof d.settings === 'string' ? JSON.parse(d.settings) : (d.settings || {}); } catch { return {}; }
}
function parsePinPerms(d) {
  try { return typeof d.pin_permissions === 'string' ? JSON.parse(d.pin_permissions) : (d.pin_permissions || []); } catch { return []; }
}

async function selectDevice(id) {
  document.getElementById('device-detail').style.display = 'block';
  document.getElementById('device-detail').scrollIntoView({ behavior: 'smooth' });
  try {
    const d = await API.get(`/devices/${id}`);
    currentDevice = d;
    const settings = parseSettings(d);
    const perms = parsePinPerms(d);

    document.getElementById('detail-name').textContent = d.name || 'Unnamed Device';
    document.getElementById('detail-id').textContent = d.device_id || d.id;

    renderDeviceState(d);
    const enabledCats = settings.categories || [];
    const catGrid = document.getElementById('cat-grid');
    catGrid.innerHTML = Object.entries(CATEGORIES).map(([c, name]) => {
      const enabled = enabledCats.includes(c);
      return `<div class="cat-item">
        <span>${name}</span>
        <label class="toggle"><input type="checkbox" ${enabled ? 'checked' : ''} data-action="toggleCategory" data-arg="${c}" aria-label="Block ${name}"><span class="toggle-track"></span></label>
      </div>`;
    }).join('');

    document.getElementById('pause-duration').value = d.max_pause_minutes || 0;
    document.getElementById('perm-pause').checked = perms.includes('pause');

    document.getElementById('safe-search').checked = settings.safe_search !== false;
    document.getElementById('whitelist-only').checked = settings.whitelist_only === true;
    document.getElementById('allow-work-tools').checked = settings.allow_work_tools === true;
    document.getElementById('strict-udp').checked = settings.strict_udp === true;
    document.getElementById('time-zone').textContent = (settings.timezone || MY_TIME_ZONE).replace(/_/g, ' ');
    document.getElementById('schedule-days').innerHTML = '<legend>Starting on</legend>' +
      DAYS.map((name, day) => `<label><input type="checkbox" value="${day}" checked> ${name}</label>`).join('');
    renderInspection(settings);
    renderSchedules(settings.schedules || []);
    renderApps(settings.blocked_apps || []);
    renderDomainList('whitelist', settings.whitelisted_domains || []);
    renderDomainList('blacklist', settings.blacklisted_domains || []);

    document.getElementById('uninstall-code').style.display = 'none';
    loadDeviceLogs(id);
    document.getElementById('console-output').textContent = '';
    delete document.getElementById('console-output').dataset.shown;
    loadConsole();
  } catch (e) {
    ToastManager.error('Failed to load device details');
  }
}

function closeDetail() {
  document.getElementById('device-detail').style.display = 'none';
  currentDevice = null;
}

/** `change` gets the settings and gives the ones to replace. It runs again if someone else changed them meanwhile. */
async function saveSettings(change) {
  if (!currentDevice) return false;
  const device = currentDevice;
  try {
    for (let tries = 1; ; tries++) {
      const settings = parseSettings(device);
      Object.assign(settings, change(settings));
      try {
        const { settings_revision } = await API.put(`/devices/${device.id}`, { settings, settings_revision: device.settings_revision });
        Object.assign(device, { settings, settings_revision });
        break;
      } catch (e) {
        if (e.status !== 409 || tries === 3) throw e;
        const { settings: theirs, settings_revision } = await API.get(`/devices/${device.id}`);
        Object.assign(device, { settings: theirs, settings_revision });
      }
    }
    refreshDeviceState();
    return currentDevice === device;
  } catch (e) {
    ToastManager.error(e.message);
    if (currentDevice === device) selectDevice(device.id);
    return false;
  }
}

// A row is found by what it says, because someone else may have changed the list.
const added = (key, value) => settings => ({ [key]: [...new Set([...(settings[key] || []), value])] });
function removed(key, index) {
  const row = JSON.stringify((parseSettings(currentDevice)[key] || [])[index]);
  return settings => ({ [key]: (settings[key] || []).filter(item => JSON.stringify(item) !== row) });
}

async function setWatchOnly(on) {
  const name = currentDevice.name || 'this PC';
  if (on && !confirm(`Turn on watch-only mode? ${name} will not be protected: nothing is blocked until you turn it off.`)) {
    document.getElementById('watch-only').checked = false;
    return;
  }
  const id = currentDevice.id;
  try {
    await API.put(`/devices/${id}`, { watch_only: on });
  } catch (e) {
    ToastManager.error(e.message);
  }
  if (currentDevice && currentDevice.id === id) await refreshDeviceState();
  loadDevices();
}

let presets = null;

function openPresets() {
  presets = presetForm(document.getElementById('preset-box'), parseSettings(currentDevice));
  openModal('preset-modal');
}

async function savePreset() {
  let settings;
  try { settings = presets.read(); } catch (e) { return ToastManager.error(e.message); }
  const button = document.getElementById('preset-save');
  setLoading(button, true);
  if (await saveSettings(() => settings)) {
    closeModal('preset-modal');
    ToastManager.success('Settings saved');
    selectDevice(currentDevice.id);
  }
  setLoading(button, false);
}

function clock(minutes) {
  return new Date(2000, 0, 1, 0, minutes).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
}

function renderRows(id, rows, empty, remove) {
  document.getElementById(id).innerHTML = rows.map((text, i) =>
    `<div class="domain-row"><span class="text">${escapeHtml(text)}</span><button class="btn btn-outline btn-sm" ${remove} data-arg="${i}">Remove</button></div>`
  ).join('') || `<div class="empty-state">${empty}</div>`;
}

function renderInspection(settings) {
  const on = settings.inspect_https === true;
  const kinds = settings.blocked_files || [];
  document.getElementById('inspect-https').checked = on;
  document.getElementById('inspect-rules').style.display = on ? '' : 'none';
  document.getElementById('file-kinds').innerHTML = Object.entries(FILE_KINDS).map(([kind, name]) => `<div class="cat-item">
    <span>${name}</span>
    <label class="toggle"><input type="checkbox" ${kinds.includes(kind) ? 'checked' : ''} data-action="toggleFileKind" data-arg="${kind}" aria-label="Block ${name}"><span class="toggle-track"></span></label>
  </div>`).join('');
  renderRows('blocked-pages', settings.blocked_pages || [], 'No pages blocked.', 'data-action="removePage"');
  renderRows('private-sites', settings.private_sites || [], 'No sites added.', 'data-action="removePrivateSite"');
}

async function changeInspection(change) {
  const saved = await saveSettings(change);
  if (saved) renderInspection(parseSettings(currentDevice));
  return saved;
}

function toggleFileKind(kind, { checked: on }) {
  return changeInspection(settings => {
    const kinds = (settings.blocked_files || []).filter(k => k !== kind);
    return { blocked_files: on ? [...kinds, kind] : kinds };
  });
}

async function addTo(key, input, value) {
  if (await changeInspection(added(key, value))) input.value = '';
}

function removeFrom(key, index) {
  return changeInspection(removed(key, index));
}
function removePage(index) { return removeFrom('blocked_pages', index); }
function removePrivateSite(index) { return removeFrom('private_sites', index); }

function addPage() {
  const input = document.getElementById('page-input');
  const page = input.value.trim().replace(/^https?:\/\//i, '').replace(/\/$/, '');
  if (!page.includes('/')) return ToastManager.error('Add the part after the slash. To block a whole site, use the Blacklist.');
  return addTo('blocked_pages', input, page);
}

function addPrivateSite() {
  const input = document.getElementById('private-input');
  return addTo('private_sites', input, input.value.trim().toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''));
}

function renderSchedules(list) {
  renderRows('schedules', list.map(s => {
    const days = s.days.length === 7 ? 'Every day' : s.days.map(d => DAYS[d]).join(', ');
    return `${days}: ${clock(s.start)} until ${clock(s.end)}${s.end < s.start ? ' the next morning' : ''}`;
  }), 'No hours set. The internet is on all day.', 'data-action="removeSchedule"');
}

async function addSchedule() {
  const days = [...document.querySelectorAll('#schedule-days input:checked')].map(box => Number(box.value));
  const [start, end] = ['schedule-start', 'schedule-end'].map(id => {
    const [hours, minutes] = document.getElementById(id).value.split(':').map(Number);
    return hours * 60 + minutes;
  });
  if (!days.length) return ToastManager.error('Pick at least one day.');
  if (start === end) return ToastManager.error('The two times must be different.');
  const change = settings => ({ schedules: [...(settings.schedules || []), { days, start, end }], timezone: settings.timezone || MY_TIME_ZONE });
  if (await saveSettings(change)) renderSchedules(parseSettings(currentDevice).schedules);
}

async function removeSchedule(index) {
  if (await saveSettings(removed('schedules', index))) renderSchedules(parseSettings(currentDevice).schedules);
}

function renderApps(list) {
  renderRows('blocked-apps', list, 'No apps blocked.', 'data-action="removeApp"');
}

async function addApp() {
  const input = document.getElementById('app-input');
  const name = input.value.trim().toLowerCase().replace(/^.*[\\/]/, '');
  if (!name) return;
  const app = name.endsWith('.exe') ? name : `${name}.exe`;
  if (await saveSettings(added('blocked_apps', app))) {
    input.value = '';
    renderApps(parseSettings(currentDevice).blocked_apps);
  }
}

async function removeApp(index) {
  if (await saveSettings(removed('blocked_apps', index))) renderApps(parseSettings(currentDevice).blocked_apps);
}

function renderDomainList(type, domains) {
  const container = document.getElementById(type);
  if (!domains.length) {
    container.innerHTML = '<div class="empty-state">No domains</div>';
    return;
  }
  container.innerHTML = domains.map(d =>
    `<div class="domain-row"><span class="domain">${escapeHtml(d)}</span><button class="btn btn-outline btn-sm" data-action="removeDomain" data-arg="${type}" data-domain="${escapeHtml(d)}">Remove</button></div>`
  ).join('');
}

const DOMAIN_LISTS = { whitelist: 'whitelisted_domains', blacklist: 'blacklisted_domains' };

async function saveDomains(type, change, done) {
  if (!await saveSettings(change)) return false;
  renderDomainList(type, parseSettings(currentDevice)[DOMAIN_LISTS[type]]);
  ToastManager.success(`${done} ${type}`);
  return true;
}

async function addDomain(type) {
  const input = document.getElementById(type === 'whitelist' ? 'wl-input' : 'bl-input');
  const domain = input.value.trim();
  if (domain && await saveDomains(type, added(DOMAIN_LISTS[type], domain), 'Added to')) input.value = '';
}

function removeDomain(type, { dataset: { domain } }) {
  const key = DOMAIN_LISTS[type];
  return saveDomains(type, settings => ({ [key]: (settings[key] || []).filter(d => d !== domain) }), 'Removed from');
}

function toggleCategory(cat, { checked: on }) {
  return saveSettings(settings => {
    const others = (settings.categories || []).filter(c => c !== cat);
    return { categories: on ? [...others, cat] : others };
  });
}

async function savePin() {
  if (!currentDevice) return;
  const pin = document.getElementById('pin-input').value;
  const perms = document.getElementById('perm-pause').checked ? ['pause'] : [];
  const maxPause = parseInt(document.getElementById('pause-duration').value) || 0;

  try {
    const body = {
      max_pause_minutes: maxPause,
      pin_permissions: JSON.stringify(perms)
    };
    if (pin) body.pin = pin;
    await API.put(`/devices/${currentDevice.id}/pin`, body);
    document.getElementById('pin-input').value = '';
    ToastManager.success('PIN settings saved');
  } catch (e) { ToastManager.error(e.message); }
}

const COMMAND_STATES = {
  waiting: 'Waiting for this PC…',
  running: 'Running…',
  expired: 'Not run: this PC did not connect within 10 minutes.',
  no_answer: 'This PC took the command but did not answer.',
};
let consoleBusy = false;

async function loadConsole() {
  if (!currentDevice) return;
  const id = currentDevice.id;
  try {
    const list = await API.get(`/devices/${id}/commands`);
    if (!currentDevice || currentDevice.id !== id) return;
    consoleBusy = list.some(c => c.state === 'waiting' || c.state === 'running');
    const html = list.map(c =>
      `<b>&gt; ${escapeHtml(`${c.command} ${c.argument}`.trim())}</b>  ${escapeHtml(timeAgo(c.created_at))}\n${escapeHtml(c.output ?? COMMAND_STATES[c.state])}\n`
    ).join('\n') || 'No commands yet. Try Check filter.';
    const box = document.getElementById('console-output');
    if (box.dataset.shown === html) return;
    box.dataset.shown = html;
    box.innerHTML = html;
    box.scrollTop = box.scrollHeight;
  } catch { /* the next refresh retries */ }
}
setInterval(() => { if (consoleBusy && !document.hidden) loadConsole(); }, 3000);

async function runCommand(line) {
  if (!currentDevice) return false;
  const name = currentDevice.name || 'this PC';
  if (line.trim().toLowerCase() === 'restart-pc' && !confirm(`Restart ${name}? Anyone using it has one minute to save their work.`)) return false;
  try {
    await API.post(`/devices/${currentDevice.id}/commands`, { line });
    await loadConsole();
    return true;
  } catch (e) { ToastManager.error(e.message); return false; }
}

async function runTypedCommand() {
  const input = document.getElementById('console-input');
  if (await runCommand(input.value)) input.value = '';
}

async function getUninstallCode() {
  if (!currentDevice) return;
  try {
    const { code } = await API.post(`/devices/${currentDevice.id}/uninstall-code`);
    const el = document.getElementById('uninstall-code');
    el.textContent = code;
    el.style.display = 'block';
  } catch (e) { ToastManager.error(e.message); }
}

async function loadDeviceLogs(id) {
  try {
    const logs = await API.get(`/devices/${id}/logs?limit=15`);
    const list = Array.isArray(logs) ? logs : (logs.items || []);
    const tbody = document.getElementById('device-logs');
    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="3" class="empty-state">No activity</td></tr>';
      return;
    }
    tbody.innerHTML = list.map(l => {
      const badge = l.event_type === 'blocked' ? 'badge-red' : l.event_type === 'allowed' ? 'badge-green' : 'badge-muted';
      return `<tr>
        <td>${timeAgo(l.created_at)}</td>
        <td><span class="badge ${badge}">${escapeHtml(eventName(l.event_type))}</span></td>
        <td>${escapeHtml(eventDetails(l.details))}</td>
      </tr>`;
    }).join('');
  } catch {
    document.getElementById('device-logs').innerHTML = '<tr><td colspan="3" class="empty-state">Failed to load</td></tr>';
  }
}

async function addDevice() {
  const btn = document.getElementById('add-device-btn');
  setLoading(btn, true);
  try {
    const name = document.getElementById('new-device-name').value.trim();
    if (!name) { ToastManager.error('Device name is required'); setLoading(btn, false); return; }
    const result = await API.post('/devices', { name });
    closeModal('add-device-modal');
    document.getElementById('new-device-name').value = '';
    if (result.activation_key) {
      document.getElementById('activation-key-display').textContent = result.activation_key;
      openModal('activation-key-modal');
    } else {
      ToastManager.success('Device added');
    }
    loadDevices();
  } catch (e) {
    ToastManager.error(e.message);
  }
  setLoading(btn, false);
}

function copyActivationKey() {
  const key = document.getElementById('activation-key-display').textContent;
  navigator.clipboard.writeText(key).then(() => ToastManager.success('Activation key copied'));
}

async function removeDevice() {
  if (!currentDevice) return;
  if (!confirm(`Remove device "${currentDevice.name || currentDevice.id}"? This cannot be undone.`)) return;
  try {
    await API.delete(`/devices/${currentDevice.id}`);
    closeDetail();
    ToastManager.success('Device removed');
    loadDevices();
  } catch (e) { ToastManager.error(e.message); }
}
