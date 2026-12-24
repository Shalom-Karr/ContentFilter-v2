const FILE_KINDS = { video: 'Video', audio: 'Music and audio', images: 'Pictures', programs: 'Programs' };
const DAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
const MY_TIME_ZONE = Intl.DateTimeFormat().resolvedOptions().timeZone;
let currentDevice = null;
let allDevices = [];
let devicePage = 1;
let showRemoved = false;
let listRequest = 0;
/** Counts what was opened or closed, so a slow answer for another PC is thrown away. */
let selection = 0;
const DEVICE_LIMIT = 50;
const picked = new Set();
const isOpen = device => currentDevice?.id === device.id;

registerActions({
  updateMany, closeDetail, removeDevice, restoreDevice, deleteForever, toggleRemoved, blockAgain, checkForUpdates, pauseFilter, resumeFilter, openPresets, savePreset, savePin,
  getUninstallCode, addDevice, copyActivationKey, addPage, addPrivateSite, addSchedule, addApp, runTypedCommand,
  runCommand, selectDevice, addDomain, toggleCategory, toggleFileKind, removeDomain, removePage, removePrivateSite,
  removeSchedule, removeApp, pick, pickAll,
  toggleSetting: async (key, { checked: on }) => { if (await saveSettings(() => ({ [key]: on }))) renderScheduleHint(); },
  toggleInspection: (_, { checked: on }) => changeInspection(() => ({ inspect_https: on })),
  toggleWatchOnly: (_, box) => setWatchOnly(box.checked),
  endWatchOnly: () => setWatchOnly(false),
});

(async () => {
  if (await initPage('Devices')) loadDevices();
})();

async function loadDevices() {
  const request = ++listRequest;
  try {
    const list = await loadPage(showRemoved ? '/devices?removed=1' : '/devices', DEVICE_LIMIT, devicePage, 'device-pagination', page => {
      devicePage = page;
      // Only PCs that can be seen stay chosen.
      picked.clear();
      loadDevices();
    });
    if (request !== listRequest || !list) return;
    allDevices = list;
  } catch (e) {
    if (request !== listRequest) return;
    if (!allDevices.length) {
      document.getElementById('device-list').innerHTML = '<tr><td colspan="7" class="empty-state">Failed to load devices</td></tr>';
      return;
    }
    // The old rows stay, but a PC does not stay online because the server cannot be asked.
  }
  renderDevices();
}

function renderDevices() {
  const tbody = document.getElementById('device-list');
  const focused = document.activeElement?.closest?.('#device-list [data-action]')?.dataset;
  renderUpdateButton();
  tbody.innerHTML = allDevices.map(d => {
    const online = isOnline(d);
    const id = escapeHtml(d.id);
    return `<tr class="clickable" data-action="selectDevice" data-arg="${id}">
      <td>${canUpdate(d) ? `<label class="pick-cell"><input type="checkbox" class="pick" aria-label="Choose ${escapeHtml(d.name || 'this PC')}" data-action="pick" data-arg="${id}" ${picked.has(d.id) ? 'checked' : ''}></label>` : ''}</td>
      <td><button class="link-btn" data-action="selectDevice" data-arg="${id}">${escapeHtml(d.name || 'Unnamed')}</button></td>
      <td><span class="badge ${online ? 'badge-green' : 'badge-muted'}">${online ? 'Online' : 'Offline'}</span>${d.watch_only || d.unprotected ? ' <span class="badge badge-red">Not protected</span>' : ''}</td>
      <td>${escapeHtml(d.agent_version || 'Not installed')}<br><small style="color:var(--text-muted)" title="${escapeHtml(d.update_state?.details)}">${escapeHtml(updateStatus(d))}</small></td>
      <td style="font-family:monospace;font-size:.8125rem">${escapeHtml(truncate(d.device_id || d.id, 16))}</td>
      <td data-role="super_admin">${escapeHtml(d.managed_by || '--')}</td>
      <td>${d.last_heartbeat ? timeAgo(d.last_heartbeat) : 'Never'}</td>
    </tr>`;
  }).join('') || `<tr><td colspan="7" class="empty-state">${showRemoved ? 'No removed PCs' : 'No devices registered'}</td></tr>`;
  if (focused) tbody.querySelector(`button[data-arg="${focused.arg}"], input[data-arg="${focused.arg}"]`)?.focus();
}

function toggleRemoved(_, button) {
  showRemoved = !showRemoved;
  button.textContent = showRemoved ? 'Back to your PCs' : 'Show removed PCs';
  button.setAttribute('aria-pressed', String(showRemoved));
  devicePage = 1;
  picked.clear();
  allDevices = [];
  closeDetail();
  loadDevices();
}

const UPDATE_STATUS = {
  updating: 'Updating…', updated: 'Updated', update_check: 'Already the newest',
  update_failed: 'Update failed, old version is back', update_rejected: 'Update refused, nothing changed',
  update_unconfirmed: 'Update failed. Not confirmed that the filter works: check this PC',
};

function updateStatus(d) {
  if (d.update_state) return UPDATE_STATUS[d.update_state.event] || '';
  if (!d.update_requested) return '';
  return isOnline(d) ? 'Update asked for…' : 'Updates when it is back online';
}

const canUpdate = d => !!d.agent_version && !d.removed_at;

function pickable() {
  return allDevices.filter(canUpdate);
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
    const { count } = await API.post('/updates', { device_ids: ids });
    ToastManager.success(`${count} ${count === 1 ? 'PC' : 'PCs'} asked to update. PCs that are off update when they are back.`);
    loadDevices();
    return true;
  } catch (e) {
    ToastManager.error(e.message);
    return false;
  }
}

async function updateMany() {
  let ids = [...picked];
  if (!ids.length) {
    // The very PCs that are counted here are the ones asked, even if another is added meanwhile.
    try { ids = (await API.get('/updates')).device_ids; } catch (e) { return ToastManager.error(e.message); }
    if (!ids.length || !confirm(`Update all ${ids.length} ${ids.length === 1 ? 'PC' : 'PCs'} now?`)) return;
  }
  if (await askForUpdate(ids)) picked.clear();
  renderUpdateButton();
  document.querySelectorAll('.pick').forEach(box => { box.checked = picked.has(box.dataset.arg); });
}

// Only while an update is under way, so the list does not redraw for nothing.
setInterval(() => {
  const open = d => d.update_state ? d.update_state.event === 'updating' : !!d.update_requested && isOnline(d);
  if (!document.hidden && allDevices.some(open)) loadDevices();
}, 5000);
setInterval(() => { if (!document.hidden) loadDevices(); }, 60000);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) return;
  loadDevices();
  refreshDeviceState();
});

function isOnline(d) {
  return !!d.last_heartbeat && Date.now() - parseDate(d.last_heartbeat).getTime() < 300000;
}

const PROBLEMS = {
  settings_not_saved: 'they could not be saved there, so a restart would bring the old ones back',
  lists: 'some category lists are not loaded yet',
  pages: 'page checking is not working',
  firewall: 'the firewall rules are not in place yet',
};

/** What this PC does now, by its own last report: [colour, badge, sentence, paused]. */
function pcState(d) {
  const later = time => !!time && parseDate(time) > new Date();
  const clockTime = time => parseDate(time).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  if (!d.last_heartbeat) {
    return ['muted', 'Not installed yet', d.installed
      ? 'The activation key was used, but the filter has not started on this PC yet.'
      : 'The filter has not been installed on this PC yet.', false];
  }
  const online = isOnline(d);
  const problems = d.reported?.problems || [];
  const missedPause = !d.policy_applied && d.paused_until && !later(d.paused_until) && parseDate(d.last_heartbeat) < parseDate(d.pause_asked_at);
  let text = d.policy_applied
    ? online ? 'This PC has your latest changes' : 'This PC is offline. It had your latest changes when it was last seen'
    : online ? 'Sending your changes to this PC…' : 'This PC is offline. It gets your changes when it reconnects.';
  if (d.policy_applied) text += problems.length ? `, but ${problems.map(p => PROBLEMS[p] || p).join(', and ')}.` : '.';
  if (missedPause) text += ' The last pause ended before this PC got it.';

  const asked = later(d.paused_until);
  // Versions before 0.5.0 do not report a pause. They have it once they have the latest changes.
  const paused = d.reported ? later(d.reported.paused_until) : asked && !!d.policy_applied;
  if (parseSettings(d).watch_only === true || d.unprotected) return ['red', 'Not protected: watch-only', text, asked || paused];
  if (!d.applied_revision) return ['muted', 'Not confirmed yet', text, asked];
  if (!online) return ['muted', 'Offline', text, asked || paused];
  if (paused) {
    const until = d.reported?.paused_until || d.paused_until;
    return ['yellow', `Paused until ${clockTime(until)}`, asked ? text : d.policy_applied ? 'Paused on the PC with the PIN.' : 'Waiting for this PC to resume…', true];
  }
  if (asked) return ['yellow', 'Pause not confirmed yet', `Waiting for this PC. The pause ends at ${clockTime(d.paused_until)} either way.`, true];
  if (problems.some(p => p !== 'settings_not_saved')) return ['yellow', 'On, with a problem', text, false];
  return ['green', 'Filter on', text, false];
}

function renderDeviceState(d) {
  const badge = document.getElementById('filter-state');
  const wanted = parseSettings(d).watch_only === true;
  const watching = wanted || !!d.unprotected;
  const [color, name, text, paused] = pcState(d);
  badge.className = `badge badge-${color}`;
  badge.textContent = name;
  document.getElementById('policy-state').textContent = text;
  document.getElementById('removed-note').style.display = d.removed_at ? '' : 'none';
  document.getElementById('remove-btn').style.display = d.removed_at ? 'none' : '';
  document.getElementById('not-protected').style.display = watching ? '' : 'none';
  document.getElementById('not-protected-text').textContent =
    !wanted ? 'Watch-only mode was turned off. This PC has not confirmed yet that it blocks again.'
    : d.unprotected ? 'Watch-only mode is on. Nothing is blocked. Sites and programs that would have been blocked are listed under Device Activity.'
    : 'Watch-only mode is turned on, but this PC has not confirmed it yet.';
  document.getElementById('watch-only-end').style.display = wanted ? '' : 'none';
  // Older versions do not know this mode and would keep blocking while this page says otherwise.
  const tooOld = (d.agent_version || '').localeCompare('0.5.0', undefined, { numeric: true }) < 0;
  for (const key of ['allow-work-tools', 'strict-udp']) {
    const box = document.getElementById(key);
    // Not known yet means not installed yet, and setup brings the newest version.
    box.disabled = !!d.agent_version && tooOld && !box.checked;
  }
  document.querySelectorAll('.needs-update').forEach(note => { note.hidden = !d.agent_version || !tooOld; });
  const box = document.getElementById('watch-only');
  box.checked = wanted;
  box.disabled = tooOld && !wanted;
  document.getElementById('watch-only-hint').textContent = tooOld
    ? 'Needs filter version 0.5.0 on this PC.'
    : 'Blocks nothing, and lists the sites and programs that would have been blocked. For finding wrong blocks on a new PC.';
  document.getElementById('version-row').style.display = d.agent_version ? '' : 'none';
  document.getElementById('agent-version').textContent = `Filter version ${d.agent_version}`;
  document.getElementById('pause-controls').style.display = paused || watching || !d.last_heartbeat ? 'none' : 'flex';
  document.getElementById('resume-btn').style.display = paused ? '' : 'none';
}

function checkForUpdates() {
  if (!currentDevice) return;
  return askForUpdate([currentDevice.id]);
}

async function refreshDeviceState() {
  if (!currentDevice || document.hidden) return;
  const device = currentDevice;
  const known = device.settings_revision;
  try {
    const d = await API.get(`/devices/${device.id}`);
    if (currentDevice !== device) return;
    // A change made here in the meantime is newer than this answer.
    if (!saving && device.settings_revision === known) {
      const differs = d.settings_revision !== known || JSON.stringify(d.approved_sites) !== JSON.stringify(device.approved_sites);
      Object.assign(device, d);
      if (differs) renderSettings();
    }
    renderDeviceState(d);
  } catch { /* the next refresh retries */ }
}
setInterval(refreshDeviceState, 5000);

async function pauseFilter() {
  if (!currentDevice) return;
  const device = currentDevice;
  const btn = document.getElementById('pause-btn');
  setLoading(btn, true);
  try {
    await API.post(`/devices/${device.id}/pause`, { minutes: Number(document.getElementById('pause-length').value) });
    await refreshDeviceState();
  } catch (e) { ToastManager.error(e.message); }
  setLoading(btn, false);
}

async function resumeFilter() {
  if (!currentDevice) return;
  const device = currentDevice;
  const btn = document.getElementById('resume-btn');
  setLoading(btn, true);
  try {
    await API.delete(`/devices/${device.id}/pause`);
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

const DRAFTS = ['pin-input', 'wl-input', 'bl-input', 'page-input', 'private-input', 'app-input', 'console-input'];

/** Empties everything that belongs to one PC, so nothing of it shows or is saved under another name. */
function clearDetail() {
  DRAFTS.forEach(id => { document.getElementById(id).value = ''; });
  const code = document.getElementById('uninstall-code');
  code.textContent = '';
  code.style.display = 'none';
  document.getElementById('device-logs').innerHTML = '<tr class="loading-row"><td colspan="3"><span class="spinner"></span></td></tr>';
  const output = document.getElementById('console-output');
  output.textContent = '';
  delete output.dataset.shown;
  consoleBusy = false;
}

async function selectDevice(id) {
  const mine = ++selection;
  const panel = document.getElementById('device-detail');
  if (currentDevice?.id !== id) {
    currentDevice = null;
    clearDetail();
    document.getElementById('detail-name').textContent = 'Loading…';
    document.getElementById('detail-id').textContent = '';
  }
  panel.style.display = 'block';
  panel.inert = true;
  panel.scrollIntoView({ behavior: 'smooth' });
  let d;
  try { d = await API.get(`/devices/${id}`); } catch (e) {
    if (mine !== selection) return;
    closeDetail();
    return ToastManager.error(`The PC could not be opened. ${e.message}`);
  }
  if (mine !== selection) return;
  currentDevice = d;
  panel.inert = false;

  const name = document.getElementById('detail-name');
  name.textContent = d.name || 'Unnamed Device';
  name.focus({ preventScroll: true });
  document.getElementById('detail-id').textContent = d.device_id || d.id;
  document.getElementById('pause-duration').value = d.max_pause_minutes || 0;
  document.getElementById('perm-pause').checked = parsePinPerms(d).includes('pause');
  document.getElementById('schedule-days').innerHTML = '<legend>Starting on</legend>' +
    DAYS.map((day, i) => `<label><input type="checkbox" value="${i}" checked> ${day}</label>`).join('');
  renderSettings();
  renderDeviceState(d);
  loadDeviceLogs(id);
  loadConsole();
}

/** Draws the settings of the open PC. What is being typed stays. */
function renderSettings() {
  const settings = parseSettings(currentDevice);
  const enabled = settings.categories || [];
  document.getElementById('cat-grid').innerHTML = Object.entries(CATEGORIES).map(([id, name]) => `<div class="cat-item">
    <span>${name}</span>
    <label class="toggle"><input type="checkbox" ${enabled.includes(id) ? 'checked' : ''} data-action="toggleCategory" data-arg="${id}" aria-label="Block ${name}"><span class="toggle-track"></span></label>
  </div>`).join('');
  document.getElementById('safe-search').checked = settings.safe_search !== false;
  document.getElementById('whitelist-only').checked = settings.whitelist_only === true;
  document.getElementById('allow-work-tools').checked = settings.allow_work_tools === true;
  document.getElementById('strict-udp').checked = settings.strict_udp === true;
  document.getElementById('time-zone').textContent = (settings.timezone || MY_TIME_ZONE).replace(/_/g, ' ');
  renderScheduleHint();
  renderInspection(settings);
  renderSchedules(settings.schedules || []);
  renderApps(settings.blocked_apps || []);
  renderDomains();
}

/** Must say what is_blocked() in agent/src/dns/blocklist.rs does. */
function renderScheduleHint() {
  document.getElementById('schedule-hint').textContent = parseSettings(currentDevice).whitelist_only === true
    ? 'No site opens during these hours, not even those on the Whitelist, because "Allowed sites only" is on.'
    : 'Sites on the Whitelist still open during these hours.';
}

function closeDetail() {
  const id = currentDevice?.id;
  selection++;
  currentDevice = null;
  clearDetail();
  document.getElementById('device-detail').style.display = 'none';
  document.querySelector(`#device-list button[data-arg="${id}"]`)?.focus();
}

let saves = Promise.resolve();
let saving = 0;

/**
 * `change` gets the settings and gives the ones to replace. It runs again if someone else changed them meanwhile.
 * One save at a time. True when it was saved and its PC is still the open one.
 */
async function saveSettings(change) {
  if (!currentDevice) return false;
  const device = currentDevice;
  saving++;
  const mine = saves.then(() => saveOne(device, change)).finally(() => { saving--; });
  saves = mine;
  if (!await mine) return false;
  refreshDeviceState();
  return isOpen(device);
}

async function saveOne(device, change) {
  const newest = () => isOpen(device) ? currentDevice : device;
  try {
    for (let tries = 1; ; tries++) {
      // A copy: a change the server refuses must not stay behind.
      const settings = { ...parseSettings(newest()) };
      Object.assign(settings, change(settings));
      try {
        const saved = await API.put(`/devices/${device.id}`, { settings, settings_revision: newest().settings_revision });
        // The server may take a site out of the other list.
        Object.assign(newest(), { settings: { ...settings, ...saved.settings }, settings_revision: saved.settings_revision });
        return true;
      } catch (e) {
        if (e.status !== 409 || tries === 3) throw e;
        const { settings: theirs, settings_revision } = await API.get(`/devices/${device.id}`);
        Object.assign(newest(), { settings: theirs, settings_revision });
      }
    }
  } catch (e) {
    ToastManager.error(isOpen(device) ? e.message : `${device.name || 'The other PC'} was not changed: ${e.message}`);
    // Puts the switch back to what is stored.
    if (isOpen(device)) renderSettings();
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
  if (!currentDevice) return;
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
  if (currentDevice?.id === id) await refreshDeviceState();
  loadDevices();
}

let presets = null;
let presetsFor = null;

function openPresets() {
  if (!currentDevice) return;
  presetsFor = currentDevice.id;
  presets = presetForm(document.getElementById('preset-box'), parseSettings(currentDevice));
  openModal('preset-modal');
}

async function savePreset() {
  if (currentDevice?.id !== presetsFor) return closeModal('preset-modal');
  let settings;
  try { settings = presets.read(); } catch (e) { return ToastManager.error(e.message); }
  const button = document.getElementById('preset-save');
  setLoading(button, true);
  if (await saveSettings(() => settings)) {
    closeModal('preset-modal');
    ToastManager.success('Settings saved');
    renderSettings();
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
  let site;
  try { site = siteOf(input.value); } catch (e) { return ToastManager.error(e.message); }
  return addTo('private_sites', input, site);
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

const DOMAIN_LISTS = { whitelist: 'whitelisted_domains', blacklist: 'blacklisted_domains' };

function renderDomains() {
  const settings = parseSettings(currentDevice);
  const allowed = settings.whitelisted_domains || [], approved = currentDevice.approved_sites || [];
  // The PC opens an allowed site, and everything under it, even when it is also blocked here.
  const openedBy = site => [...allowed, ...approved.map(a => a.domain)].find(open => site === open || site.endsWith(`.${open}`));
  const row = (site, note, button) => `<div class="domain-row"><span class="domain">${escapeHtml(site)}${note ? `<small style="display:block;color:var(--danger)">${escapeHtml(note)}</small>` : ''}</span>${button}</div>`;
  for (const [type, key] of Object.entries(DOMAIN_LISTS)) {
    document.getElementById(type).innerHTML = (settings[key] || []).map(site => {
      const by = type === 'blacklist' && openedBy(site);
      return row(site, by && `Not blocked: ${by} is allowed`,
        `<button class="btn btn-outline btn-sm" data-action="removeDomain" data-arg="${type}" data-domain="${escapeHtml(site)}">Remove</button>`);
    }).join('') || '<div class="empty-state">No domains</div>';
  }
  document.getElementById('approved').innerHTML = approved.map(a => row(a.domain, '',
    `<button class="btn btn-outline btn-sm" data-action="blockAgain" data-arg="${escapeHtml(a.id)}">Close again</button>`)).join('')
    || '<div class="empty-state">None. Sites you approve under Unblock Requests are shown here.</div>';
}

/** Ends an approval. The site then follows the other rules again. */
async function blockAgain(id, button) {
  setLoading(button, true);
  try {
    await API.put(`/unblock-requests/${id}`, { status: 'revoked' });
    await refreshDeviceState();
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(button, false);
  }
}

async function saveDomains(type, change, done) {
  if (!await saveSettings(change)) return false;
  renderDomains();
  ToastManager.success(`${done} ${type}`);
  return true;
}

async function addDomain(type) {
  const input = document.getElementById(type === 'whitelist' ? 'wl-input' : 'bl-input');
  if (!input.value.trim()) return;
  let site;
  try { site = siteOf(input.value); } catch (e) {
    return ToastManager.error(type === 'blacklist' && e.message.includes('one page') ? `${e.message} To block only the page, use Blocked pages under Web page checking.` : e.message);
  }
  if (await saveDomains(type, added(DOMAIN_LISTS[type], site), 'Added to')) input.value = '';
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
  const device = currentDevice;
  const pin = document.getElementById('pin-input').value;
  const perms = document.getElementById('perm-pause').checked ? ['pause'] : [];
  const maxPause = Number(document.getElementById('pause-duration').value);

  try {
    const body = {
      max_pause_minutes: maxPause,
      pin_permissions: JSON.stringify(perms)
    };
    if (pin) body.pin = pin;
    await API.put(`/devices/${device.id}/pin`, body);
    if (isOpen(device)) document.getElementById('pin-input').value = '';
    ToastManager.success(`PIN settings saved for ${device.name || 'the PC'}`);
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
  const device = currentDevice;
  const name = device.name || 'this PC';
  if (line.trim().toLowerCase() === 'restart-pc' && !confirm(`Restart ${name}? Anyone using it has one minute to save their work.`)) return false;
  try {
    await API.post(`/devices/${device.id}/commands`, { line });
    if (!isOpen(device)) return false;
    await loadConsole();
    return isOpen(device);
  } catch (e) { ToastManager.error(e.message); return false; }
}

async function runTypedCommand() {
  const input = document.getElementById('console-input');
  if (await runCommand(input.value)) input.value = '';
}

async function getUninstallCode() {
  if (!currentDevice) return;
  const mine = selection;
  try {
    const { code } = await API.post(`/devices/${currentDevice.id}/uninstall-code`);
    if (mine !== selection) return;
    const el = document.getElementById('uninstall-code');
    el.textContent = code;
    el.style.display = 'block';
  } catch (e) { ToastManager.error(e.message); }
}

async function loadDeviceLogs(id) {
  const mine = selection;
  try {
    const logs = await API.get(`/devices/${id}/logs?limit=15`);
    if (mine !== selection) return;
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
    if (mine !== selection) return;
    document.getElementById('device-logs').innerHTML = '<tr><td colspan="3" class="empty-state">Failed to load</td></tr>';
  }
}

let addRequest = null;

async function addDevice() {
  const btn = document.getElementById('add-device-btn');
  setLoading(btn, true);
  try {
    const name = document.getElementById('new-device-name').value.trim();
    if (!name) { ToastManager.error('Device name is required'); setLoading(btn, false); return; }
    // Pressed again after a lost answer, this is still the same PC.
    if (addRequest?.name !== name) addRequest = { name, id: crypto.randomUUID() };
    const result = await API.post('/devices', { name, request_id: addRequest.id });
    addRequest = null;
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

/** Runs one change of the open PC that takes it out of the list on screen. */
async function leaveList(request, done) {
  const device = currentDevice;
  try {
    await request(device);
    if (isOpen(device)) closeDetail();
    ToastManager.success(done);
    loadDevices();
  } catch (e) { ToastManager.error(e.message); }
}

function removeDevice() {
  if (!currentDevice) return;
  const name = currentDevice.name || currentDevice.id;
  if (!confirm(currentDevice.installed
    ? `Remove "${name}" from your list? The filter stays on that PC and keeps blocking. Its history is kept. Under "Show removed PCs" you can get its uninstall code or put it back.`
    : `Delete "${name}"? The filter was never installed there. Its activation key stops working.`)) return;
  return leaveList(d => API.delete(`/devices/${d.id}`), 'PC removed');
}

function restoreDevice() {
  if (!currentDevice) return;
  return leaveList(d => API.post(`/devices/${d.id}/restore`), 'PC is back in your list');
}

function deleteForever() {
  if (!currentDevice) return;
  const typed = prompt(`Delete "${currentDevice.name}" for good? This deletes its activity, site requests, problem reports and settings. `
    + 'If the filter is still installed there, you can no longer make an uninstall code for it. Type the name of the PC to delete it.');
  if (typed === null) return;
  return leaveList(d => API.delete(`/devices/${d.id}`, { forever: true, name: typed.trim() }), 'PC deleted for good');
}
