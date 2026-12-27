const FILE_KINDS = { video: 'Video', audio: 'Music and audio', images: 'Pictures', programs: 'Programs' };
/** The file names of each program: one can have several, by version or by where it came from. */
const PROGRAMS = {
  Word: ['winword.exe'], Excel: ['excel.exe'], PowerPoint: ['powerpnt.exe'], Outlook: ['outlook.exe', 'olk.exe'], OneNote: ['onenote.exe', 'onenotem.exe'],
  Notepad: ['notepad.exe'], Calculator: ['calculatorapp.exe', 'calculator.exe'], Paint: ['mspaint.exe'], Photos: ['photos.exe', 'microsoft.photos.exe'],
  'Adobe Reader': ['acrobat.exe', 'acrord32.exe'], LibreOffice: ['soffice.exe', 'swriter.exe', 'scalc.exe', 'simpress.exe', 'sdraw.exe'],
};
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
  updateMany, closeDetail, removeDevice, restoreDevice, deleteForever, toggleRemoved, blockAgain, checkForUpdates, pauseFilter, resumeFilter, openPresets, savePreset, savePin, removePin, linkPc, endLink, allowPartner, givePc,
  getUninstallCode, showRecoveryCode, addDevice, copyActivationKey, addPage, addPrivateSite, addSchedule, addApp, runTypedCommand,
  runCommand, allowOnline, removeOnline, selectDevice: openPc, chooseTab, addDomain, toggleCategory, chooseMode, changeMode, keepMode, listAtHours, chooseOpens, toggleFileKind, removeDomain, removePage, removePrivateSite,
  removeSchedule, removeApp, pick, pickAll,
  toggleSetting: async (key, { checked: on }) => { if (await saveSettings(() => ({ [key]: on })) && key === 'only_installed') { renderSummary(); loadRefused(); } },
  toggleInspection: (_, { checked: on }) => changeInspection(() => ({ inspect_https: on })),
  toggleFullBlock: (_, box) => setFullBlock(box), toggleProgram, addProgram, removeProgram,
  toggleWatchOnly: (_, box) => setWatchOnly(box.checked),
  endWatchOnly: () => setWatchOnly(false),
});

(async () => {
  if (!await initPage('Devices')) return;
  document.getElementById('link-btn').hidden = API.user.role !== 'it_partner';
  if (isSuperAdmin()) loadPartnerChoices();
  loadDevices();
  followAddress();
  window.onpopstate = followAddress;
})();

/** Shows what the address names: the list, or one tab of one PC. */
function followAddress() {
  const pc = new URLSearchParams(location.search).get('pc');
  if (!pc) return closeDetail();
  showTab(location.hash.slice(1));
  if (currentDevice?.id !== pc) return selectDevice(encodeURIComponent(pc));
}

function openPc(id) {
  history.pushState(null, '', `?pc=${encodeURIComponent(id)}`);
  showTab('overview');
  return selectDevice(id);
}

function chooseTab(_, select) { location.hash = select.value; }

function showTab(name) {
  const tabs = [...document.querySelectorAll('[data-tab]')];
  if (!tabs.some(tab => tab.dataset.tab === name)) name = 'overview';
  tabs.forEach(tab => { tab.hidden = tab.dataset.tab !== name; });
  document.querySelectorAll('#pc-tabs a').forEach(link => {
    const on = link.hash === `#${name}`;
    link.classList.toggle('active', on);
    on ? link.setAttribute('aria-current', 'page') : link.removeAttribute('aria-current');
  });
  document.getElementById('pc-tab').value = name;
  if (!currentDevice) return;
  if (name === 'overview') renderSummary();
  // The list may have changed on its own tab.
  if (name === 'blocking') chooseMode();
  if (name === 'hours') renderScheduleHint();
  if (name === 'overview' || name === 'activity') loadDeviceLogs(currentDevice.id);
  if (name === 'blocking') loadRefused();
}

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
      <td><span class="badge ${online ? 'badge-green' : 'badge-muted'}">${online ? 'Online' : 'Offline'}</span>${d.watch_only || d.unprotected ? ' <span class="badge badge-red">Not protected</span>' : ''}${d.full_block ? ' <span class="badge badge-blue">Full Internet Block</span>' : ''}</td>
      <td>${escapeHtml(d.agent_version || 'Not installed')}<br><small style="color:var(--text-muted)" title="${escapeHtml(d.update_state?.details)}">${escapeHtml(updateStatus(d))}</small></td>
      <td style="font-family:monospace;font-size:.8125rem">${escapeHtml(truncate(d.device_id || d.id, 16))}</td>
      <td data-role="super_admin">${escapeHtml(d.manager || d.managed_by || '--')}${d.partner ? `<br><small>IT partner: ${escapeHtml(d.partner)}</small>` : ''}</td>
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
  update_failed: 'Update failed, the old version is running', update_rejected: 'Update refused, nothing changed',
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

function renderDeviceState(d) {
  const badge = document.getElementById('filter-state');
  const wanted = parseSettings(d).watch_only === true;
  const watching = wanted || !!d.unprotected;
  const [color, name, text, paused] = pcState(d);
  badge.className = `badge badge-${color}`;
  badge.textContent = name;
  document.getElementById('policy-state').textContent = text;
  document.getElementById('removed-note').style.display = d.removed_at ? '' : 'none';
  document.getElementById('remove-part').style.display = d.removed_at || d.linked_to_me ? 'none' : '';
  renderPartner(d);
  document.getElementById('not-protected').style.display = watching ? '' : 'none';
  document.getElementById('not-protected-text').textContent =
    !wanted ? 'Watch-only mode was turned off. This PC has not confirmed yet that it blocks again.'
    : d.unprotected ? 'Watch-only mode is on. Nothing is blocked. Sites and programs that would have been blocked are listed under Activity.'
    : 'Watch-only mode is turned on, but this PC has not confirmed it yet.';
  document.getElementById('watch-only-end').style.display = wanted ? '' : 'none';
  // Older versions do not know this mode and would keep blocking while this page says otherwise.
  const tooOld = (d.agent_version || '').localeCompare('0.5.0', undefined, { numeric: true }) < 0;
  for (const [key, version] of [['allow-work-tools', '0.5.0'], ['strict-udp', '0.5.0'], ['only-installed', ONLY_INSTALLED_SINCE]]) {
    const box = document.getElementById(key);
    // Not known yet means not installed yet, and setup brings the newest version.
    box.disabled = isOlder(d.agent_version, version) && !box.checked;
    box.closest('label').querySelector('.needs-update').hidden = !isOlder(d.agent_version, version);
  }
  const box = document.getElementById('watch-only');
  box.checked = wanted;
  box.disabled = (tooOld || isFamily()) && !wanted;
  document.getElementById('watch-only-hint').textContent = isFamily()
    ? 'Only your IT partner or the owner can turn on watch-only mode.' + (wanted ? ' You can turn it off.' : '')
    : tooOld ? 'Needs filter version 0.5.0 on this PC.'
    : 'Blocks nothing, and lists the sites and programs that would have been blocked. For finding wrong blocks on a new PC.';
  document.getElementById('pin-family').hidden = !isFamily();
  document.getElementById('pin-form').hidden = isFamily();
  document.getElementById('pin-exists').hidden = !d.has_pin;
  document.getElementById('recovery-missing').hidden = !!d.recovery_ready;
  document.getElementById('recovery-btn').disabled = !d.recovery_ready;
  renderFullBlock(d);
  const now = document.getElementById('opens-now'), line = opensNow(d);
  if (now.textContent !== line) now.textContent = line;
  document.getElementById('version-row').style.display = d.agent_version ? '' : 'none';
  document.getElementById('no-version').hidden = !!d.agent_version;
  document.getElementById('agent-version').textContent = `Filter version ${d.agent_version}`;
  const canPause = !paused && !watching && !!d.last_heartbeat;
  document.getElementById('pause-controls').style.display = canPause && !isFamily() ? 'flex' : 'none';
  document.getElementById('pause-family').hidden = !canPause || !isFamily();
  document.getElementById('resume-btn').style.display = paused ? '' : 'none';
}

function renderPartner(d) {
  const owner = isSuperAdmin();
  document.getElementById('partner-part').hidden = !(owner || isFamily() || d.linked_to_me);
  document.getElementById('partner-name').textContent = d.linked_to_me ? 'You look after this PC for a family' : d.partner ? `IT partner: ${d.partner}` : 'No IT partner';
  document.getElementById('partner-text').textContent = d.linked_to_me ? 'The family sees that you do, and can end it.'
    : isFamily() ? d.partner ? 'Your IT partner can see this PC\'s activity and change its settings.' : 'To have an IT partner look after this PC, give them its device ID, which is shown above.'
    : 'This is about PCs that a family added, or that you give to a partner.';
  document.getElementById('refused-partners').innerHTML = (d.refused_partners || []).map(p =>
    `<p class="hint" style="margin:.25rem 0 0">${escapeHtml(p.name)} cannot link this PC again. <button class="link-btn" data-action="allowPartner" data-arg="${escapeHtml(p.id)}">Allow again</button></p>`).join('');
  document.getElementById('give-form').hidden = !owner;
  const end = document.getElementById('end-link');
  end.hidden = !d.partner;
  end.textContent = d.linked_to_me ? 'Stop looking after it' : 'End this';
}

async function loadPartnerChoices() {
  try {
    const partners = await API.get('/partners?status=approved');
    document.getElementById('give-to').innerHTML = '<option value="">Choose an IT partner</option>'
      + partners.map(p => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.name)} (${escapeHtml(p.email)})</option>`).join('');
  } catch (e) { ToastManager.error(e.message); }
}

async function givePc() {
  if (!currentDevice) return;
  const { id, name } = currentDevice, choice = document.getElementById('give-to');
  if (!confirm(`Put ${choice.selectedOptions[0].textContent} in charge of ${name}? An earlier partner loses access at once, and their PIN, codes and pause stop working.`)) return;
  try {
    await API.put(`/devices/${id}/partner`, { partner_id: choice.value });
    ToastManager.success('Saved. Everyone concerned is told.');
    choice.value = '';
  } catch (e) { ToastManager.error(e.message); }
  refreshDeviceState();
  loadDevices();
}

/** Only lifts the "no". The partner still has to link the PC. */
async function allowPartner(partner_id, button) {
  setLoading(button, true);
  try {
    await API.put(`/devices/${currentDevice.id}/partner/allow`, { partner_id });
    await refreshDeviceState();
  } catch (e) {
    ToastManager.error(e.message);
    setLoading(button, false);
  }
}

async function endLink() {
  if (!currentDevice) return;
  const { id, name, linked_to_me: mine } = currentDevice;
  if (!confirm(mine ? `Stop looking after ${name}? You no longer see it, and your PIN there stops working.`
    : `End this? ${currentDevice.partner} no longer sees ${name} and cannot change it. Their PIN there stops working, and they cannot link it again unless you allow it. Settings and allowed sites stay.`)) return;
  try {
    await API.delete(`/devices/${id}/partner`);
    ToastManager.success('Ended');
  } catch (e) { return ToastManager.error(e.message); }
  if (mine) closeDetail(); else refreshDeviceState();
  loadDevices();
}

async function linkPc(_, form) {
  const button = form.querySelector('[type=submit]'), error = document.getElementById('link-error');
  const device_id = document.getElementById('link-id').value.trim();
  const ask = take_over => API.fetch('POST', '/devices/link', { device_id, ...(take_over && { take_over }) });
  error.textContent = '';
  setLoading(button, true);
  try {
    const { data } = await API.signedIn(ask().catch(e => {
      // Someone else looks after it. Asked once, with the server's words.
      if (e.status !== 409) throw e;
      return confirm(e.message) ? ask(true) : { data: null };
    }));
    if (data) {
      form.reset();
      closeModal('link-modal');
      ToastManager.success(`${data.name} is in your list`);
      loadDevices();
    }
  } catch (e) { error.textContent = e.message; }
  setLoading(button, false);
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
      const differs = d.settings_revision !== known || ['approved_sites', 'locked_categories', 'agent_version'].some(key => JSON.stringify(d[key]) !== JSON.stringify(device[key]));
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

function parsePinPerms(d) {
  try { return typeof d.pin_permissions === 'string' ? JSON.parse(d.pin_permissions) : (d.pin_permissions || []); } catch { return []; }
}

const LOG_TABLES = ['last-logs', 'device-logs'];
const DRAFTS = ['program-input', 'pin-input', 'wl-input', 'bl-input', 'page-input', 'private-input', 'app-input', 'console-input'];

/** Empties everything that belongs to one PC, so nothing of it shows or is saved under another name. */
function clearDetail() {
  DRAFTS.forEach(id => { document.getElementById(id).value = ''; });
  for (const id of ['uninstall-code', 'recovery-code']) {
    const code = document.getElementById(id);
    code.textContent = '';
    code.style.display = 'none';
  }
  document.getElementById('recovery-unconfirmed').hidden = document.getElementById('recovery-ends').hidden = true;
  document.getElementById('full-block-programs').open = false;
  refusedOnline = [];
  opensPicked = '';
  for (const id of LOG_TABLES) document.getElementById(id).innerHTML = '<tr class="loading-row"><td colspan="3"><span class="spinner"></span></td></tr>';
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
  document.getElementById('pc-list').hidden = true;
  document.getElementById('all-pcs').hidden = false;
  document.documentElement.scrollTop = 0;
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
  document.getElementById('all-activity').href = `/admin/logs.html?pc=${encodeURIComponent(d.id)}`;
  document.getElementById('pause-duration').value = d.max_pause_minutes || 0;
  document.getElementById('perm-pause').checked = parsePinPerms(d).includes('pause');
  document.getElementById('schedule-days').innerHTML = '<legend>Starting on</legend>' +
    DAYS.map((day, i) => `<label><input type="checkbox" value="${i}" checked> ${day}</label>`).join('');
  renderSettings();
  renderDeviceState(d);
  loadDeviceLogs(id);
  loadConsole();
  loadRefused();
}

/** Draws the settings of the open PC. What is being typed stays. */
function renderSettings() {
  const settings = parseSettings(currentDevice);
  const enabled = settings.categories || [], locked = currentDevice.locked_categories || [];
  const mode = modeOf(settings);
  document.getElementById('site-mode').innerHTML = modeCards(mode, 'data-action="chooseMode"');
  chooseMode();
  document.getElementById('kinds').hidden = mode === 'sites';
  document.getElementById('kinds-title').textContent = mode === 'kinds' ? 'Kinds of sites' : 'Blocked categories';
  document.getElementById('cat-grid').classList.toggle('kinds', mode === 'kinds');
  document.getElementById('cat-grid').innerHTML = categoryGrid(mode, enabled, settings.allowed_categories || [], locked,
    id => `data-action="toggleCategory" data-arg="${id}"`);
  document.getElementById('safe-search').checked = settings.safe_search !== false;
  document.getElementById('allow-work-tools').checked = settings.allow_work_tools === true;
  document.getElementById('strict-udp').checked = settings.strict_udp === true;
  document.getElementById('only-installed').checked = settings.only_installed === true;
  renderOnline();
  document.getElementById('time-zone').textContent = (settings.timezone || MY_TIME_ZONE).replace(/_/g, ' ');
  renderHoursChoice();
  renderInspection(settings);
  renderSchedules(settings.schedules || []);
  renderApps(settings.blocked_apps || []);
  renderPrograms(settings);
  if (settings.full_block === true) document.getElementById('full-block-programs').open = true;
  renderDomains();
  renderSummary();
}

/** What the open PC blocks, in a few lines that lead to the tab where it is changed. */
function renderSummary() {
  const settings = parseSettings(currentDevice), mode = modeOf(settings);
  const names = key => (settings[key] || []).map(id => CATEGORIES[id] || id).join(', ');
  const search = `Safe search is ${settings.safe_search === false ? 'off' : 'on'}`;
  const hours = (settings.schedules || []).map(row => scheduleText(row)), apps = settings.blocked_apps || [];
  const sites = (settings.whitelisted_domains || []).length + (currentDevice.approved_sites || []).length;
  document.getElementById('summary').innerHTML = [
    ...(settings.full_block === true ? [['blocking', 'Full Internet Block is on', 'No website opens. The rest applies when you turn it off.']] : []),
    ['blocking', MODES[mode].name, mode === 'sites' ? search : `${search}. ${mode === 'kinds' ? `Allowed kinds: ${names('allowed_categories') || 'none'}` : `Blocked kinds: ${names('categories') || 'none'}`}`],
    ['sites', 'Your sites', `${sites} allowed, ${(settings.blacklisted_domains || []).length} blocked`],
    ['hours', hours.length ? 'Set hours' : 'Internet all day', hours.join('. ')],
    ...(settings.only_installed === true ? [['blocking', 'Only installed programs go online', `${(settings.online_programs || []).length} more allowed by you`]] : []),
    ...(apps.length ? [['blocking', 'Blocked apps', apps.join(', ')]] : []),
  ].map(([tab, title, text]) => `<div class="summary-row"><span><strong>${title}</strong><small>${escapeHtml(text)}</small></span><a class="btn btn-outline btn-sm" href="#${tab}" aria-label="Change: ${title}">Change</a></div>`).join('');
}

/** How many sites the manager's list opens, with those opened after a request. */
const listSize = d => new Set([...(parseSettings(d).whitelisted_domains || []), ...(d.approved_sites || []).map(a => a.domain)]).size;
const siteCount = n => `${n} ${n === 1 ? 'site' : 'sites'}`;
const listLink = n => `<a href="#sites">${n ? `See your list (${siteCount(n)})` : 'Add sites to your list'}</a>`;

/** In one line, what opens on a PC at this hour, or ''. Must say what hours_now() in agent/src/config/mod.rs does. */
function opensNow(d) {
  const settings = parseSettings(d), mode = modeOf(settings), rows = settings.schedules || [];
  if (!d.last_heartbeat || settings.full_block === true || settings.watch_only === true || d.unprotected || pcState(d)[3]) return '';
  const now = Math.floor(Date.now() / 60000) + (d.utc_offset_minutes || 0);
  const at = time => {
    const day = new Date(time * 60000).getUTCDay(), minute = time % 1440;
    const on = rows.filter(s => s.start < s.end ? s.days.includes(day) && minute >= s.start && minute < s.end
      : s.days.includes(day) && minute >= s.start || s.days.includes((day + 6) % 7) && minute < s.end).map(s => opensIn(s, mode, d.agent_version));
    return on.includes('nothing') ? 'nothing' : on[0];
  };
  const opens = at(now), sites = listSize(d);
  if (!opens && mode !== 'sites') return '';
  let end = now + 1;
  while (end <= now + 7 * 1440 && at(end) === opens) end++;
  const until = !opens || end > now + 7 * 1440 || (opens === 'list' && mode === 'sites') ? ''
    : ` until ${end - now > 1440 ? `${new Date(end * 60000).toLocaleDateString([], { weekday: 'long', timeZone: 'UTC' })}, ` : ''}${clock(end % 1440)}`;
  if (opens === 'nothing') return `No site opens${until}.`;
  return sites ? `Only ${siteCount(sites)} ${sites === 1 ? 'opens' : 'open'}${until}.` : `No site opens${until}, because your list is empty.`;
}

/** What the manager picked for new hours of the open PC, or '' while it follows the mode. */
let opensPicked = '';
const chosenOpens = () => document.querySelector('#hours-choice input:checked').value;

/** A PC that is too old offers only what it does anyway. */
function renderHoursChoice() {
  const usual = opensByMode(modeOf(parseSettings(currentDevice)), currentDevice.agent_version);
  const tooOld = isOlder(currentDevice.agent_version, '0.5.1');
  const chosen = tooOld ? usual : opensPicked || usual;
  const about = { nothing: 'Not even the sites on your list.', list: 'Everything else is closed.' };
  const focused = document.activeElement?.closest?.('#hours-choice input')?.value;
  document.getElementById('hours-choice').innerHTML = `<fieldset class="modes"><legend class="sr-only">In these hours</legend>${Object.entries(HOURS).map(([id, name]) => `
    <label class="mode"><input type="radio" name="opens" value="${id}" data-action="chooseOpens" ${id === chosen ? 'checked' : ''} ${tooOld && id !== usual ? 'disabled' : ''}><span><strong>${name}</strong><small>${about[id]}${
      tooOld && id !== usual ? ' Needs filter version 0.5.1 on this PC.' : ''}</small></span></label>`).join('')}</fieldset>`;
  if (focused) document.querySelector(`#hours-choice input[value=${focused}]`).focus();
  renderScheduleHint();
}

function chooseOpens() {
  opensPicked = chosenOpens();
  renderScheduleHint();
}

function renderScheduleHint() {
  const sites = listSize(currentDevice), list = chosenOpens() === 'list';
  const hint = document.getElementById('schedule-hint');
  hint.classList.toggle('empty', list && !sites);
  hint.innerHTML = !list ? 'No site opens during these hours, not even those on your list.'
    : (modeOf(parseSettings(currentDevice)) === 'sites' ? 'This PC already opens only the sites on your list all day, so these hours change nothing. '
      : sites ? 'Sites on your list still open during these hours. '
      : 'Sites on your list still open during these hours, but your list is empty: nothing will open. ') + listLink(sites);
}

function closeDetail() {
  const id = currentDevice?.id;
  selection++;
  currentDevice = null;
  clearDetail();
  document.getElementById('device-detail').style.display = 'none';
  document.getElementById('pc-list').hidden = false;
  document.getElementById('all-pcs').hidden = true;
  // Replaced, not added, so Back never leads to a PC that could not be opened.
  if (location.search) history.replaceState(null, '', location.pathname);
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

function renderFullBlock(d) {
  const settings = parseSettings(d), on = settings.full_block === true;
  const box = document.getElementById('full-block'), watch = document.getElementById('watch-only');
  box.checked = on;
  box.disabled = settings.watch_only === true && !on;
  document.getElementById('full-block-hint').textContent = box.disabled
    ? 'Turn off Watch-only mode first.'
    : 'No website opens and no program gets online, not even allowed sites. Printing over WiFi keeps working.';
  if (on && !watch.checked && !isFamily()) {
    watch.disabled = true;
    document.getElementById('watch-only-hint').textContent = 'Turn off Full Internet Block first.';
  }
  const state = document.getElementById('full-block-state');
  state.style.display = on ? '' : 'none';
  state.textContent = !d.policy_applied ? 'Full Internet Block: not confirmed yet' : pcState(d)[3] ? 'Full Internet Block: paused' : 'Full Internet Block';
}

function renderPrograms(settings) {
  const list = settings.allowed_programs || [];
  const known = Object.values(PROGRAMS).flat();
  const focused = document.activeElement?.closest?.('#program-choices input')?.dataset.arg;
  const chosen = files => files.every(file => list.includes(file));
  const others = list.filter(file => !known.includes(file));
  document.getElementById('program-count').textContent = `(${Object.values(PROGRAMS).filter(chosen).length + others.length})`;
  document.getElementById('programs-hint').textContent = list.length
    ? 'While the block is on, every other program closes about 2 seconds after someone opens it. Windows itself, virus protection and printers keep working.'
    : 'No programs chosen: nothing is closed, only the internet is blocked.';
  document.getElementById('program-choices').innerHTML = Object.entries(PROGRAMS).map(([name, files]) => `<div class="cat-item">
    <span>${name}</span>
    <label class="toggle"><input type="checkbox" ${chosen(files) ? 'checked' : ''} data-action="toggleProgram" data-arg="${name}" aria-label="Allow ${name}"><span class="toggle-track"></span></label>
  </div>`).join('');
  if (focused) document.querySelector(`#program-choices input[data-arg="${focused}"]`).focus();
  renderRows('other-programs', others, '', 'data-action="removeProgram"');
  document.getElementById('other-programs').style.display = others.length ? '' : 'none';
}

async function setFullBlock(box) {
  if (!currentDevice) return;
  const device = currentDevice, on = box.checked;
  const closes = (parseSettings(device).allowed_programs || []).length > 0;
  if (on && !confirm(`Turn on Full Internet Block for ${device.name || 'this PC'}?\n\n`
    + 'This stops all websites, email, calls such as Zoom and Teams, cloud files, and updates of Windows and virus protection.\n\n'
    + (closes ? 'Every program that is not on your list is closed right away. Unsaved work in it is lost.\n\n' : 'No program is closed, because you have not chosen any.\n\n')
    + 'Printing over WiFi and updates of this filter keep working. Microsoft 365 must go online about once a month to stay signed in: pause the filter for that.')) {
    box.checked = false;
    return;
  }
  if (await saveSettings(() => ({ full_block: on }))) renderSettings();
  if (isOpen(device)) renderFullBlock(currentDevice);
  loadDevices();
}

/** The first program on the list is what makes the others close. */
async function savePrograms(change) {
  // An earlier choice may still be on its way, and then this one is not the first.
  const device = currentDevice;
  await saves;
  if (!isOpen(device)) return false;
  const before = parseSettings(currentDevice);
  const starts = before.full_block === true && !(before.allowed_programs || []).length;
  const saved = (!starts || confirm('From now on every program that is not on your list is closed on this PC. Unsaved work in it is lost. Go on?'))
    && await saveSettings(change);
  if (currentDevice) renderPrograms(parseSettings(currentDevice));
  return saved;
}

function toggleProgram(name, { checked: on }) {
  return savePrograms(({ allowed_programs: list = [] }) => {
    const others = list.filter(file => !PROGRAMS[name].includes(file));
    return { allowed_programs: on ? [...others, ...PROGRAMS[name]] : others };
  });
}

async function addProgram() {
  const input = document.getElementById('program-input');
  const name = input.value.trim().toLowerCase().replace(/^.*[\\/]/, '');
  if (!name || !currentDevice) return;
  if (await savePrograms(added('allowed_programs', name.endsWith('.exe') ? name : `${name}.exe`))) input.value = '';
}

function removeProgram(_, button) {
  const name = button.closest('.domain-row').querySelector('.text').textContent;
  return savePrograms(({ allowed_programs: list = [] }) => ({ allowed_programs: list.filter(file => file !== name) }));
}

let presets = null;
let presetsFor = null;

function openPresets() {
  if (!currentDevice) return;
  presetsFor = currentDevice.id;
  presets = presetForm(document.getElementById('preset-box'), parseSettings(currentDevice), currentDevice.locked_categories, currentDevice.agent_version);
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

/** One row of hours, with what the PC really does in them. */
function scheduleText(s) {
  const version = currentDevice.agent_version, opens = opensIn(s, modeOf(parseSettings(currentDevice)), version);
  const days = s.days.length === 7 ? 'Every day' : s.days.map(d => DAYS[d]).join(', ');
  return `${days}: ${clock(s.start)} until ${clock(s.end)}${s.end < s.start ? ' the next morning' : ''}. ${HOURS[opens]}${s.opens && s.opens !== opens
    ? ` for now. You chose "${HOURS[s.opens]}", which needs filter version 0.5.1 on this PC` : ''}`;
}

function renderSchedules(list) {
  renderRows('schedules', list.map(row => scheduleText(row)), 'No hours set. The internet is on all day.', 'data-action="removeSchedule"');
}

async function addSchedule() {
  const days = [...document.querySelectorAll('#schedule-days input:checked')].map(box => Number(box.value));
  const [start, end] = ['schedule-start', 'schedule-end'].map(id => {
    const [hours, minutes] = document.getElementById(id).value.split(':').map(Number);
    return hours * 60 + minutes;
  });
  const opens = chosenOpens();
  if (!days.length) return ToastManager.error('Pick at least one day.');
  if (start === end) return ToastManager.error('The two times must be different.');
  const change = settings => ({ schedules: [...(settings.schedules || []), { days, start, end, opens }], timezone: settings.timezone || MY_TIME_ZONE });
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
  const openedBy = (site, list) => list.find(open => site === open.domain || site.endsWith(`.${open.domain}`));
  const listed = allowed.map(domain => ({ domain }));
  // Of several, one that never ends.
  const opened = [...listed, ...approved].sort((a, b) => !!a.open_until - !!b.open_until);
  const row = (site, note, button, color = 'danger') => `<div class="domain-row"><span class="domain">${escapeHtml(site)}${note ? `<small style="display:block;color:var(--${color})">${escapeHtml(note)}</small>` : ''}</span>${button}</div>`;
  for (const [type, key] of Object.entries(DOMAIN_LISTS)) {
    document.getElementById(type).innerHTML = (settings[key] || []).map(site => {
      const by = type === 'blacklist' && openedBy(site, opened);
      return row(site, by && `Not blocked: ${by.domain} is allowed${by.open_until ? ` until ${closingTime(by.open_until)}` : ''}`,
        `<button class="btn btn-outline btn-sm" data-action="removeDomain" data-arg="${type}" data-domain="${escapeHtml(site)}">Remove</button>`);
    }).join('') || '<div class="empty-state">No domains</div>';
  }
  const openText = a => openedBy(a.domain, listed) ? 'Also on your list, so it stays open'
    : !a.open_until ? 'Open always' : `Open until ${closingTime(a.open_until)}.${closesOnline(currentDevice.agent_version) ? ` ${CLOSES_ONLINE}` : ''}`;
  document.getElementById('approved').innerHTML = approved.map(a => row(a.domain, openText(a),
    `<button class="btn btn-outline btn-sm" data-action="blockAgain" data-arg="${escapeHtml(a.id)}">Close now</button>`, 'text-muted')).join('')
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

/** From a switch, or from a choice of three where only some kinds open. */
function toggleCategory(cat, input) {
  const isSwitch = 'checked' in input, state = isSwitch ? (input.checked ? 'block' : '') : input.value;
  if (!isSwitch) input.closest('.cat-item').className = `cat-item kind-${state || 'none'}`;
  return saveSettings(settings => {
    const others = key => (settings[key] || []).filter(c => c !== cat);
    return {
      categories: [...others('categories'), ...(state === 'block' ? [cat] : [])],
      ...((settings.allowed_categories || state === 'allow') && { allowed_categories: [...others('allowed_categories'), ...(state === 'allow' ? [cat] : [])] }),
    };
  });
}

const chosenMode = () => document.querySelector('#site-mode input:checked').value;

/** Says what the chosen mode will do. Nothing changes before "Change". */
function chooseMode() {
  const settings = parseSettings(currentDevice), mode = chosenMode(), sites = listSize(currentDevice);
  const same = mode === modeOf(settings), list = document.getElementById('mode-list');
  document.getElementById('mode-change').hidden = same;
  document.getElementById('mode-effect').textContent = modeEffect(mode, (settings.allowed_categories || []).length, sites);
  document.getElementById('mode-save').textContent = mode === 'sites' ? 'Always' : 'Change';
  document.getElementById('mode-hours').hidden = mode !== 'sites';
  list.hidden = mode !== 'sites';
  list.classList.toggle('empty', !sites);
  list.innerHTML = (!same ? '' : sites ? `Only the ${siteCount(sites)} on your list ${sites === 1 ? 'opens' : 'open'}, always. For only certain hours, choose here what opens the rest of the day, then add the hours. `
    : 'Your list is empty, so no site opens. ') + listLink(sites);
}

/** The mode stays, because it says what opens the rest of the day. */
function listAtHours() {
  keepMode();
  opensPicked = 'list';
  renderHoursChoice();
  location.hash = 'hours';
  showTab('hours');
  document.querySelector('#hours-choice input:checked').focus();
}

async function changeMode() {
  const mode = chosenMode();
  if (!await saveSettings(() => ({ mode, whitelist_only: undefined }))) return;
  renderSettings();
  document.querySelector('#site-mode input:checked').focus();
}

function keepMode() {
  renderSettings();
  document.querySelector('#site-mode input:checked').focus();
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
  refreshDeviceState();
}

async function removePin() {
  if (!currentDevice) return;
  const { id, name } = currentDevice;
  if (!confirm(`Remove the PIN of ${name || 'this PC'}? Nobody can pause the filter at that PC any more.`)) return;
  try {
    await API.delete(`/devices/${id}/pin`);
    ToastManager.success('PIN removed');
  } catch (e) { ToastManager.error(e.message); }
  refreshDeviceState();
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

async function showRecoveryCode() {
  if (!currentDevice) return;
  const mine = selection;
  try {
    const { code, confirmed, ends_soon } = await API.post(`/devices/${currentDevice.id}/recovery-code`);
    if (mine !== selection) return;
    const el = document.getElementById('recovery-code');
    el.textContent = code;
    el.style.display = 'block';
    document.getElementById('recovery-unconfirmed').hidden = confirmed;
    document.getElementById('recovery-ends').hidden = !ends_soon;
  } catch (e) { ToastManager.error(e.message); }
}

/** The programs that the open PC kept offline, newest first, each once. */
let refusedOnline = [];
const isFromStore = p => p.publisher.startsWith('Store: ');
const sameProgram = (a, b) => a.program === b.program && a.publisher === b.publisher;

async function loadRefused() {
  const mine = selection, settings = parseSettings(currentDevice || {});
  if (!currentDevice || settings.only_installed !== true) return renderOnline();
  try {
    const event = settings.watch_only === true ? 'would_block_net' : 'program_refused';
    const logs = await API.get(`/devices/${currentDevice.id}/logs?event_type=${event}&limit=100`);
    if (mine !== selection) return;
    const found = logs.flatMap(log => { try { return [{ ...JSON.parse(log.details), at: log.created_at }]; } catch { return []; } }).filter(p => typeof p?.app === 'string'
      && ['reason', 'program', 'publisher'].every(part => p[part] === undefined || typeof p[part] === 'string'));
    refusedOnline = found.filter((p, i) => found.findIndex(other => p.program ? sameProgram(p, other) : p.app === other.app && !other.program) === i);
  } catch { /* what was loaded before stays */ }
  renderOnline();
}

function renderOnline() {
  if (!currentDevice) return;
  const settings = parseSettings(currentDevice), allowed = settings.online_programs || [];
  document.getElementById('online-lists').hidden = settings.only_installed !== true;
  renderRows('online-allowed', allowed.map(p => `${p.program} from ${isFromStore(p) ? 'the Store' : p.publisher}`), 'No programs yet.', 'data-action="removeOnline"');
  document.getElementById('online-refused-title').textContent = settings.watch_only === true ? 'Would be kept offline' : 'Kept offline lately';
  document.getElementById('online-refused').innerHTML = refusedOnline.map((p, i) => allowed.some(other => sameProgram(p, other)) ? '' : `<div class="domain-row">
    <span class="text"><strong>${escapeHtml(p.app)}</strong>${p.program && p.program !== p.app ? ` (${escapeHtml(p.program)})` : ''}${p.publisher && !isFromStore(p) ? ` from ${escapeHtml(p.publisher)}` : ''}<small class="note">${escapeHtml(p.reason)}, ${timeAgo(p.at)}</small></span>${
    p.program && p.publisher ? `<button class="btn btn-outline btn-sm" data-action="allowOnline" data-arg="${i}" aria-label="Allow ${escapeHtml(p.program)}${isFromStore(p) ? '' : ` from ${escapeHtml(p.publisher)}`}">Allow</button>` : ''}</div>`).join('')
    || '<div class="empty-state">None so far.</div>';
}

function allowOnline(index) {
  const { program, publisher } = refusedOnline[index];
  return changeOnline(({ online_programs: list = [] }) => ({ online_programs: [...list.filter(p => !sameProgram(p, { program, publisher })), { program, publisher }] }));
}

function removeOnline(index) { return changeOnline(removed('online_programs', index)); }

async function changeOnline(change) {
  if (await saveSettings(change)) {
    renderOnline();
    renderSummary();
  }
}

async function loadDeviceLogs(id) {
  const mine = selection;
  try {
    const logs = await API.get(`/devices/${id}/logs?limit=15`);
    if (mine !== selection) return;
    const list = Array.isArray(logs) ? logs : (logs.items || []);
    const rows = list.map(l => {
      const badge = l.event_type === 'blocked' ? 'badge-red' : l.event_type === 'allowed' ? 'badge-green' : 'badge-muted';
      return `<tr>
        <td>${timeAgo(l.created_at)}</td>
        <td><span class="badge ${badge}">${escapeHtml(eventName(l.event_type))}</span></td>
        <td>${escapeHtml(eventDetails(l.details))}</td>
      </tr>`;
    });
    LOG_TABLES.forEach((table, i) => {
      document.getElementById(table).innerHTML = rows.slice(0, i ? undefined : 5).join('') || '<tr><td colspan="3" class="empty-state">No activity</td></tr>';
    });
  } catch {
    if (mine !== selection) return;
    for (const table of LOG_TABLES) document.getElementById(table).innerHTML = '<tr><td colspan="3" class="empty-state">Failed to load</td></tr>';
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
    + 'If the filter is still installed there, you can no longer get an uninstall code or recovery code for it. Type the name of the PC to delete it.');
  if (typed === null) return;
  return leaveList(d => API.delete(`/devices/${d.id}`, { forever: true, name: typed.trim() }), 'PC deleted for good');
}
