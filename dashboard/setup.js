let deviceData = null;
let presets = null;
let registration = null;

async function registerDevice() {
  const name = document.getElementById('device-name').value.trim();
  if (!name) { ToastManager.error('Device name is required'); return; }

  let settings;
  try { settings = presets.read(); } catch (e) { return ToastManager.error(e.message); }
  const btn = document.getElementById('register-btn');
  setLoading(btn, true);

  try {
    // Trying again after a mistake or a lost answer is still the same PC.
    registration ??= crypto.randomUUID();
    const pin = document.getElementById('device-pin').value.trim();
    deviceData = await API.post('/devices', {
      name, settings, request_id: registration,
      ...(!isFamily() && { ...(pin && { pin }), max_pause_minutes: Number(document.getElementById('max-pause').value) }),
    });

    showInstallStep();
  } catch (e) {
    ToastManager.error(e.message || 'Failed to register device');
    setLoading(btn, false);
  }
}

function showInstallStep() {
  document.getElementById('step-1').style.display = 'none';
  document.getElementById('step-2').style.display = 'block';
  document.getElementById('step-3').style.display = 'block';

  document.getElementById('activation-key-display').textContent = deviceData.activation_key || '(no key)';
  pollConnection(deviceData.id);
}

function copyKey() {
  const key = document.getElementById('activation-key-display').textContent;
  navigator.clipboard.writeText(key).then(() => {
    const btn = document.getElementById('copy-btn');
    btn.textContent = 'Copied!';
    setTimeout(() => btn.textContent = 'Copy', 2000);
  });
}

let pollTimer = null;
function pollConnection(deviceId) {
  if (pollTimer) clearInterval(pollTimer);
  pollTimer = setInterval(() => checkConnection(deviceId), 10000);
}

async function checkConnection(deviceId) {
  if (!deviceId && deviceData) deviceId = deviceData.id;
  if (!deviceId) return;
  try {
    const device = await API.get('/devices/' + deviceId);
    // Using the key is not enough: the PC must have reported that it applied its settings.
    if (!device.applied_revision) return;
    // The same decision as on the page of the PC.
    const [color, name, text] = pcState(device), works = color === 'green';
    if (works && pollTimer) clearInterval(pollTimer);
    document.getElementById('verify-status').innerHTML =
      `<div style="color:var(--${works ? 'link' : 'warn'});font-size:1.25rem;font-weight:700;margin-bottom:.5rem">${works ? 'Connected!' : escapeHtml(name)}</div>` +
      `<div style="color:var(--text-muted);font-size:.875rem">${works ? 'This PC is online and filtering is active.<br>' : ''}${escapeHtml(text)}<br>Last seen: ${timeAgo(device.last_heartbeat)}</div>` +
      '<a href="/admin/devices.html" class="btn btn-primary" style="margin-top:1rem">Go to Devices</a>';
  } catch { /* keep polling */ }
}

registerActions({ registerDevice, copyKey, checkConnection: () => checkConnection() });

(async () => {
  if (!await initPage('Device Setup')) return;
  document.getElementById('pin-family').hidden = !isFamily();
  document.getElementById('pin-form').hidden = isFamily();
  presets = presetForm(document.getElementById('preset-box'), {}, API.user.locked_categories);
})();
