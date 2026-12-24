let deviceData = null;
let presets = null;

async function registerDevice() {
  const name = document.getElementById('device-name').value.trim();
  if (!name) { ToastManager.error('Device name is required'); return; }

  let settings;
  try { settings = presets.read(); } catch (e) { return ToastManager.error(e.message); }
  const btn = document.getElementById('register-btn');
  setLoading(btn, true);

  try {
    const deviceId = 'dev-' + Array.from(crypto.getRandomValues(new Uint8Array(6)), b => b.toString(16).padStart(2, '0')).join('');
    deviceData = await API.post('/devices', { device_id: deviceId, name, settings });

    const pin = document.getElementById('device-pin').value.trim();
    const maxPause = parseInt(document.getElementById('max-pause').value) || 30;
    if (pin || maxPause !== 30) {
      const pinBody = { max_pause_minutes: maxPause, pin_permissions: JSON.stringify(['pause']) };
      if (pin) pinBody.pin = pin;
      await API.put(`/devices/${deviceData.id}/pin`, pinBody);
    }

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
    if (device.last_heartbeat) {
      if (pollTimer) clearInterval(pollTimer);
      document.getElementById('verify-status').innerHTML =
        '<div style="color:var(--link);font-size:1.25rem;font-weight:700;margin-bottom:.5rem">Connected!</div>' +
        '<div style="color:var(--text-muted);font-size:.875rem">Device is online and filtering is active.<br>Last heartbeat: ' + timeAgo(device.last_heartbeat) + '</div>' +
        '<a href="/admin/devices.html" class="btn btn-primary" style="margin-top:1rem">Go to Devices</a>';
    }
  } catch { /* keep polling */ }
}

registerActions({ registerDevice, copyKey, checkConnection: () => checkConnection() });

(async () => {
  if (await initPage('Device Setup')) presets = presetForm(document.getElementById('preset-box'), {});
})();
