# ShalomKarr Filter v0.4.0 — End-to-End Test Plan

Run every step in order on a **clean Windows 10/11 VM**. Take a **screenshot of the UI at every step** — every browser page, every dialog, every PowerShell output. Save screenshots to the `screenshots/` folder using the naming convention below, then update `screenshots/README.md` with PASS/FAIL results and commit + push everything.

---

## Prerequisites

- Clean Windows 10 or 11 VM with internet access
- Admin (elevated) PowerShell available
- A web browser (Edge is fine)
- Clone the repo: `git clone https://github.com/Shalom-Karr/ContentFilter-v2.git`
- Build from source: `cargo build --release --workspace` (or use pre-built binaries from release)

---

## Screenshot Instructions

Save every screenshot as a `.png` in the `screenshots/` folder with the naming convention shown at each step (e.g., `01a-register-form.png`). After all tests:

1. Update `screenshots/README.md` — fill in the **Result** column (PASS/FAIL) for each row
2. Git add, commit, and push:
   ```bash
   cd ContentFilter-v2
   git add screenshots/
   git commit -m "test: v0.4.0 e2e test results with screenshots"
   git push origin main
   ```

---

## Test 1: Account Registration

1. Open browser → `https://filter.shalomkarr.com/admin/register.html`
2. **Screenshot** the registration form UI → `01a-register-form.png`
3. Fill in:
   - Name: `Test User`
   - Email: use a real email you can check for OTP codes
   - Password: `TestPass123!`
   - Organization: `Test Org`
   - Reason: `E2E testing`
4. Click **Submit Application**
5. **Screenshot** the result page → `01b-register-result.png`

**Expected**: Either "Application Submitted" message, or a verification code prompt.

> **Note**: If this is the very first account ever created, it auto-approves as super_admin. If not, the existing super_admin must approve the account at `filter.shalomkarr.com/admin/partners.html` before proceeding.

---

## Test 2: Login with OTP

1. Go to `https://filter.shalomkarr.com/admin/login.html`
2. **Screenshot** the login form → `02a-login-form.png`
3. Enter the email and password from Test 1, click Login
4. **Screenshot** the OTP code prompt → `02b-otp-prompt.png`
5. Check email for the 6-digit code, enter it
6. **Screenshot** the dashboard after login → `02c-dashboard.png`

**Expected**: Login completes, dashboard shows with stats cards and sidebar nav (stats may all be 0).

> **Note on OTP delivery**: If OTP emails don't arrive, the Resend API key may be expired. Workaround: read the code from D1 directly via `npx wrangler d1 execute shalomkarr-filter --command "SELECT code FROM otp_codes ORDER BY created_at DESC LIMIT 1"`. If this keeps happening, regenerate the key: `npx wrangler secret put RESEND_API_KEY`.

---

## Test 3: Add Device

1. Click **Devices** in the sidebar
2. **Screenshot** the devices page (empty) → `03a-devices-empty.png`
3. Click **Add Device** button
4. **Screenshot** the add device modal → `03b-add-device-modal.png`
5. Enter device name: `Test VM`, click **Add Device**
6. **Screenshot** the activation key modal showing the 32-char hex key → `03c-activation-key.png`
7. **Copy the activation key** (click Copy button)

**Expected**: Modal shows a 32-char hex string. Copy button works.

---

## Test 4: Download & Run Installer

1. Go to `https://filter.shalomkarr.com/download`
2. **Screenshot** the download page → `04a-download-page.png`
3. Download `ShalomKarrFilterSetup.exe`
4. Right-click the EXE → **Run as administrator**
5. **Screenshot** the installer key entry screen → `04b-installer-key-entry.png`
6. Verify the activation key field is **auto-focused** (cursor blinking in the field)
7. **Type** the activation key using the keyboard (do NOT paste — this tests the keyboard input fix)
8. **Screenshot** after typing (before clicking install) → `04c-installer-key-typed.png`
9. Click **Install**
10. **Screenshot** the progress screen → `04d-installer-progress.png`
11. Wait for completion
12. **Screenshot** the success/done screen → `04e-installer-done.png`

**Expected**: Installer validates key, activates with server, installs services, shows success. Keyboard input works in the text field. No "VCRUNTIME140.dll missing" error (static CRT fix).

---

## Test 4b: Installer /KEY= Argument (optional)

If testing a second device, test the command-line key pre-fill:

1. Open admin PowerShell
2. Run: `& "C:\path\to\ShalomKarrFilterSetup.exe" /KEY=<your-activation-key>`
3. **Screenshot** the installer with key pre-filled → `04f-installer-key-prefill.png`

**Expected**: The activation key field is already filled with the provided key.

---

## Test 5: Verify Services Running

Open **PowerShell as Administrator** and run:

```powershell
Get-Service ContentFilterAgent, ContentFilterWatchdog | Format-Table Name, Status, StartType
```

**Screenshot** the PowerShell output → `05a-services-running.png`

Then verify service ACL hardening:

```powershell
sc.exe sdshow ContentFilterAgent
sc.exe sdshow ContentFilterWatchdog
```

**Screenshot** the SDDL output → `05b-service-acl.png`

**Expected**:
- Both services show `Running` with `Automatic` start type
- SDDL strings contain hardened ACL (SYSTEM=full, Administrators=full, Authenticated Users=read-only)

---

## Test 6: Verify DNS Filtering

1. In PowerShell, run:
   ```powershell
   nslookup pornhub.com
   ```
   **Screenshot** → `06a-dns-adult-blocked.png`

2. Open browser → `http://pornhub.com`
   **Screenshot** the block page → `06b-browser-adult-blocked.png`

3. In PowerShell:
   ```powershell
   nslookup bet365.com
   ```
   **Screenshot** → `06c-dns-gambling-blocked.png`

4. Open browser → `http://bet365.com`
   **Screenshot** the block page → `06d-browser-gambling-blocked.png`

5. In PowerShell:
   ```powershell
   nslookup google.com
   ```
   **Screenshot** → `06e-dns-allowed.png`

6. Open browser → `https://google.com`
   **Screenshot** Google loading normally → `06f-browser-allowed.png`

**Expected**:
- Blocked domains resolve to `127.0.0.1`
- Blocked domains in browser show block page with correct **category label** (Adult, Gambling — not generic "Restricted")
- Allowed domain resolves normally and loads in browser

---

## Test 7: TLS Block Page (HTTPS-only sites)

1. Open browser → `https://pornhub.com` (note: **https**, not http)
2. **Screenshot** the result → `07a-tls-block-page.png`

3. Open browser → `https://bet365.com`
4. **Screenshot** → `07b-tls-gambling-blocked.png`

5. Check the certificate details:
   - Click the lock icon in the address bar → Certificate details
   - **Screenshot** the certificate → `07c-tls-certificate.png`

6. Verify the CA was installed:
   ```powershell
   certutil -store Root "ShalomKarr Filter CA"
   ```
   **Screenshot** → `07d-ca-installed.png`

**Expected**:
- HTTPS blocked sites show a styled block page (dark theme) instead of "connection refused" or browser error
- Certificate is signed by "ShalomKarr Filter CA"
- CA cert is in the Windows Trusted Root store

---

## Test 8: Block Page Category Labels

1. Visit several blocked sites from different categories and verify the block page shows the correct category:
   - `http://pornhub.com` → should show **Adult**
   - `http://bet365.com` → should show **Gambling**
   - `http://draftkings.com` → should show **Gambling**
2. **Screenshot** each block page → `08a-category-adult.png`, `08b-category-gambling.png`, `08c-category-gambling2.png`

**Expected**: Block pages display the actual category name from the blocklist, not generic "Restricted".

---

## Test 9: Device Appears in Dashboard

1. Go to `https://filter.shalomkarr.com/admin/devices.html`
2. **Screenshot** the device list showing `Test VM` → `09a-device-list.png`
3. Click on the device row
4. **Screenshot** the device detail panel → `09b-device-detail.png`

**Expected**: Device shows as Online (or recently seen). Activity log should show `device_activated` event.

---

## Test 10: Device Config from Dashboard

1. In the device detail panel, **uncheck** one category (e.g., Gambling)
2. **Screenshot** the toggled category → `10a-category-toggle.png`
3. Add a custom domain to the blacklist: enter `testblock.example.com`, click Add
4. **Screenshot** the domain in the blacklist → `10b-blacklist-add.png`
5. Add a domain to whitelist: enter `testwhitelist.example.com`, click Add
6. **Screenshot** the domain in the whitelist → `10c-whitelist-add.png`
7. Remove both (click the X)
8. **Screenshot** the empty lists → `10d-lists-empty.png`

**Expected**: Toggle and domain add/remove work without errors. Toast notifications confirm each action.

---

## Test 11: Config Hot-Reload

This tests that dashboard changes take effect on the device without restarting the service.

1. In the dashboard device config, **add** `example.com` to the blacklist
2. **Screenshot** → `11a-blacklist-example.png`
3. Wait **2–3 minutes** for the config sync interval
4. On the VM, run:
   ```powershell
   nslookup example.com
   ```
   **Screenshot** → `11b-example-blocked.png`
5. In the dashboard, **remove** `example.com` from the blacklist
6. Wait **2–3 minutes** again
7. On the VM:
   ```powershell
   nslookup example.com
   ```
   **Screenshot** → `11c-example-unblocked.png`

**Expected**:
- After adding to blacklist + waiting for sync: `example.com` resolves to `127.0.0.1`
- After removing from blacklist + waiting for sync: `example.com` resolves normally
- No service restart needed — config hot-reload handles it via watch-channel broadcast

---

## Test 12: Custom Blacklisted Domains

1. In the dashboard, add `reddit.com` to the device's custom blacklist
2. Wait 2–3 minutes for sync
3. On the VM:
   ```powershell
   nslookup reddit.com
   ```
   **Screenshot** → `12a-custom-domain-blocked.png`
4. Open browser → `http://reddit.com`
   **Screenshot** → `12b-custom-domain-browser.png`
5. Clean up: remove `reddit.com` from the blacklist in dashboard

**Expected**: Custom blacklisted domains added via dashboard config actually block at DNS level (not just category blocklist files).

---

## Test 13: Whitelist-Only Mode

1. In the dashboard device config, enable **Whitelist-Only Mode**
2. Add `google.com` to the whitelist
3. **Screenshot** the config → `13a-whitelist-only-config.png`
4. Wait 2–3 minutes for sync
5. On the VM:
   ```powershell
   nslookup google.com
   nslookup github.com
   ```
   **Screenshot** → `13b-whitelist-only-dns.png`
6. Open browser → `https://google.com`
   **Screenshot** → `13c-whitelisted-site.png`
7. Open browser → `https://github.com`
   **Screenshot** → `13d-non-whitelisted-site.png`
8. **Disable** Whitelist-Only Mode in dashboard and remove the whitelist entry
9. Wait 2–3 minutes

**Expected**:
- `google.com` (whitelisted) resolves normally and loads
- `github.com` (not whitelisted) resolves to `127.0.0.1` and shows block page
- `filter.shalomkarr.com` still works (auto-whitelisted for config sync)
- After disabling: everything goes back to normal category-based filtering

---

## Test 14: PIN Setup & Pause

1. In the dashboard device detail, scroll to PIN settings
2. **Screenshot** the PIN section before changes → `14a-pin-before.png`
3. Set PIN: `1234`, Max pause: `5` minutes, check "Allow pause"
4. Click **Save PIN Settings**
5. **Screenshot** the success toast → `14b-pin-saved.png`

> Note: The pause flow on the device side requires the agent's local web UI or the tray app. If the tray app is running, test pause from there (Test 16).

---

## Test 15: Uninstall Challenge

1. In the dashboard device detail, scroll to **Uninstall Challenge**
2. **Screenshot** the challenge section → `15a-challenge-section.png`
3. Click **Generate Challenge**
4. **Screenshot** the challenge code → `15b-challenge-code.png`
5. Save the challenge code for Test 24 (uninstall test)

**Expected**: Challenge code and instructions are displayed. Code is 8 digits, valid for 1 hour.

---

## Test 16: System Tray App

1. Check the system tray (bottom-right near clock) for the ShalomKarr Filter icon
2. **Screenshot** the tray icon → `16a-tray-icon.png`
3. Right-click the tray icon
4. **Screenshot** the context menu → `16b-tray-menu.png`
5. Click **Status** in the context menu
6. **Screenshot** the status dialog → `16c-tray-status.png`
7. Click **Open Dashboard** — verify it opens the browser to `filter.shalomkarr.com/admin`
8. **Screenshot** → `16d-tray-dashboard.png`
9. Right-click tray → click **Pause Filtering**
10. If PIN is set, enter PIN when prompted
11. **Screenshot** → `16e-tray-pause.png`
12. Right-click tray → click **Resume Filtering**
13. **Screenshot** → `16f-tray-resume.png`

**Expected**:
- Tray icon appears in system tray after login
- Context menu shows: Status (grayed info), Open Dashboard, Pause/Resume Filtering, Exit
- Status dialog shows filter state, agent service status, watchdog service status
- Dashboard link opens in browser
- Pause/Resume toggles filtering (tooltip updates)

---

## Test 17: Tray App Starts at Login

1. Open PowerShell:
   ```powershell
   Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "ShalomKarrFilterTray" -ErrorAction SilentlyContinue
   ```
   **Screenshot** → `17a-tray-autostart.png`
2. Reboot the VM
3. After login, check that the tray icon appears without manually launching it
4. **Screenshot** → `17b-tray-after-reboot.png`

**Expected**: Registry Run key exists pointing to `ShalomKarrFilterTray.exe`. Tray app auto-starts on login.

---

## Test 18: Browser Extension (Force-Installed)

The installer sets Chrome/Edge `ExtensionInstallForcelist` registry policy to auto-install the extension from `filter.shalomkarr.com`.

1. Open Chrome or Edge — the extension should already be installed (force-install via policy)
2. **Screenshot** the extension in the extensions list (`chrome://extensions` or `edge://extensions`) → `18a-extension-installed.png`
3. Verify the extension shows the shield/lock icon (blue shield with white lock)
4. **Screenshot** → `18b-extension-icon.png`
5. Visit a blocked site (e.g., `http://pornhub.com`)
6. Click the extension icon in the toolbar
7. **Screenshot** the popup showing block status → `18c-extension-blocked.png`
8. Visit an allowed site (e.g., `https://google.com`)
9. Click the extension icon
10. **Screenshot** the popup → `18d-extension-allowed.png`
11. On a blocked page, click **Request Unblock** in the extension popup
12. **Screenshot** → `18e-extension-unblock-request.png`
13. Verify the force-install registry policies for all browsers:
    ```powershell
    # Chromium browsers (CRX)
    reg query "HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist" 2>$null
    reg query "HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist" 2>$null
    reg query "HKLM\SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist" 2>$null
    reg query "HKLM\SOFTWARE\Policies\Vivaldi\ExtensionInstallForcelist" 2>$null
    reg query "HKLM\SOFTWARE\Policies\Opera Software\Opera\ExtensionInstallForcelist" 2>$null
    # Firefox/Zen (XPI)
    reg query "HKLM\SOFTWARE\Policies\Mozilla\Firefox" /v ExtensionSettings 2>$null
    reg query "HKLM\SOFTWARE\Policies\Zen\Zen" /v ExtensionSettings 2>$null
    # DoH disable
    reg query "HKLM\SOFTWARE\Policies\Google\Chrome" /v DnsOverHttpsMode 2>$null
    reg query "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" 2>$null
    ```
    **Screenshot** → `18f-extension-policy.png`
14. If Firefox is installed, open it and check the extension is force-installed there too
    **Screenshot** → `18g-firefox-extension.png`

**Expected**:
- Extension is automatically installed on all installed browsers (force-install policy)
- Extension cannot be uninstalled by the user (managed by policy)
- Popup shows current domain and filter status with shield icon
- Badge updates based on block/allow state
- Request Unblock sends a request (check dashboard unblock-requests page)
- Registry policies exist for Chrome, Edge, Brave, Vivaldi, Opera (CRX) and Firefox, Zen (XPI)
- DoH is disabled via policy on all browsers

> **Fallback**: If force-install doesn't work (e.g., Chrome not picking up policy after install), verify the registry key exists and restart the browser. If still not working, sideload manually: `chrome://extensions` → Developer mode → Load unpacked → select `C:\Program Files\ShalomKarr Filter\extension\`

---

## Test 18b: Bypass Prevention (WSL/VM Disabled)

1. Check that WSL is disabled:
   ```powershell
   wsl --status 2>$null
   dism /online /get-featureinfo /featurename:Microsoft-Windows-Subsystem-Linux | Select-String "State"
   ```
   **Screenshot** → `18b1-wsl-disabled.png`

2. Check that Hyper-V / VM Platform is disabled:
   ```powershell
   dism /online /get-featureinfo /featurename:VirtualMachinePlatform | Select-String "State"
   dism /online /get-featureinfo /featurename:Microsoft-Hyper-V-All | Select-String "State"
   ```
   **Screenshot** → `18b2-vm-disabled.png`

3. Check that Windows Sandbox is disabled:
   ```powershell
   dism /online /get-featureinfo /featurename:Containers-DisposableClientVM | Select-String "State"
   ```
   **Screenshot** → `18b3-sandbox-disabled.png`

**Expected**:
- All four features show State: Disabled (or "not found" on Home editions that lack the feature)
- `wsl --status` returns an error or says WSL is not installed

---

## Test 19: Service Tamper Protection

1. Open a **non-elevated** (regular user) PowerShell:
   ```powershell
   sc.exe stop ContentFilterAgent
   ```
   **Screenshot** → `19a-stop-denied.png`

2. Open an **elevated** (admin) PowerShell:
   ```powershell
   sc.exe stop ContentFilterAgent
   ```
   **Screenshot** → `19b-stop-admin.png`

3. Wait 10–15 seconds, then check:
   ```powershell
   Get-Service ContentFilterAgent
   ```
   **Screenshot** → `19c-watchdog-restart.png`

**Expected**:
- Non-admin user gets Access Denied (service ACL hardening)
- Admin can stop the service, but watchdog restarts it within seconds
- Service is Running again after the check

---

## Test 20: Service Clean Stop (Maintenance Mode)

1. Create the maintenance flag:
   ```powershell
   New-Item -ItemType File -Path "C:\ProgramData\ContentFilter\maintenance.flag" -Force
   ```
2. Stop the agent:
   ```powershell
   sc.exe stop ContentFilterAgent
   ```
   **Screenshot** → `20a-maintenance-stop.png`
3. Wait 15 seconds:
   ```powershell
   Get-Service ContentFilterAgent
   ```
   **Screenshot** → `20b-stays-stopped.png`
4. Clean up — remove flag and restart:
   ```powershell
   Remove-Item "C:\ProgramData\ContentFilter\maintenance.flag"
   sc.exe start ContentFilterAgent
   ```
   **Screenshot** → `20c-restart-after-maintenance.png`

**Expected**:
- With maintenance.flag present, watchdog does NOT restart the agent after stop
- After removing the flag and manually starting, service runs normally
- This is how the uninstaller safely stops services before removal

---

## Test 21: Add/Remove Programs Entry

1. Open **Settings → Apps → Installed apps** (or Control Panel → Programs)
2. Search for "ShalomKarr"
3. **Screenshot** the entry → `21a-add-remove-programs.png`

**Expected**: "ShalomKarr Filter" appears with correct publisher, version, and uninstall option.

---

## Test 22: Start Menu Entries

1. Open Start Menu, search for "ShalomKarr"
2. **Screenshot** the search results → `22a-start-menu.png`

**Expected**: Dashboard shortcut appears in Start Menu.

---

## Test 23: Seed Blocklists

1. Check that curated blocklists were seeded at install:
   ```powershell
   Get-ChildItem "C:\ProgramData\ContentFilter\blocklists\"
   Get-Content "C:\ProgramData\ContentFilter\blocklists\gambling.txt" | Select-Object -First 20
   ```
   **Screenshot** → `23a-seed-blocklists.png`

**Expected**:
- Blocklist files exist (adult.txt, gambling.txt, malware.txt at minimum)
- gambling.txt contains real gambling sites (bet365.com, draftkings.com, fanduel.com, etc.), not just generic ad/malware domains

---

## Test 24: Proper Uninstall

1. From **Add/Remove Programs**, click Uninstall on "ShalomKarr Filter"
   — OR run from elevated PowerShell:
   ```powershell
   & "C:\Program Files\ShalomKarr Filter\ShalomKarrFilterSetup.exe" /uninstall
   ```
2. **Screenshot** the uninstall dialog → `24a-uninstall-dialog.png`
3. If challenge code is required, enter the code from Test 15
4. **Screenshot** the uninstall progress → `24b-uninstall-progress.png`
5. **Screenshot** the completion message → `24c-uninstall-done.png`

6. Verify cleanup:
   ```powershell
   # Services removed
   Get-Service ContentFilterAgent, ContentFilterWatchdog -ErrorAction SilentlyContinue

   # Files removed
   Test-Path "C:\Program Files\ShalomKarr Filter"
   Test-Path "C:\ProgramData\ContentFilter"

   # Registry cleaned
   Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ShalomKarrFilter"
   Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "ShalomKarrFilterTray" -ErrorAction SilentlyContinue

   # Extension policies removed (all browsers)
   reg query "HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist" 2>$null
   reg query "HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist" 2>$null
   reg query "HKLM\SOFTWARE\Policies\BraveSoftware\Brave\ExtensionInstallForcelist" 2>$null
   reg query "HKLM\SOFTWARE\Policies\Mozilla\Firefox" /v ExtensionSettings 2>$null

   # WSL/VM features re-enabled
   dism /online /get-featureinfo /featurename:Microsoft-Windows-Subsystem-Linux | Select-String "State"
   dism /online /get-featureinfo /featurename:VirtualMachinePlatform | Select-String "State"

   # DNS restored
   nslookup google.com
   ```
   **Screenshot** → `24d-uninstall-verify.png`

7. Open browser → `https://google.com`
   **Screenshot** → `24e-internet-restored.png`

8. Open browser → previously blocked site (e.g., `http://pornhub.com`)
   **Screenshot** → `24f-unblocked.png`

**Expected**:
- Uninstaller shows GUI flow (no visible PowerShell windows)
- Services stopped and deleted
- `C:\Program Files\ShalomKarr Filter` removed
- `C:\ProgramData\ContentFilter` removed
- Registry entries cleaned (uninstall key + tray Run key + all browser extension/DoH policies)
- WSL/VM features re-enabled (State: Enabled or not present on Home)
- DNS reverts to normal (internet works)
- Previously blocked sites load normally
- Tray app killed and removed

---

## Test 25: Dashboard Logs

1. Go to `https://filter.shalomkarr.com/admin/logs.html`
2. **Screenshot** the activity logs page → `25a-logs.png`
3. Use the device filter dropdown
4. **Screenshot** filtered results → `25b-logs-filtered.png`

**Expected**: Logs load, show device_activated, blocked/allowed events, config sync events from the test session.

---

## Test 26: Block Page from Filtered Machine

1. On the filtered VM (before uninstall), open browser → `https://filter.shalomkarr.com`
2. **Screenshot** → `26a-filter-homepage.png`

**Expected**: Shows a block page or status page, NOT the admin login. The admin dashboard is at `/admin/login.html` — the root URL serves differently for filtered devices.

---

## After All Tests

1. Fill in the PASS/FAIL results in `screenshots/README.md`
2. Commit and push everything:
   ```bash
   cd ContentFilter-v2
   git add screenshots/
   git commit -m "test: v0.4.0 e2e test results with screenshots"
   git push origin main
   ```
