# ShalomKarr Filter v0.3.0 — End-to-End Test Plan

Run every step in order on a **clean Windows 10/11 VM**. Take a **screenshot of the UI at every step** — every browser page, every dialog, every PowerShell output. Save screenshots to the `screenshots/` folder using the naming convention below, then update `screenshots/README.md` with PASS/FAIL results and commit + push everything.

---

## Prerequisites

- Clean Windows 10 or 11 VM with internet access
- Admin (elevated) PowerShell available
- A web browser (Edge is fine)
- Clone the repo: `git clone https://github.com/Shalom-Karr/ContentFilter-v2.git`

---

## Screenshot Instructions

Save every screenshot as a `.png` in the `screenshots/` folder with the naming convention shown at each step (e.g., `01-registration.png`). After all tests:

1. Update `screenshots/README.md` — fill in the **Result** column (PASS/FAIL) for each row
2. Git add, commit, and push:
   ```bash
   cd ContentFilter-v2
   git add screenshots/
   git commit -m "test: v0.3.0 e2e test results with screenshots"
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
6. Paste the activation key from Test 3
7. **Screenshot** after pasting (before clicking install) → `04c-installer-key-pasted.png`
8. Click **Install**
9. **Screenshot** the progress screen → `04d-installer-progress.png`
10. Wait for completion
11. **Screenshot** the success/done screen → `04e-installer-done.png`

**Expected**: Installer validates key, activates with server, installs services, shows success.

---

## Test 5: Verify Services Running

Open **PowerShell as Administrator** and run:

```powershell
Get-Service ContentFilterAgent, ContentFilterWatchdog | Format-Table Name, Status, StartType
```

**Screenshot** the PowerShell output → `05-services-running.png`

**Expected**: Both services show `Running` with `Automatic` start type.

---

## Test 6: Verify DNS Filtering

1. In PowerShell, run:
   ```powershell
   nslookup pornhub.com
   ```
   **Screenshot** → `06a-dns-blocked.png`

2. Open browser → `http://pornhub.com`
   **Screenshot** the block page or error → `06b-browser-blocked.png`

3. In PowerShell:
   ```powershell
   nslookup google.com
   ```
   **Screenshot** → `06c-dns-allowed.png`

4. Open browser → `https://google.com`
   **Screenshot** Google loading normally → `06d-browser-allowed.png`

**Expected**:
- Blocked domain resolves to `127.0.0.1` or times out
- Blocked domain in browser shows block page or refuses to connect
- Allowed domain resolves normally and loads in browser

---

## Test 7: Verify Device Appears in Dashboard

1. Go to `https://filter.shalomkarr.com/admin/devices.html`
2. **Screenshot** the device list showing `Test VM` → `07a-device-list.png`
3. Click on the device row
4. **Screenshot** the device detail panel → `07b-device-detail.png`

**Expected**: Device shows as Online (or recently seen). Activity log should show `device_activated` event.

---

## Test 8: Device Config from Dashboard

1. In the device detail panel, **uncheck** one category (e.g., Gambling)
2. **Screenshot** the toggled category → `08a-category-toggle.png`
3. Add a domain to whitelist: enter `testwhitelist.example.com`, click Add
4. **Screenshot** the domain in the whitelist → `08b-whitelist-add.png`
5. Remove it (click the X)
6. **Screenshot** the empty whitelist → `08c-whitelist-remove.png`

**Expected**: Toggle and domain add/remove work without errors. Toast notifications confirm each action.

---

## Test 9: PIN Setup

1. In the device detail, scroll to PIN settings
2. **Screenshot** the PIN section before changes → `09a-pin-before.png`
3. Set PIN: `1234`, Max pause: `5` minutes, check "Allow pause"
4. Click **Save PIN Settings**
5. **Screenshot** the success toast → `09b-pin-saved.png`

> Note: The pause flow on the device side requires the agent's local web UI. If there's no local UI to test the actual pause, verify the PIN saves in the dashboard and move on.

---

## Test 10: Uninstall Challenge

1. In the device detail panel, scroll to **Uninstall Challenge**
2. **Screenshot** the challenge section → `10a-challenge-section.png`
3. Click **Generate Challenge**
4. **Screenshot** the challenge code → `10b-challenge-code.png`

**Expected**: Challenge code and instructions are displayed.

---

## Test 11: Clean Uninstall

1. Open **PowerShell as Administrator**
2. Run:
   ```powershell
   sc.exe stop ContentFilterAgent
   sc.exe stop ContentFilterWatchdog
   sc.exe delete ContentFilterAgent
   sc.exe delete ContentFilterWatchdog
   ```
   **Screenshot** the output → `11a-service-cleanup.png`

3. Run:
   ```powershell
   nslookup google.com
   ```
   **Screenshot** → `11b-dns-restored.png`

4. Open browser → `https://google.com`
   **Screenshot** → `11c-internet-restored.png`

5. Run:
   ```powershell
   nslookup pornhub.com
   ```
   **Screenshot** → `11d-unblocked.png`

**Expected**: Services stop and delete cleanly. DNS reverts to normal. Internet works. Previously blocked sites resolve normally.

---

## Test 12: Dashboard Logs

1. Go to `https://filter.shalomkarr.com/admin/logs.html`
2. **Screenshot** the activity logs page → `12a-logs.png`
3. Use the device filter dropdown
4. **Screenshot** filtered results → `12b-logs-filtered.png`

**Expected**: Logs load, show device_activated and any blocked/allowed events from the test.

---

## After All Tests

1. Fill in the PASS/FAIL results in `screenshots/README.md`
2. Commit and push everything:
   ```bash
   cd ContentFilter-v2
   git add screenshots/
   git commit -m "test: v0.3.0 e2e test results with screenshots"
   git push origin main
   ```
