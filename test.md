# ShalomKarr Filter v0.3.0 — End-to-End Test Plan

Run every step in order on a **clean Windows 10/11 VM**. After each step, take a screenshot and note PASS/FAIL. Send all screenshots and results back when done.

---

## Prerequisites

- Clean Windows 10 or 11 VM with internet access
- Admin (elevated) PowerShell available
- A web browser (Edge is fine)

---

## Test 1: Account Registration

1. Open browser → `https://filter.shalomkarr.com/admin/register.html`
2. Fill in:
   - Name: `Test User`
   - Email: use a real email you can check for OTP codes
   - Password: `TestPass123!`
   - Organization: `Test Org`
   - Reason: `E2E testing`
3. Click **Submit Application**
4. **Screenshot**: the registration success/verification page

**Expected**: Either "Application Submitted" message, or a verification code prompt (if email verification is required for first account).

> **Note**: If this is the very first account ever created, it auto-approves as super_admin. If not, you'll need the existing super_admin to approve the account before proceeding. The tester on the main machine should check `filter.shalomkarr.com/admin/partners.html` and approve.

---

## Test 2: Login with OTP

1. Go to `https://filter.shalomkarr.com/admin/login.html`
2. Enter the email and password from Test 1
3. **Screenshot**: the OTP verification code prompt appears (not a crash/error)
4. Check email for the 6-digit code, enter it
5. **Screenshot**: the dashboard loads successfully (shows stats cards, sidebar nav)

**Expected**: Login completes, dashboard shows with stats (may all be 0).

---

## Test 3: Add Device

1. From the dashboard, click **Devices** in the sidebar
2. Click **Add Device** button
3. Enter device name: `Test VM`
4. Click **Add Device**
5. **Screenshot**: the activation key modal appears with a 32-character hex key
6. **Copy the activation key** to clipboard (click the Copy button)
7. Paste it somewhere visible (notepad) and **screenshot** showing the key

**Expected**: Modal shows a 32-char hex string. Copy button works.

---

## Test 4: Download & Run Installer

1. Go to `https://filter.shalomkarr.com/download` (or click the link in the modal)
2. Download `ShalomKarrFilterSetup.exe` from the GitHub releases link
3. **Screenshot**: the download page
4. Right-click the downloaded EXE → **Run as administrator**
5. **Screenshot**: the installer opens showing the activation key input screen
6. Paste the activation key from Test 3
7. Click **Install** (or the proceed button)
8. **Screenshot**: the progress/installation screen
9. Wait for completion
10. **Screenshot**: the success/done screen

**Expected**: Installer validates the key, activates with the server, installs services, shows success. The done screen should mention `filter.shalomkarr.com/account`.

---

## Test 5: Verify Services Running

Open **PowerShell as Administrator** and run:

```powershell
Get-Service ContentFilterAgent, ContentFilterWatchdog | Format-Table Name, Status, StartType
```

**Screenshot** the output.

**Expected**: Both services show `Running` with `Automatic` start type.

---

## Test 6: Verify DNS Filtering

1. Open PowerShell and run:
   ```powershell
   nslookup pornhub.com
   ```
   **Screenshot** the result.

2. Open browser and try to visit `http://pornhub.com`
   **Screenshot** the result (should show block page or connection refused).

3. Try a normal site:
   ```powershell
   nslookup google.com
   ```
   **Screenshot** — should resolve to a real IP (not 127.0.0.1).

4. Open browser → `https://google.com` — should load normally.
   **Screenshot**.

**Expected**:
- Blocked domain resolves to `127.0.0.1`
- Blocked domain in browser shows block page (branded ShalomKarr Filter page) or refuses to connect
- Allowed domain resolves normally and loads in browser

---

## Test 7: Verify Device Appears in Dashboard

1. Go back to `https://filter.shalomkarr.com/admin/devices.html`
2. **Screenshot**: the device list — `Test VM` should appear
3. Click on the device row
4. **Screenshot**: the device detail panel (categories, PIN section, whitelist/blacklist, activity logs)

**Expected**: Device shows as Online (or recently seen). Activity log should show `device_activated` event.

---

## Test 8: Device Config from Dashboard

1. In the device detail panel, **uncheck** one category (e.g., Gambling)
2. **Screenshot** after toggling
3. Add a domain to whitelist: enter `testwhitelist.example.com`, click Add
4. **Screenshot**: domain appears in whitelist
5. Remove it (click the X)
6. **Screenshot**: domain removed

**Expected**: Toggle and domain add/remove work without errors. Toast notifications confirm each action.

---

## Test 9: PIN Setup and Pause (if services support it)

1. In the device detail, set a PIN:
   - PIN: `1234`
   - Max pause: `5` minutes
   - Check "Allow pause"
   - Click **Save PIN Settings**
2. **Screenshot**: success toast

> Note: The pause flow on the device side requires the agent's local web UI or tray app, which may not be implemented yet. If there's no local UI to enter a PIN, just verify the PIN saves successfully in the dashboard and **screenshot** that. Skip to Test 10.

---

## Test 10: Uninstall Challenge

1. In the device detail panel, scroll to **Uninstall Challenge**
2. Click **Generate Challenge**
3. **Screenshot**: challenge code appears (should be an 8-digit number or similar)

**Expected**: Challenge code and instructions are displayed.

---

## Test 11: Clean Uninstall

Open **PowerShell as Administrator** and run:

```powershell
# Stop services
sc.exe stop ContentFilterAgent
sc.exe stop ContentFilterWatchdog

# Delete services
sc.exe delete ContentFilterAgent
sc.exe delete ContentFilterWatchdog

# Check DNS is restored
nslookup google.com
```

**Screenshot** each command's output.

Then open browser → `https://google.com` to verify internet works.
**Screenshot**.

Also try the previously blocked site to verify it's no longer blocked:
```powershell
nslookup pornhub.com
```
**Screenshot** — should now resolve to a real IP.

**Expected**: Services stop and delete cleanly. DNS reverts to normal. Internet works. Previously blocked sites are accessible again.

---

## Test 12: Dashboard Logs

1. Go to `https://filter.shalomkarr.com/admin/logs.html`
2. **Screenshot**: activity logs page — should show events from this test session
3. Try the device filter dropdown and event type filter
4. **Screenshot** after filtering

**Expected**: Logs load, show device_activated and any blocked/allowed events from the test.

---

## Results Summary

After all tests, compile results in this format:

```
Test 1  - Registration:        PASS / FAIL — [notes]
Test 2  - Login OTP:           PASS / FAIL — [notes]
Test 3  - Add Device:          PASS / FAIL — [notes]
Test 4  - Installer:           PASS / FAIL — [notes]
Test 5  - Services Running:    PASS / FAIL — [notes]
Test 6  - DNS Filtering:       PASS / FAIL — [notes]
Test 7  - Device in Dashboard: PASS / FAIL — [notes]
Test 8  - Config Editing:      PASS / FAIL — [notes]
Test 9  - PIN / Pause:         PASS / FAIL — [notes]
Test 10 - Uninstall Challenge: PASS / FAIL — [notes]
Test 11 - Clean Uninstall:     PASS / FAIL — [notes]
Test 12 - Dashboard Logs:      PASS / FAIL — [notes]
```

Send this summary plus all screenshots to the main machine session.
