# Proof log

A point is done only when its proof on fresh Windows 10 and Windows 11 VMs is recorded here.
Points are taken from the phase headings of the build plan.

| # | Acceptance point | Status | Date | Build | Evidence |
|---|---|---|---|---|---|
| 1 | Signed install, no warnings | Not done | | | |
| 2 | Dashboard control within 2 minutes | Not done | | | |
| 3 | Holds against a non-admin user | Not done | | | |
| 4 | Uninstall needs a code and leaves nothing behind | Not done | | | |
| 5 | Signed self-update with rollback | Not done | | | |
| 6 | Every README feature works | Not done | | | |
| 7 | 5 PCs, 14 days, no failures | Not started | | | |

## Gap list (code audit, 2026-12-23, commit 25ef245)

### 1. Install
- No code signing anywhere. The installer and all binaries are unsigned.
- The installer downloads the agent, watchdog and tray from GitHub without checking a hash or signature.

### 2. Dashboard control: does not work at all
- The agent polls `GET /api/devices/{id}/settings` (`agent/src/main.rs`). The Worker has no such route. The request falls through to the block page, which answers 200 with HTML, so no dashboard change can reach a PC.
- The Worker's real sync route, `POST /api/devices/sync`, returns a different shape from the `FilterConfig` the agent parses.
- Device routes require an HMAC made with the server's own `JWT_SECRET` (`workers/src/middleware.ts`). A device cannot have that key, and activation issues no device credential, so no device can authenticate.
- Logs go to `POST /api/devices/{id}/logs`, also missing. The agent reads the 200 as success and marks the logs uploaded, so they are lost.
- Unblock requests go to `/api/unblock-request`, also missing. The user is told the request was submitted.
- The agent never calls the heartbeat route, so devices never show as active.
- The Worker stores PINs as PBKDF2 and the agent verifies bcrypt, so a dashboard PIN can never match on the PC.
- The dashboard has no pause or resume action, and the agent sends no applied-confirmation.
- The poll interval is 120 seconds, which leaves no margin under a 2-minute limit.

### 3. Tamper resistance
- Services do not run in Safe Mode.
- File permissions on `C:\ProgramData\ContentFilter` are not restricted, while the watchdog honours `maintenance.flag` in that folder. If a non-admin can create that file, the agent will not be restarted.
- The block page CA private key is written to disk without a restrictive ACL.
- WFP, process monitor and registry guard are implemented but have not been tested against the bypass script. They receive the startup config only, so later policy changes do not reach them.

### 4. Uninstall
- `run_uninstall` in the installer never asks for a code. Any admin can remove the filter.
- The dashboard shows only the challenge code. The response code is computed but never returned to anyone, so the flow cannot be completed.
- DNS is reset only on adapters named `Ethernet` and `Wi-Fi`, and removal of the block page CA from the trust store is not part of the uninstall.

### 5. Self-update
- Not implemented.

### 6. Product
- The tray Pause item changes a local flag and does not pause anything.
- Unit tests cover DNS and config only.
- No feature has been proven on Windows 10.

## Fixed

- 2026-12-23: the config key could be derived only once per process (`CoInitializeSecurity` returned `0x80010119` the second time), so saving a synced config always failed. If encryption failed at startup, the agent also dropped the installed policy and ran on defaults. This is the likely cause of `github.com` not being blocked in the v0.3.0 test, not yet confirmed on a VM. Covered by a unit test.

## Corrections to the v0.3.0 test report (`screenshots/README.md`)

That report says all 12 tests passed. These results do not support that:

- Tests 7 to 10 and 12 checked API responses only. Nothing was shown to reach the PC.
- Test 11 removed the services by hand with an elevated script that also killed the processes. It did not test a product uninstall.
- Test 4 passed only after the VC++ runtime was installed by hand.
- `bet365.com` and `draftkings.com` are listed as missing from the gambling list, but both were blocked during the test.

## CI

`.github/workflows/ci.yml` exists but has not run yet. GitHub refused the push because the local token lacks the `workflow` scope.
