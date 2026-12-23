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

### 2. Dashboard control
- The device link is rebuilt in code and covered by local tests, but is not deployed and not proven on a PC. It needs the database migration `workers/migrations/0001_device_link.sql` and a Worker deploy.
- PCs installed before this change have no device token and must be activated again.
- WFP, the process monitor and the registry guard still use the startup config, so `blocked_apps` changes need a restart.
- The dashboard has no controls for `whitelist_only` or `blocked_apps`.

### 3. Tamper resistance
- Services do not run in Safe Mode.
- `C:\ProgramData\ContentFilter` is now limited to SYSTEM and administrators by the installer. Not yet checked on a PC.
- WFP, process monitor and registry guard are implemented but have not been tested against the bypass script. 

### 4. Uninstall
- Code-protected uninstall is written and its server side is tested, but it has not run on a PC. The before/after snapshot comparison is still to do.
- Installing overwrites any Firefox or Zen `ExtensionSettings` policy already on the PC, and uninstall deletes it instead of restoring it.
- Uninstall needs the server. A PC whose device was deleted from the dashboard cannot be uninstalled with a code.

### 5. Self-update
- Not implemented.

### 6. Product
- The tray Pause item changes a local flag and does not pause anything.
- Icon-only buttons in the dashboard (theme toggle, remove domain) render without a visible icon.
- No feature has been proven on Windows 10.

## Fixed

- 2026-12-23: the config key could be derived only once per process (`CoInitializeSecurity` returned `0x80010119` the second time), so saving a synced config always failed. If encryption failed at startup, the agent also dropped the installed policy and ran on defaults. This is the likely cause of `github.com` not being blocked in the v0.3.0 test, not yet confirmed on a VM. Covered by a unit test.

- 2026-12-23: dashboard changes, logs, unblock requests and PINs could not travel between the server and a PC. The agent called routes that did not exist, no device could authenticate, and the PIN hash formats differed. Each device now gets its own token, syncs every 30 seconds and confirms what it applied.
- 2026-12-23: the HTTPS block page panicked on every connection because rustls had two crypto providers and none selected. It also failed on browser hellos larger than 1 KB.
- 2026-12-23: the dashboard read UTC times as local time, so in US time zones an offline PC showed as online for hours.
- 2026-12-23: uninstall challenges stayed valid until midnight UTC instead of one hour.
- 2026-12-23: the agent never stopped when asked, because the pause watcher ignored the stop signal. Every stop hung until the process was killed, which also left DNS pointing at the filter.
- 2026-12-23: after a crash, firewall rules were added a second time and the first set could never be removed. A PC's own static DNS servers were also forgotten.
- 2026-12-23: on a fresh Windows 11 VM the installer reported success but nothing was blocked. The watchdog and the registry guard recorded the PC's original DNS and restored it as soon as the filter changed it. One component now owns DNS. IPv6 DNS was never redirected either.
- 2026-12-23: the firewall layer never started, because it was opened with an authentication mode Windows refuses. After the fix, 65 rules were present in the VM, and DNS lookups sent straight to outside servers failed.
- 2026-12-23: blocked sites failed with "could not be resolved" instead of showing the block page, because IPv6 lookups were answered with an IPv4 record.
- 2026-12-23: dashboard changes took up to 3 minutes to show, and some never did in that time, because Windows kept old DNS answers. Its cache is now cleared before the PC confirms a change. In the Windows 11 VM, block, allow, category, pause and resume changes took 22 to 33 seconds as seen by a non-admin user, against a local test server.
- 2026-12-23: uninstall turned on WSL, Hyper-V and Windows Sandbox even on PCs that never had them.

## Corrections to the v0.3.0 test report (`screenshots/README.md`)

That report says all 12 tests passed. These results do not support that:

- Tests 7 to 10 and 12 checked API responses only. Nothing was shown to reach the PC.
- Test 11 removed the services by hand with an elevated script that also killed the processes. It did not test a product uninstall.
- Test 4 passed only after the VC++ runtime was installed by hand.
- `bet365.com` and `draftkings.com` are listed as missing from the gambling list, but both were blocked during the test.

## CI

`.github/workflows/ci.yml` exists but has not run yet. GitHub refused the push because the local token lacks the `workflow` scope.
