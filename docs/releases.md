# Releases

One record per release: what was built, from which commit, what was tested, and what was not. New releases go on top.

## Live server

What runs at filter.shalomkarr.com. Newest on top. The commit is the one whose server and dashboard files were deployed.

| Time (UTC) | Commit | Database | Backup before | Checked afterwards |
|---|---|---|---|---|
| 2026-12-28 09:06 | `d790da9` (Activity shows blocked pages; no released PC sends them yet) | No migration | Full export, 09:06 | The new files are served, no access without signing in |
| 2026-12-28 08:51 | `c801cde` (new front page) | No migration | Full export, 08:51 | In Chromium at 1366 and 390 px: fonts load, choosing Child leaves one window open, no errors |
| 2026-12-28 08:34 | `468598c` (website, own address for the public block page) | No migration | Full export, 08:34 | The website, the block page on its new address, the dashboard, download, privacy and account pages load in Chromium at 1366 and 390 px or by their address; the files for the browser extension are served; no access without signing in. No PC was connected for this check |
| 2026-12-27 23:04 | `63a1580` (0.5.2, final) | No migration | Full export, 23:03 | Pages load, no access without signing in. A new install and an update with the public files work ([PROOF.md](../PROOF.md), run S) |
| 2026-12-27 19:06 | `9de8065` (server of 0.5.2, before its programs) | 0013 applied; accounts and PCs are all there | Full export, 19:01 | Pages load, no access without signing in, the dashboard files on the site are those of the commit. A VM with the published 0.5.1 and then the final 0.5.2: run S in [PROOF.md](../PROOF.md) |
| 2026-12-24 18:43:45 | `22069a9` (server of 0.5.1, final) | No migration. A new random `JWT_SECRET` was set just before | Full export, 18:43 | Pages load, a wrong password is refused, no access without signing in. A VM with 0.5.0 and the 0.5.1 files is being checked |
| 2026-12-24 09:25:59 | `04822fc` (server of 0.5.1, before its programs) | 0012 applied, tried on a copy first; accounts and PCs are all there | Full export, 09:25 | Pages load, a wrong password is refused, no access without signing in, the new sign-up and privacy pages show. A VM with the published 0.5.0: sync, blocking, watch-only mode, a PIN from before the change, a request, a report, activity, wrong codes of both kinds, and removal with the recovery code and with the uninstall code all worked. Not checked: signing in, making codes in the dashboard, linking a new PC, families, partners, and a PC on 0.4.0 |
| 2026-12-24 07:29:27 | `00f5c5d` (0.5.0) | 0005 to 0011 applied, tried on a copy first; no row was lost in the copy | Full export, 07:29 | Pages load, a wrong password is refused, no access without signing in. A Windows 11 VM with the published 0.4.0 programs syncs with it and blocks (checked at 08:05) |
| 2026-12-24 00:36:29 | Not recorded | 0001 to 0004 | Not recorded | Not recorded |

## v0.5.2 (2026-12-27)

| | |
|---|---|
| Commit | `9de8065` |
| Published | 2026-12-27 23:04:18 UTC |
| Build | Built and signed on GitHub from that commit, then tested in the VM, then published without building again |
| CI | [Green](https://github.com/Shalom-Karr/ContentFilter-v2/commit/9de8065) at the second try. The first stopped at one server test that lost its connection (V92) |
| SHA-256 | Setup `835bfce8caf3326524ca5144e086f16739c0344b27dd41a514d0a9ce5a4f7d40`, agent `f0b9e1e0aa52c407b187f9684825e9b09502f8f9d11ed0e8041483ddf965eefb`, watchdog `3699f0d55e95ab23206a02fda3c540e3a229a23c513bfc669d3378d6ad5203c0`, tray `3515cade59bf0bb0c8428b487fe749b6951e05ed80fd317ad4fffbbb222f321a` |
| Database | Migrations 0001 to 0013, applied to the live server before the release |
| Lists | Version 2026.12.27 |
| Windows code signature | None. Updates and lists are signed with our own key |
| Tests | [PROOF.md](../PROOF.md), runs R and S. All 48 files were downloaded from the public release and are the same as the tested ones |
| Known faults | After a program outside the filter is in front, the uninstaller can open without being ready for typing; click into it (V93). Microsoft Defender took the setup of earlier versions for malware (V54) |
| Not tested | Windows 10, sleep and wake, a real printer, a second antivirus, how fast Edge starts while 100 programs try to go online. The rest is at the end of run R. Checked after publishing, with the public files: a new install, and an update of 0.5.1 by its own download (run S) |

## v0.5.1 (2026-12-25)

| | |
|---|---|
| Commit | `37142d7` |
| Published | 2026-12-25 15:40:40 UTC |
| Build | Built and signed on GitHub from that commit, then tested in the VM, then published without building again |
| CI | [Green](https://github.com/Shalom-Karr/ContentFilter-v2/commit/37142d7) |
| Database | Migrations 0001 to 0012, applied to the live server before the release |
| Lists | Version 2026.12.25 |
| Windows code signature | None. Updates and lists are signed with our own key |
| Tests | [PROOF.md](../PROOF.md), runs O to Q. All 46 files were downloaded from the draft again and are the same as the tested ones |
| Known fault | Microsoft Defender can remove or block the setup file during or after an install or an update (V54). In the VM the filter went on working, and the next update repaired it. Edge and Chrome can ask whether a site may "Access other apps and services on this device", and some pages stay white until someone answers (V83) |
| Not tested | Windows 10, a real printer, the "Work tools" switch with a real VPN. Checked after publishing, with the public files: three PCs with 0.5.0 updated by themselves, and a fresh install worked ([PROOF.md](../PROOF.md), run Q) |

| Program | SHA-256 |
|---|---|
| `content-filter-agent.exe` | `594a682717fa29f0408a0259eb42b6c20a5bb539e4d8c84a7fcae17d6d9b96d1` |
| `content-filter-watchdog.exe` | `78e72e8b6c3c9e6ead84352f6680fa778ef21335d91f457562a8deee86126ccd` |
| `ShalomKarrFilterSetup.exe` | `7647c780e18e27da8e9a064a391aeb54246c245c1ca84dd9505a1dda5579a56c` |
| `ShalomKarrFilterTray.exe` | `4257709d76d9a5dc5387cfeac3d0405a423d3cf8dce160e5697e2aa56c4b3034` |

## v0.5.0 (2026-12-24)

| | |
|---|---|
| Commit | `00f5c5d36906c630eeedefd91c14b689facd2858` |
| Published | 2026-12-24 07:33:31 UTC |
| CI | [Green](https://github.com/Shalom-Karr/ContentFilter-v2/actions/runs/51515900162) |
| Database | Migrations 0001 to 0011, applied to the live server before the release |
| Lists | Version 2026.12.24, 36 categories and the banks. `streaming.txt` is only for PCs still on 0.4.0 |
| Windows code signature | None. Updates and lists are signed with our own key |
| Tests | [PROOF.md](../PROOF.md), run M, with a test build of the same commit. All 46 published files were downloaded again and are the same as the build |
| Known fault | Microsoft Defender can remove the setup file and the uninstaller ("Trojan:Win32/Bearfoos.A!ml"), seen in the VM in one install by hand. The filter goes on working (V54, V55) |
| Not tested | Windows 10, a real printer. Installing the published download on a fresh PC was still being tested at the time of publishing. Since then: the setup file of 0.4.0, downloaded from GitHub, installed the published 0.5.0 programs on a fresh Windows 11 VM. It linked itself to the live server and blocked, and settings arrived after 28 seconds, also after a restart. **Fault:** a PC set up with that old file refuses a recovery code when uninstalling, the normal code works (V51). Way out, seen in the VM without internet: start the setup file of 0.5.0 with `/uninstall` (Windows+R, the full path of the file, a space, `/uninstall`) and type the recovery code. The same with internet has no result yet, because Windows in the VM crashed during the test, in its own code. A PC with the published 0.4.0 programs updated itself to the published 0.5.0 from GitHub, about 8 minutes after it was installed. Afterwards the blocked site and app from the dashboard were blocked. New lookups failed for 4.3 seconds. Two limits: a script put the 0.4.0 programs in place, because the setup of 0.4.0 fetches the newest ones, and that site was not seen blocked before the update. After a restart it still ran, blocked and synced |

| Program | SHA-256 |
|---|---|
| `content-filter-agent.exe` | `6593c09a38f6e9924c3c0a1d58c4521f98ff9ad6e3e67c5fa80292daf52a2498` |
| `content-filter-watchdog.exe` | `6ef462a0073caace4e0cc88fe6e4d243c280797cc17a37ffb693f4c7e0d22417` |
| `ShalomKarrFilterSetup.exe` | `6f4ead50e08962433b80ce045d9fbaea4286d36f72307fc5ab24e06545effd0a` |
| `ShalomKarrFilterTray.exe` | `82ad04c4911c1ba8f12ffb8f193eaae0c58669a33de65194f8429a95a4ec5c85` |

## v0.4.0 (2026-12-23)

| | |
|---|---|
| Commit | `d6a10a186365eadf5161c39a6c30a52c2338002c` |
| Published | 2026-12-24 00:30:21 UTC |
| CI | [Green](https://github.com/Shalom-Karr/ContentFilter-v2/actions/runs/51473577919) |
| Database | Migrations 0001 to 0004 |
| Windows code signature | None. Updates and lists are signed with our own key |
| Tests | [PROOF.md](../PROOF.md), runs F and G. The full Windows 11 test was still running at the time of publishing |
| Not tested | Windows 10. There is no record of a run with the published download itself |

| Program | SHA-256 |
|---|---|
| `content-filter-agent.exe` | `34b90461383d80636fcaeb31ea103ce19cad6c9628637d666fa96f8dc40ca3de` |
| `content-filter-watchdog.exe` | `b82511281ae427687f58d8e8f2639ccc5e7de2b7f0bc2ad0c4d1f1e269e14ea7` |
| `ShalomKarrFilterSetup.exe` | `6133e425dae5af4b0d3ff6b72143b6a34eca577ad1fbb595de93df17f00cffe4` |
| `ShalomKarrFilterTray.exe` | `fa0cba9593e367df859ee3adcc94ff83c5affa32724c4c4985ce0107d940a49b` |

## v0.3.0

No programs are attached, on purpose. Setup of this version said it had succeeded, but nothing was blocked. Use a newer version.

## v0.2.0 and v0.1.0

Published before records were kept.
