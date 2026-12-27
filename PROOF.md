# Proof log

A point is done only when its proof on fresh Windows 10 and Windows 11 VMs is recorded here.
Points are taken from the phase headings of the build plan.

| # | Acceptance point | Status | Date | Build | Evidence |
|---|---|---|---|---|---|
| 1 | Signed install, no warnings | Not done | | | |
| 2 | Dashboard control within 2 minutes | Windows 11 passed, with a test server. Windows 10 not run | 2026-12-24 | 00f5c5d | Runs A and M |
| 3 | Holds against a non-admin user | Windows 11 passed for the attempts in the runs. An administrator still gets through (run J). Windows 10 not run | 2026-12-24 | 00f5c5d | Runs B, C, D, L and M |
| 4 | Uninstall needs a code and leaves nothing behind | Windows 11 passed, except after a power cut in the middle (V44, V47). Windows 10 not run | 2026-12-24 | 00f5c5d | Runs L and M |
| 5 | Signed self-update with rollback | Windows 11 passed with a test key. The published 0.4.0 updated itself to the published 0.5.0, with the settings in use afterwards (limits in `docs/releases.md`). A release with a changed file: not run. Windows 10 not run | 2026-12-24 | 86d7ef4, 00f5c5d | Runs E, K, L and M |
| 6 | Every README feature works | Partly. Not run: office and home names, work tools, unknown calls, the browser extension, a real printer | 2026-12-24 | 00f5c5d | Run M and the gap list |
| 7 | 5 PCs, 14 days, no failures | Not started | | | |

Runs A to M used builds with a test key and a local server. Run N used the published files and the live server.

## VM runs

Fresh Windows 11 Enterprise Evaluation (build 26100) in VirtualBox, restored from a clean snapshot before each run. The build was unsigned and used a local test server, not the live one. The built-in Administrator account was enabled for the test tooling. Scripts: `tests/vm/`.

### Run A: dashboard changes, as seen by the signed-in user opening the site
| Change | On the PC after |
|---|---|
| Block a site / unblock it | 22 s / 25 s |
| Allow a blocked site / stop allowing it | 29 s / 30 s |
| Category off / on | 30 s / 26 s |
| Pause 30 minutes / resume | 33 s / 30 s |
| Pause 2 minutes | 29 s, then ended by itself |

Changes were sent through the API the dashboard uses, not by clicking. Not run: PIN changes.

### Run B: attacks, reboot, uninstall (build: the commit that adds this section)
- An **administrator** could not stop, disable, delete or rewrite the rights of either service (every `sc.exe` call returned "Access is denied"). See the strict run below for the full result and its open gaps.
- A standard account failed every attempt to stop, change, delete, rename or switch off the filter (`tests/vm/kid.ps1`, one check per line). All 13 encrypted DNS services tested were blocked.
- After a reboot both services ran and sites were still blocked.
- Uninstall from the Start Menu entry: a wrong code was refused and the filter kept running; the dashboard code removed it.
- Before and after comparison of services, DNS, certificates, hosts file, tasks, Windows features, program folders, Start Menu, policies and firewall filters: 4 differences, none with our name. Two are public root certificates (SSL.com, GlobalSign), two are empty Microsoft policy keys (`PeerDist`, `IPSec\Policy\Local`). They look like Windows' own activity; a control run without the filter has not been done.
- Not run: Safe Mode, VPN apps, portable browsers, network switching, sleep, and self-repair timed after damage by an administrator.

### Run C: address filter, SYSTEM lock, new controls, offline, uninstall (Windows 11, commit 2797c6b)
- **Administrator attempts** (`tests/vm/admin.ps1`): 12 of 13 were refused, including opening the data folder, granting access, deleting the program, and stopping, disabling or deleting the services. Ending the agent process worked; it was running again when checked 20 seconds later.
- **Address filter** (`tests/vm/gate.ps1`): 14 ordinary sites answered. A blocked site's real address and an unknown address could not be reached. The local network could.
- **Safe search:** Google, Bing, DuckDuckGo and YouTube resolved to their safe addresses. Turning it off had no effect on Google because the upstream DNS forced it; fixed in d31b95f and confirmed in run D.
- **No-internet hours, allowed sites only, five new categories, blocked apps:** all worked. A blocked app was closed, and closed again when reopened.
- **Offline change:** a site blocked while the PC had no network was not reported as applied, then was blocked 20 s after the network returned and confirmed on the dashboard at 22 s. It stayed blocked after a reboot.
- **Uninstall:** a wrong code was refused, the dashboard code removed everything. The before and after comparison shows public root certificates, Windows tasks and empty Microsoft policy keys, none with our name. A control run without the filter has not been done.
- An administrator can still take the files by other means, such as starting from other media. The person being filtered needs a standard account.

### Run D: web page checking, PIN pause, DNS settings, uninstall (Windows 11, commit 18ae80b)
Pages were opened in the installed Edge by a standard user (`tests/vm/edge.ps1`).
- **Single page:** `en.wikipedia.org/wiki/Poker` was blocked, also when written `/wiki/P%6Fker`. `/wiki/Chess` and other sites opened.
- **File types:** an `.mp4` and an `.exe` download were blocked.
- **Not read:** Chase, irs.gov, a site added as private, and a site with an expired certificate each showed their own certificate (`tests/vm/issuer.ps1`). Other sites showed the filter's.
- A blocked site still showed the block page. The proxy refused a connection to a DNS port.
- A pause lifted the page rule and resuming put it back. A standard user could not delete the browser policy.
- **PIN:** a wrong PIN was refused, the right one paused the filter, and "turn back on" worked. After five wrong tries the right PIN was refused too.
- **Safe search off** now gives ordinary Google, Bing and DuckDuckGo addresses; on gives the safe ones.
- Turning page checking off removed the browser settings. Uninstalling while it was on also removed them, and Edge opened sites normally afterwards. No firewall filter or other entry of ours was left.
- Not run: Firefox, Chrome and the other browsers, and clicking through the tray menu.

### Run E: updates (Windows 11, commit ca5509a, releases signed with a test key)
A standard user opened a site about every second during both updates (`tests/vm/watch.ps1`).
- **Good release 0.5.1:** installed by itself. The site opened 202 times and failed once. Settings, blocking and the PIN were kept.
- **Broken release 0.5.2** (signed, but its agent does not filter): version 0.5.1 came back by itself and the dashboard showed why. The site opened 284 times and failed twice.
- The blocked site never opened during either update.
- **Wrong key:** refused, and shown on the dashboard. **Older release:** ignored.
- **Not tested:** a release with a changed file. The script asked for it too early and the PC never looked at it.
- **Found:** a second request during an update tried to delete the files being installed. Changed in 8552b7c, not yet re-run.
- Uninstall afterwards removed everything.

### Run F: strict admin tamper (Windows 11, build 0.4.0, 2026-12-23) — IN PROGRESS, not yet PROTECTED
`tests/vm/admin.ps1`, as the built-in Administrator. Saved output: private repo `tests/vm/results/2026-12-23-0.4.0/admin-tamper.txt`.

What held:
- Every `sc.exe stop / config disabled / delete / sdset` on both services returned "Access is denied".
- Opening the data folder, reading the config, `icacls` grant, deleting the agent program and renaming the program folder were all denied.
- `reg add Start=4` on the agent service key was denied.
- `taskkill /F` on the agent and on the watchdog each succeeded, and both services were Running again when checked afterwards.

Known gaps, not yet closed (so the verdict is **not** PROTECTED):
- `takeown` on the data folder **succeeded**. The follow-through (grant access after the takeover, then read `config.dat` / `ca-key.dat`, then delete) was not tried. From 0.5.0 both files are encrypted by Windows for the SYSTEM account. That helps when a file leaves the PC, but it does not stop an administrator, who can run a program as SYSTEM. Treat this as an open gap.
- `takeown` was not tried on the program folder or the two service registry keys.
- The "kill both together" command ran after both processes were already dead, so it proved nothing. Simultaneous kill, and repeated kills past Windows' 3-restart limit, are untested.
- Seconds-to-Running after a kill is not measured.
- Filtering after recovery (resolving a blocked site at the end) is not checked.
- The output carries no build hash or timestamp.

This run is being re-done to the harder spec; A1 in Issues.md stays DOING until it passes without reusing the word to force green.

`tests/vm/admin.ps1` has since been extended to cover these points except the registry keys: it uses the ownership it takes, ends both services at once and six times each, times every recovery, checks blocking afterwards, prints the build and the agent's hash, and counts every attempt that works as a gap. That version has not been run yet.

### Run G: updates on 0.4.0 (Windows 11, 2026-12-23, test key, local test server)
Saved output: private repo, `tests/vm/results/2026-12-23-0.4.0/update-and-rollback.log`. The output does not say which build was installed. Lookups of new names were made several times a second by a standard user (`smooth.ps1`).
- **Nothing happening, 60 s:** 234 lookups answered, none failed.
- **Good update, 0.4.0 to 0.4.1:** 399 lookups answered, 7 failed, all between 8 and 11 seconds after the request. The dashboard showed "updating", then "Now on version 0.4.1". A running download was not cut.
- **Wrong key:** refused, "The release is not signed by ShalomKarr Filter". **Older release:** ignored, "Version 0.4.1 is the newest".
- **Broken update to 0.4.2:** 154 lookups answered and 711 failed, from second 23 to second 211 after the request, so about three minutes without new lookups. The two dashboard lines saved afterwards both say "updating From version 0.4.1 to 0.4.2". The output shows no "update failed" line, so it does not show the old version coming back.
- The blocked site never opened in any part.
- **Did not run:** the proxy, holds and console parts. Their script files were missing, and the log holds only PowerShell's usage text for them. So this run has nothing on Psiphon, renamed Tor, a user's proxy, ten minutes unplugged or the remote console. Safe Mode, a network switch, signed lists and uninstall are not in this output either.
- The broken-update part was asked for at 00:41 UTC on 2026-12-24. Release v0.4.0 had been published at 00:30 UTC.

### Run H: dashboard with the real server, locally (2026-12-23, the commit that adds this section)
The pages and the Worker together in `wrangler dev` with a clean database, in Chromium at 1366 and 390 px. Not the live site. Saved output: private repo, `tests/dashboard/results/2026-12-23/`.
- Signing up, signing in with the emailed code (read from the database) and opening nine pages worked, with no page errors and nothing refused by the content security policy.
- The session cookie was `HttpOnly`, `Secure` and `SameSite=Strict`, and page scripts could not see it.
- A used key alone no longer shows "filtering is active". It appeared after a simulated PC reported its settings.
- Two tabs that each added a site at the same moment: both sites were kept, and a category change too.
- Not run: other browsers, real emails, a real PC.

### Run I: 0.5.0 on Windows 11, updated from 0.4.0 (2026-12-23, build 4e3eaa4)
Unsigned test build with a test key and a local test server. Saved output, with the hash of every program: private repo, `tests/vm/results/2026-12-23-0.5.0-4e3eaa4/`. This build is older than the fixes for the 60 review findings, so the release build needs its own run.
- **Update 0.4.0 to 0.5.0:** the category, blocked site and blocked app chosen on 0.4.0 still worked afterwards.
- **Watch-only on:** refused by the server while the PC ran 0.4.0. On 0.5.0 it was in effect at the first check, 30 s after the switch: a gambling site, a blocked site and a blocked program all opened, no filter rule was left in the firewall, and all of them were listed as "would have been blocked". It was still on after a restart of the PC.
- **Watch-only without our server:** blocking came back by itself after 599 s. Watch-only returned 22 s after the server did.
- **Watch-only off:** everything was blocked again after 25 s.
- **A standard user** could not turn it on: a changed pause request was refused, the settings files could not be read or replaced, the server asked for a sign-in, and the service could not be stopped.
- **Report a problem** without internet: kept on the PC, on the dashboard 12 s after plugging in. A name, email address, phone number and street address were replaced before sending.
- **Presets, saved by clicking in the dashboard:** Work blocked Facebook and Twitch and left an ordinary site open. Child closed every site, because it was 21:03 and its no-internet hours start at 20:00. So this run does not show that the learning sites open.
- **Uninstall:** a wrong code was refused and the filter kept running; the right code removed it. In the before and after comparison nothing has our name. New are Windows' own proxy values under `Internet Settings`, which appear once a PC-wide proxy setting has been used.
- **Not shown:** settings kept on a PC without internet. The check asked for names in a way that fails without internet for every site. The check for the tray icon was wrong too, so the tray menu is unproven.

### Run J: an administrator attacks the filter, before and after the fail-closed firewall (2026-12-23, builds bec175d and 4e3eaa4)
`tests/vm/admin.ps1` on a fresh Windows 11 VM for each build. Agent SHA-256 `44fb6134…34f84b` (before) and `03773f42…73e9bc` (after). Saved output: private repo, `tests/vm/results/2026-12-23-admin/`. **Verdict of the script: GAP for both builds**, 9 attempts got past the lock before and 7 after.

| | before (bec175d) | after (4e3eaa4) |
|---|---|---|
| Agent killed every second for 60 s, blocked site opened by address | 57 of 57 | 0 of 57 |
| The same, by name | 0 of 57 | 0 of 57 |
| Agent and watchdog killed once, blocked site opened by address | 5 of 58 | 0 of 58 |
| Agent not running in the first test | 53.6 s | 53.6 s |

- **Refused in both:** stopping, disabling, deleting and giving new rights to either service, opening the data folder, deleting the agent, renaming the program folder.
- **Told to the manager:** after the kills the dashboard of the newer build showed the alert for this PC.
- **GAP:** ending either process works. The agent ran again after 1.3 to 5.4 s when killed six times, the watchdog after about 30 s, and both after about 11 s when killed together.
- **GAP:** after taking ownership an administrator can list, read and write the data folder and disable both services.

### Run K: planted files, PIN lock, a broken update, restart, uninstall (2026-12-23, build 83359b5)

Windows 11 VM, test key, local test server. Saved output: private repo, `tests/vm/results/2026-12-23-83359b5/`.

- **Files planted before the install** (a data folder of our name with a link in it): setup installed, no problem was reported, and the file behind the link was not touched. The planted folder is put aside as `ContentFilter.old-…` and stays there after the uninstall.
- **Setup started again on an installed PC:** the second key stayed unused and the filter kept running.
- **PIN:** after ten wrong tries the right PIN was refused, also after the agent was ended and had started again. Not seen: that the right PIN works once the lock is over. The test script ran out of time there.
- **A broken update** (signed 0.5.1, whose agent never answers): 0.5.0 was running again 1 minute 52 seconds after the broken agent had started, and blocked. The dashboard then showed "Version 0.5.1 did not work, version 0.5.0 is back". Not measured: how long lookups failed.
- **Restart of the PC:** both services ran, no problem was reported, and a gambling site was blocked.
- **Uninstall:** a wrong code changed nothing. The right one removed the services, programs and data, and sites opened again.

The VM itself stood still twice for minutes, seen from outside: its processor did not move and the picture did not change. A first try of the broken update proved nothing because of that and was repeated.

### Run L: the window, updates, and removal with a recovery code (2026-12-23 and 24, build 86d7ef4)

Windows 11 VM, test key, local test server. Saved output: private repo, `tests/vm/results/2026-12-24-86d7ef4/`. This is not the release build.

- **Window:** status, the pause form, asking for a site and checking for updates worked. Pausing was refused without a PIN and worked with it. The request reached the server.
- **PIN lock:** after too many wrong tries the right PIN was refused, and it was accepted once the lock was over.
- **A broken update** (0.5.1, whose agent never answers), measured by a standard user: new lookups failed for 67.1 seconds in one stretch and 2.4 seconds before it. 0.5.0 came back and the dashboard said so. **A good update** (0.5.2): 6.3 seconds, and the categories, PIN and device ID stayed.
- **Recovery code:** a wrong one was refused and changed nothing. The right one removed the filter in each of these cases, and sites opened again:

| State of the filter | Time |
|---|---|
| Healthy | 25 s |
| Agent program deleted | 27 s, repeated 18 s |
| Agent program damaged, no internet | 20 s |
| Agent hangs | 81 s |
| Agent and watchdog hang | 140 s |
| Data files damaged | 25 s |
| Data folder deleted | 28 s |

- **FAILED: power cut after the uninstaller had deleted the services.** After the restart the internet worked and no filter ran, but the same code was refused, and the program, data and uninstall entry stayed. Changed in 00f5c5d, not yet seen in a VM.
- **Power cut on the last screen of the uninstaller:** four unused files stayed in the program folder.
- **A standard user:** Windows asked for an administrator before the uninstaller opened. Creating a service and opening the data folder were refused.
- **Normal uninstall:** a wrong code was refused, the right one removed the filter. The folder of the filter's window stayed; that is changed since 7cfc11a.
- **Comparison with the PC before the install:** what remains are two empty policy keys, Windows' own proxy values and, in most runs, a public root certificate of SSL.com, probably added by Windows itself.
- **Not shown:** a power cut while the services are being stopped (the script missed the moment), a hanging agent on a PC without internet, and lists of the new categories, which were not on the test server.

### Run M: 0.5.0, the release commit (2026-12-24, build 00f5c5d)

Fresh Windows 11 VM, test key, local test server. The same code as the release, with other addresses and another key built in.

- **Update 0.4.0 to 0.5.0:** the categories, blocked site and blocked app chosen on 0.4.0 still worked, also after a restart without internet.
- **Watch-only mode:** in use 34 seconds after the switch, and still after a restart. A gambling site, a blocked site and a blocked program opened, no rule of ours was left in the firewall, and all three were listed as "would have been blocked". The window says "this PC is NOT protected". Switched off, everything was blocked again after 27 and 29 seconds (the limit is 2 minutes).
- **Watch-only without our server:** blocking came back by itself after 593 seconds, and watch-only 25 seconds after the server did.
- **A standard user** could not turn it on: the attempts were refused or changed nothing, the settings files could not be read or replaced, and the service could not be stopped.
- **Report a problem:** kept on the PC without internet, on the dashboard 16 seconds after plugging in, with the name, email address, phone number and street address taken out. The button was seen in the tray menu, on the block page and on the status page. The reports themselves were sent by the test script, not by clicking.
- **Presets, saved by clicking in the dashboard:** Work opened LinkedIn, Zoom and YouTube and blocked Facebook, Twitch, Spotify and Roblox. Teen opened learning, news, sports and shopping sites and blocked Facebook, Roblox, gambling and an unknown site. Adult blocked gambling and the manager's own blocked site. Child closed everything during its hours; without them, five learning sites opened, and Google, YouTube, Amazon, Roblox and an unknown site did not.
- **Uninstall:** wrong codes of both kinds were refused, the right one removed everything, also the folder of the filter's window. After a power cut in the middle, the second try finished. **Fault found:** that second try did not put back a Firefox proxy policy that was there before (V47).
- **Full Internet Block:**
  - Traffic was recorded at the VM's network card. With the block on, and with both services killed before each packet, no packet went to or came from an outside address. The same test packets did leave, and clock, call and QUIC servers answered, in watch-only mode.
  - Web, ping, DNS and Edge were blocked. A page reached a stand-in for a network printer, and a normal program could not use that port.
  - Programs not on the list were closed after 0.8 to 2 seconds.
  - A pause of 4 minutes opened everything and ended by itself.
  - An update during the block took 235 seconds, with 761 tries to get out and no answer. The block held after a restart, and signing in worked.
  - IPv6: with the block off Windows exchanged traffic with public IPv6 addresses. With it on, also while killed, updating or restarting, no packet went to or came from one.
  - Uninstalling during the block with the code took 18 seconds and left no firewall rule of ours.
  - Blocked sites are not recorded during the block, on purpose. Closed programs are, and the Activity page showed them.
- **Not run:** a real printer, WiFi, Office, Windows 10, typing a password at the sign-in screen during the block, and sending a report by clicking.

The VM stood still for 15 minutes once, a fault of VirtualBox. The checks it touched were repeated.

### Run N: the published files and the live server (2026-12-24, releases v0.4.0 and v0.5.0)

Windows 11 VM, the files from the GitHub releases (hashes compared with `docs/releases.md`), linked to the live server as a test PC. Saved output: private repo, `tests/vm/results/2026-12-24-published/`.

- **The setup file of 0.4.0** installed the published 0.5.0 programs. The PC blocked, took settings after 28 seconds, and survived a restart and a power cut. It refused a recovery code when uninstalling (V51). Started with `/uninstall`, the setup file of 0.5.0 took that code: removed after 21 seconds without internet (twice) and 17 seconds with it.
- **A PC with the published 0.4.0 programs** synced with the live server and updated itself to 0.5.0 from GitHub within about 8 minutes. New lookups failed for 4.3 seconds. The settings were in use afterwards, also after a restart. A script had put the 0.4.0 programs in place, because the old setup fetches the newest ones.
- **On that PC, with the published 0.5.0:**
  - A blocked site, a blocked site by its address, and a blocked app stayed closed.
  - A PIN pause worked, and turning the filter back on blocked within 5 seconds. After 5 wrong PINs the right one was refused, and accepted 66 seconds later.
  - Watch-only mode was on after 14 seconds and off after 20.
  - With both services killed, a direct connection to a blocked site failed 1 second later. The filter ran again after 6 seconds.
  - Full Internet Block was on after 17 seconds and off after 22, and every check of it passed.
  - A wrong recovery code was refused. The right one removed the filter in 17 seconds and left nothing of ours.
- **Not run with the published files:** the presets, printing, the list of programs, problem reports, a standard user, and a broken or changed release. Run M covers most of them on a test build of the same commit.

Windows in the VM crashed once during these tests. The report names only Windows' own code, and the step was repeated.

### Run O: 0.5.1 (2026-12-24, builds 22089d6 and 845b119)

Windows 11 VM, test key, local test server. The first five points ran on 22089d6, the rest on 845b119, which adds the last two fixes to the same programs. Not finished: see the last point.

- **Update from 0.5.0:** a blocked site, a gambling site and a blocked app stayed blocked, also without internet right after the agent was ended.
- **Tray program:** after the update to 0.5.1 the old one ran until the next sign-in, as expected. After the update to the next version the new one took over by itself, 392 seconds after the dashboard showed the update (V46).
- **Watch-only mode ended by the PC itself, then switched on anew:** the dashboard did not say "confirmed" while the PC still blocked (V48). That it says so afterwards was not watched.
- **Only my sites, or nothing, at certain hours:** worked in all three modes, set through the server, not by clicking. Changes came within 12 seconds of the set time, and a running download was ended. Where both kinds of hours overlap, nothing opened. An allowed kind of site that closes during the hours has not been shown yet.
- **Uninstall and power cuts:** a cut while the last window was open left no program folder after the restart, and a filter installed again before that restart was not touched (V44). Browser policies of others came back on the second try of an uninstall that was cut off (V47).
- **Fault found and fixed: DNS servers typed in by hand were lost at uninstall (V52).** On 845b119 they came back in all seven cases, also after a restart: typed in with `netsh`, with PowerShell, in the Settings app, and there with DNS over HTTPS; two servers per family; a PC updated from 0.5.0; and with the network cable out.
- **Fault found and fixed: an uninstall cut off between its two services could not be finished.** Cut at exactly that moment, the filter now goes on blocking after the restart, and a second try removes everything. It needs a new recovery code when the PC was online in between, because the used one is replaced.
- **Names of a home or office network** (a small DNS server on another PC, typed into the VM):
  - `nas.lan`, two names under the office's own ending, and a made-up name that only that server knew opened, also after a restart. An answer with a public address was refused, and a blocked site stayed blocked although the server gave it a private address.
  - With "only sites on my list", such names open only when they are on the list.
  - A name with a private IPv4 and a public IPv6 address opened (V40).
  - In the recorded traffic, the home and office names did not go to public DNS servers, except an office name with a public address and names of no known network, as documented. The recording ended before the restart.
  - Not shown: a one-word name such as `printer`.
- **Not finished when this was written:** programs that get around the filter, another program on the DNS port, "Work tools", an update that loses its lists, and changed release files.

The VM stood still several times, once for 34 minutes. Results from those times were thrown away and the steps repeated.

### Run P: 0.5.1 and Microsoft Defender (2026-12-24)

Windows 11 VM with Defender as Windows sets it, its cloud reached, signatures 1.467.152.0. Builds: test builds of 2d2672f and efe8e20, the files built by GitHub from 22069a9, and the repaired ones from f8f68ea.

- **Programs that get around the filter:** v2ray, Xray, sing-box, Clash and v2rayN were closed, also under another file name (V36).
- **Update from the published 0.5.0 to the files of 22069a9:** two of two went through, once followed by a restart. The PC reached the live server and went on blocking.
- **Windows crash during an update:** cut while the programs were being replaced and while the new ones were being checked. The PC filtered again after both.
- **Detections in first installs by hand** on a clean Windows, counted until 5 minutes after the install:

| Installed | Installs | Detected |
|---|---|---|
| Published 0.5.0 | 4 | 1 |
| 0.5.1, a test build of 95661fc that downloads its programs like a real PC | 3 | 1 |
| 0.5.1 programs put in place by a test helper (22069a9, f8f68ea, 95661fc) | 8 | 3 |
| Setup of 22069a9, which installs the published 0.5.0 programs | 3 | 0 |

  These numbers are too small to say which version is hit more often. Names: "Trojan:Win32/Bearfoos.A!ml" three times, "Behavior:Win32/Persistence.A!ml" once, one not recorded.
- **What a detection does:** Defender removed the setup file, the uninstaller, its Start menu entry and its entry in Windows Settings. The filter went on blocking. On that PC the 0.5.0 setup could not be downloaded again in Edge ("Couldn't download - Download error"). On a clean PC it could.
- **Fault found and fixed: such a PC could not update or be uninstalled in the normal way (V55).** With the files of f8f68ea the update went through on the PC that had been hit. The uninstaller and both entries were back, and an uninstall from Windows Settings with a normal code left nothing behind. No detection from the update until 5 minutes after the uninstall. This was one run, and a script put the files in place: the download by the 0.5.0 agent was not part of it.
- **An update that is cut off on such a PC** (Windows crash while the programs were being replaced, files of f8f68ea): 0.5.0 came back by itself and filtered. The uninstaller was back and worked. Its two entries come back only after an update that succeeds.
- **The published 0.4.0 setup with `/uninstall`** also removed the filter from that PC, but it leaves the policy that makes browsers install the 0.5.0 extension. The setup of f8f68ea, started with `/uninstall` afterwards, took it away in Chrome, Edge, Brave, Vivaldi and Opera.
- **Fault found and fixed: a detection could leave the PC without a filter (V71).** Setup of f8f68ea copied itself a second time before it made the services of the filter, and Defender stopped it there. With 95661fc there were two more detections. Both times the filter was already running, for 4 and 5 seconds, and went on blocking.
- **Fault found and fixed: an install that broke off could not be done again after a restart (V72).** With 95661fc it finished on that PC with the same activation key, the filter blocked, and it could be uninstalled. The published 0.5.0 finishes it too, but only after the tray program is ended by hand.

A detection before the services exist is still possible, in a short time during the install.

### Run Q: the last builds of 0.5.1 (2026-12-25)

Windows 11 VM, signatures 1.467.152.0, mostly test builds with the test key and a local test server. The published files are from 37142d7. Install and uninstall were last changed in 6513728, updates in 37142d7.

- **Install, restart, blocking and uninstall** with the published files: everything passed on 2026-12-25, 10:23 to 10:40. Both services ran after a restart, a gambling site was blocked, and the uninstall ended with "Filter removed" at the first try. Only an empty Start menu folder was left. No detection until 5 minutes after the uninstall. A helper put the programs in place, because GitHub still offered 0.5.0.
- **Fault found and fixed: an uninstall could fail when Windows started the filter again at the same moment (V74).** Before: an error window, once also after "Retry". With 6513728 it ended with "Filter removed" at the first try in two of two runs, DNS was normal and nothing was left. A script started the agent in these runs, not Windows.
- **Fault found and fixed: an update ended midway by Defender kept the PC from every later update (V75).** Before: refused in two of two runs, also after a restart. With 37142d7, setup was ended at three moments: right before the first file was replaced, right after the new filter had started, and while the filter was stopped. Filter and internet went on or were back after 10 seconds without a restart, and the next update was installed each time. The last moment was imitated by a script.
- **Fault found and fixed: a setup file that Defender blocks stopped every update (V76).** Seen on a PC that Defender itself had hit; the files were still blocked after 10 minutes without any test touching them. With 37142d7 the update was installed on that PC, and setup, uninstaller and entries were there again.
- **Changed releases are refused** (37142d7): one changed byte in the agent, a changed `update.json`, a missing signature, a changed or missing site list, and a program changed in the update folder after the agent had checked it. The PC stayed on its version and went on blocking. In the first three cases only the version and blocking were looked at, not the files.
- **Updates** (37142d7): a normal one took 214 seconds and was fine after a restart. After a Windows crash while files were being replaced the old version came back. After a power-off during the check the new version was complete. A version that does not work was undone after 271 seconds, and after 275 seconds on a PC without a setup file. No detection in these five runs.
- **Defender** hit some more installs and updates in this night. The filter went on working each time.

- **The published 0.5.1, downloaded from GitHub** (after publishing, Defender on, no detection in any of the four):

| PC | Result |
|---|---|
| 0.5.0, uninstaller taken by Defender | Updated by itself in about 8 minutes, the uninstaller was back, uninstall complete |
| Set up with the 0.4.0 file, 0.5.0 programs | Updated by itself in about 8 minutes, its uninstaller took a recovery code, uninstall complete |
| 0.5.0, DNS servers typed in by hand | Updated by itself in about 8 minutes, its own servers were back after the uninstall. Before the uninstall the whole VM hung and was reset; the cause is not known |
| Clean Windows, setup downloaded with Edge | Last screen "Installation Complete! This device is now protected.", blocking worked, uninstall complete. Setup opened behind the browser window (V80) |

- **The rest of 0.5.1** (test build of 37142d7, after publishing):
  - After each of three refused releases the programs were the old ones, compared by hash.
  - An update went through with setup's file, `finish.exe`, both, or the downloaded setup held open by another program. A file that was held open kept its old version. Whether the next update replaces it was not tried.
  - **Work tools:** with the switch on, OpenVPN and WireGuard ran, TCP 1194 and 22 were reached, and a name from a DNS policy rule was found. With it off, all of that was closed. No real VPN was used.
  - **DNS port:** another program that took it was closed, the filter got the port back, also during an update, and the dashboard showed the attempt. A program that runs as SYSTEM kept the port for about 90 seconds, until the test ended it. Sites stayed blocked, but the status page showed no problem (V82).
  - **Hours** with allowed kinds of sites opened and closed as set.
  - A scan by hand of the 46 published files found nothing.
  - **Gap found:** a site that is blocked only because its name leads to a blocked one was closed by name at once, but its address could still be reached (V81).
  - **Not shown:** that an update is undone when the new version cannot read a list. The PC had fetched the damaged list again within 8 seconds and was fine.

Not shown: a power-off while files are being replaced (only a Windows crash), and an uninstall in which the filter comes back and stays.

### Run R: 0.5.2 before publishing (2026-12-26 and 27)

Windows 11 VM, test builds with the test key and a local test server. The programs' last change was a fix found in this run (V90). Unless it says "last build", a result is from the build before that fix.

- **Install and update** (last build): a new install of 0.5.2 and the update from it to a newer test version worked, and the PC kept its place on the dashboard.
- **"Only installed programs can go online":**
  - An unapproved program got no TCP, UDP or ping, no home network and no other program on the PC. With the switch off everything was open.
  - An allowed program got online about 2 to 4 seconds after each start, also 30 seconds, 2 minutes and 5 minutes after a restart. In five series it was online in 28 of 30, 28 of 30, 48 of 50, 58 of 60 and 10 of 10 tries.
  - After a change of the settings an allowed program got online again.
  - A second program with the same name in other letters, in a folder that tells them apart, was refused and reported (V88).
  - Edge, Chrome 159 and Firefox 162 opened allowed sites and not the blocked ones. None asked about other apps.
  - WhatsApp was refused and listed, and went online after it was allowed.
  - Printing: a raw print job reached a listener with the switch on and off. No real printer was used.
- **The agent was ended by force:** the 6 blocking rules and 206 rules for programs stayed. A new agent ran after 4.5 seconds, and names failed for about 6.5 seconds. An unapproved program got through in 0 of 140 tries. A program that goes on using an address without looking up its name again stays offline until it does.
- **Tunnel programs:** v2ray was closed after 0.9 to 2.9 seconds, also when moved or shared for reading only.
- **Fault found and fixed: a tunnel program with locked contents stayed open (V90).** Before: open in three of three runs. Last build: closed after about 10 seconds and reported in three of three, and the same with the whole file locked. A harmless program that was locked for a few seconds stayed open, and so did a locked one that an administrator had installed.
- **Defender:** no detection.
- **Seen once, cause unknown:** right after a hard reset of the VM an allowed program was refused 6 of 6 times. It did not happen again.
- **Windows in the VM froze three times, and once without the filter.** On December 25 with the published 0.5.1, and twice on December 27: with 0.5.2, one minute after the start, and before any filter was installed. Each time the two processors stood at the same two places in the Windows kernel. It looks like the open fault in VirtualBox 7.2.24 that someone else reported ([issue 1068](https://github.com/VirtualBox/virtualbox/issues/1068)). Whether the filter makes it more frequent is not known.

- **Watch-only mode** (last build), with programs that a standard user started on the desktop: an unapproved program went online and was listed as "would be kept offline", a renamed v2ray also as "would be closed". An allowed program was not listed. With watch-only off, the first was refused and the second closed.
- **Full Internet Block** (last build): an unlisted program was closed. A listed one that an administrator had installed stayed open.
- **A standard user** (last build) could not change DNS, the hosts file, the services, the filter's files or the clock. No other DNS server gave an address. A blocked site never opened in 120 seconds while example.com stayed up.
- **Many programs at once** (last build): while 80 programs were being started, a change on the dashboard reached the PC after 15 seconds. **How fast Edge starts meanwhile is not known:** every measurement so far ran while the PC that runs the VM was too busy (84 to 99% on December 27), so none of them counts.
- **Speed** (last build, 2 processors and 4 GB): the agent used 0.7 to 1% of one core and about 103 MB at rest. A page opened in 0.23 seconds with the switch on and 0.24 with it off.

- **How long an address stays open** (last build, a run of 5 hours): seven addresses were looked up once. The unused ones lost their permit 4 hours later. Tries after 4:10, 4:30 and 5:00 hours were refused, and open again right after a new lookup. One that was used after 1 hour kept its permit until 5:02. An address that was never looked up was refused.
- **Long downloads** (same run): two of 3.9 GB each ran for 5 hours on their first connection. New connections to both addresses still opened then.
- The run was ended after 5 hours and 5 minutes from outside, because the drive of the PC that runs the VM was nearly full.
- **20 refused programs at once** (last build): all 20 were running in each of three measurements of 91 seconds. Of 3,648 tries none got online. The agent's memory went from 94 to 96 MB. Its processor use stayed at about 2% of one core, but the PC that runs the VM was busy, so that is not an exact figure.
- **The VM was saved for 10 minutes and resumed** (last build): both services ran when first looked at after 24 seconds. Edge showed a page after 54 seconds, a blocked site showed our page after 55, and an unapproved program was refused after 67.
- **An administrator deletes one of our firewall rules** (last build). Each rule came back by itself, after 11 to 27 seconds, and the dashboard showed each repair. **Until then that one gap is open:**
  - Without the outgoing IPv4 rule for programs, an unapproved program was online for 6 to 21 seconds, in 3 of 3 tries, and refused again afterwards.
  - Without the outgoing IPv4 rule for addresses, an address that was never looked up was open, in 2 of 2 tries, and refused again afterwards.
  - The other rules for programs came back too. Whether something got through meanwhile was not measured. Deleting a rule again and again was not tried.

- **Sites opened on request** (last build). The request was sent the way the block page sends it, and approved the way the dashboard does, both without a click:
  - The block page offered 15 minutes, 1 hour, 1 day, 1 week and Always.
  - 15 minutes: open after 23 seconds. It closed about 8 seconds after the end, and a running download was cut.
  - Always: open after 30 seconds and still open 14 minutes later.
  - "Close now" on a site opened for 1 hour: closed after 30 seconds.
  - 15 minutes again, with the network cable off from 4 minutes before the end until 4 minutes after it, and the clock set back 1 hour by an administrator: 9 seconds after the end the filter called the site blocked and its address was closed, with the cable still off. It stayed closed when the cable was back.
  - The ends of 1 hour, 1 day and 1 week were not waited for. "Open until" was read on the server, not on the page.
  - 15 minutes with a restart of Windows without internet: still open before the end, closed 4 seconds after it. The same with the clock set back 1 hour just before the restart: closed 118 seconds after the end, because the time the PC was off is not counted. Several such restarts in a row were not tried.
- **Hidden site names** (last build): three names that publish keys for them (ECH) came back without keys through the filter.
- **OpenVPN 2.7.10 and WireGuard 1.1.1 without signature and under other names** (last build): both closed with "Work tools" off and left running with it on. No VPN connection was made.

Not tested: sleep and wake (the VM cannot sleep), Office, a game with anti-cheat, backup programs, a second antivirus, Teams and Zoom, a hotspot, IKEv2, a real printer, a real network share, IPv6 to the internet, Windows 10, how fast a browser or a call recovers after the agent was ended, and a start by a short 8.3 path.

### Run S: the final files of 0.5.2 (2026-12-27)

The files built on GitHub from `9de8065`, with the live server, in the Windows 11 VM. The PC that runs the VM was very busy, so times are not exact.

- **Setup before the release:** started on a clean PC it installed 0.5.1, because it takes the other programs from the newest published release. So a new install of the final files could only be tried after publishing.
- **Update from the published 0.5.1:** done after 82 and 94 seconds in two tries. An unknown address was closed in every look. In the first try new names and pages failed in one look, for 20 seconds at most. In the second the filter gave no answer for a blocked site in one look, for 18 seconds at most.
- **Fault found, fixed on the server (V91):** the new switch, set in the database while 0.5.1 ran, stayed off after the update until another setting was changed.
- **"Only installed programs can go online":** a standard user's own program was never online in 5 rounds of 14 to 24 tries. A signed program was refused before it was allowed, and online in 28 of 30 tries afterwards.
- **Pause:** a wrong PIN was refused, the right one opened a blocked site, and it was blocked again after "resume".
- **A site for 15 minutes:** open 29 seconds after the approval, still open after 13 minutes, closed 14 seconds after its end. Edge then showed our page. The approval was written into the database, not clicked.
- **Uninstall:** gone 66 seconds after the code. No service, program or data was left, DNS was as before and sites opened. 10 differences to the state before, none of them from the filter as far as we can tell.
- **An update that fails:** the second service of 0.5.2 was ended 6 times. Setup noticed and brought 0.5.1 back, finished after 162 seconds. Blocking worked, and no rule of 0.5.2 kept a program offline. In 141 looks pages and new names never failed; the answer for a blocked site was missing once, for 26 seconds at most.
- **Microsoft Defender:** nothing about our files. Four entries "Behavior:Win32/PFAppMultiStepRem.A" named VBoxService.exe, which carries the commands of our tests into the VM. They came around the uninstall. The likely cause are those commands; that is not proven.

After publishing, with the public files:

- **New install:** setup was downloaded with Edge from the public address. All four programs were those of 0.5.2, blocked sites were blocked before and after a restart, and a standard user's own program was never online in 25 and 19 tries. The switch stayed on.
- **Uninstall, with no command of our tests running in the VM:** nothing was left but an empty folder in the Start menu (V94), which another uninstall did remove. Microsoft Defender reported nothing. That fits the likely cause named above, but it was one run.
- **Update by the PC's own download from the published 0.5.1:** 0.5.2 ran about 80 seconds after the PC reported the update. The update was asked for; the look every 6 hours was not waited for.
- **V91 is fixed:** the switch, set while 0.5.1 ran, was on by itself after the update.
- **A site for 15 minutes, approved before the update:** open after the update, and closed 11 seconds after its end with the network cable off. It stayed closed when the cable was back.
- **Not measured:** how fast Edge opens pages, because the PC that runs the VM was too busy.

### Category lists, measured (2026-12-24)

Measured on a development PC with `tests/lists/measure.mjs`, which uses the filter's rule: a listed name also covers every name below it. Not measured in a VM or a browser. "Before" is a set of lists built that day with the sources of 0.5.0, "after" one built with the new sources. Neither is published yet.

- **Test sets** (`tests/lists/`, each file names its source): registers of gambling regulators, the New Jersey register of cannabis shops, and websites of the articles in Wikipedia categories (addresses from Wikidata). None of them was copied into our lists. Names of a test set can still be on a public source by themselves.
- Sites whose name has no address any more were left out (not checked for Adult), and sites that are something else were taken out by hand before anything was matched. The names for Adult are stored as hashes.
- **Outside test:** it counted 8 of 37 New Jersey sites on the lists of 0.4.0. The regulator's page now gives 34 different names.

| List | Test set | Matched before | Matched after | Names before | Names after | Size after |
|---|---|---|---|---|---|---|
| adult | Wikipedia | 73 of 83 (88%) | 76 of 83 (92%) | 555092 | 621237 | 10.5 MB |
| gambling | New Jersey, licensed | 5 of 34 (15%) | 23 of 34 (68%) | 6759 | 156745 | 2.8 MB |
|  | Ontario, licensed | 6 of 82 (7%) | 63 of 82 (77%) |  |  |  |
|  | Pennsylvania and Michigan, licensed | 17 of 45 (38%) | 35 of 45 (78%) |  |  |  |
|  | Switzerland, blocked there as illegal | 44 of 1041 (4%) | 532 of 1041 (51%) |  |  |  |
| malware | 262 phishing addresses reported that day | 35 of 262 (13%) | 35 of 262 (13%) | 279524 | 279524 | 5.0 MB |
| drugs | New Jersey, licensed cannabis shops | 0 of 290 (0%) | 4 of 290 (1%) | 26029 | 1203 | 0.0 MB |
|  | Wikipedia | 2 of 43 (5%) | 6 of 43 (14%) |  |  |  |
| proxy | Wikipedia | 30 of 37 (81%) | 30 of 37 (81%) | 15436 | 15433 | 0.3 MB |
| dating | Wikipedia | 52 of 88 (59%) | 53 of 88 (60%) | 10549 | 10569 | 0.2 MB |
| violence | Wikipedia | 6 of 30 (20%) | 7 of 30 (23%) | 360 | 384 | 0.0 MB |
| ads | Wikipedia | 18 of 34 (53%) | 18 of 34 (53%) | 103853 | 103853 | 2.1 MB |
| ai | Wikipedia | 37 of 70 (53%) | 51 of 70 (73%) | 132 | 506 | 0.0 MB |
| alcoholtobacco | Wikipedia | 8 of 61 (13%) | 16 of 61 (26%) | 116 | 473 | 0.0 MB |
| chat | Wikipedia | 7 of 54 (13%) | 15 of 54 (28%) | 268 | 294 | 0.0 MB |
| comics | Wikipedia | 8 of 65 (12%) | 10 of 65 (15%) | 721 | 853 | 0.0 MB |
| crypto | Wikipedia | 35 of 57 (61%) | 35 of 57 (61%) | 1465 | 1440 | 0.0 MB |
| education | Wikipedia | 16 of 48 (33%) | 17 of 48 (35%) | 207 | 1894 | 0.0 MB |
| filesharing | Wikipedia | 11 of 29 (38%) | 11 of 29 (38%) | 977 | 976 | 0.0 MB |
| food | Wikipedia | 12 of 43 (28%) | 13 of 43 (30%) | 104 | 382 | 0.0 MB |
| forums | Wikipedia | 8 of 47 (17%) | 8 of 47 (17%) | 1761 | 1750 | 0.0 MB |
| gaming | Wikipedia | 77 of 91 (85%) | 77 of 91 (85%) | 33741 | 33642 | 0.6 MB |
| gossip | Wikipedia | 16 of 46 (35%) | 16 of 46 (35%) | 663 | 662 | 0.0 MB |
| health | Wikipedia | 13 of 44 (30%) | 19 of 44 (43%) | 95 | 2149 | 0.0 MB |
| jobs | Wikipedia | 17 of 41 (41%) | 17 of 41 (41%) | 60799 | 60831 | 1.2 MB |
| money | Wikipedia | 9 of 50 (18%) | 16 of 50 (32%) | 7148 | 7960 | 0.1 MB |
| music | Wikipedia | 40 of 65 (62%) | 44 of 65 (68%) | 633 | 729 | 0.0 MB |
| news | Wikipedia | 6 of 47 (13%) | 7 of 47 (15%) | 4734 | 5349 | 0.1 MB |
| piracy | Wikipedia | 14 of 26 (54%) | 14 of 26 (54%) | 64444 | 64444 | 1.3 MB |
| religion | Wikipedia | 13 of 37 (35%) | 23 of 37 (62%) | 192 | 1404 | 0.0 MB |
| remotecontrol | Wikipedia | 16 of 27 (59%) | 16 of 27 (59%) | 181 | 181 | 0.0 MB |
| shopping | Wikipedia | 10 of 42 (24%) | 11 of 42 (26%) | 37025 | 39477 | 0.7 MB |
| socialmedia | Wikipedia | 10 of 73 (14%) | 42 of 73 (58%) | 3808 | 9113 | 0.1 MB |
| sports | Wikipedia | 10 of 52 (19%) | 25 of 52 (48%) | 2447 | 4137 | 0.1 MB |
| travel | Wikipedia | 8 of 45 (18%) | 11 of 45 (24%) | 125 | 547 | 0.0 MB |
| videos | Wikipedia | 68 of 119 (57%) | 68 of 119 (57%) | 3755 | 3656 | 0.1 MB |
| weapons | Wikipedia | 10 of 60 (17%) | 15 of 60 (25%) | 96 | 262 | 0.0 MB |
| webmail | Wikipedia | 19 of 22 (86%) | 19 of 22 (86%) | 444 | 444 | 0.0 MB |

Short links and Astrology have no test set: too few sites with an article.

**Wrong blocks**

| Check | Before | After |
|---|---|---|
| 383 everyday sites (`tests/lists/allow.txt`), blocked by the seven basic kinds | 2: drugs.com and rxlist.com, under Drugs | 0 |
| The 5,000 most visited sites (Tranco N4ZGW, 2026-12-23), wrong ones found by hand in the seven basic kinds | 13: seven under Dating (Eventbrite, Meetup and Mailchimp's list-manage.com among them), four under Adult, one each under Proxy and Violence | None of these 13: they were taken out by name because of this check |

The UT1 list of drug sites also held help for addicts, such as Cocaine Anonymous, and the Parkinson's Foundation. 45 such names are now taken out. The build stops if a basic kind blocks one of the 383 sites.

**Memory** (`agent/examples/list_memory.rs`: loads the files with the agent's code in a program of its own, three runs with the same result. The agent itself was not run)

| Lists | Before | After |
|---|---|---|
| The seven basic ones | 74 MB | 86 MB |
| All 36 | 101 MB | 115 MB |

While settings or lists are loaded anew, the old and the new set are there together, so it is twice that for a moment.

**Limits**

- The test sets are small and lean to English and to sites known enough for an article. They say little about unknown sites.
- **Malware:** 35 of 262 addresses that OpenPhish reported within the day were on the list. Lists reach PCs only with a release, so in daily use it will be fewer.
- **Drugs, Violence and Chat stay weak**, Weapons, Alcohol and tobacco, Comics, News, Forums, Travel, Shopping and Food too. Dating did not get better.
- Some sites among the top 5,000 are a matter of opinion and stay blocked, such as Tailscale and DNS providers under Proxy, and `mybluehost.me`, which holds new sites of many people, under Malware.
- The test sets and the lists are from one day. The numbers change with every build.

## Gap list (2026-12-24, updated for 0.5.0)

### 1. Install
- No code signing anywhere. The installer and all programs are unsigned, so Windows may warn. Needs a certificate.

### 2. Dashboard control
- The server and dashboard are live since 2026-12-23. A PC in the VM syncs with them (run N). No PC in daily use does yet.
- PCs installed before 0.4.0 have no device token and must be activated again.

### 3. Tamper resistance
- An allowed site on the same address as a blocked one opens that address to programs that ask for it directly.
- Safe Mode with Networking, the process monitor and the proxy guard are part of the 0.4.0 VM run, which is not finished.

### 4. Uninstall
- DNS servers typed in by hand are lost when 0.4.0 or 0.5.0 is removed. Fixed in 0.5.1 (run O).
- Uninstall needs the server. From 0.5.0 a PC that was removed from the list can still get a code. One that was deleted for good cannot.

### 5. Self-update
- Changed release files are refused on a PC (run Q).
- A version that does not work stops new lookups for about a minute (run L).
- Signed category lists are published: the v0.4.0 release carries `lists.json`, its signature and 13 list files. A PC checks the signature before using them.

### 6. Product
- No feature has been proven on Windows 10.
- Full Internet Block was tested in a VM (run M), not with a real printer, WiFi or Office.
- The browser extension has not been seen to install by itself in any browser.

## Fixed

- 2026-12-23: a PC with "Allowed sites only" on, or with GitHub blocked, could never update, because the agent looked up its own downloads through the filter. It now asks the DNS servers itself. Covered by a test against GitHub, not yet by a VM run.
- 2026-12-23: Tor under another name with the Snowflake option connected and opened a blocked site in the VM. Tor is now recognised by what is inside its files.
- 2026-12-23: installing could replace another product's browser extension policy. Other entries are now kept, on install and uninstall.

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
- 2026-12-23: the full gambling list was not downloaded for the first 24 hours, because the installer's 10-site starter file looked freshly downloaded. The Drugs and Proxy categories were on by default but had no list.
- 2026-12-23: 9 of 13 encrypted DNS services tested from a non-admin account got past the filter. They are now blocked by name.
- 2026-12-23: setup sometimes stopped with "service is already running" because the watchdog had started the agent first. That left no way to uninstall, and Retry failed because the activation key was already used.
- 2026-12-23: every normal shutdown put the old DNS back and deleted the firewall rules, so Safe Mode would have been unfiltered. Protection now stays until uninstall.
- 2026-12-23: uninstall turned on WSL, Hyper-V and Windows Sandbox even on PCs that never had them.

## Corrections to the v0.3.0 test report (`screenshots/README.md`)

That report says all 12 tests passed. These results do not support that:

- Tests 7 to 10 and 12 checked API responses only. Nothing was shown to reach the PC.
- Test 11 removed the services by hand with an elevated script that also killed the processes. It did not test a product uninstall.
- Test 4 passed only after the VC++ runtime was installed by hand.
- `bet365.com` and `draftkings.com` are listed as missing from the gambling list, but both were blocked during the test.

## CI

`.github/workflows/ci.yml` runs on every push, except when only `.md` files or `docs/` changed. All three jobs must pass before a release: Windows (lints, tests, build), the browser extension, and the server with the dashboard in a real Chrome.
