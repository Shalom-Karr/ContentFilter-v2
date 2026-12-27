# Issues

Fixable problems only. Each gets fixed, tested, then marked done with the commit. Things that cannot be fixed in this repo (a code-signing certificate, browser-store signing, real-hardware and soak testing, an outside security review) are tracked in `UNFIXABLE.md` in the private repo, not here.

Status: **TODO** · **DOING** · **DONE** (commit) · **WON'T** (with reason, kept only if someone might expect it fixed).

## Server / API

| # | Issue | Status |
|---|---|---|
| S1 | Dashboard token sat in localStorage and a readable cookie, never expired on sign-out or password change | DONE 9acba5f (HttpOnly session cookie + sessions table) |
| S2 | No CSRF protection; open CORS let any site call the API | DONE 9acba5f (X-Filter-Dashboard header + Origin check, CORS removed) |
| S3 | Hand-rolled JWT | DONE 9acba5f (removed with S1) |
| S4 | PBKDF2 only 100k rounds | DONE 9acba5f (600k by chaining 6 calls; old hashes renewed at sign-in) |
| S5 | Device IDs made in the browser | DONE 9acba5f (server makes them) |
| S6 | Resend/forgot could flood the mail free tier | DONE 9acba5f (50/day cap on password-free mail) |
| S7 | Repeated owner-check code in 7 handlers | DONE 9acba5f (shared ownDevice) |
| S8 | Uninstall code generator had modulo bias | DONE 9acba5f (shared unbiased randomCode) |
| S9 | Partners "Devices" column hardcoded `--` | DONE 9acba5f (device_count from a subquery) |
| S10 | Log type filter only client-side on one page | DONE 9acba5f (server filter + paging + X-Total-Count) |
| S11 | Page serving redirected .html, two code paths | DONE 9acba5f. One `page()` router, every address tested |
| S12 | Dead `deviceEnrolledEmail` | DONE 9acba5f (removed) |
| S13 | No dashboard tests | DONE. Page scripts in a small harness, and the real pages in Chrome against the real server |

## Dashboard

| # | Issue | Status |
|---|---|---|
| D1 | Token in localStorage; awaiting.html logout did not clear it | DONE 264160d |
| D2 | Inline `<script>`, `document.write`, inline on* handlers (breaks a strict CSP) | DONE 264160d |
| D3 | Two login UIs (login.html, account.html) | DONE 264160d |
| D4 | "Resend code" said "Code sent!" even on failure | DONE 767ee5c (account.html), 264160d (login.html) |
| D5 | Toasts "Partner denyd" / "suspendd" | DONE 264160d |
| D6 | PIN toggles "whitelist"/"uninstall" did nothing | DONE 9acba5f server-side (only `pause` kept), 2dd03c0 in the UI |
| D7 | Work-tools and strict-UDP switches need a UI | DONE 264160d |
| D8 | Setup page said "filtering is active" once the key was used, before anything was installed; "Filter on" for offline PCs | DONE, 2 tests |
| D9 | Two settings saved at the same moment: both succeed, one is lost | DONE, 2 tests. Settings carry a revision; the loser repeats its change on the newer settings |

## Agent / PC

| # | Issue | Status |
|---|---|---|
| A1 | Admin could stop/disable/delete the services | DOING. PROOF Run J: stop, disable, delete and new rights denied, all killed processes recover, and no blocked site opens meanwhile. GAP: after taking ownership an administrator can list, read and write the data folder and disable both services. That cannot be prevented without a driver; it is described as a limit |
| A2 | Integrity check only logged a changed binary | DOING. Merged, unit tests only. Not run in the VM yet (5c13482) |
| A3 | Heartbeat manual-reset events never reset | DOING. Merged, unit tests only. Not run in the VM yet (5c13482) |
| A4 | No rollback if power is lost mid-update | DOING. Merged, unit tests only. Not run in the VM yet (8aaeda7) |
| A5 | Config key derived from readable serials | DOING. Merged, unit tests only. Not run in the VM yet |
| A6 | Everything polled where Windows has change notifications | DOING. Merged, unit tests only. Not run in the VM yet. Processes, firewall and hosts file are still polled, reasons in architecture.md |
| A7 | UDP open on ports other than 443 | DOING. Merged, unit tests only. Not run in the VM yet. Per-PC switch "Block unknown calls" |
| A8 | SSH/IKEv2/L2TP blocked for everyone, no work-tools switch | DOING. Merged, unit tests only. Not run in the VM yet. Per-PC switch "Work tools" |
| A9 | Seed malware list blocked security-research sites | DOING. List removed. PCs keep the old one until new signed lists are published |
| A11 | Killing the agent opened every address known to a program until it ran again | DONE. PROOF Run J: a blocked site opened by address 57 of 57 times before and 0 of 57 after |
| A12 | Nobody was told when the filter was killed | DONE. Watchdog notes it, dashboard alert after 3 in 5 minutes, 5 tests, seen in PROOF Run J |
| A10 | Installer is one 1,523-line main.rs | DOING. Activation, Windows features, health check and browser policies have their own files. The rest is still in main.rs |

## Extension

| # | Issue | Status |
|---|---|---|
| E1 | Package was CRX2 with a wrongly computed ID | DONE acb46c9 |
| E2 | background.js computed an unused domain, called localhost every page load | DONE acb46c9 |
| E3 | "Request Unblock" enabled on sites not blocked | DONE acb46c9 |
| E4 | Description promised per-tab status it did not give | DONE acb46c9 |

## Docs / repo

| # | Issue | Status |
|---|---|---|
| R1 | architecture.md said sync every 2 min and every 30 s | DONE. The text says every 30 seconds |
| R2 | Comparison table: "21 DoH providers", "2-5 MB memory", never measured | DONE 22c81ed |
| R3 | test.md skips Test 20, stale tray/table items | DONE. Tests renumbered 1 to 25. The tray steps have not been walked through again |
| R4 | WiX stub in installer/ unused | DONE. Removed |
| R5 | .gitignore carries go.sum/bin/obj (no Go here) | DONE |
| R6 | 54 screenshots incl. cleared.png/2/3, many unused | DONE. Pictures removed, the withdrawn report is named in PROOF |
| R7 | CI has no clippy/fmt/audit; artifact named "unsigned-…" | DOING. Clippy runs in CI with warnings as errors. No `cargo fmt` check and no dependency audit yet |

## From the 2026-12-23 PROOF audit (second reviewer)

| # | Issue | Status |
|---|---|---|
| P1 | Agent offline/initial categories were the old 5, not the server's 7 (no Dating/Violence) | DONE 1 test ties the lists together |
| P2 | CHANGELOG said update outage "a few seconds"; VM showed 7 failed lookups 8-11 s after the request on a normal update, and about 3 min without lookups on a failed version | DONE wording matched to the saved log (PROOF run G). Still open: the 3-minute outage itself, and no output shows the rollback |
| P3 | PROOF said "signed lists not published yet"; they are in v0.4.0 | DONE |
| P4 | PROOF "21 attempts" no longer matches kid.ps1 (24 lines) | DONE. Number dropped |
| P5 | No VM output saved; every Run A-E is an assertion beside a script | DOING. Two outputs are saved in the private repo under tests/vm/results/ (PROOF runs F and G). Runs A-E have none, and no output records its build |
| P6 | No PROOF entry for the release build, a fresh public-download install, or any 0.5.0 feature on a PC | DONE. PROOF runs M and N: 0.5.0 as a test build, and the published files against the live server |
| P7 | Live server runs only auth-fix-1; the challenge fix is not live | DONE. The live server runs 0.5.0 since 2026-12-24, with migrations 0001 to 0011 |
| P8 | Empty v0.3.0 release published 42 s after v0.4.0 | CLOSED, on purpose: the release page says that no programs are attached, why, and to use 0.4.0. The latest release is 0.4.0 |
| P9 | "6 of 7 failed on old code", not "5 of 6" (commit 767ee5c message) | WON'T commit message is pushed and immutable; PROOF will state 6 of 7 |

## Work-order item 5 details still open

| # | Issue | Status |
|---|---|---|
| W5a | Registry guard logs spam | DONE in the agent cleanup merge. Unit tests only |
| W5b | Local CA key/cert limits and cache | DONE in the agent cleanup merge. Unit tests only |
| W5c | Category order not stable | DONE in the agent cleanup merge. Unit tests only |
| W5d | DoH blocklist IPv4-only | DONE in the agent cleanup merge. Unit tests only |
| W5e | Dead code and duplication in the agent | DONE, for 0.5.1. The compiler was asked with everything in the agent made private. Four unused functions and a set of unused names are gone. `DnsServer::new` is also unused and stays for now. The few repeated blocks are 3 to 5 lines each and stay |
| W5f | Shell-outs to reg.exe/sc.exe/icacls instead of APIs | PARTLY, for 0.5.1. `reg` is gone, and whether a service has stopped is asked through the API: 4 tests, 2 of them fail before. The other programs stay, with the reason for each in `docs/architecture.md`. VM: install, update and uninstall |

## From the outside review of bec175d (60 findings)

Tests: "before" is the new test on commit 4e3eaa4, where 25 of the 53 server and page tests failed. "VM" means it has not been seen on a PC yet.

| # | Finding | Status |
|---|---|---|
| V1 | 1 to 7, 13 to 17, 22 to 29, 34 to 39, 41 to 43, 47 to 50: answers and settings of one PC under another, removal, status, lists, approvals, setup, presets, keyboard, paging | DONE, tests in `browser.test.mjs` and `device-link.test.mjs` |
| V2 | 9, 10, 33: an update counts only when the new version blocks, and going back only when the old one does | DOING. Unit tests. VM |
| V3 | 11, 32: Windows features named first, checked after, restored | DOING. Unit tests. VM |
| V4 | 12: browser policies put back on uninstall | DOING. Unit tests. VM |
| V5 | 30, 31: setup can go on with a used key, and says only what it saw | DOING. Unit tests. VM |
| V6 | 18 to 21: the PC reports pause and problems, retries a failed save, recovers damaged settings | DOING. Unit tests. VM |
| V7 | 40, 44 to 46, 51: events once, refused reports kept, commands behind a restart, lost events counted, extension says "not known" | DOING. Unit tests. VM |
| V8 | 52, 55, 56: documents that said something else than the program | DONE |
| V9 | 53, 54: the acceptance points that have never been run on a PC, and Windows 10 | TODO. Windows 11 first |
| V10 | 57, 58: tests that could not fail | DONE. The harness finds only elements that exist, and a real browser runs in CI |
| V11 | 59: installer in one file | See A10 |
| V13 | 8: a broken update stopped new lookups for about three minutes, and no output shows the old version coming back | DONE. Seen in the VM on 86d7ef4: 67 seconds without new lookups (the limit is 2 minutes), the old version came back and the dashboard named it |
| V14 | Owners could be denied, suspended or activated through the partner routes; suspend and activate left no audit entry | DONE, 1 test that fails before |
| V15 | No limit on site requests and event uploads of one PC | DONE, 1 test that fails before. There is no limit on uploads per hour |
| V16 | Wrong PIN tries were forgotten when the PC restarted | DOING. 1 test that fails before. VM: a real restart |
| V17 | The saved DNS servers were deleted even when putting them back failed | DONE, 1 test that fails before |
| V19 | Second look at the fixes: planted files, old settings before a new activation, a faked status, other products' proxy policies, setup run twice, ports taken at the start | DOING. A unit test for each that fails before. VM |
| V20 | Not checked who owns DNS port 53 during an update; setup closed in its very last step can leave the tray entry or extension missing | DONE, seen in the VM (run Q). For a program that runs as SYSTEM see V82 |
| V18 | Checked and not a fault: the list of banks loads (it is in the signed release, and without it no page is read); a website cannot point its own name at this PC, because such answers are refused and tested; a new key for each block page certificate costs little and nothing is kept | WON'T |
| V21 | Setup, which runs with full rights, could be made to delete files outside the data folder by swapping a planted folder for a link while it cleaned up | DONE, 1 test. The old way of cleaning up fails it. Never released. VM |
| V22 | Default lists blocked Google Tag Manager, DoubleClick and Google Analytics | DONE for the lists, which are published with 0.5.0. 1 test, and a check before publishing |
| V23 | If the agent is broken there is no internet, so the uninstall code cannot be checked | FIXED in code with tests: a recovery code per PC. VM |
| V24 | Names that only an office's own DNS server knows do not open | FIXED in code with tests. Still to check in the VM with a real network server |
| V25 | Page mirrors (translate.goog, web.archive.org) show blocked sites; three search engines have no safe search | FIXED in code with tests. The mirrors reach PCs with the next signed lists. Still to check in the VM that explicit results are hidden, Startpage first |
| V26 | An allowed site on the same address as a blocked one opens that address | DOING. Looking at reading the site name from the connection, without a driver |
| V27 | The watchdog trusts the agent file it finds when it starts. Changing it needs an administrator or another boot disk | Looked at for 0.5.1, nothing changed. A check has no right copy to put back, and whoever can change the agent can change the watchdog too. The reasons are in `docs/architecture.md`, "File integrity" |
| V28 | Setup says "filtering is active" for a PC that reported a missing firewall. The PC's own page says it rightly | FIXED, 1 browser test that fails before |
| V29 | Office names are asked at public servers first, so they leave the office; DNS servers typed in by hand are not used for them | DONE in code, tests pass. VM check with a domain or VPN still to do |
| V30 | A blocked site under an allowed one (`games.school.example` under `school.example`) opens | FIXED: the closer name wins. 1 test that fails before. VM |
| V31 | An update counts as good although lists are missing or settings were not saved | DONE in code with a test. Still to see in the VM. Undone when the new version cannot save its settings or cannot read lists that are on the PC, and the old one said it had no such problem. A list that is not downloaded yet does not undo an update; the dashboard names it. After an update from 0.4.0, which does not report problems, neither counts |
| V32 | Page checking reads some sign-in pages it should leave alone, such as `verified.capitalone.com` and `mychart.clevelandclinic.org` | FIXED, 1 test that fails before. A sign-in page under another name is still read, unless the manager lists it |
| V35 | No-internet hours and "Allowed sites only" stopped Windows Update, Defender's updates and the clock | FIXED, 1 test that fails before. VM |
| V36 | v2ray, sing-box and Clash are not recognised by name | DONE, seen in the VM (run P): closed, also under another file name |
| V37 | "Work tools" does not allow WireGuard and OpenVPN | DONE, seen in the VM (run Q), without a real VPN |
| V38 | No privacy policy | DONE. `/privacy`, written from the code. The owner still has to add a private contact |
| V39 | The bundled SQLite is an old version | DONE. Updated from 3.45.0 to 3.55.0. All Rust tests pass. Not looked up which known flaws reached us |
| V40 | A home name such as `nas.lan` with a public IPv6 address gets "no such name" for IPv6; it should get an empty answer | DONE. Seen in the VM (PROOF run O). A name whose IPv4 address is public still gets "no such name" |
| V41 | DNS policy table (NRPT) rules, used by some work VPNs, are blocked by the firewall | DONE, seen in the VM (run Q), without a real VPN. Only with "Work tools" on, and only for servers with a private address |
| V42 | Uninstalling leaves the window's folder `%LOCALAPPDATA%\ShalomKarr Filter` of each Windows user | DONE. Seen in the VM on 00f5c5d: no such folder was left |
| V43 | When the settings on the PC are damaged, the normal uninstall code fails with "The server could not check the code (HTTP 401)". The message should say to use the recovery code, which works then | DONE. The message now names the recovery code. Not yet seen in the VM |
| V45 | An uninstall cut off after the services were deleted could not be finished: the recovery code was refused, and the program, the data and the entry in Windows Settings stayed. Seen in the VM on 86d7ef4 | DONE. Seen in the VM on 00f5c5d: the second try removed the services, programs and data. See V47 |
| V46 | After an update the old tray program keeps running until the next sign-in | DONE. Seen in the VM (run O): 392 seconds after the update. The tray of 0.5.0 cannot do that, so the update to 0.5.1 still needs a new sign-in |
| V47 | After a power cut in the middle of an uninstall, the second try does not put back a browser proxy policy that was there before the filter and had the same value as ours. Seen in the VM with Firefox. Fix: save the collected state in the uninstall key before the clean-up, and read it on a second try | DONE. Seen in the VM (run O) |
| V48 | A PC that ended watch-only mode by itself, because our server could not be reached, blocks again. When watch-only is then switched on anew with the same settings, the dashboard says "confirmed" at once, though the PC still blocks for a moment. Seen in the VM | DONE. Seen in the VM (run O). With agent 0.5.0 the dashboard can still be a moment early, while that PC loads its lists |
| V49 | A lookup that was allowed can finish just after the rules became stricter, for example when a pause ends, and then still permits its address. Only the end of watch-only mode is checked. Found by reading the code | DONE in code with a test. Still to see in the VM |
| V50 | One set of rules per PC, not per person | LATER, on the owner's word. What it would take: [docs/per-person-rules.md](docs/per-person-rules.md) |
| V52 | DNS servers typed in by hand were lost when the filter was removed, in 0.4.0 and 0.5.0 too: the PC went to automatic DNS. The saved servers were looked up with the wrong capital letters. Seen in the VM | DONE. Seen in the VM in seven cases (run O) |
| V53 | If the power fails in the moment after an uninstall deleted its entry in Windows Settings and before it marked the last files, two unused files stay in the program folder. Nothing runs, sites open. Seen in the VM by stopping setup exactly there | TODO, low |
| V57 | An allowed name that is a CNAME of a blocked one opened the blocked site, and the firewall then permitted its address. Only answers from the network's own servers were checked. Found by an outside review | DONE in code with a test. Of 6,000 popular names the seven basic categories block none by this, and all other categories together 17, each leading to a site on their list. Seen in the VM: name and address closed, open connection cut, and it stays open when it is on the allowed list. Not visible when the DNS service hides the other name ("flattening"), or when the site forwards the traffic itself |
| V58 | DNS answers with the keys for hidden site names (ECH) were passed on. Public names with an address inside the house are passed on too | DONE in code with a test: the keys are withheld. House addresses stay allowed on purpose, see "Public names with an address inside the house" in docs/architecture.md. Seen in the VM with three names that have such keys |
| V59 | Setup installed the downloaded files of an update without checking them again after the agent had | DONE in code with 2 tests. The agent leaves the signed list beside the files, keeps setup's own file locked while it checks and starts it, and setup checks each file as it copies it. The old programs, kept for going back, have no signed list and are not checked. Seen in the VM: setup refused a file that was changed after the check, and the filter went on |
| V65 | Recovery codes, codes from emails and uninstall codes were stored as they are in the database, so a copy of it was enough to use them. Found by an outside review | DONE in code with 7 tests: keyed hash and encryption, see "Codes in the database" in docs/architecture.md. Not live yet. Backups from before still hold the old recovery codes. Open, to decide: activation keys that nobody uses do not end, and the PIN hash in the database can be tried |
| V66 | The PIN hash goes to the PC with every sync, so whoever has a PC's token can try all short PINs. Found by an outside review | New PINs need 6 digits: DONE in code with a test. The hash itself stays in the sync, WON'T: the PIN must work without internet, older versions need it there, and the token could always ask for it. Numbers under "PIN System" in docs/architecture.md |
| V70 | Ask to open a site for 15 minutes, 1 hour, 1 day, 1 week or always. The owner's request | DONE in code with tests, see "Sites opened on request" in docs/architecture.md. Seen in the VM, also without internet, after a restart and with the clock set back, see run R in PROOF.md. Open: with web page checking on, a connection that already goes through the filter's own proxy stays open until the browser or the site ends it. The same happens today when a manager closes a site |
| V54 | Microsoft Defender removed setup in the middle of an update ("Behavior:Win32/Persistence.A!ml") once in the VM. The programs are not signed, and each update made a Windows service that starts a program in the data folder. 0.5.0 does the same | OPEN. The service that finishes an update starts from the program folder now, but that did not end it. Seen in the VM with the published 0.5.0 in 1 of 4 installs by hand, with 0.5.1 in 1 of 3, and after updates (runs P and Q). Signing is put off by the owner, who sent the setup file of 0.5.0 to Microsoft on 2026-12-25. The download pages warn about it. From 0.5.1 a PC that was hit repairs itself with the next update |
| V71 | A detection by Defender during an install could leave the PC without a filter: setup made a second copy of itself before the services of the filter. Not in a published version | DONE with a test, seen in the VM (run P). A short time before the services exist remains |
| V72 | After an install that broke off, and a restart, setup could not replace the tray program that was running. Also in 0.5.0 | DONE in 0.5.1 with a test, seen in the VM (run P) |
| V73 | Setup's button "Uninstall" is called "Next" for Windows, the other word is only painted on it. A screen reader says "Next" there | DONE in 0.5.2. Still to see with a screen reader |
| V74 | An uninstall stopped with "Some internet settings could not be restored" when Windows started the filter again at that moment, for example after a restart from the dashboard. Also in 0.5.0 | DONE in 0.5.1 with 2 tests, seen in the VM (run Q). One case is left: the filter comes back and stays. TODO in 0.5.2: turn both services off as soon as the code is accepted |
| V75 | An update that was ended midway, with the parts that finish it removed, kept a PC from every later update. Also in 0.5.0 | DONE in 0.5.1 with 2 tests, seen in the VM (run Q). A PC with 0.5.0 can still stay there if that happens in the moment before its agent is replaced |
| V76 | A setup file that is there but blocked by an antivirus program stopped every update. Also in 0.5.0 | DONE in 0.5.1 with a test, seen in the VM (run Q) |
| V77 | When an update stops before it replaced anything, the dashboard says "updating" until the filter starts again. A file refused by setup is called "did not work" | DONE in 0.5.2: the PC tells the dashboard 10 minutes after the try, and the text says "was not installed" |
| V78 | An uninstall code is used up when the filter ends before it can answer; "Retry" then says it is wrong | TODO in 0.5.2 |
| V81 | A site that is blocked only because its name leads to a blocked one could still be reached by its address after the block, for up to 24 hours, by someone who had looked it up before. Seen in the VM. Also in 0.5.1 | DONE in 0.5.2 with a test. Seen in the VM with a test build |
| V84 | With "Only installed programs can go online", a saved program could still ping, so a slow tunnel was possible. Seen in the VM. Not in a published version | DONE in 0.5.2 with a test: nobody can ping while the switch is on. Seen in the VM |
| V85 | After an uninstall with an older setup, the clean-up of the newer one also removed proxy policies of another product (Firefox, mode "system"). Seen in the VM. Not in a published version | DONE in 0.5.2 with a test. Seen in the VM: the other policy stayed |
| V86 | With "Only installed programs can go online", an installed program that ends right after its first refusal never got online, such as some command-line tools. Seen in the VM, 45 of 45 starts. Not in a published version | DONE in 0.5.2 with a test. Seen in the VM: 44 of 45 starts online |
| V87 | Someone who switches from setup to the dashboard to copy the code, and back, had to click the box before typing. Seen in the VM. Also in 0.5.1 | DONE in 0.5.2. Seen in the VM |
| V88 | With "Only installed programs can go online" and a program allowed in a personal folder, a second program with the same name in other letters had its permit, in a folder that tells large and small letters apart. Seen in the VM for a second at a time; programs that live only for a moment could slip through again and again. Not in a published version | DONE in 0.5.2 with a test. Seen in the VM |
| V90 | A program that gets around the filter, such as v2ray, was not recognised while another program locked what is in its file. Found by reading the code. Also in 0.5.1 | DONE in 0.5.2 with a test: it is closed after about 10 seconds, like one whose file cannot be opened. Seen in the VM: before the fix it stayed open in 3 of 3 tries, with it it was closed after about 10 seconds in 3 of 3 |
| V91 | After an update a PC did not use settings that the older filter did not know, until something was changed in the dashboard. The dashboard showed them as applied. The dashboard refuses such settings for an older filter, but a site opened for a time before the update could stay open after its end while the PC was offline. Found in the VM with the update from 0.5.1 to 0.5.2 | DONE on the server with a test: the version is part of the revision. Seen in the VM (run S) |
| V92 | A server test sometimes fails with "fetch failed", because the connection to the local test server is closed, here and once on GitHub. A second run passes | TODO |
| V93 | The uninstaller can open in front of another window without being active, so the code is typed into the other program. Seen once in the VM | TODO |
| V94 | After an uninstall the empty folder "ShalomKarr Filter" can stay in the Start menu. Seen after one of two uninstalls. Setup does not try again when it cannot delete it | TODO |
| V80 | Setup can open behind the browser window, so only its icon in the taskbar shows it. Seen in one of two installs from Edge | DONE in 0.5.2. Seen in the VM: in front in 6 of 6 starts |
| V82 | When a program that runs as SYSTEM holds the filter's DNS port, sites stay blocked, but the status page and the dashboard show no problem. Seen in the VM | TODO |
| V83 | Browsers ask on open sites with blocked parts: "Access other apps and services on this device", because a blocked name has the address of the PC. `nasa.gov` stays white in Edge until someone answers. Seen in the VM with 0.5.1 and the Child preset | DONE in 0.5.2 with a test, by the browser policy `LoopbackNetworkBlockedForUrls`. Seen in the VM in Edge and Chrome with the policy of a 0.5.2 test build, after the browser was started again. In 0.5.1: choose "Allow" |
| V55 | After Defender removed setup (V54) the PC went on filtering, and the update finished at the next start, but the filter could not be uninstalled: Defender also took the installed uninstaller, its Start menu entry and its entry in Windows Settings. Way out, seen in the VM: the setup file of another version that knows recovery codes (0.5.0 or later), started with `/uninstall`, and the recovery code | DONE in 0.5.1 with 2 tests, seen in the VM (run P): an update puts the uninstaller and both entries back. A PC that was hit could not update at all before |
| V56 | The browser policies of others, saved for the uninstall, are kept only in the uninstall entry of the registry. Whoever deletes that entry, as Defender did, loses them | TODO |
| V51 | The setup file of 0.4.0 installs the newest programs but leaves itself as the uninstaller, and that one refuses a recovery code ("wrong or has expired"). The normal uninstall code works. Seen in the VM with the published files. The next version replaces it by itself | DONE in 0.5.1, seen in the VM with the published version (run Q) |
| V60 | The firewall's normal rules covered only TCP and UDP 443. Protocols that are neither TCP nor UDP matched no rule, so a tunnel over GRE, ESP or 6in4 could go anywhere. Found by an outside review | DONE in code with a test: every protocol is blocked, except UDP, ping and the messages a network needs. Seen in the VM on the network card: GRE, ESP, 6in4 and SCTP did not leave the PC. Left open on purpose and now said in the README: UDP on other ports and ping (closed by "Block unknown calls"), devices in the house, bridged virtual machines. Whether the Child preset should switch "Block unknown calls" on is for the owner |
| V61 | An address from the filter's DNS server stayed open for every protocol, and for 24 hours after the last lookup. An open connection older than that was cut. Found by an outside review | DONE in code with 4 tests: TCP, UDP and ping only, 4 hours, and an open TCP connection keeps its address. Answers are remembered for 1 hour at most. All ports stay open, for the reasons in `docs/architecture.md`. Seen in the VM (run R): closed 4 hours after the last lookup or use, downloads of 5 hours went on. Still to see: sleep and wake, mail, the 1-hour limit |
| V62 | OpenVPN and WireGuard without their signature and original name were not recognised, and a program put in the place of a harmless one with the same size and time was not looked at again. Found by an outside review, which also said that signatures are never checked: they are, wherever one lets a program run | DONE in code with 4 tests. Seen in the VM (run R) with OpenVPN 2.7.10 and WireGuard 1.1.1 without signature and under other names. Still to see: a program put in the place of a harmless one with the same size and time. A program changed so that the text is gone is not found |
| V63 | The check of the firewall every 15 seconds only counted our filters, so one could be swapped for another. Found by an outside review | DONE in code with 3 tests: number and content of each filter, and filters of others among ours. Changing them needs an administrator, who can also add rules outside our sublayer that win over ours; that is not noticed. Seen in the VM: deleted, swapped and added rules were put right and reported |
| V64 | When another program held the hosts file at the moment a service started, the service took it for empty and later wrote an empty file. Found while checking a point of an outside review: that the hosts file and the agent program found at the start are trusted. That stays so, because no copy on the PC could be trusted more (see V27 and `docs/architecture.md`) | DONE in code with 2 tests, of which 1 fails before |
| V79 | A self-made or downloaded program could reach every address that was open, so someone who can write programs could build a tunnel through an allowed address, by UDP or by ping. The filter closed only programs it knew | DONE in code with unit, server and browser tests: "Only installed programs can go online", and "Block unknown calls" in the Child preset. Seen in the VM (run R): unapproved programs and pings refused, installed ones online, and Windows Update, Defender, a Store app and a print job went on. Still to see: a real printer, and how fast Edge starts while 100 programs try to go online. An outside review of this found 12 points, among them that a program could be judged by another file than its own, which was also so for Full Internet Block and the search for VPN programs since 0.5.0: DONE in code, each with a test that fails without it. A second look found 5 more, all DONE in code with tests: an ended program counted as swapped, a flood of new programs could hold up the rest, signatures were read again and again, a locked file was not looked at again, and the repair did not take out the network settings. Left open and said in the docs: code inside an allowed program, WebView2, DNS names in the mode "Everything except what I block", Windows' transfer service |
| V89 | The same review said that nothing in the code starts the filter again when both services are ended at once | Not a fault: setup tells Windows to do it, measured in the VM at about 11 and 6 seconds. Now described under "Service hardening" in `docs/architecture.md` |
| V44 | If the PC loses power while the uninstaller still shows its last window, the program folder stays behind with four unused files, and nothing in Windows Settings removes it. The filter itself is gone. Deleting them at the next start of Windows must not harm a filter that was installed again before it | DONE. Seen in the VM (PROOF run O), also with a new install before the restart |
| V33 | Server history and the audit log have no end date | WON'T: the owner keeps history; the privacy page says so |
| V34 | The category lists miss many sites and mislabel others. They are a demo for now, and the README says so | LATER, on the owner's word |
| V12 | 60: one record per release | DONE. `docs/releases.md`, with v0.4.0 and v0.5.0 |
