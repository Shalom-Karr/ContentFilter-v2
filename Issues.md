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
| S11 | Page serving redirected .html, two code paths | DONE (pending commit) one `page()` router, every address tested |
| S12 | Dead `deviceEnrolledEmail` | DONE 9acba5f (removed) |
| S13 | No dashboard tests | DOING (agent a02ecb50) |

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
| A1 | Admin could stop/disable/delete the services | DOING. sc stop/disable/delete/sdset all denied and killed processes recover (PROOF Run F). NOT yet PROTECTED: `takeown` on the data folder succeeded and the follow-through (grant+read+delete, program folder, registry keys, simultaneous/repeated kills, recovery timing, filtering-after-recovery) is untested. Encrypting the config and key for SYSTEM does not close this, because an administrator can run as SYSTEM. Next: rerun the harder admin.ps1 and record each gap |
| A2 | Integrity check only logged a changed binary | DOING. Merged, unit tests only. Not run in the VM yet (5c13482) |
| A3 | Heartbeat manual-reset events never reset | DOING. Merged, unit tests only. Not run in the VM yet (5c13482) |
| A4 | No rollback if power is lost mid-update | DOING. Merged, unit tests only. Not run in the VM yet (8aaeda7) |
| A5 | Config key derived from readable serials | DOING. Merged, unit tests only. Not run in the VM yet |
| A6 | Everything polled where Windows has change notifications | DOING. Merged, unit tests only. Not run in the VM yet. Processes, firewall and hosts file are still polled, reasons in architecture.md |
| A7 | UDP open on ports other than 443 | DOING. Merged, unit tests only. Not run in the VM yet. Per-PC switch "Block unknown calls" |
| A8 | SSH/IKEv2/L2TP blocked for everyone, no work-tools switch | DOING. Merged, unit tests only. Not run in the VM yet. Per-PC switch "Work tools" |
| A9 | Seed malware list blocked security-research sites | DOING. List removed. PCs keep the old one until new signed lists are published |
| A11 | Killing the agent opened every address known to a program until it ran again | DOING. Blocking rules now persistent, 1 test on the rules. The VM run with admin.ps1 before and after is still to do |
| A12 | Nobody was told when the filter was killed | DOING. Watchdog notes it, dashboard alert after 3 in 5 minutes, 5 tests. Not yet seen on a PC |
| A10 | Installer is one 1,523-line main.rs | TODO |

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
| R1 | architecture.md said sync every 2 min and every 30 s | TODO |
| R2 | Comparison table: "21 DoH providers", "2-5 MB memory", never measured | DONE 22c81ed |
| R3 | test.md skips Test 20, stale tray/table items | TODO |
| R4 | WiX stub in installer/ unused | TODO |
| R5 | .gitignore carries go.sum/bin/obj (no Go here) | TODO |
| R6 | 54 screenshots incl. cleared.png/2/3, many unused | TODO |
| R7 | CI has no clippy/fmt/audit; artifact named "unsigned-…" | TODO |

## From the 2026-12-23 PROOF audit (second reviewer)

| # | Issue | Status |
|---|---|---|
| P1 | Agent offline/initial categories were the old 5, not the server's 7 (no Dating/Violence) | DONE (pending commit) config.rs + installer + test tying them to the server |
| P2 | CHANGELOG said update outage "a few seconds"; VM showed 7 failed lookups 8-11 s after the request on a normal update, and about 3 min without lookups on a failed version | DONE wording matched to the saved log (PROOF run G). Still open: the 3-minute outage itself, and no output shows the rollback |
| P3 | PROOF said "signed lists not published yet"; they are in v0.4.0 | DONE (pending commit) |
| P4 | PROOF "21 attempts" no longer matches kid.ps1 (24 lines) | DONE (pending commit) number dropped, output to be saved |
| P5 | No VM output saved; every Run A-E is an assertion beside a script | DOING. Two outputs are saved in the private repo under tests/vm/results/ (PROOF runs F and G). Runs A-E have none, and no output records its build |
| P6 | No PROOF entry for the release build, a fresh public-download install, or any 0.5.0 feature on a PC | DOING this VM run + the 0.5.0 run |
| P7 | Live server runs only auth-fix-1; the challenge fix is not live | DOING deploy ONLY after the dashboard agent commits are merged into main (the new server needs the new pages, or sign-in breaks for everyone). Then back up DB, apply 0005+0006+0007 |
| P8 | Empty v0.3.0 release published 42 s after v0.4.0 | TODO investigate, likely delete |
| P9 | "6 of 7 failed on old code", not "5 of 6" (commit 767ee5c message) | WON'T commit message is pushed and immutable; PROOF will state 6 of 7 |

## Work-order item 5 details still open

| # | Issue | Status |
|---|---|---|
| W5a | Registry guard logs spam | DONE in the agent cleanup merge. Unit tests only |
| W5b | Local CA key/cert limits and cache | DONE in the agent cleanup merge. Unit tests only |
| W5c | Category order not stable | DONE in the agent cleanup merge. Unit tests only |
| W5d | DoH blocklist IPv4-only | DONE in the agent cleanup merge. Unit tests only |
| W5e | Dead code and duplication in the agent | TODO |
| W5f | Shell-outs to reg.exe/sc.exe/icacls instead of APIs | TODO (large; keep for its own pass) |
