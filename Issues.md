# Issues

Fixable problems only. Each gets fixed, tested, then marked done with the commit. Things that cannot be fixed in this repo (a code-signing certificate, browser-store signing, real-hardware and soak testing, an outside security review) live in PROOF.md's owner list, not here.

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
| D1 | Token in localStorage; awaiting.html logout did not clear it | DOING (agent a02ecb50) |
| D2 | Inline `<script>`, `document.write`, inline on* handlers (breaks a strict CSP) | DOING (agent a02ecb50) |
| D3 | Two login UIs (login.html, account.html) | DOING (agent a02ecb50) |
| D4 | "Resend code" said "Code sent!" even on failure | DONE 767ee5c (account.html) / DOING login.html (agent a02ecb50) |
| D5 | Toasts "Partner denyd" / "suspendd" | DOING (agent a02ecb50) |
| D6 | PIN toggles "whitelist"/"uninstall" did nothing | DONE 9acba5f server-side (only `pause` kept); DOING remove from UI |
| D7 | Work-tools and strict-UDP switches need a UI | DOING (agent a02ecb50) |

## Agent / PC

| # | Issue | Status |
|---|---|---|
| A1 | Admin could stop/disable/delete the services | DOING (lockdown.rs exists; tests/vm/admin.ps1 proving it, hardening any gap) |
| A2 | Integrity check only logged a changed binary | DONE 5c13482 (agent ae79abd9, pending merge) |
| A3 | Heartbeat manual-reset events never reset | DONE 5c13482 (agent ae79abd9, pending merge) |
| A4 | No rollback if power is lost mid-update | DOING (agent ae79abd9) |
| A5 | Config key derived from readable serials | DOING (agent ade16f8b, DPAPI) |
| A6 | Everything polled where Windows has change notifications | DOING (agent ade16f8b) |
| A7 | UDP open on ports other than 443 | DOING (agent ade16f8b, opt-in strict_udp) |
| A8 | SSH/IKEv2/L2TP blocked for everyone, no work-tools switch | DOING (agent ade16f8b, allow_work_tools) |
| A9 | Seed malware list blocked security-research sites | DOING (agent ade16f8b) |
| A10 | Installer is one 1,523-line main.rs | TODO |

## Extension

| # | Issue | Status |
|---|---|---|
| E1 | Package was CRX2 with a wrongly computed ID | DONE acb46c9 (agent aa0c6f81, CRX3, correct ID; pending merge) |
| E2 | background.js computed an unused domain, called localhost every page load | DONE acb46c9 (once a minute) |
| E3 | "Request Unblock" enabled on sites not blocked | DONE acb46c9 (only on our block page) |
| E4 | Description promised per-tab status it did not give | DONE acb46c9 (corrected) |

## Docs / repo

| # | Issue | Status |
|---|---|---|
| R1 | architecture.md said sync every 2 min and every 30 s | TODO |
| R2 | Comparison table: "21 DoH providers", "2-5 MB memory", never measured | DOING (agent ade16f8b) |
| R3 | test.md skips Test 20, stale tray/table items | TODO |
| R4 | WiX stub in installer/ unused | TODO |
| R5 | .gitignore carries go.sum/bin/obj (no Go here) | TODO |
| R6 | 54 screenshots incl. cleared.png/2/3, many unused | TODO |
| R7 | CI has no clippy/fmt/audit; artifact named "unsigned-…" | TODO |

## From the 2026-12-23 PROOF audit (second reviewer)

| # | Issue | Status |
|---|---|---|
| P1 | Agent offline/initial categories were the old 5, not the server's 7 (no Dating/Violence) | DONE (pending commit) config.rs + installer + test tying them to the server |
| P2 | CHANGELOG said update outage "a few seconds"; VM showed ~10 s normal, ~2-3 min on a failed version | DONE (pending commit) wording split and matched to the run |
| P3 | PROOF said "signed lists not published yet"; they are in v0.4.0 | DONE (pending commit) |
| P4 | PROOF "21 attempts" no longer matches kid.ps1 (24 lines) | DONE (pending commit) number dropped, output to be saved |
| P5 | No VM output saved in the repo; every Run A-E is an assertion beside a script | DOING capturing this run into tests/vm/out/ and PROOF |
| P6 | No PROOF entry for the release build, a fresh public-download install, or any 0.5.0 feature on a PC | DOING this VM run + the 0.5.0 run |
| P7 | Live server runs only auth-fix-1; the challenge fix is not live | DOING deploy main (back up DB, apply 0005+0006+0007) |
| P8 | Empty v0.3.0 release published 42 s after v0.4.0 | TODO investigate, likely delete |
| P9 | "6 of 7 failed on old code", not "5 of 6" (commit 767ee5c message) | WON'T commit message is pushed and immutable; PROOF will state 6 of 7 |
