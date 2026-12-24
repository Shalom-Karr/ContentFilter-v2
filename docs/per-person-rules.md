# Rules per person on a shared PC (proposal, not built)

> **Status: a proposal.** Nothing here is built or tested. It comes from reading the code of 0.5.0 and Microsoft's documentation. Points marked **[VM]** are expectations that a test in a virtual machine must confirm. File references are to the 0.5.0 source.

## Short answer

Yes, it can be done without a kernel driver, if we do not try to give two signed-in people different rules at the same time.

- The rules a PC has today stay the rules **for everyone**. They must be the strictest.
- A person the manager trusts, such as a parent, can get **own, looser rules**.
- Own rules work only while that person is at the screen **and nobody else is signed in**. In every other case the rules for everyone count.

If Casey (child) leaves programs open and Avery (parent) signs in, Avery has Casey's rules until Casey is signed out. That is less handy, and it is what makes it safe.

## 1. What is per PC today

There is one `FilterConfig` (`agent/src/config/mod.rs:38`), and one copy is shared with every part (`agent/src/shared_config.rs:26`). The server builds one policy per device (`workers/src/policy.ts:146`).

| Layer | Today | Can it know the person? |
|---|---|---|
| DNS answers | One rule set for every question (`dns/server.rs:257-374`) | **Mostly no.** Programs pass names to the DNS Client service [1], so the question comes from Windows. Only a program that sends DNS itself could be traced by its port |
| Windows' DNS cache | Shared. We empty it when rules change (`dns/mod.rs:119-125`, `dns/netcfg.rs:125`) | **No.** The service answers from its cache first [1], so we never see that question |
| Safe search | Done in the DNS answer (`dns/server.rs:320-330`) | **No**, same reason |
| Address gate | One permit per address, for every program (`wfp/gate.rs:38-57`) | **Yes.** `FWPM_CONDITION_ALE_USER_ID` takes a security descriptor [2][3]. Our `Filter` has no user field yet (`wfp/engine.rs:54-69`) |
| Fixed firewall rules, Full Internet Block | One set (`wfp/manager.rs:46-48`) | Yes, same condition. Little reason to |
| Page checking | One proxy with one rule set (`inspect/mod.rs:42`, `269-279`) | **Yes, with work.** The connection table gives the process [4], and the process gives the account. Today the caller is ignored (`inspect/mod.rs:329`) |
| Browser policies | HKLM only (`inspect/browsers.rs:33`, `62`) | Possible in HKCU, not needed: the proxy address is the same for all |
| Blocked programs | One list, looked at every 2 seconds (`process/monitor.rs:23`, `75`) | **Yes.** We already read the account and session of a process (`process/identity.rs:129-150`) |
| No-internet hours | One schedule (`config/mod.rs:270`) | Only as far as DNS can |
| PIN and pause | One PIN, one pause for the PC (`pause/mod.rs:12-15`, `blockpage/server.rs:212`) | The page could trace its caller. The pause itself acts on DNS |
| Block page, status page | Same for all, on `127.0.0.1` (`blockpage/server.rs:36`). Names no site or person on purpose (`265-267`) | Yes, by process |
| Tray window | One in each signed-in session, showing the state of the PC (`tray/src/main.rs:94`) | It runs as the person, but only the agent may decide |
| Activity log | No person in any table (`logging/mod.rs:84-118`) | Programs: yes. Sites: only while one person is signed in |
| Watch-only mode | Opens the whole PC (`wfp/manager.rs:141-153`) | Should stay per PC |

**Browser policies in HKCU.** Windows has a per-user policy key [5], and administrators can write it. We expect that a standard user cannot change it, but found no clear Microsoft statement **[VM]**. We should not depend on it.

## 2. The hard part

DNS decides nearly everything here, and DNS does not know who asks. So two people cannot safely have different DNS rules at the same moment. A design must either make sure only one person can use the internet, or move the decision from DNS to the firewall.

"Signed in" does not mean "at the screen". After **Switch user**, programs of the first person can go on working [6].

## 3. Three designs

### A. Follow the person at the screen

The agent hears about session changes and loads that person's rules.

**Not safe.** Casey starts a download or a chat, chooses Switch user, and Avery signs in. Casey's programs now have Avery's rules.

### B. Own rules only when alone (recommended)

As A, with one more condition: no other person has a session or a running program. No merging of rules is needed, because the rules for everyone are the strictest.

| Case | What happens |
|---|---|
| Two people signed in (Switch user) | Rules for everyone |
| Sign-in screen, or nobody signed in | Rules for everyone. Windows' own updates open as today |
| Services | Use whatever rules count at that moment. They are not a person |
| Remote desktop | Rules for everyone. Own rules need the session at the physical screen [7] |
| New account | Not on the list, so rules for everyone |
| Renamed account | Same person: the account id (SID) stays when the name changes [8] |
| Deleted and made again | A new SID [8], so rules for everyone until chosen again |
| Microsoft account | Should be a normal local account with a SID on a home PC **[VM]**. Work accounts (Entra) are left out at first and get the rules for everyone |
| Restart after an update | Windows can sign the last person in again and lock the screen [9]. That person then counts as signed in |
| Program run as another account, also "Run as administrator" with another person's password | Counts as a second person while it runs |

**How a child could try to get the parent's rules, and the answer:**

| Try | Answer |
|---|---|
| Leave programs running and switch user | A second person is signed in, so own rules never start |
| Sign in while the parent's screen is locked | When the parent leaves the screen, or any second session appears, go strict **first** and look afterwards |
| A scheduled task that runs while signed out | Possible: Task Scheduler gives the needed right to the account a task is made for [10]. So sessions are not enough; look at the owners of all processes too |
| Use the moment of the change | Close DNS until the strict rules are loaded. `set_closed` exists (`dns/blocklist.rs:210`) |
| Use old answers | Empty the cache and take back permits, as today. Windows checks an open connection again at its next packet after a firewall change [11] |
| Make the agent crash or miss a message | It starts with the rules for everyone, and looks again every 2 seconds |
| Rename an account to "Avery" | Accounts are matched by SID, never by name |
| Make a new account | Needs an administrator, and gives nothing |
| Leave the parent signed in, to get looser rules | Works only if the rules for everyone are looser than the child's. The server refuses own rules that are stricter |

### C. Both at once, each with own rules

The firewall gives each address to certain accounts only. When a name is looked up, the agent works out which signed-in people may open it and permits the address for them.

- **Good:** true separation, also with Switch user.
- **Bad:** DNS must answer if anyone may open the site. Casey then gets a failed connection and no block page. Safe search cannot differ, because it lives in the shared answer. The page checking proxy connects as the filter itself, so it must trace every caller. Most UDP is open today (`wfp/rules.rs:178-179`).
- **Trap:** Store apps and browser sandboxes run with reduced rights, and a user condition may not match them. A "block Casey" rule could then miss Casey's apps. Conditions must sit on permits, so that a miss blocks **[VM]**.

### Compared

| | A | B | C |
|---|---|---|---|
| Child can get the parent's rules | Easily | Not by the ways listed above | Only through mistakes in a complex design |
| Works with Switch user | Looks like it, unsafe | Yes, with strict rules | Yes |
| New code with tests | about 700 lines | about 1,250 lines | about 2,500 lines |
| Risk | High | Medium | High |

## 4. Recommendation

Build **B**, off by default. A PC where it is off works exactly as today.

**What a person can have.** The six settings a preset already fills in (`dashboard/presets.js:232-253`): how sites open, blocked kinds, allowed kinds, own site list, safe search, no-internet hours. Everything else stays per PC: blacklist, blocked programs, page checking, firewall options, PIN, watch-only, Full Internet Block. Full Internet Block always wins.

**On the dashboard.** A new part "People on this PC" with one switch, "Own rules for some people".

- *Everyone else*: the rules of this PC.
- *Avery Lane*: Adult preset, **Change**, **Remove**.
- *Casey Morgan*: rules for everyone, **Give own rules**.
- Text: "Own rules count only while this person is the only one signed in. Anyone who knows the password of this account gets these rules."
- A warning next to a person **without** own rules whose account is an administrator: "This person can get around the filter."

**On the PC.** The status page and tray say one of:

- "Your own rules are on."
- "The rules for everyone are on."
- "The rules for everyone are on, because someone else is signed in. They need to sign out first."

No name is shown, because everyone who uses the PC can open that page.

**Pause.** While this is on, a PIN pause ends when someone else signs in or the person signs out. Today it goes on for whoever sits down next.

**Log and privacy.**

- Names of the PC's accounts go to the server only after the switch is on. Today the filter removes such names from problem reports (`report.rs:120-126`), so this is a real change, and the switch must say so.
- The server gets a hash of device id and SID, not the SID. The hash still marks one person on one PC.
- The log records "own rules on" and "own rules off" with the name. This shows when that person used the PC. Activity on the server has no automatic end today.
- Blocked sites get **no** name in this version.
- Turning the switch off deletes the names from the settings and the last report. Old log lines stay.

## 5. Work

### Changes by file

| File | Change |
|---|---|
| `agent/src/people.rs` (new) | List accounts, sessions and process owners. Decide who counts: a pure function, easy to test |
| `agent/src/main.rs:62-76` | Accept session changes. The handler only wakes a task, because Windows wants it to return at once [12] |
| `agent/src/shared_config.rs` | Keep the saved rules and the rules in use apart |
| `agent/src/config/mod.rs`, `agent/src/sync.rs` | A `people` list, empty by default. Report accounts when the switch is on |
| `agent/src/dns/mod.rs`, `dns/server.rs` | Close, load, open again. Drop answers that began under older rules |
| `agent/src/pause/mod.rs` | Remember that a pause came from the PIN, and end it on a change of person |
| `blockpage/server.rs`, `status.html`, `tray/src/main.rs` | The three sentences above |
| `workers/src/policy.ts`, `devices.ts` | Check, clean and send `people`. Store the reported accounts |
| `dashboard/devices.html`, `devices.js` | The new part. Uses `presetForm` again |

### Traps found in the code

1. **Saving.** `save_policy` writes `shared.current()` to disk (`sync.rs:141`), and `merge` starts from it (`sync.rs:172`, `198`). Without two separate copies, a parent's rules would be saved as the rules of the PC.
2. **Answers on their way.** A lookup allowed under the old rules can finish after the change, and then permits its address. Today this is checked only for the end of watch-only mode (`dns/server.rs:368-372`). It needs a check for every change of rules.
3. **Locked categories.** `lockedOff` (`devices.ts:98`) looks only at the PC's settings. It must check each person too, or a partner could open a locked category through a person.
4. **Site requests.** An approved request opens the site for the whole PC (`policy.ts:149-154`). If Avery asks while using own rules, approval opens it for Casey too. The request must say that own rules were on, and the approval page must warn.
5. **Loading takes time.** Lists are read from disk at each change (`dns/mod.rs:59`). While closed, no site opens. Measure this **[VM]**.

### Database

The smallest version needs **no migration**. Rules go in the `settings` JSON of the device. Accounts go in the `reported` JSON, which now keeps only two fields (`devices.ts:394-397`). A migration `0012` is needed only if the activity page must filter by person: a generated column on `activity_log`, like those in `0011`.

### Compatibility

- 0.4.0 and 0.5.0 do not know `people`. The sync code of 0.5.0 ignores unknown fields (`sync.rs:37`); test 0.4.0 before release. They keep the rules for everyone, which is the strict side.
- The server refuses the switch for older versions, as it does for watch-only (`devices.ts:260`).
- Send `people` only when it is set, so the revision of other PCs does not change.
- An update that is undone falls back to the rules for everyone.

### Tests

- **Agent:** who counts, as a table: nobody, one, two, locked, remote, unknown, task without a session, lookup failed. The saved file never holds a person's rules. A late answer opens nothing. A PIN pause ends.
- **Server:** stricter own rules refused, locked categories refused, old versions refused, unchanged revision without people, names gone after turning off.
- **Dashboard:** the new part at 1366 and 390 px.

### VM test plan

Standard accounts Avery (Adult preset) and Casey (Child rules for everyone), and one separate administrator.

1. Avery alone opens a site Casey may not. Sign out. Casey signs in: blocked, also by its earlier address.
2. Casey runs a script that tries that site every 200 ms and notes the time. Switch to Avery, use the PC, switch back. **Pass: not one success.**
3. The same script as a scheduled task that runs while Casey is signed out.
4. Avery locks the screen, Casey signs in. Avery signs out and Casey signs in at once. Repeat 20 times each.
5. End the agent while Avery's rules are on. Restart the PC with Avery signed in, and with Casey signed in.
6. Rename Casey to "Avery". Add a new account. Delete Avery and make it again.
7. Avery pauses with the PIN, then Casey signs in: the pause is over.
8. Remote desktop into a Pro VM. A Microsoft account. A program run as administrator.
9. Unplug the network during a change. Update from 0.5.0, and undo the update.
10. Run `tests/vm/kid.ps1` again as Casey, with the feature on.

### Stages

| Stage | Useful alone because | Lines with tests | Risk |
|---|---|---|---|
| 1. Know who is signed in; end a PIN pause when the person changes; fix trap 2 | A parent's pause no longer passes to the child | about 400 | Low to medium |
| 2. Own rules when alone (design B) | This is the feature | about 850 | Medium |
| 3. Cut off the internet for everyone but the person at the screen | The parent need not wait for the child to sign out | about 450 | High |
| 4. Name in the log, and a filter for it | Managers who want it | about 200 | Low in code, high for privacy |

Stop after stage 2 and see whether people ask for more. Stage 3 also has to cover the page checking proxy, Windows' file transfer service, which works for the signed-in owner of a job [13], and the open UDP ports.

### Not secure, whatever we do

- A child who knows the parent's password or PIN, or finds the PC unlocked, has the parent's rules.
- A child with an administrator account can get around the filter, as today.
- Files and programs the parent saves where the child can read them stay there. A program from the child that the parent starts runs as the parent.
- Someone who starts the PC from other media is outside Windows and the filter.
- Two people who share one Windows account cannot be told apart.
- An allowed site on the same address as a blocked one still opens that address (`wfp/gate.rs:5-6`).

## 6. Questions for the owner

| Question | Recommendation |
|---|---|
| Is it acceptable that the parent has the strict rules until the child is signed out? | Yes. It is the price of a simple and safe version |
| Should stage 1 (ending a PIN pause) be on for every PC? | Yes. A pause was meant for the person who knew the PIN |
| Should a pause from the dashboard also end when the person changes? | No. The manager chose the PC and the time |
| May partners use this, or only the owner? | Partners too, with the same locked categories |
| May account names be sent to the server? | Yes, only with the switch on, and the switch says so |
| Should blocked sites carry a name? | Not now. If wanted later, a separate switch and an automatic end for old entries |
| Should the PC offer "Sign the other person out"? | Not now. It can destroy unsaved work |
| May an administrator account have own rules? | Yes for a parent. Always warn when a child's account is an administrator |

## Sources

1. [DNS queries and lookups](https://learn.microsoft.com/en-us/windows-server/networking/dns/queries-lookups)
2. [Filtering condition identifiers](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-condition-identifiers-)
3. [Permitting and blocking applications and users](https://learn.microsoft.com/en-us/windows/win32/fwp/permitting-and-blocking-applications-and-users)
4. [GetExtendedTcpTable](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable)
5. [Registry-based policy](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/policy/implementing-registry-based-policy)
6. [Fast User Switching](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/dnacc/fast-user-switching--issues-for-assistive-technology-vendors) (written for Windows XP)
7. [WTSGetActiveConsoleSessionId](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-wtsgetactiveconsolesessionid)
8. [Security identifiers](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers)
9. [Automatic restart sign-on](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/component-updates/winlogon-automatic-restart-sign-on--arso-)
10. [Log on as a batch job](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/log-on-as-a-batch-job)
11. [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)
12. [Service control handler](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nc-winsvc-lphandler_function_ex)
13. [BITS: users and network connections](https://learn.microsoft.com/en-us/windows/win32/bits/users-and-network-connections)
