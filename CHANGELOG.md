# Changelog

## Next version (not released)

- **See exactly what someone was kept out of.** When a person opens a blocked page, the PC records the address of the page, the time and the reason, and Activity shows it as "Tried a blocked page". Someone can say "I was locked out at 4 o'clock" and the manager finds it. Before, only the name of the site was there, mixed with what pages load by themselves.
- What follows `?` or `#` in an address is not recorded, because searches and sign-in keys are there. The same page within a minute counts once.
- Pages that Web Page Checking blocks are recorded too. Before, they were not.
- Tested with unit tests and in the dashboard only, not on a PC yet.

## Website (2026-12-28)

No new version of the filter. Nothing changes on a PC.

- **filter.shalomkarr.com is now a website** that shows what the filter does, that it is in beta, and how to get it. Before, its front page said "Access Blocked". On the front page you choose who uses the PC and the time, and see which kinds of sites open.
- **The public copy of the block page moved to blockpage.shalomkarr.com.** Old links to it with a site's name are sent there. The new address has no dashboard and no API.
- The block page that people see on a filtered PC still comes from the PC itself, so it works without internet. The names of blocked sites reach the dashboard through the PC's activity, as before.
- An address that does not exist now answers 404 with the front page.

## 0.5.2 (2026-12-27)

Covered by unit tests, server tests and tests of the pages in Chrome. What was seen on a Windows 11 PC, and what was not, is in run R in [PROOF.md](PROOF.md). The numbers for the category lists are in [PROOF.md](PROOF.md).

### New

- **Ask for a site for 15 minutes, 1 hour, 1 day, 1 week or always.** The block page, the filter window and the browser extension ask "For how long?". 1 hour is chosen at first.
- **The manager sees what was asked for** under Unblock Requests, and approves that with one click or picks another time first. The time starts with the approval. The list then says "Open until" and later "Ended". "Close now" ends it earlier.
- **The site closes by itself when the time is over**, also without internet, and its open connections end. Setting the PC's clock back does not keep it open.
- A blocked site that was opened for a time is blocked again afterwards. Only "Always" takes it off the list of blocked sites.
- Sites approved before stay open, and are shown as "Open always".
- **PCs with an older filter** close the site with their next contact after the end, so not while they are offline. The dashboard says so.
- A request can be answered once. Of two answers at the same moment the first counts.

### Category lists

- **Better category lists, and numbers for them.** Gambling now matches 23 of 34 licensed New Jersey sites instead of 5, Social media 42 of 73 known sites instead of 10, AI 51 of 70 instead of 37. Drugs, Violence, Dating and Chat are still weak. New sources, their licences and a test anyone can repeat are in `docs/architecture.md` and [PROOF.md](PROOF.md).
- The basic kinds no longer close drugs.com, Eventbrite, Meetup and links in newsletters sent with Mailchimp, and Drugs no longer closes help for addicts. The lists cannot be built when a basic kind blocks one of 383 everyday sites.
- The dashboard says "Small list" at the kinds whose lists hold few of the sites there are.
- **Only signed lists.** A PC that has not received our signed lists no longer takes unsigned ones from public addresses, for the kinds of sites and for the banks that page checking leaves alone. It keeps the first gambling list from setup, says that it has no category lists yet, and asks again every 15 minutes. Until it has the list of banks, page checking stays off.
- That first gambling list has about 900 sites instead of 10.
- Every release now names the source and licence of each list, in `LISTS-LICENSES.txt`.

### Protection

- **Only installed programs can go online.** A new switch for each PC. Programs that someone saved on the PC without an administrator get no internet, no home network, and neither do Windows' own script tools, such as PowerShell, curl and certutil. Windows itself, services and what an administrator starts with the Windows prompt go on. Off on every PC until you turn it on, and it needs filter version 0.5.2.
- The page of a PC lists the programs that were kept offline. One click allows a program that its maker signed, for example Discord. Windows checks the signature, and nobody can put another file in its place while it runs.
- What stops: `ping` for every program, Discord, Spotify, OneDrive, some games and launchers when they are installed in a personal folder, Store apps that do not come with Windows, and Minecraft: Java Edition on servers. The first connection of a program that was never used before can fail once. A program you allowed in a personal folder goes online about 2 to 4 seconds after each start.
- While the switch is on, Chrome, Edge, Brave, Vivaldi and Opera cannot be steered by another program, and their extensions cannot use helper programs that no administrator installed.
- **The filter looks at the very file that runs**, not at a path. Before, a program could be taken for another one by the name of its folder. This is also true for the programs that Full Internet Block lets people open, and for finding VPN and Tor programs.
- A running program whose file cannot be opened or read for about 10 seconds is closed, unless an administrator installed it. Before, it was not looked at again.
- When something else runs under the name of a program you allowed, that program stays offline until you change the settings, and Activity shows it.
- **Removing 0.5.2 with an older setup program** leaves firewall rules behind that keep new programs offline. Start the newest setup program then: it finds what is left, asks, and removes it. An update that is undone removes these rules itself, and says so if that did not work.
- **The Child preset** now turns on "Block unknown calls" and the new switch. Both are in the form with what they cost, and can be switched off there. The other presets, and PCs that are already set up, do not change.
- What it does not stop is listed in `docs/architecture.md`. The largest gap: code that a skilled person puts inside an allowed program.
- **Tunnels without TCP or UDP are blocked.** The firewall now blocks every protocol to addresses that did not come from the filter's DNS server, for example GRE and IPsec's ESP, and DNS over QUIC (UDP 853). Ping and other UDP stay open, because games and calls need them. "Block unknown calls" now closes ping to unknown addresses too. "Work tools" opens ESP. README and `docs/architecture.md` say what stays open.
- **An address closes 4 hours after it was last looked up or used**, instead of 24 hours. An open TCP connection keeps its address open however long it lasts; before, one of more than 24 hours could be cut. Programs are told to look a name up again after at most 1 hour. A permitted address is open for TCP, UDP and ping only.
- **OpenVPN and WireGuard are recognised by what is inside the program**, like v2ray and Clash, so a copy without its name and signature is closed too. "Work tools" still allows them. A program that takes the place of a harmless one with the same size and time is looked at again.
- **The firewall check compares each rule**, not only how many there are. A rule that was swapped for another, or one that someone else added among ours, is noticed within 15 seconds, put right and reported.
- **Edge, Chrome and other browsers no longer ask whether an open site may "Access other apps and services on this device".** They asked when a part of the page was blocked. With "Work tools" on, or with web page checking, nothing changes. A site that needs a program on the PC, for example to sign something, works only with "Work tools" on.
- **Setup is ready for typing when you come back to it**, for example after copying the code in the dashboard.
- **An address closes at once when the name behind it is blocked.** Some names only lead to another one, such as a short link to a social network. When that other name was blocked later, the address stayed open for programs that connect to it directly.
- **The hosts file is not emptied any more** when another program holds it at the moment the filter starts. The filter took the file for empty then, and wrote that back.

## 0.5.1 (2026-12-25)

What was seen in a Windows 11 VM, and what was not, is in [PROOF.md](PROOF.md), runs O to Q. The rest is covered by unit tests and server tests.

### New

- **Only the sites on your list, always or only at certain hours.** Each row of hours now says what happens in it: "Nothing opens" or "Only the sites on your list open". The PC does this in every mode, and where two rows overlap the stricter one counts. Under "How sites open", "Only sites on my list" now offers "Always" and "Only at certain hours", shows how many sites are on the list, and warns when it is empty.
- Hours saved before keep doing what they did. The dashboard now says beside each row what that is.
- The Overview of a PC and the PC's own status page say in one line what opens now, for example "Only 5 sites open until 6:00 PM". The block page says until when a site is closed because of the hour.
- A PC with an older filter does not know the choice. The dashboard offers it only what it does anyway, and the server refuses the rest with "Needs filter version 0.5.1".
- "No-internet hours" are now called "Set hours" in the dashboard, on the status page and in the remote console.
- **v2ray, Xray, sing-box and Clash are closed**, also under another name. The filter recognises them by what is inside the program, and the usual programs with a window for them (v2rayN, Clash Verge, Clash for Windows, nekoray) by name.
- **Work tools** now also allows WireGuard and OpenVPN: their programs and their usual ports. The switch stays off unless you turn it on. Someone with a VPN server of their own can use it to get around the filter.
- With **Work tools** on, Windows can ask the DNS server of a work VPN that uses Windows' DNS policy table (NRPT), if the server has a private address.

- Setup and the setup page say that the person being filtered needs a standard Windows account.

### Fixed

- **A name that is only another name for a blocked site is blocked too.** DNS can answer "this name is really that one" (CNAME). The filter now checks every name on the way. A site on your own list still opens, unless you blocked the site it leads to.
- The dashboard no longer asks a second time when another program is chosen for Full Internet Block while the first one is still being saved.
- **Browsers no longer get the keys that hide a site's name** (Encrypted Client Hello). Sites open as before.
- **An uninstall no longer stops with an error** when Windows starts the filter again at the same moment, for example right after it was restarted from the dashboard. It also cleans up once more at the end, so the PC is not left with the DNS settings of a filter that is gone.
- **An install that broke off can be done again** after a restart. The tray program was already running then, and setup could not replace it.
- **An update that is ended in the middle**, as Microsoft Defender has done, no longer leaves the PC without filter and internet until a restart, and no longer keeps it from later updates.
- **An update brings the uninstaller back** when something removed it, such as an antivirus program: the program, its Start menu entry and its entry in Windows Settings. Before, such a PC could not update at all. An update also goes on when that program is there but blocked.
- **Setup checks an update once more, right before it installs it.** Someone who changed a downloaded file between the check and the installation could have had it run with full rights. That needed an administrator.
- **Updates no longer make a Windows service of their own.** Microsoft Defender once took that for malware and removed setup in the middle of an update, in a test. The first update now makes one service, with its program in the locked program folder, and later updates keep it.
- **DNS servers typed in by hand come back when the filter is removed.** All versions before this one set the PC to automatic DNS instead, without saying so. Update to 0.5.1 before removing the filter. PCs on automatic DNS were never affected.
- **A slow lookup** that finishes just after the rules became stricter, for example when a pause ends, no longer opens its address.
- **Uninstall after a power cut.** The second try now also puts back a browser policy that was there before the filter with the same value as ours. What someone deleted on purpose stays deleted.
- **Uninstall, cut off between its two services.** A power failure at that moment left a watchdog that locked the folders again, and the second try stopped with "Access is denied". The watchdog now goes first, so the code works again.
- **Uninstall, last window.** If the PC loses power or restarts while that window is open, Windows removes the leftover program folder at the next start. A filter installed again before that is not touched.
- **Watch-only mode.** The dashboard says that a PC has it only when the PC reports that it blocks nothing. Before, a PC that had ended the mode by itself could count as confirmed at once.
- **Tray icon after an update.** The tray program changes to the new version by itself, about 10 minutes after the update and once its windows are closed. This works for updates from 0.5.1 on. The update to 0.5.1 itself still needs a new sign-in.
- **Names in a home or office network.** A name such as `nas.lan` whose IPv6 address is public gets an empty answer for IPv6 instead of "no such name", so its IPv4 address works.
- **Update check.** An update is undone when the new version cannot save its settings, or cannot read site lists that are on the PC, and the old version had no such problem. A list that is still waiting for its download does not undo it.
- A program that takes the filter's DNS port while the filter restarts, for example during an update, is closed, and the filter takes the port back. Before, no site opened until that program ended. The manager sees it under Activity.
- Setup writes the tray icon's entry and the browser extension's policy before it registers the services. Before, they could be missing for good when setup was closed in its last step.
- **Long browser settings of others.** When another product had filled the extension settings of Firefox or Zen with more than about 32,000 letters, setup could not add our extension and did not say so. It is now added beside them. Tested with a long text in the registry, not yet with a browser.

### Security (server)

From a security review before this release.

- A change to a PC is now checked at the moment it is written. Before, a request that was already under way could still go through after the account was suspended or had lost the PC.
- An allowed site has to be one site. Whole endings such as `com` or `co.uk` are refused for everyone, and those saved earlier no longer reach the PC. They would have opened sites in locked categories too.
- Names, addresses and all other texts that a stranger or a PC can send have a longest length, a request can have at most 1 MB, and what the PCs of one account can store in a day is limited: about 2,000 events for a family with all its PCs, and 25 times as many for a partner. A PC over the limit keeps its events and sends them later, and the dashboard says so. Attempts to get around the filter are stored in any case.
- PCs of a suspended or denied account store nothing more. They still get their settings and go on blocking.
- Failed sign-ins are listed in the audit log only a few times an hour, and a family account can make 300 changes a day.
- Our emails to an address that is not confirmed no longer contain the name that was typed at sign-up. A name cannot contain a web address, and one sign-up takes one address.
- Wrong passwords typed by strangers no longer keep you out in a browser where you were signed in before, or after you reset your password.
- One account gets at most 10 sign-in codes a day, the owner 30.
- A code from a sign-up works only on the page of that sign-up, or after signing in with its password. A sign-up page that was open before the update says "Start again".
- The page says when a recovery code is about to be replaced.
- A sign-up that nobody confirmed can be done again by the next person with that address, so nobody can block someone else's address.
- Uninstall codes can be tried 30 times an hour for each PC, whatever internet address the tries come from.
- The longest pause has the same limits everywhere.
- Partners approved by their address get a code with 8 digits. An address with a "+" waits for the owner.
- Support Mail also hides codes that are split by spaces or dashes. The page now says that a code written in another way can still be visible.

### Server

- **Support Mail**, a page for the super admin only. It lists mail that came to support@filter.shalomkarr.com, shows its text, and lists what the server sent from that address. It is read from Resend when the page is opened, and nothing is copied to our database. Resend keeps mail for 30 days.
- **Families can sign up alone.** Sign-up asks "For my family" or "I look after PCs for others (IT partner)". A family starts as soon as it enters the code from the email, has at most 10 PCs, and sees only its own. The basic categories are locked for it, as for a partner, until the owner unlocks one. A family cannot pause the filter, set a PIN or turn on watch-only mode: its IT partner or the owner does that. It can end a pause or watch-only mode, and remove a PIN. Partners wait for approval as before. The owner sees families under Accounts (before: Partners) and can suspend them.
- **Partners at chosen domains are approved by their address.** Whoever signs up as an IT partner with an address at exactly `tag.org` is approved once the emailed code is confirmed. All others are approved by the owner, as before. The sign-up page says so.
- **An IT partner can take charge of a PC by its whole device ID.** A family's PC stays in the family's list as well. The family sees who it is and can end it. If another IT partner has the PC, the page asks once and then the PC changes hands: the earlier partner loses access at once, and their PIN, pause, uninstall codes and waiting commands stop working, and the recovery code is replaced. Settings and allowed sites stay. Everyone concerned is told, and the owner can put any approved partner in charge. A partner whom the family or the owner sent away from a PC cannot link it again until the family presses "Allow again" on the page of the PC, or the owner gives them the PC. PCs the owner manages cannot be taken. Apply migration 0012 before deploying.
- **Codes can no longer be read from the database.** Codes from emails and uninstall codes are kept as a keyed hash, and recovery codes are encrypted. The key is a secret of the server that is not in the database. Codes from before keep working and are changed over by themselves. The server now needs its secret `JWT_SECRET`.
- **A new PIN needs 6 to 8 digits.** PINs with 4 or 5 digits keep working until they are changed. The PC still checks the PIN itself, so it works without internet.
- The sign-up and privacy pages name one contact address.
- Emails to families have a limit of their own: 40 a day, of which 20 for sign-ups and password resets. Sign-in codes for partners who are not approved now count as emails that anyone can cause. All these together stay at 90 a day, so 10 of the 100 stay for the owner and approved partners to sign in.
- **The download page, the sign-up page and the start page say that this is a beta test.**
- A PIN can be removed on the page of the PC.
- History stays on the server until the PC is deleted for good, and the audit log stays after that. The privacy page says so. Uninstall codes are now deleted when they end.
- An event from a PC whose clock is more than a day ahead, or with a time that cannot be read, is stored with the time it arrived. Before, it stayed on top of the list, or could not be found.
- **A privacy page** at `/privacy` says what a PC sends, what the server keeps, who sees it and which companies are involved. The download, sign-in, sign-up and block pages and the dashboard menu link to it.

## 0.5.0 (2026-12-24)

### Security (server, live since 2026-12-23)
- Password reset codes could be guessed without limit. A code now has 8 digits, works once, and stops after 5 wrong tries from any address.
- A login code could be requested without the password, and confirming an email could sign in to an account already in use. Both are closed.
- Only the newest code works, and an account gets at most 5 codes an hour.
- The dashboard now has the form for entering a reset code, which was missing.
- Server errors no longer show internal details.

### Security (server, new in 0.5.0)
- A login code works only in the browser that gave the right password.
- Wrong passwords are also counted per account, from all addresses together.
- The dashboard keeps its sign-in in a cookie that page scripts cannot read, and removes the tokens older versions stored. Signing out, a new password and a suspended account end a session at once. Everyone signs in again once after this change.
- Another website cannot make a manager's browser change settings. The pages carry no inline scripts, so the browser refuses any script that is not ours.
- Passwords are hashed with 600,000 rounds (six chained PBKDF2-SHA-256 calls of 100,000) instead of 100,000. Existing ones are strengthened at the next sign-in.
- One address cannot make the server send emails without limit. Separately, at most 50 password-free emails (sign-up and reset) go out a day across all accounts, so sign-in codes always get through; this can delay a reset until the next day.
- On a new server, the owner's account needs a secret set with the deploy. Before, the first person to sign up became the owner.

### New

- **Watch-only mode.** One switch per PC. It blocks nothing and lists what would have been blocked, for finding wrong blocks on a new PC. Only the manager can turn it on, in the dashboard. The dashboard, the PC's status page and the tray say the PC is not protected.
- **Full Internet Block.** One switch per PC. No program gets online except the filter itself, not even to allowed sites, and network printers keep working. You choose which programs can be opened; every other one is closed about 2 seconds after it starts. If you choose none, no program is closed. A pause opens the internet and all programs until it ends. It cannot be on together with watch-only mode. Tested in a Windows 11 VM with a stand-in for a printer, not with a real one.
- **Report a problem** on the block page, the status page and the tray. Reports wait on the PC while there is no internet. The manager sees them under Problem Reports.
- **A desktop window.** The tray icon opens it. It shows whether the filter is on and what is blocked, and has buttons to ask for a site, report a problem, pause and look for updates. Pausing says first that it needs a PIN from the person who manages the PC. "Manage this PC" opens the dashboard and forgets the sign-in when it closes. Tested against a stand-in for the filter, not yet in a VM.
- **A better start page and activity page.** The start page lists what needs attention, charts what was blocked and shows what every PC does now. "Logs" is now "Activity", with search, several filters, live refresh and a CSV download. A blocked site can be allowed from its entry.
- **The page of a PC has tabs:** Overview, Blocking, Sites, Hours, Pause and PIN, Activity and Tools. Each has its own address, and Back works. The overview says what the PC blocks and what happened last. Whether the filter is on, and pausing, stay in view on every tab. "Remove Device" is under Tools.
- The list of PCs shows a super admin the name of each PC's manager instead of an account id.
- **Work tools** and **Block unknown calls**: two switches per PC, both off at first. The first allows SSH and work VPNs, the second also blocks programs that connect without looking up a name.
- **Ended by force.** The manager sees when someone ends the filter on a PC, and gets an alert on the dashboard after three times within five minutes.
- **Choose how sites open:** only the sites on your list, only the kinds of sites you allow, or everything except what you block. This replaces the "Allowed sites only" switch; PCs that had it on keep it as "Only sites on my list".
- **Presets** for a child, teen, adult or work PC, when adding a PC or later. Child opens only a list of learning sites. Teen opens eight kinds of sites and blocks sites the filter does not know. Adult opens everything except unsafe kinds. Work also blocks social media, videos, music and games, but keeps work sites such as LinkedIn, Teams and YouTube open. Every setting is shown before it is saved, and you can change it.

### Recovery and locked categories (tests on the server and pages, not yet in a VM)

- **Recovery code.** Each PC has a code on its page in the dashboard that takes the filter off without internet, also when the filter does not start. It is replaced after it was shown or used. It does not work in Safe Mode.
- **Locked categories.** Partners can no longer turn off the seven basic categories. The owner can, and can allow it per partner. Sites on the Whitelist still open.
- **More categories.** Shopping, news, religion, education, travel, sports and many more, 36 in all, in groups. Video and music are now two. None of the new ones is on unless you choose it. The lists are a demo. Update a PC to 0.5.0 before you choose a new category: version 0.4.0 stops taking changes when it meets a name it does not know.
- Setup no longer says "filtering is active" for a PC that reports a problem, such as a missing firewall.

### Rules (unit tests only, not yet in a VM)

- A blocked part of an allowed site now stays blocked: `games.school.example` under an allowed `school.example`.
- No-internet hours and "Allowed sites only" no longer stop Windows Update, Defender's updates and the clock.
- Page checking leaves more alone: 19 large banks, insurers and credit agencies that the public list lacks, and sign-in pages and patient portals on any site.

### Names and search (tested with local servers, not yet in a VM)

- Names that only your own network knows, such as an office server or a printer, now open. The filter asks the network's DNS server when the public ones do not know a name, and accepts only addresses inside the network.
- Names that belong to your office or home network no longer go to public DNS servers. They are asked at the network's own server, including one typed in by hand. Tested with local servers, not yet in a VM.
- The watchdog no longer waits forever when the agent program hangs while it locks the filter. It ends it after 30 seconds and goes on watching.
- The built-in SQLite, which keeps the log on the PC, goes from 3.45.0 to 3.55.0.
- Uninstalling also removes the filter window's own data from each Windows user's folder.
- An uninstall that was cut off halfway, for example by a power failure, can be started again and finishes. Before, no code was accepted any more and the leftovers stayed.
- When the server cannot check an uninstall code, the message now also names the recovery code.
- Google Translate's page proxy and the Wayback Machine are on the VPNs and proxies list. They show other sites' pages.
- Safe search also covers Brave Search and Yandex. Startpage is sent to its safe address, but it is not confirmed that this hides explicit results.

### Fixed after the outside review (60 findings)

**Dashboard**
- A slow answer about one PC could show or save its settings, logs or uninstall code under another PC. Every answer is now tied to its PC, and typed text is cleared when another PC is opened.
- Removing a PC deleted its history at once and made its uninstall code impossible. It now leaves the list and nothing else changes. Deleting for good is a second step that needs the PC's name.
- "Filter on" could show while the PC was paused with its PIN, had no lists yet, or could not save its settings. The PC now reports these and the page says so. A pause that was asked for and one that the PC confirmed look different.
- A site could be in the allowed and the blocked list at once, and an approved request had no way back. A site is now in one list, and approvals are shown and can be ended.
- A web address of a single page was silently turned into the whole site. It is now refused with an explanation.
- Adding a PC again after a mistake or a lost answer made a second one. The name, settings and PIN are now saved together, once.
- "Update all PCs" could reach other PCs than it had counted. A failed update request no longer looks like nothing was chosen.
- Lists of PCs, site requests and reports stopped after a fixed number of rows. They now have pages, and the oldest waiting request comes first.
- When the numbers on the first page cannot be loaded, it says so and does not show 0.
- The preset for a child kept or dropped the person's own allowed sites without a word. It now says what stays and what goes.
- PCs can be opened and settings changed with the keyboard alone, and a dialog keeps the keyboard inside.
- "A new code was sent" appeared when the email had failed.
- An owner could be denied or suspended as if they were a partner. Suspending and activating partners is now in the audit log too.
- One PC could send any number of site requests and events. Both now have a limit.
- The audit log also has changed settings, PINs, pauses, uninstall codes, and added, removed and deleted PCs.

**PC**
- An update was accepted as soon as the new version answered and downloaded. It now has to block as well, and still be linked to the same account.
- Going back to the old version was reported as done without a check. If the old version is not seen to filter, the dashboard says that it is not confirmed.
- Damaged settings were replaced by defaults, which unlinked the PC. They now come back from a second copy.
- Settings that could not be saved were not tried again until the next change. They now are, and the dashboard shows it.
- Setup that was closed after the key was used left a key that no longer worked. Starting it again with the same key now goes on.
- Setup said "protected" before it had checked. It now says what it saw.
- Setup names the Windows features it wants to turn off and asks first, checks that they really are off, and names those that are not.
- Uninstall deleted browser policies that were there before setup. It now puts them back.
- An event that was sent twice was stored twice. Events deleted before they could be sent are counted.
- A report that the server refused was sent again forever. It is kept, with the reason, on the status page.
- Commands behind a restart in the remote console were lost.
- A file planted before the install, such as a category list with a high version, could keep the real one out. Setup now empties the data folder first, and the agent checks the signature of its lists every time it reads them.
- Ordinary sites broke with the default settings, because the Adult, Gambling, Malware and Social media lists also held advertising and statistics sites such as Google Tag Manager. The lists now come from sources without them, and lists that block an everyday site can no longer be published.
- Settings left by an earlier install won over a new activation.
- Another program on port 80 could answer for the filter during an update. Setup now checks that the answer is the filter's.
- Setup can no longer be run over an installed filter, which used up a key.
- A proxy or certificate that another product had set in the browser policies was replaced or deleted. It now stays while page checking is off, and uninstall puts it back.
- Restarting the PC gave five new PIN tries. The count is now kept.
- When putting back the DNS servers failed during uninstall, the saved ones were deleted, and trying again could not find them.
- When another program held port 80 or 443 at the start, the block page never appeared. The filter now keeps trying.
- The browser extension said "This site is not blocked" for any page that was not the block page. It now asks the filter, and says when it does not know.

### Changed

- A PIN can only pause. The "whitelist" and "uninstall" switches never did anything and are gone.
- The server, not the browser, makes the device ID.
- There is one sign-in page, with "Resend code" and the password reset. "Code sent" appears only when a code was sent; otherwise the reason is shown.
- After signing up you enter the code from the email at once. Before, the sign-up page did not ask for it.
- The account page has only your name, organization and password, and the same menu as the other pages. PCs and logs are under Devices and Logs, which already did the same.
- The logs page shows how many pages there are, and a filter covers all of them.
- Partners show their number of PCs.
- Buttons are large enough for a finger on phones, and switches can be used with the keyboard.
- The download page shows the newest version by itself.
- The browser extension's file was in a format that browsers no longer accept, and its ID was worked out wrongly. Both are fixed. It has a new ID, and setup and updates remove the old one from the browser policies.
- The browser extension says "This site is not blocked" instead of offering an unblock request for every site. It checks the filter once a minute, not on every page.
- Dating and violence are blocked by default, for every PC whose categories were never changed.
- With "Allowed sites only" on, no-internet hours now close the allowed sites too. Without it, allowed sites stay open during those hours, as before.
- A website that gives its own name this PC's address is refused.
- The agent and the watchdog now notice when the other one hangs, not only when it stops. After a minute without a sign of life it is ended and started again. Before, the sign of life stayed on forever once given.
- A changed or removed agent program is put back within 30 seconds, and an agent started from a changed file is restarted. Before, a change was only noted.
- A power loss during an update no longer leaves old and new programs mixed. At the next start the update is checked again or undone.
- Sites the manager blocked are reported as blocked by the manager, not as malware. A site on several lists always shows the same category.
- Changed DNS settings, new networks and changed browser policies are noticed through Windows within about a second, instead of by looking every 3 seconds.
- Our own list of 10 malware sites is gone. It held only websites that security researchers use. PCs drop them when the next signed lists are published.
- The key of the filter's own certificate is encrypted by Windows too.
- The settings file is encrypted by Windows for the SYSTEM account. The old key was made from serial numbers that any program can read.
- Known encrypted DNS servers are blocked by IPv6 address too, and the IPv4 list was checked and corrected.
- The filter's own certificate now has a period of 10 years and can only sign websites. PCs that have the old one get a new one with the same key.
- With web page checking on, opening more than 1000 sites no longer makes every site's certificate again.
- The log names browser policies only when one had to be set, instead of every 3 seconds.

### Fixed

- Messages said "Partner denyd" and "Partner suspendd".
- Signing out on the approval page did not end the session.
- Ending the agent by force opened every address to programs that already knew one, until it ran again. The blocking rules now stay in Windows and the running agent adds the permits, so the internet stays closed instead.
- Two settings changed at the same moment, for example in two tabs, could undo each other without a word. Both are now kept.
- The setup page said that filtering was active as soon as the key was used, before the filter was installed. A PC's page said "Filter on" for a PC that was offline or never installed. Both now wait for the PC to say so.
- Typing a wrong current password on the account page signed you out.

### Known limits

- Git over SSH and work VPNs with IKEv2 or L2TP are blocked, unless **Work tools** is on for the PC.
- A VPN that uses only UDP on an unusual port, from a program the filter does not know, still connects, unless **Block unknown calls** is on for the PC. That breaks most calls and many games.
- Watch-only mode lists sites and programs. Connections that only the firewall blocks, such as VPN ports, are not listed.
- Watch-only mode ends by itself when the PC has not reached our server for 10 minutes, and comes back when it does.
- Videos on learning sites that come from YouTube do not play with the child preset.
- With the teen preset, many harmless sites are still blocked because our lists are short, and some pages miss pictures.
- A name is removed from a report only if it is the name of an account or folder on that PC, or follows words like "my name is". The form asks people not to write names.
- A PC needs version 0.5.0 before watch-only mode can be turned on for it.
- The browser extension does not install by itself on a home PC. Chrome and Edge need it in their stores, and Firefox needs it signed by Mozilla. The filter works without it.

## 0.4.0 (2026-12-23)

### Read first

- **Not signed with a Windows code-signing certificate.** Windows may show "Unknown publisher" or a SmartScreen warning during setup. Updates are signed with our own key and checked by the filter.
- **Not tested on Windows 10.** Tested in a Windows 11 virtual machine only.

### Moving from 0.2.0 or older

These versions cannot update themselves. On each PC, once:

1. Uninstall the old version.
2. In the dashboard, copy the PC's activation key, or add the PC again.
3. Run the new `ShalomKarrFilterSetup.exe` and enter the key.

From 0.4.0 on, PCs update themselves.

### New

- Updates in the background, signed and put back by themselves if the new version does not work. "Update all PCs" or only chosen ones from the dashboard.
- Remote console: seven fixed commands to check or restart a PC from the dashboard.
- Web page checking (off by default): block single pages and types of files inside secure sites.
- No-internet hours, allowed sites only, safe search, blocked apps, and five more categories.
- Pause and resume from the dashboard, or on the PC with the PIN.
- A status page on the PC, and uninstalling from Windows Settings, the Start Menu or the tray with a code from the dashboard.
- Category lists come through our signed channel.

### Safer

- Only SYSTEM can change, stop or remove the filter. It also runs in Safe Mode with Networking.
- Programs can connect only to addresses the filter looked up, so an address known in advance does not open a blocked site.
- VPN, Tor and proxy programs are recognised by their maker and original name, so renaming them does not help. Tor is recognised by what is inside its files.
- A user's own proxy settings are ignored.
- Updates and category lists still arrive when the PC may open only allowed sites, or when GitHub is blocked on it.
- If one DNS company cannot be reached, others are asked.
- Extension policies that other products set in Chrome, Edge or Firefox are kept, both on install and on uninstall.
- Dashboard: text from strangers could run a script in a manager's page. Fixed.

### Known limits

- An administrator who takes ownership of the files or runs programs as SYSTEM can still remove the filter. The person being filtered needs a standard account.
- An allowed site on the same internet address as a blocked one opens that address to programs that ask for it directly.
- A VPN that uses an unusual UDP port and is not one we recognise can still connect.
- Someone able to edit or repack a Tor or VPN program can still hide it from these checks.
- Uninstalling needs the internet, because the code is checked by the server (until 0.5.0).
- If the PC loses power during a failed update, the old version is not put back by itself.
- While a normal update restarts the filter, new site names cannot be looked up for about three seconds (in the VM, 7 lookups failed between 8 s and 11 s after the update began). If a new version does not work, new names cannot be looked up for about three minutes (second 23 to second 211 in the VM). Blocked sites stay blocked throughout.
- Sleep and wake were not tested, because the virtual machine cannot sleep.

## 0.2.0 and older

See the [releases page](https://github.com/Shalom-Karr/ContentFilter-v2/releases).
