# Changelog

## 0.5.0 (not released yet)

### Security (server, live since 2026-12-23)
- Password reset codes could be guessed without limit. A code now has 8 digits, works once, and stops after 5 wrong tries from any address.
- A login code could be requested without the password, and confirming an email could sign in to an account already in use. Both are closed.
- Only the newest code works, and an account gets at most 5 codes an hour.
- The dashboard now has the form for entering a reset code, which was missing.
- Server errors no longer show internal details.

### Security (server, new in 0.5.0)
- A login code works only in the browser that gave the right password.
- Wrong passwords are also counted per account, from all addresses together.
- The dashboard keeps its sign-in in a cookie that page scripts cannot read. Signing out, a new password and a suspended account end a session at once. Everyone signs in again once after this change.
- Another website cannot make a manager's browser change settings, and the pages run only our own script files.
- Passwords are hashed with 600,000 rounds instead of 100,000. Existing ones are strengthened at the next sign-in.
- One address cannot make the server send emails without limit, and strangers together cannot use up the day's emails.
- On a new server, the owner's account needs a secret set with the deploy. Before, the first person to sign up became the owner.

### New

- **Watch-only mode.** One switch per PC. It blocks nothing and lists what would have been blocked, for finding wrong blocks on a new PC. Only the manager can turn it on, in the dashboard. The dashboard, the PC's status page and the tray say the PC is not protected.
- **Report a problem** on the block page, the status page and the tray. Reports wait on the PC while there is no internet. The manager sees them under Problem Reports.
- **Presets** for a child, teen, adult or work PC, when adding a PC or later. They fill in the categories, safe search, allowed sites and no-internet hours, and show every setting before it is saved. The child preset opens only a list of learning sites, which you can change.

### Changed

- A PIN can only pause. The "whitelist" and "uninstall" switches never did anything and are gone.
- The server, not the browser, makes the device ID.
- The download page shows the newest version by itself.
- Dating and violence are blocked by default, for every PC whose categories were never changed.
- With "Allowed sites only" on, no-internet hours now close the allowed sites too. Without it, allowed sites stay open during those hours, as before.
- A website that gives its own name this PC's address is refused.
- Sites the manager blocked are reported as blocked by the manager, not as malware. A site on several lists always shows the same category.
- Changed DNS settings, new networks and changed browser policies are noticed through Windows within about a second, instead of by looking every 3 seconds.
- Our own list of 10 malware sites is gone. It held only websites that security researchers use. PCs drop them when the next signed lists are published.
- The key of the filter's own certificate is encrypted by Windows too.
- The settings file is encrypted by Windows for the SYSTEM account. The old key was made from serial numbers that any program can read.
- Known encrypted DNS servers are blocked by IPv6 address too, and the IPv4 list was checked and corrected.
- The filter's own certificate now has a period of 10 years and can only sign websites. PCs that have the old one get a new one with the same key.
- With web page checking on, opening more than 1000 sites no longer makes every site's certificate again.
- The log names browser policies only when one had to be set, instead of every 3 seconds.

### Known limits

- Git over SSH and work VPNs with IKEv2 or L2TP are blocked. The agent has a setting that allows them (`allow_work_tools`), which the dashboard does not offer yet.
- A VPN that uses only UDP on an unusual port, from a program the filter does not know, still connects. The agent has a strict setting for this (`strict_udp`), which the dashboard does not offer yet. It breaks most calls and many games.
- Watch-only mode lists sites and programs. Connections that only the firewall blocks, such as VPN ports, are not listed.
- Watch-only mode ends by itself when the PC has not reached our server for 10 minutes, and comes back when it does.
- Videos on learning sites that come from YouTube do not play with the child preset.
- A name is removed from a report only if it is the name of an account or folder on that PC, or follows words like "my name is". The form asks people not to write names.
- A PC needs version 0.5.0 before watch-only mode can be turned on for it.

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
- Uninstalling needs the internet, because the code is checked by the server.
- If the PC loses power during a failed update, the old version is not put back by itself.
- While a normal update restarts the filter, new site names cannot be looked up for about ten seconds (8-11 s seen in the VM). If a new version does not work, the old one is back in about two to three minutes. Blocked sites stay blocked throughout.
- Sleep and wake were not tested, because the virtual machine cannot sleep.

## 0.2.0 and older

See the [releases page](https://github.com/Shalom-Karr/ContentFilter-v2/releases).
