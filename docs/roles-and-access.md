# Roles & Access Control

## Role Hierarchy

```
Super Admin (Organization Owner)
  ├── IT Partners (Sub-admins, manually approved)
  │    └── Devices (assigned to a partner)
  │         └── Device User (PIN-gated access only)
  └── Families (sign up alone)
       └── Their own devices, at most 10
```

## The three roles at a glance

| | Super admin | IT partner | Family |
|---|---|---|---|
| Role in the database | `super_admin` | `it_partner` | `user` |
| Starts after | The secret set at deploy | Email code and the owner's approval. At a domain in `AUTO_PARTNER_DOMAINS`: email code only | Email code |
| PCs | All | Those they added, and those they are in charge of. No limit | Those they added, at most 10 |
| Activity, requests and reports | Of all PCs | Of these PCs | Of these PCs |
| Sites, hours, modes and other categories | Yes | Yes | Yes |
| Turn off one of the seven locked categories | Yes | Only what the owner unlocked | Only what the owner unlocked |
| Pause from the dashboard | Yes | Yes | No |
| Turn the filter back on | Yes | Yes | Yes |
| Set or change a PIN, its rights and the longest pause | Yes | Yes | No |
| Remove a PIN | Yes | Yes | Yes |
| Turn watch-only mode on | Yes | Yes | No |
| Turn watch-only mode off | Yes | Yes | Yes |
| Uninstall and recovery code | Yes | Yes | Yes |
| Remove or delete a PC | Yes | Only PCs that are not a family's | Yes |
| Take charge of a PC by its device ID | Puts any partner in charge | Yes | No |
| End a link | Yes | Own | Of own PCs |
| Accounts and audit log | Yes | No | No |

The server enforces all of this. The pages show the same, with the reason.

### An IT partner in charge of a PC

Any approved IT partner can take charge of a PC by typing its whole device ID (32 characters) under Devices, **Link a PC**. `workers/src/link.ts` holds the rules.

- **A family's PC** stays the family's (`managed_by`); the partner is stored in `partner_id`. Both see it. The family sees "IT partner: name" on the page of the PC and can end it
- **A PC a partner added** changes hands: `managed_by` becomes the new partner, and the earlier one no longer sees it
- **Another partner has it already:** the server answers 409, the page asks "This PC is looked after by another IT partner. Take it over?", and the same request with `take_over: true` does it
- **Not found:** an unknown ID, a removed PC, and a PC the super admin manages give one and the same answer. Each try is in the audit log (`pc_link_refused`). 5 wrong tries lock an address for 30 minutes, and an account has 30 tries an hour
- **What the earlier partner left stops working:** PIN, running pause, unused uninstall codes and waiting commands, and the recovery code is replaced. The PC learns of it with its next sync, so a PC without internet keeps the old PIN and recovery code until then. A PIN or pause from the super admin stays. So do settings, watch-only mode and allowed sites
- **A no holds.** When the family or the owner ends a link, or the owner puts another partner in charge, the earlier partner cannot link this PC again (table `refused_partners`). They get the same answer as for an unknown ID, and the try is in the audit log. It holds also when another partner had the PC in between. The family lifts it with **Allow again** on the page of the PC, the owner by putting that partner in charge or with the same button. It does not apply when a partner stops by themselves, or when another partner took the PC over. It is about one account on one PC: a second account of the same person is not recognised
- **A PC that is not installed yet** gets a new activation key when it changes hands. A family's partner does not see the family's key
- **Everyone concerned is told** on their start page: the family, the earlier partner, and the owner when a PC changes hands. The family and the earlier partner also get an email while the day's share of emails lasts
- **At the same moment** only one partner gets the PC. All changes are one transaction that starts from the state both had seen
- **The super admin** can put any approved partner in charge on the page of the PC, for example to give it back
- **A suspended partner** loses access at once. Their PIN on a PC keeps working until the link ends or someone else takes charge

The device ID is no secret: whoever sits at the PC can read it. The safety is that only approved partners can use it, that everyone concerned is told, and that a no from the family or the owner holds.

Every list, number and command for "own PCs" uses `ownPcs()` in `workers/src/middleware.ts`, and every change uses `ownNow()`, which also asks whether the account is still active.

## Roles

### Super Admin

The organization owner. Full control over everything.

| Permission | Details |
|-----------|---------|
| Manage IT Partners | Approve/deny/suspend partner applications |
| Manage families | See family accounts, suspend and reactivate them |
| Unlock categories | Choose which locked categories a partner or family can turn off |
| Manage all devices | View and configure any device in the org |
| View all logs | Activity across every device |
| Handle uninstalls | One-time uninstall codes for any device |
| Read support mail | Mail to the support address, and a list of what was sent from it. Codes from our own emails are hidden, also when an answer quotes them. A code that someone writes in an unusual way can still be seen |

### IT Partner (Sub-Admin)

A managed administrator account. Must be **manually approved** by a Super Admin before gaining access.

| Permission | Details |
|-----------|---------|
| Add devices | Name a PC and get its activation key |
| Manage own devices | Configure devices assigned to them only |
| Set PINs | Set/change device PINs for their devices |
| View logs | Activity logs for their devices only |
| Handle uninstalls | One-time uninstall codes for their devices only |
| Approve unblock requests | For their devices only, for 15 minutes, 1 hour, 1 day, 1 week or always |

**Cannot:**
- See other partners' devices
- Create other IT Partner accounts
- Access org settings
- Delete the organization
- Turn off Adult, Gambling, Malware, Drugs, VPNs and proxies, Dating or Violence, unless a super admin allowed it for their account (Accounts page, **Blocked categories**). Taking that back turns nothing on by itself. A site on the Whitelist still opens, even in a locked category. Pausing and watch-only mode are not limited by this

### Family

For someone who filters the PCs of their own family. In the database this is the role `user`. It has the permissions of an IT partner for its own devices, with these differences:

- **No pause, no PIN, no watch-only mode.** An IT partner or the owner does that. A family can end a pause or watch-only mode, and remove a PIN
- **Limits.** 300 changes a day, and about 2,000 events a day from all PCs together, see [What a PC can store](architecture.md#what-a-pc-can-store)
- **No approval.** The account works as soon as the email address is confirmed
- **At most 10 PCs.** A PC that was removed from the list counts too, because its filter still runs. Deleting it for good makes room
- **The basic categories are locked**, as for a partner. The lock protects the person at the PC from a stolen or careless account, and anyone can make a family account. The owner can unlock categories for one family

A family cannot become a partner: nothing in a request changes a role. Someone who needs both uses a second email address.

### Device User

The person using the filtered device. No dashboard access.

| Permission | Details |
|-----------|---------|
| Enter PIN to pause | Temporarily pause content filtering (admin sets max duration) |
| Request unblock | Submit a domain, for how long, and a reason for review. The time is a wish: the manager's choice counts |
| View block page | See why a site was blocked |

**Cannot:**
- Change filter settings
- Modify blocklists
- Uninstall (requires a one-time code from the admin or IT partner)

## Registration Flows

### Family

```
1. Person visits filter.shalomkarr.com/admin/register.html and chooses "For my family"
2. Fills in: name, email, password
3. Account created with role: user, status: pending_verification
4. Person enters the 6-digit code from the email → status: approved, and is signed in
```

At most 20 sign-up and reset emails go to families each day, see [Rate limiting](architecture.md#rate-limiting).

As long as nobody entered the code, anyone can sign up with the same address again. The new sign-up replaces the old one and its codes stop working. The page keeps a value from its own sign-up. The code works only together with it, so the page does not confirm a sign-up that somebody else put in its place, and strangers cannot use up the guesses. Signing in with the password gives a new code and a new value. This holds for partners too, until the owner decides about them.

### IT Partner (admin-approved)

```
1. Person visits filter.shalomkarr.com/admin/register.html
2. Chooses "I look after PCs for others", and fills in: name, email, password, organization, reason
3. Account created with role: it_partner, status: pending_verification
4. Person enters the code from the email (6 digits, 8 at these domains) → status: pending
   With an address at exactly one of AUTO_PARTNER_DOMAINS (workers/src/auth.ts) → approved
   at this moment, "Approved by address" on the Accounts page. Subdomains, unusual
   addresses and those with a "+" do not count. Not for an account the owner already decided about
5. Super Admin approves or denies on the Accounts page

   If APPROVED:
     → Account status: approved, and the partner gets an email
     → Partner can log in and manage devices

   If DENIED:
     → Account status: denied, and the partner gets an email
     → Cannot log in
```

The "+" is left out because `name+2@` usually reaches the mailbox of `name@`, whose account may be suspended. Other second names for one mailbox (aliases) remain possible: the server cannot know them.

The Super Admin's own account is made with the secret set when the server was deployed (see the README). There can be only one made this way.

### Login (all roles, 2FA required)

```
1. Person enters email + password
2. If valid → 6-digit OTP sent to email
3. Person enters OTP code
4. The browser gets a session cookie for 24 hours
```

## Account Statuses

| Status | Can log in | Can manage devices | Transition |
|--------|-----------|-------------------|------------|
| **pending_verification** | No | No | → pending (partner) or approved (family), after the email code |
| **pending** | No | No | → approved / denied (IT Partner review) |
| **approved** | Yes (full access) | Yes (own devices, or all for super_admin) | → suspended |
| **denied** | No | No | → approved (admin reconsiders) |
| **suspended** | No (even super_admin) | No (devices remain and go on blocking, management locked, no new activity is stored) | → approved (reactivated) |

## Database Schema

See `workers/schema.sql`, the later changes in `workers/migrations/`, and the overview in [architecture.md](architecture.md#database-schema-d1).

## API Endpoints

### Auth (public)

```
POST   /api/auth/register              — Create account (pending_verification)
POST   /api/auth/login                 — Password check → sends OTP
POST   /api/auth/verify-email          — Verify the email code → waits for approval
POST   /api/auth/verify-login-otp      — Verify login OTP → session cookie
POST   /api/auth/logout                — End the session
POST   /api/auth/resend-otp            — Send a new code
POST   /api/auth/forgot-password       — Send password reset code
POST   /api/auth/reset-password        — Reset password with code
```

### Account (signed in)

```
GET    /api/account/profile             — Get own profile
PUT    /api/account/profile             — Update name/organization
POST   /api/account/change-password     — Change password
```

### Partner Management (Super Admin only)

```
GET    /api/partners                    — List all partner applications
GET    /api/families                    — List family accounts
PUT    /api/partners/:id/approve        — Approve partner (sends email)
PUT    /api/partners/:id/deny           — Deny partner (sends email)
PUT    /api/partners/:id/suspend        — Suspend active partner or family
PUT    /api/partners/:id/activate       — Reactivate suspended partner or family
```

### Device Management (signed in, own devices only)

```
GET    /api/devices                     — List own devices (admin sees all)
POST   /api/devices                     — Create/enroll a device
GET    /api/devices/:id                 — Get device details
PUT    /api/devices/:id                 — Update device config
DELETE /api/devices/:id                 — Remove from the list, or delete for good
POST   /api/devices/:id/restore         — Put a removed device back
PUT    /api/devices/:id/pin             — Set device PIN
DELETE /api/devices/:id/pin             — Remove it
POST   /api/devices/link                — Take charge of a PC by its device ID (IT partner)
PUT    /api/devices/:id/partner         — Put a partner in charge (super admin)
DELETE /api/devices/:id/partner         — End a link
PUT    /api/devices/:id/partner/allow   — Let a partner who was sent away link the PC again (family, super admin)
GET    /api/devices/:id/logs            — View device logs
POST   /api/devices/:id/pause           — Pause filtering
DELETE /api/devices/:id/pause           — Resume filtering
POST   /api/devices/:id/commands        — Remote console
POST   /api/devices/:id/uninstall-code  — One-time uninstall code
GET    /api/updates                     — PCs that can be updated
POST   /api/updates                     — Update chosen or all PCs
```

All endpoints enforce row-level security: partners and families see only their own devices, `super_admin` sees all. Suspended accounts are blocked regardless of role.

## PIN System

### Admin/IT Partner sets the PIN

```
PUT /api/devices/:id/pin
{
  "pin": "482915",
  "max_pause_minutes": 60,
  "pin_permissions": ["pause"]
}
```

A PIN has 6 to 8 digits. Shorter ones from before 0.5.1 keep working until they are changed. The longest pause is 0 to 1440 minutes, and 0 means that the PIN cannot pause.

### Device user enters the PIN

On the device, the user interacts via the local block page server at `127.0.0.1`:

```
POST http://127.0.0.1/api/verify-pin     → Verify PIN
POST http://127.0.0.1/api/pause           → Pause filtering (requires PIN)
GET  http://127.0.0.1/api/pause-status    → Check pause status
POST http://127.0.0.1/api/resume          → Turn the filter back on (no PIN)
POST http://127.0.0.1/api/request-unblock → Request a domain be unblocked
```

### Pause behavior

- Pause **only affects content filtering** (DNS blocklist bypass)
- WFP rules **stay active** during pause — VPN, Tor, proxy still blocked
- Pause auto-expires after the set duration
- Admin can cancel a pause remotely via dashboard
- Pause events are logged to activity log
