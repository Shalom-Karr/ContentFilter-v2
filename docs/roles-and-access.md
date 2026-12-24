# Roles & Access Control

## Role Hierarchy

```
Super Admin (Organization Owner)
  └── IT Partners (Sub-admins, manually approved)
       └── Devices (assigned to a partner)
            └── Device User (PIN-gated access only)
```

## Roles

### Super Admin

The organization owner. Full control over everything.

| Permission | Details |
|-----------|---------|
| Manage IT Partners | Approve/deny/suspend partner applications |
| Unlock categories | Choose which locked categories a partner can turn off |
| Manage all devices | View and configure any device in the org |
| View all logs | Activity across every device |
| Handle uninstalls | One-time uninstall codes for any device |

### IT Partner (Sub-Admin)

A managed administrator account. Must be **manually approved** by a Super Admin before gaining access.

| Permission | Details |
|-----------|---------|
| Add devices | Name a PC and get its activation key |
| Manage own devices | Configure devices assigned to them only |
| Set PINs | Set/change device PINs for their devices |
| View logs | Activity logs for their devices only |
| Handle uninstalls | One-time uninstall codes for their devices only |
| Approve unblock requests | For their devices only |

**Cannot:**
- See other partners' devices
- Create other IT Partner accounts
- Access org settings
- Delete the organization
- Turn off Adult, Gambling, Malware, Drugs, VPNs and proxies, Dating or Violence, unless a super admin allowed it for their account (Partners page, **Blocked categories**). Taking that back turns nothing on by itself. A site on the Whitelist still opens, even in a locked category. Pausing and watch-only mode are not limited by this

### Device User

The person using the filtered device. No dashboard access.

| Permission | Details |
|-----------|---------|
| Enter PIN to pause | Temporarily pause content filtering (admin sets max duration) |
| Request unblock | Submit a domain + reason for review |
| View block page | See why a site was blocked |

**Cannot:**
- Change filter settings
- Modify blocklists
- Uninstall (requires a one-time code from the admin or IT partner)

## Registration Flows

### IT Partner (admin-approved)

```
1. Person visits filter.shalomkarr.com/admin/register.html
2. Fills in: name, email, password, organization, reason
3. Account created with role: it_partner, status: pending_verification
4. Person enters the 6-digit code from the email → status: pending
5. Super Admin approves or denies on the Partners page

   If APPROVED:
     → Account status: approved, and the partner gets an email
     → Partner can log in and manage devices

   If DENIED:
     → Account status: denied, and the partner gets an email
     → Cannot log in
```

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
| **pending_verification** | No | No | → pending (after the email code) |
| **pending** | No | No | → approved / denied (IT Partner review) |
| **approved** | Yes (full access) | Yes (own devices, or all for super_admin) | → suspended |
| **denied** | No | No | → approved (admin reconsiders) |
| **suspended** | No (even super_admin) | No (devices remain, management locked) | → approved (reactivated) |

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
PUT    /api/partners/:id/approve        — Approve partner (sends email)
PUT    /api/partners/:id/deny           — Deny partner (sends email)
PUT    /api/partners/:id/suspend        — Suspend active partner
PUT    /api/partners/:id/activate       — Reactivate suspended partner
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
GET    /api/devices/:id/logs            — View device logs
POST   /api/devices/:id/pause           — Pause filtering
DELETE /api/devices/:id/pause           — Resume filtering
POST   /api/devices/:id/commands        — Remote console
POST   /api/devices/:id/uninstall-code  — One-time uninstall code
GET    /api/updates                     — PCs that can be updated
POST   /api/updates                     — Update chosen or all PCs
```

All endpoints enforce row-level security: partners see only their own devices, `super_admin` sees all. Suspended accounts are blocked regardless of role.

## PIN System

### Admin/IT Partner sets the PIN

```
PUT /api/devices/:id/pin
{
  "pin": "4829",
  "max_pause_minutes": 60,
  "pin_permissions": ["pause"]
}
```

A PIN has 4 to 8 digits. The longest pause is 0 to 1440 minutes, and 0 means that the PIN cannot pause.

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
