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
| Manage all devices | View and configure any device in the org |
| Org-wide blocklists | Add/remove domains across all devices |
| View all logs | Activity across every device |
| Handle uninstalls | Challenge/response for any device |

### IT Partner (Sub-Admin)

A managed administrator account. Must be **manually approved** by a Super Admin before gaining access.

| Permission | Details |
|-----------|---------|
| Add devices | Register devices by Device ID |
| Manage own devices | Configure devices assigned to them only |
| Set PINs | Set/change device PINs for their devices |
| View logs | Activity logs for their devices only |
| Handle uninstalls | Challenge/response for their devices only |
| Approve unblock requests | For their devices only |

**Cannot:**
- See other partners' devices
- Create other IT Partner accounts
- Modify org-wide blocklists
- Access org settings
- Delete the organization

### User

A self-service account. Registers at `filter.shalomkarr.com/account`, verifies email via 6-digit OTP, and is auto-approved.

| Permission | Details |
|-----------|---------|
| Add own devices | Register and manage their own devices |
| View own logs | Activity logs for their devices only |
| Handle uninstalls | Challenge/response for their devices only |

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
- Uninstall (requires challenge/response through admin or IT partner)

## Registration Flows

### User (self-service)

```
1. Person visits filter.shalomkarr.com/account
2. Fills in: name, email, password
3. Account created with role: user, status: pending_verification
4. 6-digit OTP sent to email via Resend
5. Person enters OTP code
6. Account status → approved (auto-approved)
7. JWT issued → full access to manage own devices
```

### IT Partner (admin-approved)

```
1. Person visits filter.shalomkarr.com/account
2. Fills in: name, email, organization, reason
3. Account created with role: it_partner, status: pending
4. Super Admin reviews at /admin/partners
5. Super Admin clicks Approve or Deny

   If APPROVED:
     → Account status: approved
     → Partner gets email notification via Resend
     → Partner can log in and manage devices

   If DENIED:
     → Account status: denied
     → Partner gets email notification via Resend
     → Cannot log in
```

### Login (all roles, 2FA required)

```
1. Person enters email + password
2. If valid → 6-digit OTP sent to email
3. Person enters OTP code
4. JWT issued (HS256, 24h expiry)
```

## Account Statuses

| Status | Can log in | Can manage devices | Transition |
|--------|-----------|-------------------|------------|
| **pending_verification** | No | No | → approved (after email OTP) |
| **pending** | No | No | → approved / denied (IT Partner review) |
| **approved** | Yes (full access) | Yes (own devices, or all for super_admin) | → suspended |
| **denied** | No | No | → approved (admin reconsiders) |
| **suspended** | No (even super_admin) | No (devices remain, management locked) | → approved (reactivated) |

## Database Schema

### accounts table

```sql
CREATE TABLE accounts (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  organization TEXT,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',      -- 'super_admin', 'it_partner', 'user'
  status TEXT NOT NULL DEFAULT 'pending_verification',  -- 'pending_verification', 'pending', 'approved', 'denied', 'suspended'
  created_at TEXT NOT NULL
);
```

### devices table

```sql
CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL,
  name TEXT,
  device_id TEXT,
  last_seen TEXT,
  categories TEXT,
  settings TEXT
);
```

### auth tables

```sql
CREATE TABLE email_otps (id TEXT PK, account_id TEXT, code TEXT, purpose TEXT, expires_at TEXT, used INTEGER DEFAULT 0, created_at TEXT);
CREATE TABLE password_resets (id TEXT PK, account_id TEXT, code TEXT, expires_at TEXT, used INTEGER DEFAULT 0, created_at TEXT);
CREATE TABLE rate_limits (key TEXT PK, attempts INTEGER DEFAULT 1, first_attempt TEXT, last_attempt TEXT, locked_until TEXT);
```

## API Endpoints

### Auth (public)

```
POST   /api/auth/register              — Create account (pending_verification)
POST   /api/auth/login                 — Password check → sends OTP
POST   /api/auth/verify-email          — Verify email OTP → approve + JWT
POST   /api/auth/send-login-otp        — Resend login OTP
POST   /api/auth/verify-login-otp      — Verify login OTP → JWT
POST   /api/auth/resend-otp            — Resend any OTP
POST   /api/auth/forgot-password       — Send password reset code
POST   /api/auth/reset-password        — Reset password with code
```

### Account (JWT required)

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

### Device Management (JWT required, RLS-filtered)

```
GET    /api/devices                     — List own devices (admin sees all)
POST   /api/devices                     — Create/enroll a device
GET    /api/devices/:id                 — Get device details
PUT    /api/devices/:id                 — Update device config
DELETE /api/devices/:id                 — Remove device
PUT    /api/devices/:id/pin             — Set device PIN
GET    /api/devices/:id/logs            — View device logs
```

All endpoints enforce row-level security: users see only their own devices, `super_admin` sees all. Suspended accounts are blocked regardless of role.

## PIN System

### Admin/IT Partner sets the PIN

```
PUT /api/devices/:id/pin
{
  "pin": "4829",
  "max_pause_minutes": 60,
  "permissions": ["pause", "request_unblock"]
}
```

### Device user enters the PIN

On the device, the user interacts via the local block page server at `127.0.0.1`:

```
POST http://127.0.0.1/api/verify-pin     → Verify PIN
POST http://127.0.0.1/api/pause           → Pause filtering (requires PIN)
GET  http://127.0.0.1/api/pause-status    → Check pause status
POST http://127.0.0.1/api/request-unblock → Request a domain be unblocked
```

### Pause behavior

- Pause **only affects content filtering** (DNS blocklist bypass)
- WFP rules **stay active** during pause — VPN, Tor, proxy still blocked
- Pause auto-expires after the set duration
- Admin can cancel a pause remotely via dashboard
- Pause events are logged to activity log
