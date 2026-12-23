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
| Billing & settings | Organization-level configuration |
| Create filtering profiles | Reusable config templates |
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
- Access billing or org settings
- Delete the organization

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

## IT Partner Approval Flow

```
1. Person visits filter.shalomkarr.com/register
2. Selects "IT Partner" account type
3. Fills in: name, email, organization, reason
4. Account created with status: PENDING

5. Super Admin receives notification (email + dashboard alert)
6. Super Admin reviews at /admin/partners
7. Super Admin clicks Approve or Deny

   If APPROVED:
     → Account status: ACTIVE
     → Partner gets email: "Your account is approved"
     → Partner can log in and manage devices

   If DENIED:
     → Account status: DENIED
     → Partner gets email: "Your application was not approved"
     → Cannot log in (sees "Application denied" message)
```

## Account Statuses

| Status | Can log in | Can manage devices | Transition |
|--------|-----------|-------------------|------------|
| **pending** | Yes (limited — sees "Awaiting approval") | No | → approved / denied |
| **approved** | Yes (full IT Partner access) | Yes (own devices) | → suspended |
| **denied** | No | No | → approved (admin reconsiders) |
| **suspended** | No | No (devices remain, management locked) | → approved (reactivated) |

## Database Schema

### accounts table

```sql
ALTER TABLE accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'it_partner';
-- Values: 'super_admin', 'it_partner'

ALTER TABLE accounts ADD COLUMN parent_id UUID REFERENCES accounts(id);
-- Which super admin created/approved this partner (NULL for super admins)

ALTER TABLE accounts ADD COLUMN status TEXT NOT NULL DEFAULT 'pending';
-- Values: 'pending', 'approved', 'denied', 'suspended'

ALTER TABLE accounts ADD COLUMN organization TEXT;
-- Partner's organization name

ALTER TABLE accounts ADD COLUMN application_reason TEXT;
-- Why they want to be a partner

ALTER TABLE accounts ADD COLUMN reviewed_at TIMESTAMPTZ;
-- When the super admin reviewed the application

ALTER TABLE accounts ADD COLUMN reviewed_by UUID REFERENCES accounts(id);
-- Which super admin reviewed it
```

### devices table

```sql
ALTER TABLE devices ADD COLUMN managed_by UUID REFERENCES accounts(id);
-- Which IT partner manages this device (NULL = managed by super admin directly)
```

## API Endpoints

### Partner Management (Super Admin only)

```
GET    /api/admin/partners              — List all partner applications (filterable by status)
GET    /api/admin/partners/:id          — Get partner details
PUT    /api/admin/partners/:id/approve  — Approve partner application
PUT    /api/admin/partners/:id/deny     — Deny partner application
PUT    /api/admin/partners/:id/suspend  — Suspend active partner
PUT    /api/admin/partners/:id/activate — Reactivate suspended partner
```

### Device Management (IT Partner)

```
GET    /api/devices                     — List devices managed by this partner
POST   /api/devices/register            — Register new device (by Device ID)
GET    /api/devices/:id/settings        — Get device config (own devices only)
PUT    /api/devices/:id/settings        — Update device config (own devices only)
PUT    /api/devices/:id/pin             — Set device PIN (own devices only)
GET    /api/devices/:id/logs            — View device logs (own devices only)
```

All IT Partner endpoints automatically filter by `managed_by = current_user_id`. An IT Partner cannot access a device they don't manage — the API returns 404 (not 403, to avoid leaking device existence).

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
