CREATE TABLE accounts (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  name TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'it_partner',
  status TEXT NOT NULL DEFAULT 'pending',
  parent_id TEXT REFERENCES accounts(id),
  organization TEXT,
  application_reason TEXT,
  reviewed_at TEXT,
  reviewed_by TEXT REFERENCES accounts(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE devices (
  id TEXT PRIMARY KEY,
  device_id TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  managed_by TEXT REFERENCES accounts(id),
  pin_hash TEXT,
  max_pause_minutes INTEGER DEFAULT 0,
  pin_permissions TEXT DEFAULT '[]',
  settings TEXT DEFAULT '{}',
  activation_key TEXT,
  last_heartbeat TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE device_pauses (
  id TEXT PRIMARY KEY,
  device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL,
  cancelled INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT 'pin'
);

CREATE TABLE unblock_requests (
  id TEXT PRIMARY KEY,
  device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
  domain TEXT NOT NULL,
  reason TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  reviewed_by TEXT REFERENCES accounts(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  reviewed_at TEXT
);

CREATE TABLE uninstall_challenges (
  id TEXT PRIMARY KEY,
  device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
  challenge_code TEXT NOT NULL,
  response_code TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE activity_log (
  id TEXT PRIMARY KEY,
  device_id TEXT REFERENCES devices(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL,
  details TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE blocklist_entries (
  id TEXT PRIMARY KEY,
  category TEXT NOT NULL,
  domain TEXT NOT NULL,
  added_by TEXT REFERENCES accounts(id),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(category, domain)
);

CREATE INDEX idx_devices_managed_by ON devices(managed_by);
CREATE INDEX idx_pauses_device ON device_pauses(device_id);
CREATE INDEX idx_unblock_device ON unblock_requests(device_id);
CREATE INDEX idx_activity_device ON activity_log(device_id);
CREATE TABLE password_resets (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE email_otps (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  code TEXT NOT NULL,
  purpose TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE audit_log (
  id TEXT PRIMARY KEY,
  account_id TEXT REFERENCES accounts(id),
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  details TEXT,
  ip_address TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE rate_limits (
  key TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 1,
  first_attempt TEXT NOT NULL DEFAULT (datetime('now')),
  last_attempt TEXT NOT NULL DEFAULT (datetime('now')),
  locked_until TEXT
);

CREATE INDEX idx_audit_account ON audit_log(account_id);
CREATE INDEX idx_audit_action ON audit_log(action);
CREATE INDEX idx_blocklist_category ON blocklist_entries(category);
CREATE INDEX idx_password_resets_account ON password_resets(account_id);
CREATE INDEX idx_rate_limits_locked ON rate_limits(locked_until);
