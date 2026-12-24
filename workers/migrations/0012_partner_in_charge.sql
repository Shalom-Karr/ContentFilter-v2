-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Apply before deploying the Worker: every list of PCs reads these.
-- The IT partner in charge of a family's PC. `managed_by` stays the account that added it.
ALTER TABLE devices ADD COLUMN partner_id TEXT REFERENCES accounts(id);
-- A new value each time someone else takes charge.
ALTER TABLE devices ADD COLUMN partner_change TEXT;
-- Who last set the PIN. Empty for PINs from before.
ALTER TABLE devices ADD COLUMN pin_set_by TEXT;
CREATE INDEX IF NOT EXISTS idx_devices_partner ON devices(partner_id);
-- Partners the family or the owner sent away from a PC. They cannot take charge of it again until one of those two allows it.
CREATE TABLE IF NOT EXISTS refused_partners (
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  PRIMARY KEY (device_id, account_id)
);
-- What an account has to know, shown on its start page until it is dismissed.
CREATE TABLE IF NOT EXISTS notices (
  id TEXT PRIMARY KEY,
  account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  message TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  mailed_at TEXT,
  seen_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_notices_account ON notices(account_id);
