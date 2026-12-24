-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Apply before deploying the Worker: every sync reads these.
-- Takes the filter off a PC without internet. The PC has only the hash, and has said that it has this one.
ALTER TABLE devices ADD COLUMN recovery_code TEXT;
ALTER TABLE devices ADD COLUMN recovery_hash TEXT;
-- Sent to the PC, but not confirmed. Until it is, the PC takes the one above too.
ALTER TABLE devices ADD COLUMN recovery_next_code TEXT;
ALTER TABLE devices ADD COLUMN recovery_next_hash TEXT;
-- When a manager last looked at the code. It is replaced an hour later.
ALTER TABLE devices ADD COLUMN recovery_shown_at TEXT;
