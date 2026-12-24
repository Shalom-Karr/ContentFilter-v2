-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Apply before deploying the Worker: every device sync writes `reported`.
-- What the PC itself says, as JSON: { "paused_until": time or null, "problems": ["firewall", ...] }.
ALTER TABLE devices ADD COLUMN reported TEXT;
-- Removed from the list. The PC stays linked, so it can still be uninstalled with a code or put back.
ALTER TABLE devices ADD COLUMN removed_at TEXT;
-- Chosen by the page that adds the PC, so trying again does not add it twice.
ALTER TABLE devices ADD COLUMN request_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_request ON devices(managed_by, request_id);
