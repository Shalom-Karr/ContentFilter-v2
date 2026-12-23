-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Wrangler records applied migrations, so each statement runs once.
ALTER TABLE devices ADD COLUMN token_hash TEXT;
ALTER TABLE devices ADD COLUMN applied_revision TEXT;
ALTER TABLE devices ADD COLUMN applied_at TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_devices_token_hash ON devices(token_hash);
