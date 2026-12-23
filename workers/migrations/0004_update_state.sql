-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- What the PC last said about an update: {"event","details","at"}.
ALTER TABLE devices ADD COLUMN update_state TEXT;
