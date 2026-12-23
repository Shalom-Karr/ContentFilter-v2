-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
ALTER TABLE devices ADD COLUMN agent_version TEXT;
