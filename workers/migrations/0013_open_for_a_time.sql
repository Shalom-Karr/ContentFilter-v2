-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Apply before deploying the Worker: every sync reads `open_until`.
-- For how many minutes a site was asked for. 0 is always. Empty when the filter on the PC is too old to ask for a time.
ALTER TABLE unblock_requests ADD COLUMN asked_minutes INTEGER;
-- When an approved site closes again. Empty is never, as with every approval from before.
ALTER TABLE unblock_requests ADD COLUMN open_until TEXT;
