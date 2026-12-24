-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Apply before deploying the Worker: the overview and the activity page read these columns.
-- SQLite works these out from each event, also from those that are already here, so nothing has to fill them.
-- PCs send times in two formats. `at` has one.
ALTER TABLE activity_log ADD COLUMN at TEXT GENERATED ALWAYS AS (datetime(created_at)) VIRTUAL;
ALTER TABLE activity_log ADD COLUMN category TEXT GENERATED ALWAYS AS (
  CASE WHEN json_valid(details) THEN CASE WHEN json_extract(details, '$.domain') IS NOT NULL
    THEN COALESCE(json_extract(details, '$.category'), json_extract(details, '$.reason')) END END) VIRTUAL;
ALTER TABLE activity_log ADD COLUMN site TEXT GENERATED ALWAYS AS (
  CASE WHEN json_valid(details) THEN COALESCE(json_extract(details, '$.domain'), json_extract(details, '$.app')) END) VIRTUAL;
-- The charts, without reading the events themselves.
CREATE INDEX IF NOT EXISTS idx_activity_blocked ON activity_log(device_id, at, category, site, event_type) WHERE event_type = 'blocked';
-- The newest events of some PCs. Also does what idx_activity_device did.
CREATE INDEX IF NOT EXISTS idx_activity_device_at ON activity_log(device_id, at);
DROP INDEX IF EXISTS idx_activity_device;
-- The newest events of all PCs.
CREATE INDEX IF NOT EXISTS idx_activity_at ON activity_log(at);
