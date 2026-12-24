-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Apply before deploying the Worker: every device sync writes this column.
-- 1 while the PC says watch-only mode has it open.
ALTER TABLE devices ADD COLUMN unprotected INTEGER NOT NULL DEFAULT 0;
-- The PC chooses the id, so a report sent twice is stored once.
CREATE TABLE IF NOT EXISTS problem_reports (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  domain TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '',
  version TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  received_at TEXT NOT NULL DEFAULT (datetime('now')),
  done_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_reports_device ON problem_reports(device_id, received_at);
