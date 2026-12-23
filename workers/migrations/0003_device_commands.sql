-- Apply with: npx wrangler d1 migrations apply shalomkarr-filter --remote
-- Apply before deploying the Worker: every device sync reads this table.
CREATE TABLE IF NOT EXISTS device_commands (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  command TEXT NOT NULL,
  argument TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  sent_at TEXT,
  output TEXT
);
CREATE INDEX IF NOT EXISTS idx_commands_device ON device_commands(device_id);
