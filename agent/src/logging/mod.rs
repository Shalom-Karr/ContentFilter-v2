use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rusqlite::{params, Connection};
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use crate::config::FilterConfig;

const DB_PATH: &str = r"C:\ProgramData\ContentFilter\logs.db";
const CLEANUP_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const RETENTION_DAYS: i64 = 30;

pub struct ActivityLogger {
    conn: Mutex<Connection>,
}

impl ActivityLogger {
    pub fn open() -> Result<Self, rusqlite::Error> {
        if let Some(dir) = Path::new(DB_PATH).parent() {
            std::fs::create_dir_all(dir).ok();
        }

        let conn = Connection::open(DB_PATH)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")?;
        Self::create_tables(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn create_tables(conn: &Connection) -> Result<(), rusqlite::Error> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS dns_queries (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                domain TEXT NOT NULL,
                query_type TEXT,
                result TEXT,
                blocked INTEGER NOT NULL DEFAULT 0,
                uploaded INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS blocked_connections (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                remote_ip TEXT NOT NULL,
                remote_port INTEGER,
                process_name TEXT,
                reason TEXT,
                uploaded INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS blocked_apps (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                exe_name TEXT NOT NULL,
                exe_path TEXT,
                sha256 TEXT,
                reason TEXT,
                uploaded INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS bypass_attempts (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                attempt_type TEXT NOT NULL,
                details TEXT,
                reverted INTEGER NOT NULL DEFAULT 0,
                uploaded INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS service_events (
                id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL DEFAULT (datetime('now')),
                event_type TEXT NOT NULL,
                message TEXT,
                uploaded INTEGER NOT NULL DEFAULT 0
            );",
        )?;
        Ok(())
    }

    pub fn log_dns_query(&self, domain: &str, query_type: &str, result: &str, blocked: bool) {
        let Ok(conn) = self.conn.lock() else {
            error!("Logger lock poisoned");
            return;
        };
        if let Err(e) = conn.execute(
            "INSERT INTO dns_queries (domain, query_type, result, blocked) VALUES (?1, ?2, ?3, ?4)",
            params![domain, query_type, result, blocked as i32],
        ) {
            warn!("Failed to log DNS query: {e}");
        }
    }

    pub fn log_blocked_app(
        &self,
        exe_name: &str,
        exe_path: Option<&str>,
        sha256: Option<&str>,
        reason: &str,
    ) {
        let Ok(conn) = self.conn.lock() else {
            error!("Logger lock poisoned");
            return;
        };
        if let Err(e) = conn.execute(
            "INSERT INTO blocked_apps (exe_name, exe_path, sha256, reason) VALUES (?1, ?2, ?3, ?4)",
            params![exe_name, exe_path, sha256, reason],
        ) {
            warn!("Failed to log blocked app: {e}");
        }
    }

    pub fn log_bypass_attempt(&self, attempt_type: &str, details: &str, reverted: bool) {
        let Ok(conn) = self.conn.lock() else {
            error!("Logger lock poisoned");
            return;
        };
        if let Err(e) = conn.execute(
            "INSERT INTO bypass_attempts (attempt_type, details, reverted) VALUES (?1, ?2, ?3)",
            params![attempt_type, details, reverted as i32],
        ) {
            warn!("Failed to log bypass attempt: {e}");
        }
    }

    pub fn log_service_event(&self, event_type: &str, message: &str) {
        let Ok(conn) = self.conn.lock() else {
            error!("Logger lock poisoned");
            return;
        };
        if let Err(e) = conn.execute(
            "INSERT INTO service_events (event_type, message) VALUES (?1, ?2)",
            params![event_type, message],
        ) {
            warn!("Failed to log service event: {e}");
        }
    }

    pub fn recent_entries(&self, limit: usize) -> Vec<serde_json::Value> {
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        let mut results = Vec::new();

        for table in &["dns_queries", "blocked_apps", "bypass_attempts", "service_events"] {
            let sql = format!(
                "SELECT * FROM {table} WHERE uploaded = 0 ORDER BY id DESC LIMIT ?1"
            );
            let mut stmt = match conn.prepare(&sql) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let col_count = stmt.column_count();
            let names: Vec<String> = (0..col_count)
                .map(|i| stmt.column_name(i).unwrap_or("?").to_string())
                .collect();

            let rows = stmt.query_map(params![limit as i64], |row| {
                let mut map = serde_json::Map::new();
                for (i, name) in names.iter().enumerate() {
                    if let Ok(val) = row.get::<_, String>(i) {
                        map.insert(name.clone(), serde_json::Value::String(val));
                    } else if let Ok(val) = row.get::<_, i64>(i) {
                        map.insert(name.clone(), serde_json::json!(val));
                    }
                }
                map.insert("_table".to_string(), serde_json::Value::String(table.to_string()));
                Ok(serde_json::Value::Object(map))
            });

            if let Ok(rows) = rows {
                for row in rows.flatten() {
                    results.push(row);
                    if results.len() >= limit { return results; }
                }
            }
        }
        results
    }

    pub fn mark_uploaded(&self, count: usize) {
        let Ok(conn) = self.conn.lock() else { return };
        for table in &["dns_queries", "blocked_apps", "bypass_attempts", "service_events"] {
            let sql = format!(
                "UPDATE {table} SET uploaded = 1 WHERE id IN (SELECT id FROM {table} WHERE uploaded = 0 ORDER BY timestamp DESC LIMIT ?1)"
            );
            let _ = conn.execute(&sql, params![count as i64]);
        }
    }

    pub fn cleanup_old_records(&self) {
        let Ok(conn) = self.conn.lock() else {
            error!("Logger lock poisoned");
            return;
        };
        let cutoff = format!("-{RETENTION_DAYS} days");
        for table in &[
            "dns_queries",
            "blocked_connections",
            "blocked_apps",
            "bypass_attempts",
            "service_events",
        ] {
            let sql = format!("DELETE FROM {table} WHERE timestamp < datetime('now', ?1)");
            match conn.execute(&sql, params![cutoff]) {
                Ok(n) if n > 0 => info!("Cleaned {n} old records from {table}"),
                Err(e) => warn!("Cleanup failed for {table}: {e}"),
                _ => {}
            }
        }
    }
}

static LOGGER: OnceLock<ActivityLogger> = OnceLock::new();

pub fn logger() -> Option<&'static ActivityLogger> {
    LOGGER.get()
}

pub fn init() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    match ActivityLogger::open() {
        Ok(l) => {
            let _ = LOGGER.set(l);
            info!("Activity logger initialized at {DB_PATH}");
        }
        Err(e) => {
            error!("Failed to open activity database: {e}");
        }
    }
}

pub async fn flush_loop(_config: Arc<FilterConfig>, shutdown_rx: &mut watch::Receiver<bool>) {
    info!("Log cleanup loop starting (interval: {:?})", CLEANUP_INTERVAL);
    let mut interval = tokio::time::interval(CLEANUP_INTERVAL);

    loop {
        tokio::select! {
            _ = interval.tick() => {
                if let Some(l) = logger() {
                    l.cleanup_old_records();
                }
            }
            _ = shutdown_rx.changed() => {
                info!("Log cleanup loop shutting down");
                return;
            }
        }
    }
}
