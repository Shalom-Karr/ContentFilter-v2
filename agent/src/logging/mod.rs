use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rusqlite::{params, Connection};
use serde::Serialize;
use tokio::sync::watch;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;
use crate::config::FilterConfig;
use crate::report::Report;

const DB_PATH: &str = r"C:\ProgramData\ContentFilter\logs.db";
const CLEANUP_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const RETENTION_DAYS: i64 = 30;
const MAX_UNSENT_REPORTS: i64 = 20;

pub struct ActivityLogger {
    conn: Mutex<Connection>,
}

/// One local record waiting to be sent, in the shape the API expects.
#[derive(Serialize)]
pub struct PendingLog {
    #[serde(skip)]
    table: &'static str,
    #[serde(skip)]
    id: i64,
    event_type: String,
    details: String,
    timestamp: String,
}

// Allowed DNS lookups stay on the PC; only blocks, bypass attempts and service events are uploaded.
const UPLOAD_QUERIES: [(&str, &str); 4] = [
    ("dns_queries", "SELECT id, timestamp, 'blocked', json_object('domain', domain, 'category', result) FROM dns_queries WHERE uploaded = 0 AND blocked = 1 ORDER BY id LIMIT ?1"),
    ("blocked_apps", "SELECT id, timestamp, 'app_blocked', json_object('app', exe_name, 'reason', reason) FROM blocked_apps WHERE uploaded = 0 ORDER BY id LIMIT ?1"),
    ("bypass_attempts", "SELECT id, timestamp, 'bypass_attempt', json_object('type', attempt_type, 'details', details) FROM bypass_attempts WHERE uploaded = 0 ORDER BY id LIMIT ?1"),
    ("service_events", "SELECT id, timestamp, event_type, message FROM service_events WHERE uploaded = 0 ORDER BY id LIMIT ?1"),
];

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
            -- Made by versions before 0.5.0, which never put anything in it.
            DROP TABLE IF EXISTS blocked_connections;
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
            );
            CREATE TABLE IF NOT EXISTS reports (
                id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                kind TEXT NOT NULL,
                domain TEXT NOT NULL,
                message TEXT NOT NULL,
                version TEXT NOT NULL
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

    pub fn log_blocked_app(&self, exe_name: &str, reason: &str) {
        let Ok(conn) = self.conn.lock() else {
            error!("Logger lock poisoned");
            return;
        };
        if let Err(e) = conn.execute(
            "INSERT INTO blocked_apps (exe_name, reason) VALUES (?1, ?2)",
            params![exe_name, reason],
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

    /// One the watchdog noted while we were not running. `at` is in seconds since 1970.
    pub fn log_noted_attempt(&self, at: u64, attempt_type: &str, details: &str) {
        let Ok(conn) = self.conn.lock() else { return };
        let sql = "INSERT INTO bypass_attempts (timestamp, attempt_type, details, reverted) VALUES (datetime(?1, 'unixepoch'), ?2, ?3, 1)";
        if let Err(e) = conn.execute(sql, params![at as i64, attempt_type, details]) {
            warn!("Failed to log a noted attempt: {e}");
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

    /// Something watch-only mode let through. `what` is a site or a program.
    pub fn log_would_block(&self, event_type: &str, what: &str, reason: &str) {
        let key = if event_type == "would_block_app" { "app" } else { "domain" };
        self.log_service_event(event_type, &serde_json::json!({ key: what, "reason": reason }).to_string());
    }

    /// Keeps a problem report until the server has it. False if there are already too many unsent.
    pub fn save_report(&self, report: &Report) -> bool {
        let Ok(conn) = self.conn.lock() else { return false };
        let sql = "INSERT INTO reports (id, created_at, kind, domain, message, version)
            SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE (SELECT COUNT(*) FROM reports) < ?7";
        conn.execute(sql, params![report.id, report.created_at, report.kind, report.domain, report.message, report.version, MAX_UNSENT_REPORTS])
            .inspect_err(|e| warn!("Could not save a problem report: {e}"))
            .is_ok_and(|saved| saved == 1)
    }

    pub fn unsent_reports(&self) -> Vec<Report> {
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        conn.prepare("SELECT id, created_at, kind, domain, message, version FROM reports ORDER BY rowid")
            .and_then(|mut stmt| {
                stmt.query_map([], |row| {
                    Ok(Report {
                        id: row.get(0)?,
                        created_at: row.get(1)?,
                        kind: row.get(2)?,
                        domain: row.get(3)?,
                        message: row.get(4)?,
                        version: row.get(5)?,
                    })
                })?
                .collect()
            })
            .unwrap_or_else(|e| {
                warn!("Could not read the problem reports: {e}");
                Vec::new()
            })
    }

    /// The server has it, so the PC need not keep what was written.
    pub fn mark_report_sent(&self, id: &str) {
        let Ok(conn) = self.conn.lock() else { return };
        if let Err(e) = conn.execute("DELETE FROM reports WHERE id = ?1", params![id]) {
            warn!("Could not remove a sent problem report: {e}");
        }
    }

    /// Newest first: service events, bypass attempts and closed programs, but no websites.
    pub fn recent_events(&self, limit: usize) -> Vec<String> {
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        let sql = "SELECT timestamp || ' UTC  ' || kind || '  ' || COALESCE(details, '') FROM (
                SELECT timestamp, event_type AS kind, message AS details FROM service_events WHERE event_type NOT LIKE 'would_block%'
                UNION ALL SELECT timestamp, attempt_type, details FROM bypass_attempts
                UNION ALL SELECT timestamp, 'app_blocked', exe_name FROM blocked_apps
            ) ORDER BY timestamp DESC LIMIT ?1";
        conn.prepare(sql)
            .and_then(|mut stmt| stmt.query_map(params![limit as i64], |row| row.get(0))?.collect())
            .unwrap_or_else(|e| vec![format!("The log could not be read: {e}")])
    }

    /// Oldest unsent records, up to `limit` from each table.
    pub fn pending_uploads(&self, limit: usize) -> Vec<PendingLog> {
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        let mut pending = Vec::new();
        for (table, sql) in UPLOAD_QUERIES {
            let rows = conn.prepare(sql).and_then(|mut stmt| {
                stmt.query_map(params![limit as i64], |row| {
                    Ok(PendingLog {
                        table,
                        id: row.get(0)?,
                        timestamp: row.get(1)?,
                        event_type: row.get(2)?,
                        details: row.get::<_, Option<String>>(3)?.unwrap_or_default(),
                    })
                })?
                .collect::<Result<Vec<_>, _>>()
            });
            match rows {
                Ok(rows) => pending.extend(rows),
                Err(e) => warn!("Could not read {table} for upload: {e}"),
            }
        }
        pending
    }

    pub fn mark_uploaded(&self, sent: &[PendingLog]) {
        let Ok(conn) = self.conn.lock() else { return };
        for log in sent {
            let sql = format!("UPDATE {} SET uploaded = 1 WHERE id = ?1", log.table);
            if let Err(e) = conn.execute(&sql, params![log.id]) {
                warn!("Could not mark {} {} uploaded: {e}", log.table, log.id);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uploads_each_record_once_and_keeps_later_ones() {
        let conn = Connection::open_in_memory().unwrap();
        ActivityLogger::create_tables(&conn).unwrap();
        let logger = ActivityLogger { conn: Mutex::new(conn) };

        logger.log_dns_query("bad.example", "1", "Adult", true);
        logger.log_dns_query("private.example", "1", "", false);
        logger.log_service_event("pause", "Paused");
        let sent = logger.pending_uploads(10);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].event_type, "blocked");
        assert!(sent[0].details.contains("bad.example"));

        logger.log_dns_query("later.example", "1", "Adult", true);
        logger.mark_uploaded(&sent);
        let rest = logger.pending_uploads(10);
        assert_eq!(rest.len(), 1);
        assert!(rest[0].details.contains("later.example"));
    }

    #[test]
    fn a_database_from_an_older_version_still_works() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE blocked_connections (id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL, remote_ip TEXT NOT NULL);
            CREATE TABLE blocked_apps (id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL DEFAULT (datetime('now')), exe_name TEXT NOT NULL,
                exe_path TEXT, sha256 TEXT, reason TEXT, uploaded INTEGER NOT NULL DEFAULT 0);
            INSERT INTO blocked_apps (exe_name, reason) VALUES ('old.exe', 'blocked exe name');",
        )
        .unwrap();
        ActivityLogger::create_tables(&conn).unwrap();
        let tables = "SELECT COUNT(*) FROM sqlite_master WHERE name = 'blocked_connections'";
        assert_eq!(conn.query_row(tables, [], |row| row.get::<_, i64>(0)).unwrap(), 0);
        let logger = ActivityLogger { conn: Mutex::new(conn) };
        logger.log_blocked_app("new.exe", "blocked exe name");
        logger.cleanup_old_records();
        assert_eq!(logger.pending_uploads(10).len(), 2);
    }

    #[test]
    fn a_report_waits_until_it_is_sent() {
        let conn = Connection::open_in_memory().unwrap();
        ActivityLogger::create_tables(&conn).unwrap();
        let logger = ActivityLogger { conn: Mutex::new(conn) };
        let report = |i: i64| Report { id: format!("r{i}"), kind: "other".into(), ..Default::default() };

        assert!((0..MAX_UNSENT_REPORTS).all(|i| logger.save_report(&report(i))));
        assert!(!logger.save_report(&report(99)), "too many unsent");
        assert_eq!(logger.unsent_reports().len() as i64, MAX_UNSENT_REPORTS);
        logger.mark_report_sent("r0");
        assert_eq!(logger.unsent_reports()[0].id, "r1");
        assert!(logger.save_report(&report(99)));
    }

    #[test]
    fn remote_events_name_no_sites() {
        let conn = Connection::open_in_memory().unwrap();
        ActivityLogger::create_tables(&conn).unwrap();
        let logger = ActivityLogger { conn: Mutex::new(conn) };
        logger.log_would_block("would_block", "bet.example", "Gambling");
        logger.log_service_event("resume", "Filtering resumed");
        assert_eq!(logger.recent_events(10).len(), 1);
        let sent = logger.pending_uploads(10);
        assert_eq!((sent[0].event_type.as_str(), sent[0].details.contains("bet.example")), ("would_block", true));
    }
}
