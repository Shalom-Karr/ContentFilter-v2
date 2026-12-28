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
const MAX_PAGE: usize = 200;

pub struct ActivityLogger {
    conn: Mutex<Connection>,
}

/// One local record waiting to be sent, in the shape the API expects.
#[derive(Serialize)]
pub struct PendingLog {
    #[serde(skip)]
    table: &'static str,
    #[serde(skip)]
    row: i64,
    /// Stays the same when it is sent again, so the server can count it once.
    id: String,
    event_type: String,
    details: String,
    timestamp: String,
}

// Allowed DNS lookups stay on the PC; only blocks, bypass attempts and service events are uploaded.
const UPLOAD_QUERIES: [(&str, &str); 4] = [
    ("dns_queries", "SELECT id, event_id, timestamp, 'blocked', json_object('domain', domain, 'category', result) FROM dns_queries WHERE uploaded = 0 AND blocked = 1 ORDER BY id LIMIT ?1"),
    ("blocked_apps", "SELECT id, event_id, timestamp, 'app_blocked', json_object('app', exe_name, 'reason', reason) FROM blocked_apps WHERE uploaded = 0 ORDER BY id LIMIT ?1"),
    ("bypass_attempts", "SELECT id, event_id, timestamp, 'bypass_attempt', json_object('type', attempt_type, 'details', details) FROM bypass_attempts WHERE uploaded = 0 ORDER BY id LIMIT ?1"),
    ("service_events", "SELECT id, event_id, timestamp, event_type, message FROM service_events WHERE uploaded = 0 ORDER BY id LIMIT ?1"),
];

/// The tables above, and how many never sent events a deleted row stands for. An old count of deleted
/// events is added to the new one.
const NEVER_SENT: [(&str, &str); 4] = [
    ("dns_queries", "uploaded = 0 AND blocked = 1"),
    ("blocked_apps", "uploaded = 0"),
    ("bypass_attempts", "uploaded = 0"),
    ("service_events", "(uploaded = 0) * CASE event_type WHEN 'events_dropped' THEN CAST(message AS INTEGER) ELSE 1 END"),
];

/// A problem report the server will never accept.
#[derive(Debug, PartialEq, Serialize)]
pub struct RefusedReport {
    pub created_at: String,
    pub reason: String,
}

fn add_column(conn: &Connection, table: &str, column: &str) -> Result<(), rusqlite::Error> {
    let found = "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name = ?2";
    if conn.query_row(found, [table, column], |row| row.get::<_, i64>(0))? == 0 {
        conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} TEXT"))?;
    }
    Ok(())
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
        // The server's reason. Reports that are still waiting have none.
        add_column(conn, "reports", "refused")?;
        for (table, _) in NEVER_SENT {
            add_column(conn, table, "event_id")?;
            // A trigger, because an update that is undone lets an older version write here again.
            conn.execute_batch(&format!(
                "CREATE TRIGGER IF NOT EXISTS {table}_event_id AFTER INSERT ON {table} WHEN NEW.event_id IS NULL BEGIN
                    UPDATE {table} SET event_id = lower(hex(randomblob(16))) WHERE id = NEW.id;
                END;
                UPDATE {table} SET event_id = lower(hex(randomblob(16))) WHERE event_id IS NULL;"
            ))?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn in_memory() -> Self {
        let conn = Connection::open_in_memory().unwrap();
        Self::create_tables(&conn).unwrap();
        Self { conn: Mutex::new(conn) }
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

    /// A page someone wanted to see and could not. The address is kept without what follows `?` or `#`,
    /// where searches and sign-in keys are. Loading it again within a minute is not a new entry.
    pub fn log_page_blocked(&self, host: &str, address: &str, reason: &str) {
        let page: String = address.split(['?', '#']).next().unwrap_or("/").chars().take(MAX_PAGE).collect();
        let host: String = host.chars().take(253).collect();
        let details = serde_json::json!({ "domain": host, "page": page, "reason": reason }).to_string();
        let known = self.conn.lock().is_ok_and(|conn| {
            let sql = "SELECT EXISTS (SELECT 1 FROM service_events WHERE event_type = 'page_blocked' AND message = ?1 AND timestamp > datetime('now', '-1 minute'))";
            conn.query_row(sql, [&details], |row| row.get(0)).unwrap_or(false)
        });
        if !known {
            self.log_service_event("page_blocked", &details);
        }
    }

    /// Keeps a problem report until the server has it. False if there are already too many unsent.
    pub fn save_report(&self, report: &Report) -> bool {
        let Ok(conn) = self.conn.lock() else { return false };
        let sql = "INSERT INTO reports (id, created_at, kind, domain, message, version)
            SELECT ?1, ?2, ?3, ?4, ?5, ?6 WHERE (SELECT COUNT(*) FROM reports WHERE refused IS NULL) < ?7";
        conn.execute(sql, params![report.id, report.created_at, report.kind, report.domain, report.message, report.version, MAX_UNSENT_REPORTS])
            .inspect_err(|e| warn!("Could not save a problem report: {e}"))
            .is_ok_and(|saved| saved == 1)
    }

    pub fn unsent_reports(&self) -> Vec<Report> {
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        conn.prepare("SELECT id, created_at, kind, domain, message, version FROM reports WHERE refused IS NULL ORDER BY rowid")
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

    /// Kept until the cleanup, so the person who wrote it can see that it did not arrive.
    pub fn mark_report_refused(&self, id: &str, reason: &str) {
        let Ok(conn) = self.conn.lock() else { return };
        if let Err(e) = conn.execute("UPDATE reports SET refused = ?2 WHERE id = ?1", params![id, reason]) {
            warn!("Could not mark a refused problem report: {e}");
        }
    }

    pub fn refused_reports(&self) -> Vec<RefusedReport> {
        let Ok(conn) = self.conn.lock() else { return Vec::new() };
        conn.prepare("SELECT created_at, refused FROM reports WHERE refused IS NOT NULL ORDER BY rowid DESC")
            .and_then(|mut stmt| {
                stmt.query_map([], |row| Ok(RefusedReport { created_at: row.get(0)?, reason: row.get(1)? }))?.collect()
            })
            .unwrap_or_else(|e| {
                warn!("Could not read the refused problem reports: {e}");
                Vec::new()
            })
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
                        row: row.get(0)?,
                        id: row.get(1)?,
                        timestamp: row.get(2)?,
                        event_type: row.get(3)?,
                        details: row.get::<_, Option<String>>(4)?.unwrap_or_default(),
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
            if let Err(e) = conn.execute(&sql, params![log.row]) {
                warn!("Could not mark {} {} uploaded: {e}", log.table, log.row);
            }
        }
    }

    pub fn cleanup_old_records(&self) {
        let Ok(mut conn) = self.conn.lock() else {
            error!("Logger lock poisoned");
            return;
        };
        if let Err(e) = delete_old(&mut conn) {
            warn!("Cleanup of old records failed: {e}");
        }
    }
}

/// All or nothing, so no event is deleted without being counted.
fn delete_old(conn: &mut Connection) -> Result<(), rusqlite::Error> {
    let changes = conn.transaction()?;
    let cutoff = format!("-{RETENTION_DAYS} days");
    let mut dropped = 0;
    for (table, never_sent) in NEVER_SENT {
        let sql = format!("DELETE FROM {table} WHERE timestamp < datetime('now', ?1) RETURNING {never_sent}");
        let deleted: Vec<i64> = changes.prepare(&sql)?.query_map([&cutoff], |row| row.get(0))?.collect::<Result<_, _>>()?;
        if !deleted.is_empty() {
            info!("Cleaned {} old records from {table}", deleted.len());
        }
        dropped += deleted.iter().sum::<i64>();
    }
    changes.execute("DELETE FROM reports WHERE refused IS NOT NULL AND datetime(created_at) < datetime('now', ?1)", [&cutoff])?;
    if dropped > 0 {
        // The number must come first: NEVER_SENT reads it back.
        let message = format!("{dropped} events were deleted before they could be sent, because they were older than {RETENTION_DAYS} days");
        changes.execute("INSERT INTO service_events (event_type, message) VALUES ('events_dropped', ?1)", [message])?;
    }
    changes.commit()
}

static LOGGER: OnceLock<ActivityLogger> = OnceLock::new();

/// Whether a browser asks for a page to show, not for a picture or script in one. Browsers leave out
/// `Sec-Fetch-Dest` for sites without HTTPS.
pub fn wants_page(sec_fetch_dest: Option<&str>, accept: Option<&str>) -> bool {
    sec_fetch_dest.map_or_else(|| accept.is_some_and(|a| a.contains("text/html")), |dest| dest == "document")
}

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
    fn a_blocked_page_is_noted_with_its_address_but_without_searches_and_only_once_a_minute() {
        let logger = ActivityLogger::in_memory();
        logger.log_page_blocked("games.example", "/chess/play?q=my+secret", "Gaming");
        logger.log_page_blocked("games.example", "/chess/play?q=other#part", "Gaming");
        logger.log_page_blocked("games.example", &"/é".repeat(500), "Gaming");
        let sent = logger.pending_uploads(10);
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].event_type, "page_blocked");
        assert_eq!(serde_json::from_str::<serde_json::Value>(&sent[0].details).unwrap(), serde_json::json!({ "domain": "games.example", "page": "/chess/play", "reason": "Gaming" }));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&sent[1].details).unwrap()["page"].as_str().unwrap().chars().count(), MAX_PAGE);

        logger.conn.lock().unwrap().execute("UPDATE service_events SET timestamp = datetime('now', '-2 minutes')", []).unwrap();
        logger.log_page_blocked("games.example", "/chess/play", "Gaming");
        assert_eq!(logger.pending_uploads(10).len(), 3);
    }

    #[test]
    fn a_page_is_told_from_what_it_loads() {
        assert!(wants_page(Some("document"), None));
        assert!(wants_page(None, Some("text/html,application/xhtml+xml")));
        for (dest, accept) in [(Some("image"), Some("image/avif")), (Some("iframe"), Some("text/html")), (None, Some("*/*")), (None, None)] {
            assert!(!wants_page(dest, accept), "{dest:?} {accept:?}");
        }
    }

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
        let pending = logger.pending_uploads(10);
        assert_eq!(pending.len(), 2);
        assert!(pending.iter().all(|log| log.id.len() == 32) && pending[0].id != pending[1].id);
    }

    #[test]
    fn an_event_keeps_its_id_when_it_is_sent_again() {
        let logger = ActivityLogger::in_memory();
        logger.log_dns_query("bad.example", "1", "Adult", true);
        logger.log_blocked_app("game.exe", "blocked exe name");
        logger.log_noted_attempt(1_800_000_000, "filter_ended", "ended");
        logger.log_service_event("pause", "Paused");
        let ids = || logger.pending_uploads(10).iter().map(|log| serde_json::to_value(log).unwrap()["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        let first = ids();
        assert!(first.iter().all(|id| id.len() == 32 && id.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))), "{first:?}");
        assert_eq!(first.iter().collect::<std::collections::HashSet<_>>().len(), 4);
        // What every start does.
        ActivityLogger::create_tables(&logger.conn.lock().unwrap()).unwrap();
        assert_eq!(ids(), first);
    }

    #[test]
    fn events_that_were_never_sent_are_counted_when_they_are_deleted() {
        let logger = ActivityLogger::in_memory();
        let age = |sql: &str| logger.conn.lock().unwrap().execute_batch(sql).unwrap();
        let events = || logger.pending_uploads(10).into_iter().map(|log| (log.event_type, log.details)).collect::<Vec<_>>();
        logger.log_service_event("resume", "sent long ago");
        logger.mark_uploaded(&logger.pending_uploads(10));
        logger.log_dns_query("bad.example", "1", "Adult", true);
        logger.log_dns_query("allowed.example", "1", "", false);
        logger.log_blocked_app("game.exe", "blocked exe name");
        age("UPDATE service_events SET timestamp = datetime('now', '-31 days');
            UPDATE dns_queries SET timestamp = datetime('now', '-31 days');
            UPDATE blocked_apps SET timestamp = datetime('now', '-31 days');");
        logger.log_service_event("pause", "new");
        logger.cleanup_old_records();
        let kept = events();
        assert_eq!(kept[0], ("pause".into(), "new".into()));
        assert_eq!(kept[1].0, "events_dropped");
        assert!(kept[1].1.starts_with("2 events "), "{}", kept[1].1);
        logger.cleanup_old_records();
        assert_eq!(events(), kept, "nothing more was deleted");

        // Offline for another month: the first count is not lost with its event.
        age("UPDATE service_events SET timestamp = datetime('now', '-31 days');");
        logger.cleanup_old_records();
        let kept = events();
        assert_eq!(kept.len(), 1);
        assert!(kept[0].1.starts_with("3 events "), "{}", kept[0].1);
    }

    #[test]
    fn a_refused_report_is_kept_for_30_days_but_not_sent_again() {
        let logger = ActivityLogger::in_memory();
        let report = |id: &str, created_at: String| Report { id: id.into(), created_at, kind: "other".into(), ..Default::default() };
        let now = chrono::Utc::now();
        logger.save_report(&report("new", now.to_rfc3339()));
        logger.save_report(&report("old", (now - chrono::Duration::days(31)).to_rfc3339()));
        logger.save_report(&report("waiting", (now - chrono::Duration::days(31)).to_rfc3339()));
        logger.mark_report_refused("new", "Not a valid report");
        logger.mark_report_refused("old", "Not a valid report");
        logger.cleanup_old_records();
        assert_eq!(logger.refused_reports(), [RefusedReport { created_at: now.to_rfc3339(), reason: "Not a valid report".into() }]);
        assert_eq!(logger.unsent_reports().iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), ["waiting"]);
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
