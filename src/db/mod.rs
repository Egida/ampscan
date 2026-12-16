pub mod default_ports;
pub mod models;
pub mod port_repo;
pub mod prefix_repo;
pub mod user_repo;

use anyhow::{Context, Result};
use rusqlite::Connection;
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

/// Thread-safe handle to the encrypted SQLCipher database.
pub type DbConn = Arc<Mutex<Connection>>;

/// Lock the database, converting a PoisonError into an anyhow::Error.
///
/// Using `.unwrap()` on a poisoned Mutex causes a panic cascade: if any thread panics
/// while holding the lock, every subsequent access via unwrap() also panics.
/// This helper converts the PoisonError into a recoverable error.
pub(crate) fn lock_db(conn: &DbConn) -> Result<MutexGuard<'_, Connection>> {
    conn.lock().map_err(|_| {
        anyhow::anyhow!(
            "Database lock is poisoned (a thread panicked while holding it). Restart the process."
        )
    })
}

/// Open (or create) an encrypted database at the given path with the given key.
/// Runs migrations to ensure schema is up to date.
pub fn open_database(path: &str, key: &str) -> Result<DbConn> {
    precreate_db_file_secure(path)?;

    let conn = Connection::open(path)
        .with_context(|| format!("Failed to open database file: {}", path))?;

    // Set the SQLCipher encryption key (AES-256).
    // The key is passed as a string pragma; SQLCipher copies it into its internal state.
    conn.pragma_update(None, "key", key)
        .context("Failed to set database encryption key")?;

    // Verify the key is correct by attempting to read the schema
    conn.execute_batch("SELECT count(*) FROM sqlite_master;")
        .context(
            "Invalid database encryption key. \
             Check that AMPSCAN_DB_KEY is set correctly.",
        )?;

    // Performance: enable WAL mode
    conn.pragma_update(None, "journal_mode", "WAL").ok();

    restrict_db_permissions(path)?;

    let conn = Arc::new(Mutex::new(conn));
    run_migrations(&conn)?;
    port_repo::seed_default_ports(&conn)?;
    restrict_db_permissions(path)?;
    Ok(conn)
}

#[cfg(unix)]
fn precreate_db_file_secure(path: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    if path == ":memory:" {
        return Ok(());
    }
    let p = std::path::Path::new(path);
    if p.exists() {
        return Ok(());
    }
    if let Some(parent) = p.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create parent directory for '{}'", path))?;
    }
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(p)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(e).with_context(|| format!("Failed to securely create DB file '{}'", path)),
    }
}

#[cfg(not(unix))]
fn precreate_db_file_secure(_path: &str) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn restrict_db_permissions(path: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    if path == ":memory:" {
        return Ok(());
    }
    let perms = std::fs::Permissions::from_mode(0o600);
    for candidate in [
        path.to_string(),
        format!("{}-wal", path),
        format!("{}-shm", path),
    ] {
        let p = std::path::Path::new(&candidate);
        if p.exists() {
            std::fs::set_permissions(p, perms.clone())
                .with_context(|| format!("Failed to set 0600 permissions on '{}'", candidate))?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_db_permissions(_path: &str) -> Result<()> {
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Schema
// ─────────────────────────────────────────────────────────────────────────────

const BASE_SCHEMA: &str = "
    CREATE TABLE IF NOT EXISTS ports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        port INTEGER NOT NULL,
        protocol TEXT NOT NULL CHECK(protocol IN ('udp', 'tcp')),
        name TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        probe_type TEXT NOT NULL,
        probe_payload BLOB,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now')),
        UNIQUE(port, protocol)
    );

    CREATE TABLE IF NOT EXISTS prefixes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        prefix TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL DEFAULT '',
        ip_version INTEGER NOT NULL CHECK(ip_version IN (4, 6)),
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (datetime('now')),
        updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
";

/// Create all tables and apply any pending schema migrations.
///
/// The `schema_version` table tracks the migration level applied to this database,
/// allowing safe incremental ALTER TABLE migrations in future versions without
/// requiring a full re-initialization.
fn run_migrations(conn: &DbConn) -> Result<()> {
    let c = lock_db(conn)?;

    // Step 1: Create base tables (safe to run on any existing DB)
    c.execute_batch(BASE_SCHEMA)
        .context("Failed to create base database schema")?;

    // Step 2: Create schema versioning table if it doesn't exist
    c.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_version (
            version INTEGER NOT NULL,
            applied_at TEXT NOT NULL DEFAULT (datetime('now'))
        );",
    )
    .context("Failed to create schema_version table")?;

    // Step 3: Determine current version (0 = pre-versioning, i.e. v1.2.x databases)
    let current_version: i64 = c
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_version",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0);

    // Step 4: Apply pending migrations in order
    //
    // Migration 1 (v1.3.0): Initial versioning baseline.
    // All databases — whether freshly created or upgraded from v1.2.x — are brought
    // to version 1. No schema changes are needed; this simply records the baseline.
    if current_version < 1 {
        c.execute("INSERT INTO schema_version (version) VALUES (1)", [])
            .context("Failed to record migration to version 1")?;
    }

    // Migration 2 (v1.5.9): Align default payloads/probe types with Shadowserver methodology
    // (QOTD/CHARGEN 1-byte \r, WS-Discovery <:/>\n, SLP/CoAP typed validators, SOCKS4/5 TCP probes,
    // and updated SIP/MikroTik descriptions).
    if current_version < 2 {
        c.execute(
            "UPDATE ports SET probe_payload = ?1 WHERE port IN (17, 19) AND protocol = 'udp' AND (probe_payload IS NULL OR length(probe_payload) = 0)",
            rusqlite::params![&[0x0Du8][..]],
        )?;
        c.execute(
            "UPDATE ports SET probe_payload = ?1 WHERE port = 3702 AND protocol = 'udp' AND probe_payload = ?2",
            rusqlite::params![&b"<:/>\n"[..], &[0x3Cu8, 0xAA, 0x3E, 0x0A][..]],
        )?;
        c.execute(
            "UPDATE ports SET probe_type = 'slp' WHERE port = 427 AND protocol = 'udp' AND probe_type = 'udp_payload'",
            [],
        )?;
        c.execute(
            "UPDATE ports SET probe_type = 'coap' WHERE port = 5683 AND protocol = 'udp' AND probe_type = 'udp_payload'",
            [],
        )?;
        c.execute(
            "UPDATE ports SET description = ?1 WHERE port = 5060 AND protocol = 'udp'",
            rusqlite::params!["Session Initiation Protocol - exposed SIP/UDP amplifies OPTIONS (~2x-4x) and enables INVITE retransmission amplification (up to ~30x)"],
        )?;
        c.execute(
            "UPDATE ports SET probe_type = 'socks', description = ?1 WHERE port = 4145 AND protocol = 'tcp' AND probe_type = 'tcp_connect'",
            rusqlite::params!["MikroTik open SOCKS proxy - SOCKS4/5 daemon confirmed on non-standard port"],
        )?;
        c.execute(
            "UPDATE ports SET probe_type = 'socks_meris', description = ?1 WHERE port = 5678 AND protocol = 'tcp' AND probe_type = 'tcp_connect'",
            rusqlite::params!["MikroTik Meris botnet - active SOCKS4/5 proxy on TCP/5678 indicates likely Meris infection (DDoS)"],
        )?;
        c.execute(
            "UPDATE ports SET description = ?1 WHERE port = 161 AND protocol = 'udp'",
            rusqlite::params!["Simple Network Management Protocol - 'public' community exposes data and amplifies up to 6.3x"],
        )?;
        c.execute(
            "UPDATE ports SET description = ?1 WHERE port = 137 AND protocol = 'udp'",
            rusqlite::params![
                "NetBIOS Name Service - exposure reveals network information and allows amplification"
            ],
        )?;
        c.execute("INSERT INTO schema_version (version) VALUES (2)", [])
            .context("Failed to record migration to version 2")?;
    }

    // Migration 3 (v1.6.0): Record addition of STUN (3478/udp), MSSQL (1434/udp),
    // XDMCP (177/udp), and DB2 (523/udp) — inserted idempotently via seed_default_ports().
    if current_version < 3 {
        c.execute("INSERT INTO schema_version (version) VALUES (3)", [])
            .context("Failed to record migration to version 3")?;
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Environment helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Get database encryption key from env var, then immediately remove it from the
/// environment to reduce the window during which child processes or same-UID
/// processes could read it via /proc/<pid>/environ or `env` inspection.
///
/// Returns `Zeroizing<String>` so the heap buffer is automatically wiped on drop,
/// including on early error returns (`?`).
pub fn get_db_key() -> Result<Zeroizing<String>> {
    let key = std::env::var("AMPSCAN_DB_KEY").context(
        "AMPSCAN_DB_KEY environment variable not set.\n\
         Set it with: export AMPSCAN_DB_KEY='your-secret-key'\n\
         Use a strong, random key (e.g., 32+ characters).",
    )?;
    // Remove from environment immediately after reading (called before multi-thread Tokio runtime startup)
    std::env::remove_var("AMPSCAN_DB_KEY");
    Ok(Zeroizing::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_db_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "ampscan_test_{}_{}.db",
            label,
            uuid::Uuid::new_v4()
        ))
    }

    fn cleanup_db_files(path: &std::path::Path) {
        let s = path.to_string_lossy();
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", s));
        let _ = std::fs::remove_file(format!("{}-shm", s));
    }

    #[test]
    fn test_open_database_creates_schema_and_rejects_wrong_key() {
        let path = temp_db_path("schema");
        let path_str = path.to_string_lossy().to_string();

        {
            let conn = open_database(&path_str, "strong_test_key_123456").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
            let ports = port_repo::list_ports(&conn).unwrap();
            assert_eq!(ports.len(), default_ports::DEFAULT_PORTS.len());

            let c = lock_db(&conn).unwrap();
            let schema_ver: i64 = c
                .query_row("SELECT MAX(version) FROM schema_version", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(schema_ver, 3);
        }

        // Reopening with wrong key must fail SQLCipher verification
        let wrong_res = open_database(&path_str, "completely_wrong_key");
        assert!(wrong_res.is_err());

        cleanup_db_files(&path);
    }

    #[test]
    fn test_lock_db_returns_err_on_poisoned_mutex() {
        let conn = Connection::open_in_memory().unwrap();
        let db: DbConn = Arc::new(Mutex::new(conn));
        let db_clone = Arc::clone(&db);

        let handle = std::thread::spawn(move || {
            let _guard = db_clone.lock().unwrap();
            panic!("intentional panic to poison mutex");
        });
        assert!(handle.join().is_err());

        let err = lock_db(&db).unwrap_err();
        assert!(err.to_string().contains("poisoned"));
    }

    #[test]
    fn test_prefix_and_user_crud_with_cidr_bounds() {
        let path = temp_db_path("crud");
        let path_str = path.to_string_lossy().to_string();
        let conn = open_database(&path_str, "crud_test_key_123456").unwrap();

        // Prefix validation bounds
        assert!(prefix_repo::insert_prefix(&conn, "10.0.0.0/15", "too large v4").is_err());
        assert!(prefix_repo::insert_prefix(&conn, "2001:db8::/111", "too large v6").is_err());
        assert!(prefix_repo::insert_prefix(&conn, "192.0.2.0/24", &"x".repeat(256)).is_err());

        let p4_id = prefix_repo::insert_prefix(&conn, "192.0.2.0/24", "TEST-NET-1").unwrap();
        let p6_id = prefix_repo::insert_prefix(&conn, "2001:db8::/120", "DOC-V6").unwrap();
        assert_eq!(prefix_repo::get_enabled_prefixes(&conn).unwrap().len(), 2);

        prefix_repo::toggle_prefix(&conn, p4_id, false).unwrap();
        assert_eq!(prefix_repo::get_enabled_prefixes(&conn).unwrap().len(), 1);

        prefix_repo::delete_prefix(&conn, p4_id).unwrap();
        prefix_repo::delete_prefix(&conn, p6_id).unwrap();
        assert!(prefix_repo::list_prefixes(&conn).unwrap().is_empty());

        // User creation, authentication, and last-admin protection
        assert!(!user_repo::has_users(&conn).unwrap());
        let uid = user_repo::create_user(&conn, "admin", "SuperSecret123!").unwrap();
        assert!(user_repo::has_users(&conn).unwrap());
        assert!(user_repo::authenticate(&conn, "admin", "SuperSecret123!").is_ok());
        assert!(user_repo::authenticate(&conn, "admin", "wrong_pass").is_err());
        assert!(user_repo::delete_user(&conn, uid).is_err());

        drop(conn);
        cleanup_db_files(&path);
    }

    #[test]
    fn test_update_prefix_atomic_validation_and_missing_id() {
        let path = temp_db_path("update_prefix");
        let path_str = path.to_string_lossy().to_string();
        let conn = open_database(&path_str, "update_test_key_123456").unwrap();

        let id = prefix_repo::insert_prefix(&conn, "192.0.2.0/24", "Initial").unwrap();

        // Updating prefix + too-long description must fail WITHOUT mutating prefix
        let long_desc = "a".repeat(256);
        assert!(
            prefix_repo::update_prefix(&conn, id, Some("198.51.100.0/24"), Some(&long_desc))
                .is_err()
        );
        let list = prefix_repo::list_prefixes(&conn).unwrap();
        assert_eq!(list[0].prefix, "192.0.2.0/24");
        assert_eq!(list[0].description, "Initial");

        // Nonexistent ID must return error
        assert!(prefix_repo::update_prefix(&conn, 99999, Some("198.51.100.0/24"), None).is_err());

        // Valid update must mutate atomically
        prefix_repo::update_prefix(&conn, id, Some("198.51.100.0/24"), Some("Updated")).unwrap();
        let list = prefix_repo::list_prefixes(&conn).unwrap();
        assert_eq!(list[0].prefix, "198.51.100.0/24");
        assert_eq!(list[0].description, "Updated");

        drop(conn);
        cleanup_db_files(&path);
    }
}
