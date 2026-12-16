use super::models::Prefix;
use super::{lock_db, DbConn};
use anyhow::{Context, Result};

const SELECT_COLS: &str = "id, prefix, description, ip_version, enabled, created_at, updated_at";

fn row_to_prefix(row: &rusqlite::Row) -> rusqlite::Result<Prefix> {
    Ok(Prefix {
        id: row.get(0)?,
        prefix: row.get(1)?,
        description: row.get(2)?,
        ip_version: row.get::<_, i64>(3)? as u8,
        enabled: row.get::<_, i64>(4)? != 0,
        created_at: row.get(5)?,
        updated_at: row.get(6)?,
    })
}

/// Insert a new network prefix.
/// Automatically detects IPv4 vs IPv6 from the prefix string.
pub fn insert_prefix(conn: &DbConn, prefix: &str, description: &str) -> Result<i64> {
    // Security check: limit description length to prevent memory exhaustion
    if description.chars().count() > 255 {
        anyhow::bail!("Description is too long (maximum 255 characters allowed).");
    }

    // Validate and detect IP version
    let net: ipnet::IpNet = prefix
        .parse()
        .with_context(|| format!("Invalid CIDR prefix: '{}'", prefix))?;
    let ip_version: u8 = if net.addr().is_ipv4() { 4 } else { 6 };

    // Safety check for IPv4/IPv6 prefix size
    let prefix_len = net.prefix_len();
    if ip_version == 4 && prefix_len < 16 {
        anyhow::bail!(
            "IPv4 prefix /{} is too large. Maximum allowed is /16 (65536 hosts).",
            prefix_len
        );
    }
    if ip_version == 6 && prefix_len < 112 {
        anyhow::bail!(
            "IPv6 prefix /{} is too large. Maximum allowed is /112 (65536 hosts).",
            prefix_len
        );
    }

    let c = lock_db(conn)?;
    c.execute(
        "INSERT INTO prefixes (prefix, description, ip_version)
         VALUES (?1, ?2, ?3)",
        rusqlite::params![prefix, description, ip_version as i64],
    )
    .context("Failed to insert prefix (may already exist)")?;
    Ok(c.last_insert_rowid())
}

/// List all prefixes.
pub fn list_prefixes(conn: &DbConn) -> Result<Vec<Prefix>> {
    let c = lock_db(conn)?;
    let mut stmt = c
        .prepare(&format!(
            "SELECT {} FROM prefixes ORDER BY ip_version, prefix",
            SELECT_COLS
        ))
        .context("Failed to prepare prefix list query")?;
    let prefixes = stmt
        .query_map([], row_to_prefix)?
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to read prefixes")?;
    Ok(prefixes)
}

/// Get only enabled prefixes.
pub fn get_enabled_prefixes(conn: &DbConn) -> Result<Vec<Prefix>> {
    let c = lock_db(conn)?;
    let mut stmt = c
        .prepare(&format!(
            "SELECT {} FROM prefixes WHERE enabled != 0 ORDER BY ip_version, prefix",
            SELECT_COLS
        ))
        .context("Failed to prepare enabled prefixes query")?;
    let prefixes = stmt
        .query_map([], row_to_prefix)?
        .collect::<Result<Vec<_>, _>>()
        .context("Failed to read enabled prefixes")?;
    Ok(prefixes)
}

/// Enable or disable a prefix by id.
pub fn toggle_prefix(conn: &DbConn, id: i64, enabled: bool) -> Result<()> {
    let c = lock_db(conn)?;
    let val = if enabled { 1 } else { 0 };
    let rows = c.execute(
        "UPDATE prefixes SET enabled = ?1, updated_at = datetime('now') WHERE id = ?2",
        rusqlite::params![val, id],
    )?;
    if rows == 0 {
        anyhow::bail!("Prefix with id {} not found", id);
    }
    Ok(())
}

/// Update prefix and/or description atomically.
pub fn update_prefix(
    conn: &DbConn,
    id: i64,
    prefix: Option<&str>,
    description: Option<&str>,
) -> Result<()> {
    let parsed_prefix = if let Some(prefix) = prefix {
        let net: ipnet::IpNet = prefix
            .parse()
            .with_context(|| format!("Invalid CIDR prefix: '{}'", prefix))?;
        let ip_version: i64 = if net.addr().is_ipv4() { 4 } else { 6 };
        let prefix_len = net.prefix_len();

        if ip_version == 4 && prefix_len < 16 {
            anyhow::bail!(
                "IPv4 prefix /{} is too large. Maximum allowed is /16 (65536 hosts).",
                prefix_len
            );
        }
        if ip_version == 6 && prefix_len < 112 {
            anyhow::bail!(
                "IPv6 prefix /{} is too large. Maximum allowed is /112 (65536 hosts).",
                prefix_len
            );
        }
        Some((prefix, ip_version))
    } else {
        None
    };

    if let Some(desc) = description {
        if desc.chars().count() > 255 {
            anyhow::bail!("Description is too long (maximum 255 characters allowed).");
        }
    }

    if parsed_prefix.is_none() && description.is_none() {
        return Ok(());
    }

    let c = lock_db(conn)?;
    if let Some((prefix, ip_version)) = parsed_prefix {
        let rows = c.execute(
            "UPDATE prefixes SET prefix = ?1, ip_version = ?2, updated_at = datetime('now') WHERE id = ?3",
            rusqlite::params![prefix, ip_version, id],
        )?;
        if rows == 0 {
            anyhow::bail!("Prefix with id {} not found", id);
        }
    }
    if let Some(desc) = description {
        let rows = c.execute(
            "UPDATE prefixes SET description = ?1, updated_at = datetime('now') WHERE id = ?2",
            rusqlite::params![desc, id],
        )?;
        if rows == 0 {
            anyhow::bail!("Prefix with id {} not found", id);
        }
    }
    Ok(())
}

/// Delete a prefix by id.
pub fn delete_prefix(conn: &DbConn, id: i64) -> Result<()> {
    let c = lock_db(conn)?;
    let rows = c.execute("DELETE FROM prefixes WHERE id = ?1", rusqlite::params![id])?;
    if rows == 0 {
        anyhow::bail!("Prefix with id {} not found", id);
    }
    Ok(())
}
