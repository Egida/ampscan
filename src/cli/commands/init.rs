//! CLI init command implementation
use crate::auth;
use crate::cli::args::Cli;
use crate::cli::auth_helper::prompt_username;
use crate::db::{self, user_repo};
use anyhow::{Context, Result};
use colored::Colorize;

pub fn cmd_init(cli: &Cli, force: bool) -> Result<()> {
    let db_path = cli.db_path.as_deref().unwrap_or("ampscan.db");
    let db_file = std::path::Path::new(db_path);

    if db_file.exists() {
        if !force {
            anyhow::bail!(
                "Database file '{}' already exists. Re-run with '--force' to overwrite it.",
                db_path
            );
        }
        std::fs::remove_file(db_file)
            .with_context(|| format!("Failed to remove existing database file '{}'", db_path))?;
        for sidecar in [format!("{}-wal", db_path), format!("{}-shm", db_path)] {
            let p = std::path::Path::new(&sidecar);
            if p.exists() {
                std::fs::remove_file(p)
                    .with_context(|| format!("Failed to remove sidecar file '{}'", sidecar))?;
            }
        }
    }

    let key = db::get_db_key()?;

    println!("{}", "Initializing database...".cyan());

    let db = db::open_database(db_path, &key)?;
    drop(key);

    println!(
        "  {} Default amplification ports registered / synchronized",
        "✓".green()
    );

    // Create initial administrator user
    println!("\n{}", "Creating administrator user:".yellow());
    let username = prompt_username()?;
    let password = auth::prompt_new_password()?;
    user_repo::create_user(&db, &username, &password)?;
    println!("  {} User '{}' successfully created", "✓".green(), username);

    println!(
        "\n{} Database initialized at: {}",
        "✓".green().bold(),
        db_path
    );
    println!(
        "  The database is encrypted with AES-256 (SQLCipher).\n  \
         Keep your AMPSCAN_DB_KEY secure!"
    );

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::args::Commands;

    #[test]
    fn test_cmd_init_refuses_overwrite_without_force() {
        let tmp_db =
            std::env::temp_dir().join(format!("ampscan_init_test_{}.db", uuid::Uuid::new_v4()));
        std::fs::write(&tmp_db, b"existing").unwrap();

        let cli = Cli {
            db_path: Some(tmp_db.to_string_lossy().to_string()),
            user: None,
            command: Commands::Init { force: false },
        };

        let err = cmd_init(&cli, false).unwrap_err();
        assert!(err.to_string().contains("--force"));
        assert!(tmp_db.exists());
        let _ = std::fs::remove_file(&tmp_db);
    }
}
