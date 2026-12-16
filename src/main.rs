//! AmpScan CLI Entrypoint
//!
//! Parses command-line arguments and dispatches to modular command handlers.

use ampscan::cli::{
    cmd_init, cmd_port, cmd_prefix, cmd_scan, cmd_user, open_and_auth, open_and_auth_with_key, Cli,
    Commands,
};
use anyhow::{Context, Result};
use clap::Parser;
use colored::Colorize;

fn print_header() {
    let version = env!("CARGO_PKG_VERSION");
    let banner = format!(
        "{}\n{}\n{}",
        r#"    _                     ____                  
   / \   _ __ ___  _ __  / ___|  ___ __ _ _ __  
  / _ \ | '_ ` _ \| '_ \|___ \ / __/ _` | '_ \ 
 / ___ \| | | | | | |_) |___) | (_| (_| | | | |
/_/   \_\_| |_| |_| .__/|____/ \___\__,_|_| |_|
                  |_|                           "#
            .cyan()
            .bold(),
        r#" ___ ____  ____  __                     
|_ _/ ___||  _ \/ _| ___   ___ _   _ ___ 
 | |\___ \| |_) | |_ / _ \ / __| | | / __|
 | | ___) |  __/|  _| (_) | (__| |_| \__ \
|___|____/|_|   |_|  \___/ \___|\__,_|___/"#
            .yellow()
            .bold(),
        "=====================================================================".cyan()
    );
    println!("{}", banner);
    println!(
        "{} {}        {} {}",
        "Version:".yellow(),
        version.bold(),
        "Website:".yellow(),
        "https://ispfocus.net.br".underline().blue()
    );
    println!(
        "{}\n",
        "=====================================================================".cyan()
    );
}

fn main() -> Result<()> {
    print_header();
    let cli = Cli::parse();
    ampscan::sys_limits::ensure_root_privileges()?;

    match &cli.command {
        Commands::Init { force } => cmd_init(&cli, *force),
        Commands::Port(cmd) => {
            let db = open_and_auth(&cli)?;
            cmd_port(&db, cmd)
        }
        Commands::Prefix(cmd) => {
            let db = open_and_auth(&cli)?;
            cmd_prefix(&db, cmd)
        }
        Commands::User(cmd) => {
            let db = open_and_auth(&cli)?;
            cmd_user(&db, cmd)
        }
        Commands::Scan(cmd) => cmd_scan(&cli, cmd),
        Commands::Tui {
            concurrency,
            timeout,
            retries,
            pdf,
            output,
            client_name,
            recipient,
            check_php,
            http_host,
        } => {
            let db_p = cli.db_path.as_deref().unwrap_or("");
            if db_p.is_empty() {
                anyhow::bail!("O caminho do banco de dados (--db-path) é obrigatório para carregar a TUI com os alvos.");
            }
            if let Some(ref h) = http_host {
                ampscan::scanner::probes::http::validate_http_host(h)?;
            }

            // Authenticate admin user and remove AMPSCAN_DB_KEY BEFORE spawning Tokio worker threads.
            let (initial_conn, db_key) = open_and_auth_with_key(&cli)?;
            let initial_prefixes = ampscan::db::prefix_repo::get_enabled_prefixes(&initial_conn)?;
            let initial_ports = ampscan::db::port_repo::get_enabled_ports(&initial_conn)?;
            drop(initial_conn);

            let tui_config = ampscan::tui::TuiConfig {
                db_path: db_p.to_string(),
                concurrency: *concurrency,
                timeout: *timeout,
                retries: *retries,
                pdf_export: *pdf,
                pdf_output: output.clone(),
                pdf_client_name: client_name.clone(),
                pdf_recipient: recipient.clone(),
                check_php: *check_php,
                http_host: http_host.clone(),
            };

            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .context("Failed to initialize Tokio runtime")?;
            rt.block_on(ampscan::tui::run_tui(
                tui_config,
                db_key,
                initial_prefixes,
                initial_ports,
            ))
        }
    }
}
