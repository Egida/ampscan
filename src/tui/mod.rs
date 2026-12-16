pub mod app;
pub mod events;
pub mod ui;

pub use app::TuiConfig;

use crate::db::models::{Port, Prefix};
use app::{App, TuiEvent};
use crossterm::{
    cursor::Show,
    event::{DisableMouseCapture, EnableMouseCapture},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::io;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::mpsc;

const TUI_EVENT_CHANNEL_CAPACITY: usize = 4096;

/// RAII guard ensuring raw mode, alternate screen, mouse capture, and cursor are
/// always restored even on early error return or panic.
struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen, DisableMouseCapture, Show);
    }
}

pub(crate) fn parse_tui_scan_params(app: &App) -> (usize, u64, usize) {
    let concurrency = app
        .concurrency_input
        .parse::<usize>()
        .unwrap_or(256)
        .clamp(1, 10_000);
    let timeout_secs = app.timeout_input.parse::<u64>().unwrap_or(3).clamp(1, 60);
    let retries = app.retries_input.parse::<usize>().unwrap_or(2).min(10);
    (concurrency, timeout_secs, retries)
}

pub async fn run_tui(
    config: TuiConfig,
    db_key: zeroize::Zeroizing<String>,
    initial_prefixes: Vec<Prefix>,
    initial_ports: Vec<Port>,
) -> anyhow::Result<()> {
    let _ = crate::sys_limits::try_raise_fd_limit_quiet(config.concurrency);

    // Setup terminal with RAII cleanup guard
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let _term_guard = TerminalGuard;

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    // Create app state with persistent Zeroizing db_key and CLI parameters
    let mut app = App::new(config, db_key);
    app.prefixes = initial_prefixes;
    app.ports = initial_ports;
    app.sync_php_ports();

    // Bounded channel for background scan events (prevents unbounded RAM growth)
    let (tx, mut rx) = mpsc::channel::<TuiEvent>(TUI_EVENT_CHANNEL_CAPACITY);

    // Main TUI Event Loop
    loop {
        // Drain incoming scan events from background task in batches to ensure smooth 60 FPS rendering
        let mut processed = 0;
        while processed < 2000 {
            match rx.try_recv() {
                Ok(tui_event) => {
                    processed += 1;
                    match tui_event {
                        TuiEvent::ScanStarted(total) => {
                            app.stats.total_probes = total;
                        }
                        TuiEvent::ProbeCompleted(res) => {
                            app.add_probe_result(res);
                        }
                        TuiEvent::HostsAlive(ips) => {
                            app.mark_hosts_alive(&ips);
                        }
                        TuiEvent::ScanFinished => {
                            app.is_scanning = false;
                            if let Some(start_inst) = app.stats.start_time {
                                app.stats.elapsed_duration = Some(start_inst.elapsed());
                            }
                            app.apply_alive_ip_closure();

                            // If --pdf flag was supplied via CLI, offload PDF generation to blocking pool
                            if app.pdf_export {
                                let scan_id = uuid::Uuid::new_v4().to_string();
                                let prefixes: Vec<String> = if app.last_scanned_prefixes.is_empty()
                                {
                                    app.prefixes.iter().map(|p| p.prefix.clone()).collect()
                                } else {
                                    app.last_scanned_prefixes.clone()
                                };
                                let mut report =
                                    crate::scanner::result::ScanReport::new(scan_id, prefixes);
                                report.check_php = app.check_php;
                                report.http_host = app.http_host.clone();

                                // Calculate total unique IPs tested from logs
                                let mut unique_ips: Vec<_> =
                                    app.logs.iter().map(|l| l.ip).collect();
                                unique_ips.sort();
                                unique_ips.dedup();

                                report.total_ips = unique_ips.len();
                                report.total_probes = app.stats.total_probes.max(app.logs.len());
                                report.results = app.logs.clone();

                                // Preserve start time if available
                                if let Some(start_inst) = app.stats.start_time {
                                    let elapsed = start_inst.elapsed();
                                    report.started_at = chrono::Utc::now()
                                        - chrono::Duration::from_std(elapsed).unwrap_or_default();
                                }

                                report.finalize();

                                let pdf_output = app.pdf_output.clone();
                                let client_name = app.pdf_client_name.clone();
                                let recipient = app.pdf_recipient.clone();
                                let pdf_tx = tx.clone();

                                app.status_message =
                                    Some("Scan completed! Generating PDF report...".to_string());

                                tokio::spawn(async move {
                                    let out_copy = pdf_output.clone();
                                    let res = tokio::task::spawn_blocking(move || {
                                        let app_config = crate::report::AppConfig::load();
                                        crate::report::generate_pdf(
                                            &report,
                                            &out_copy,
                                            client_name.as_deref(),
                                            recipient.as_deref(),
                                            &app_config,
                                        )
                                    })
                                    .await;

                                    let msg = match res {
                                        Ok(Ok(())) => Ok(pdf_output),
                                        Ok(Err(e)) => Err(e.to_string()),
                                        Err(e) => Err(format!("PDF task failed: {}", e)),
                                    };
                                    let _ = pdf_tx.send(TuiEvent::PdfFinished(msg)).await;
                                });
                            } else {
                                app.status_message = Some("Scan completed!".to_string());
                            }
                        }
                        TuiEvent::ScanError(msg) => {
                            app.is_scanning = false;
                            if let Some(start_inst) = app.stats.start_time {
                                app.stats.elapsed_duration = Some(start_inst.elapsed());
                            }
                            app.status_message = Some(format!("Scan error: {}", msg));
                        }
                        TuiEvent::PdfFinished(res) => match res {
                            Ok(path) => {
                                app.status_message =
                                    Some(format!("Scan completed! PDF report generated: {}", path));
                            }
                            Err(e) => {
                                app.status_message =
                                    Some(format!("Scan completed! PDF report error: {}", e));
                            }
                        },
                    }
                }
                Err(_) => break,
            }
        }

        terminal.draw(|f| ui::render(f, &app))?;

        if let Ok(action) = events::poll_and_handle_events(&mut app).await {
            match action {
                events::UserAction::StartSingleScan => {
                    if !app.is_scanning {
                        let target_str = app.single_ip_input.trim().to_string();
                        let is_valid = !target_str.is_empty()
                            && (IpAddr::from_str(&target_str).is_ok()
                                || ipnet::IpNet::from_str(&target_str).is_ok());

                        if target_str.is_empty() {
                            app.status_message = Some(
                                "Please enter a target IP or CIDR prefix in Target Scan tab"
                                    .to_string(),
                            );
                        } else if !is_valid {
                            app.status_message =
                                Some(format!("Invalid IP or CIDR Prefix: '{}'", target_str));
                        } else {
                            let (concurrency, timeout_secs, retries) = parse_tui_scan_params(&app);
                            app.concurrency_input = concurrency.to_string();
                            app.timeout_input = timeout_secs.to_string();
                            app.retries_input = retries.to_string();
                            let _ = crate::sys_limits::try_raise_fd_limit_quiet(concurrency);

                            app.is_scanning = true;
                            app.clear_scan_data();
                            app.last_scanned_prefixes = vec![target_str.clone()];

                            let db_path = app.db_path.clone();
                            let db_key = app.db_key.clone();
                            let tx = tx.clone();
                            let check_php = app.check_php;
                            let http_host = app.http_host.clone();

                            app.status_message =
                                Some(format!("Starting target scan for {}...", target_str));

                            tokio::spawn(async move {
                                let db_res = tokio::task::spawn_blocking(move || {
                                    let conn = crate::db::open_database(&db_path, &db_key)?;
                                    crate::db::port_repo::get_enabled_ports(&conn)
                                })
                                .await;

                                let ports = match db_res {
                                    Ok(Ok(p)) => p,
                                    Ok(Err(e)) => {
                                        let _ = tx
                                            .send(TuiEvent::ScanError(format!("DB error: {}", e)))
                                            .await;
                                        return;
                                    }
                                    Err(e) => {
                                        let _ = tx
                                            .send(TuiEvent::ScanError(format!(
                                                "DB task error: {}",
                                                e
                                            )))
                                            .await;
                                        return;
                                    }
                                };

                                let config = crate::scanner::ScanConfig {
                                    concurrency,
                                    timeout: Duration::from_secs(timeout_secs),
                                    retries,
                                    check_php,
                                    http_host,
                                };

                                if let Err(e) = crate::scanner::scan_target_with_channel(
                                    &target_str,
                                    ports,
                                    &config,
                                    Some(tx.clone()),
                                )
                                .await
                                {
                                    let _ = tx.send(TuiEvent::ScanError(e.to_string())).await;
                                } else {
                                    let _ = tx.send(TuiEvent::ScanFinished).await;
                                }
                            });
                        }
                    }
                }
                events::UserAction::StartFullScan => {
                    if !app.is_scanning {
                        let (concurrency, timeout_secs, retries) = parse_tui_scan_params(&app);
                        app.concurrency_input = concurrency.to_string();
                        app.timeout_input = timeout_secs.to_string();
                        app.retries_input = retries.to_string();
                        let _ = crate::sys_limits::try_raise_fd_limit_quiet(concurrency);

                        app.is_scanning = true;
                        app.clear_scan_data();
                        app.last_scanned_prefixes =
                            app.prefixes.iter().map(|p| p.prefix.clone()).collect();

                        let db_path = app.db_path.clone();
                        let db_key = app.db_key.clone();
                        let tx = tx.clone();
                        let check_php = app.check_php;
                        let http_host = app.http_host.clone();

                        app.status_message =
                            Some("Starting full database CIDR scan...".to_string());

                        tokio::spawn(async move {
                            let db_res = tokio::task::spawn_blocking(move || {
                                let conn = crate::db::open_database(&db_path, &db_key)?;
                                let ports = crate::db::port_repo::get_enabled_ports(&conn)?;
                                let prefixes = crate::db::prefix_repo::get_enabled_prefixes(&conn)?;
                                Ok::<_, anyhow::Error>((ports, prefixes))
                            })
                            .await;

                            let (ports, prefixes) = match db_res {
                                Ok(Ok(data)) => data,
                                Ok(Err(e)) => {
                                    let _ = tx
                                        .send(TuiEvent::ScanError(format!("DB error: {}", e)))
                                        .await;
                                    return;
                                }
                                Err(e) => {
                                    let _ = tx
                                        .send(TuiEvent::ScanError(format!("DB task error: {}", e)))
                                        .await;
                                    return;
                                }
                            };

                            if prefixes.is_empty() {
                                let _ = tx
                                    .send(TuiEvent::ScanError(
                                        "No enabled prefixes found in database".to_string(),
                                    ))
                                    .await;
                                return;
                            }

                            let config = crate::scanner::ScanConfig {
                                concurrency,
                                timeout: Duration::from_secs(timeout_secs),
                                retries,
                                check_php,
                                http_host,
                            };

                            if let Err(e) = crate::scanner::run_scan_with_channel(
                                ports,
                                prefixes,
                                &config,
                                Some(tx.clone()),
                            )
                            .await
                            {
                                let _ = tx.send(TuiEvent::ScanError(e.to_string())).await;
                            } else {
                                let _ = tx.send(TuiEvent::ScanFinished).await;
                            }
                        });
                    }
                }
                events::UserAction::None => {}
            }
        }

        if app.should_quit {
            break;
        }
    }

    drop(terminal);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_tui_scan_params_clamps_zero_and_out_of_range() {
        let mut app = App::new(
            TuiConfig {
                db_path: "test.db".to_string(),
                concurrency: 256,
                timeout: 3,
                retries: 2,
                pdf_export: false,
                pdf_output: "report.pdf".to_string(),
                pdf_client_name: None,
                pdf_recipient: None,
                check_php: false,
                http_host: None,
            },
            zeroize::Zeroizing::new("key".to_string()),
        );

        app.concurrency_input = "0".to_string();
        app.timeout_input = "0".to_string();
        app.retries_input = "99".to_string();
        assert_eq!(parse_tui_scan_params(&app), (1, 1, 10));

        app.concurrency_input = "50000".to_string();
        app.timeout_input = "120".to_string();
        app.retries_input = "0".to_string();
        assert_eq!(parse_tui_scan_params(&app), (10_000, 60, 0));

        app.concurrency_input.clear();
        app.timeout_input.clear();
        app.retries_input.clear();
        assert_eq!(parse_tui_scan_params(&app), (256, 3, 2));
    }
}
