use crate::tui::app::{App, Tab};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use std::io;
use std::time::Duration;

#[derive(Debug, PartialEq, Eq)]
pub enum UserAction {
    None,
    StartSingleScan,
    StartFullScan,
}

/// Poll terminal events off the async runtime thread and handle key presses.
pub async fn poll_and_handle_events(app: &mut App) -> io::Result<UserAction> {
    let has_event = tokio::task::spawn_blocking(|| event::poll(Duration::from_millis(16)))
        .await
        .map_err(io::Error::other)??;

    if has_event {
        if let Event::Key(key) = event::read()? {
            return Ok(handle_key_event(app, key));
        }
    }
    Ok(UserAction::None)
}

/// Process a single crossterm key event against the current `App` state.
pub fn handle_key_event(app: &mut App, key: KeyEvent) -> UserAction {
    if key.kind != event::KeyEventKind::Press {
        return UserAction::None;
    }

    // Handle text input on SingleTarget and Settings tabs
    if app.active_tab == Tab::SingleTarget {
        match key.code {
            KeyCode::Char('s') | KeyCode::Char('S') => {
                return UserAction::StartSingleScan;
            }
            KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => {
                app.should_quit = true;
                return UserAction::None;
            }
            KeyCode::Char(c)
                if c.is_ascii_digit()
                    || c == '.'
                    || c == ':'
                    || c == '/'
                    || c.is_ascii_hexdigit() =>
            {
                app.single_ip_input.push(c);
                return UserAction::None;
            }
            KeyCode::Backspace => {
                app.single_ip_input.pop();
                return UserAction::None;
            }
            KeyCode::Enter => {
                return UserAction::StartSingleScan;
            }
            _ => {}
        }
    } else if app.active_tab == Tab::Settings {
        match key.code {
            KeyCode::Char(c) if c == 'p' || c == 'P' => {
                app.toggle_check_php();
                app.status_message = Some(format!(
                    "PHP RCE check: {}",
                    if app.check_php {
                        "ENABLED (80/443)"
                    } else {
                        "DISABLED"
                    }
                ));
                return UserAction::None;
            }
            KeyCode::Char(c) if c.is_ascii_digit() => {
                if app.focused_field == 0 {
                    let candidate = format!("{}{}", app.concurrency_input, c);
                    if let Ok(val) = candidate.parse::<usize>() {
                        if (1..=10000).contains(&val) {
                            app.concurrency_input = candidate;
                        }
                    }
                } else if app.focused_field == 1 {
                    let candidate = format!("{}{}", app.timeout_input, c);
                    if let Ok(val) = candidate.parse::<u64>() {
                        if (1..=60).contains(&val) {
                            app.timeout_input = candidate;
                        }
                    }
                } else if app.focused_field == 2 {
                    let candidate = format!("{}{}", app.retries_input, c);
                    if let Ok(val) = candidate.parse::<usize>() {
                        if val <= 10 {
                            app.retries_input = candidate;
                        }
                    }
                }
                return UserAction::None;
            }
            KeyCode::Backspace => {
                if app.focused_field == 0 {
                    app.concurrency_input.pop();
                } else if app.focused_field == 1 {
                    app.timeout_input.pop();
                } else if app.focused_field == 2 {
                    app.retries_input.pop();
                }
                return UserAction::None;
            }
            KeyCode::Down => {
                app.focused_field = (app.focused_field + 1) % 3;
                return UserAction::None;
            }
            KeyCode::Up => {
                app.focused_field = if app.focused_field == 0 {
                    2
                } else {
                    app.focused_field - 1
                };
                return UserAction::None;
            }
            _ => {}
        }
    }

    match key.code {
        // Quit application
        KeyCode::Char('q') | KeyCode::Char('Q') | KeyCode::Esc => {
            app.should_quit = true;
        }
        // Tab navigation
        KeyCode::Tab => {
            if key.modifiers.contains(KeyModifiers::SHIFT) {
                app.prev_tab();
            } else {
                app.next_tab();
            }
        }
        KeyCode::Right => app.next_tab(),
        KeyCode::Left => app.prev_tab(),

        // Global Actions
        KeyCode::Char('f') | KeyCode::Char('F')
            if !key.modifiers.contains(KeyModifiers::CONTROL) =>
        {
            return UserAction::StartFullScan
        }
        KeyCode::Char('s') | KeyCode::Char('S')
            if !key.modifiers.contains(KeyModifiers::CONTROL) =>
        {
            return UserAction::StartSingleScan
        }

        // List navigation & Scrolling
        KeyCode::Down => {
            let total = app.get_filtered_findings_count();
            if total > 0 && app.selected_log_index < total.saturating_sub(1) {
                app.selected_log_index += 1;
            }
        }
        KeyCode::Up => {
            if app.selected_log_index > 0 {
                app.selected_log_index -= 1;
            }
        }
        KeyCode::PageDown => {
            let total = app.get_filtered_findings_count();
            if total > 0 {
                let page = app.visible_findings_rows.get().max(10);
                app.selected_log_index =
                    (app.selected_log_index + page).min(total.saturating_sub(1));
            }
        }
        KeyCode::PageUp => {
            let page = app.visible_findings_rows.get().max(10);
            app.selected_log_index = app.selected_log_index.saturating_sub(page);
        }
        KeyCode::Char('d') | KeyCode::Char('f')
            if key.modifiers.contains(KeyModifiers::CONTROL) =>
        {
            let total = app.get_filtered_findings_count();
            if total > 0 {
                let page = app.visible_findings_rows.get().max(10);
                app.selected_log_index =
                    (app.selected_log_index + page).min(total.saturating_sub(1));
            }
        }
        KeyCode::Char('u') | KeyCode::Char('b')
            if key.modifiers.contains(KeyModifiers::CONTROL) =>
        {
            let page = app.visible_findings_rows.get().max(10);
            app.selected_log_index = app.selected_log_index.saturating_sub(page);
        }
        KeyCode::Home => {
            app.selected_log_index = 0;
        }
        KeyCode::End => {
            let total = app.get_filtered_findings_count();
            if total > 0 {
                app.selected_log_index = total.saturating_sub(1);
            }
        }
        _ => {}
    }

    UserAction::None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tui::app::TuiConfig;

    fn settings_app() -> App {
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
        app.active_tab = Tab::Settings;
        app
    }

    #[test]
    fn test_settings_rejects_zero_concurrency_and_timeout_and_preserves_global_hotkeys() {
        let mut app = settings_app();

        // Clear concurrency_input (field 0) and try typing '0' -> must be rejected
        app.concurrency_input.clear();
        handle_key_event(&mut app, KeyEvent::from(KeyCode::Char('0')));
        assert!(
            app.concurrency_input.is_empty(),
            "leading '0' must not be accepted for concurrency"
        );

        // Clear timeout_input (field 1) and try typing '0' -> must be rejected
        app.focused_field = 1;
        app.timeout_input.clear();
        handle_key_event(&mut app, KeyEvent::from(KeyCode::Char('0')));
        assert!(
            app.timeout_input.is_empty(),
            "leading '0' must not be accepted for timeout"
        );

        // Retries (field 2) MAY be '0'
        app.focused_field = 2;
        app.retries_input.clear();
        handle_key_event(&mut app, KeyEvent::from(KeyCode::Char('0')));
        assert_eq!(app.retries_input, "0");

        // Global hotkeys 'f', 's', 'q' must still work from Settings tab
        assert_eq!(
            handle_key_event(&mut app, KeyEvent::from(KeyCode::Char('f'))),
            UserAction::StartFullScan
        );
        assert_eq!(
            handle_key_event(&mut app, KeyEvent::from(KeyCode::Char('s'))),
            UserAction::StartSingleScan
        );
        handle_key_event(&mut app, KeyEvent::from(KeyCode::Char('q')));
        assert!(app.should_quit);
    }
}
