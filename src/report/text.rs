//! Text utilities for PDF rendering and formatting

/// Sanitize text for PDF built-in fonts (WinAnsiEncoding).
/// Transliterates Portuguese accented characters to ASCII equivalents.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'á' | 'à' | 'â' | 'ã' => 'a',
            'é' | 'è' | 'ê' => 'e',
            'í' | 'ì' | 'î' => 'i',
            'ó' | 'ò' | 'ô' | 'õ' => 'o',
            'ú' | 'ù' | 'û' => 'u',
            'ç' => 'c',
            'Á' | 'À' | 'Â' | 'Ã' => 'A',
            'É' | 'È' | 'Ê' => 'E',
            'Í' | 'Ì' | 'Î' => 'I',
            'Ó' | 'Ò' | 'Ô' | 'Õ' => 'O',
            'Ú' | 'Ù' | 'Û' => 'U',
            'Ç' => 'C',
            _ => c,
        })
        .collect()
}

/// Simple word wrapping.
pub fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if !current.is_empty() && current.len() + 1 + word.len() > max_chars {
            lines.push(current);
            current = String::new();
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

/// Split a shell command into tokens separated by whitespace outside `'...'` and `"..."` quotes.
/// Quoted segments remain atomic so line wrapping never injects newlines inside string literals.
fn split_shell_tokens(cmd: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in cmd.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && !in_single {
            current.push(ch);
            escaped = true;
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
            current.push(ch);
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            current.push(ch);
            continue;
        }
        if ch.is_whitespace() && !in_single && !in_double {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        current.push(ch);
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Wrap a command string for PDF display while preserving copy-paste shell validity.
///
/// Two-level strategy:
/// 1. Quote-aware token wrap at top-level spaces, appending ` \` shell line continuations
///    so multi-line commands paste and execute cleanly without breaking inside quotes.
/// 2. Character-level fallback only if a single unbreakable token exceeds `max_chars`.
///
/// Continuation lines are indented by `CONT_INDENT` spaces so it's visually
/// clear they belong to the same command.
pub fn wrap_command(cmd: &str, max_chars: usize) -> Vec<String> {
    const CONT_INDENT: &str = "    "; // 4-space continuation indent
    const LINE_CONT: &str = " \\"; // POSIX shell line continuation outside quotes

    let tokens = split_shell_tokens(cmd);
    if tokens.is_empty() {
        return vec![String::new()];
    }

    let mut result: Vec<String> = Vec::new();
    let mut current = String::new();

    for (idx, token) in tokens.iter().enumerate() {
        let is_last = idx + 1 == tokens.len();
        let line_limit = if is_last {
            max_chars
        } else {
            max_chars.saturating_sub(LINE_CONT.len())
        };
        let token_len = token.chars().count();

        if token_len > line_limit {
            let mut remaining = token.as_str();
            while !remaining.is_empty() {
                let rem_len = remaining.chars().count();
                let need_cont =
                    !is_last || rem_len > max_chars.saturating_sub(current.chars().count() + 1);
                let eff_limit = if need_cont {
                    max_chars.saturating_sub(LINE_CONT.len())
                } else {
                    max_chars
                };

                if !current.trim().is_empty() && current.chars().count() + 2 > eff_limit {
                    result.push(format!("{}{}", current, LINE_CONT));
                    current = CONT_INDENT.to_string();
                }

                let avail = if current.trim().is_empty() {
                    eff_limit.saturating_sub(current.chars().count())
                } else {
                    eff_limit.saturating_sub(current.chars().count() + 1)
                }
                .max(1);

                let take = rem_len.min(avail);
                let chunk: String = remaining.chars().take(take).collect();
                let byte_len = chunk.len();
                if !current.trim().is_empty() {
                    current.push(' ');
                }
                current.push_str(&chunk);
                remaining = &remaining[byte_len..];
                if !remaining.is_empty() {
                    result.push(format!("{}{}", current, LINE_CONT));
                    current = CONT_INDENT.to_string();
                }
            }
            continue;
        }

        let current_len = current.chars().count();
        let needed = if current.trim().is_empty() {
            current_len + token_len
        } else {
            current_len + 1 + token_len
        };

        if !current.trim().is_empty() && needed > line_limit {
            result.push(format!("{}{}", current, LINE_CONT));
            current = format!("{}{}", CONT_INDENT, token);
        } else {
            if !current.trim().is_empty() {
                current.push(' ');
            }
            current.push_str(token);
        }
    }

    if !current.trim().is_empty() {
        result.push(current);
    }
    if result.is_empty() {
        result.push(String::new());
    }
    result
}

#[cfg(test)]
mod wrap_command_tests {
    use super::wrap_command;

    #[test]
    fn test_short_command_no_wrap() {
        let lines = wrap_command("dig +short -t ANY google.com @<IP>", 100);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0], "dig +short -t ANY google.com @<IP>");
    }

    #[test]
    fn test_word_wrap_at_spaces() {
        let lines = wrap_command("word1 word2 word3 word4", 12);
        assert!(lines.len() > 1, "should wrap into multiple lines");
        for line in &lines[..lines.len() - 1] {
            assert!(
                line.ends_with(" \\"),
                "non-final line must end with shell continuation: {:?}",
                line
            );
        }
        assert!(
            !lines.last().unwrap().ends_with(" \\"),
            "final line must not have trailing continuation: {:?}",
            lines.last()
        );
        for line in lines.iter().skip(1) {
            assert!(
                line.starts_with("    "),
                "continuation must be indented: {:?}",
                line
            );
        }
    }

    #[test]
    fn test_wrap_command_preserves_single_quoted_tokens() {
        let cmd = "printf '%b' 'OPTIONS sip:ping@target SIP/2.0\\r\\n' 'Max-Forwards: 70\\r\\n' | nc -u -w 3 <IP> 5060";
        let lines = wrap_command(cmd, 60);
        assert!(lines.len() > 1);
        for line in &lines {
            assert!(
                line.chars().count() <= 60,
                "line exceeded limit: {:?}",
                line
            );
            // Every single quote opened on a line must also close on that same line.
            assert_eq!(
                line.matches('\'').count() % 2,
                0,
                "line broke inside single quotes: {:?}",
                line
            );
        }
    }

    #[test]
    fn test_slp_long_hex_token_wraps() {
        let long_token = "a".repeat(120);
        let slp = format!("  printf '{}' | nc -u -w 3 <IP> 427", long_token);
        let lines = wrap_command(&slp, 100);
        assert!(lines.len() > 1, "long token must wrap: got {:?}", lines);
        for line in &lines {
            assert!(
                line.chars().count() <= 100,
                "line too long ({} chars): {:?}",
                line.chars().count(),
                line
            );
        }
    }

    #[test]
    fn test_empty_command() {
        let lines = wrap_command("", 100);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].is_empty());
    }
}
