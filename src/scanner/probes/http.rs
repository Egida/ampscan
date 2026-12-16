//! HTTP and HTTPS banner grabber probe for PHP RCE detection:
//! - PHP2Shell (CVE-2026-109618 / CVE-2026-109619)
//! - phpAfterShell (CVE-2026-126714)
//!
//! Executes non-intrusive HEAD requests on open ports 80 and 443, inspecting response
//! headers (X-Powered-By and Server) without sending memory corruption or exploit payloads.

use crate::scanner::result::PortStatus;
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use tokio_rustls::rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme,
};
use tokio_rustls::TlsConnector;

/// Null certificate verifier to allow scanning direct IP addresses over TLS
/// without failing due to Hostname/SAN mismatch.
#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        tokio_rustls::rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_connector() -> TlsConnector {
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn shared_tls_connector() -> &'static TlsConnector {
    static CONNECTOR: std::sync::OnceLock<TlsConnector> = std::sync::OnceLock::new();
    CONNECTOR.get_or_init(build_tls_connector)
}

#[derive(Debug, PartialEq, Eq)]
pub enum PhpAssessment {
    Vulnerable {
        version: String,
        fixed_in: &'static str,
    },
    NotVulnerable {
        version: String,
    },
    NoPhpHeader,
}

/// Parse HTTP response headers searching for PHP signatures in X-Powered-By or Server headers.
/// Evaluates all matching headers and prioritizes any `Vulnerable` finding.
pub fn parse_php_version_from_headers(headers: &str) -> PhpAssessment {
    let mut best_safe: Option<PhpAssessment> = None;

    for line in headers.lines() {
        let line_lower = line.to_ascii_lowercase();
        if line_lower.starts_with("x-powered-by:") || line_lower.starts_with("server:") {
            if let Some(pos) = line_lower.find("php/") {
                let after_php = &line[pos + 4..];
                let version_str: String = after_php
                    .chars()
                    .take_while(|c| c.is_ascii_digit() || *c == '.')
                    .collect();
                if !version_str.is_empty() {
                    let assessment = assess_php_version(&version_str);
                    match assessment {
                        PhpAssessment::Vulnerable { .. } => return assessment,
                        PhpAssessment::NotVulnerable { .. } if best_safe.is_none() => {
                            best_safe = Some(assessment);
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    best_safe.unwrap_or(PhpAssessment::NoPhpHeader)
}

/// Assess vulnerability status based on PHP Foundation advisory criteria for
/// PHP2Shell (CVE-2026-109618, CVE-2026-109619) and phpAfterShell (CVE-2026-126714).
pub fn assess_php_version(version: &str) -> PhpAssessment {
    let parts: Vec<u32> = version
        .split('.')
        .filter_map(|p| p.parse::<u32>().ok())
        .collect();

    if parts.is_empty() {
        return PhpAssessment::NoPhpHeader;
    }

    let major = parts[0];
    let minor = parts.get(1).copied().unwrap_or(0);
    let patch = parts.get(2).copied().unwrap_or(0);

    // Official Upstream Patch Thresholds:
    // - Branch 8.5: Vulnerable if < 8.5.13 (Fixed in 8.5.13)
    // - Branch 8.4: Vulnerable if < 8.4.28 (Fixed in 8.4.28)
    // - Branch 8.3: Vulnerable if < 8.3.37 (Fixed in 8.3.37)
    // - Branch 8.2: Vulnerable if < 8.2.36 (Fixed in 8.2.36)
    // - Versions 8.1, 7.x, 5.x: EOL / Unpatched upstream -> Critical Vulnerable
    // - Versions >= 8.6: Patched / Future safe branch
    if major == 8 {
        match minor {
            5 => {
                if patch < 13 {
                    PhpAssessment::Vulnerable {
                        version: version.to_string(),
                        fixed_in: "8.5.13",
                    }
                } else {
                    PhpAssessment::NotVulnerable {
                        version: version.to_string(),
                    }
                }
            }
            4 => {
                if patch < 28 {
                    PhpAssessment::Vulnerable {
                        version: version.to_string(),
                        fixed_in: "8.4.28",
                    }
                } else {
                    PhpAssessment::NotVulnerable {
                        version: version.to_string(),
                    }
                }
            }
            3 => {
                if patch < 37 {
                    PhpAssessment::Vulnerable {
                        version: version.to_string(),
                        fixed_in: "8.3.37",
                    }
                } else {
                    PhpAssessment::NotVulnerable {
                        version: version.to_string(),
                    }
                }
            }
            2 => {
                if patch < 36 {
                    PhpAssessment::Vulnerable {
                        version: version.to_string(),
                        fixed_in: "8.2.36",
                    }
                } else {
                    PhpAssessment::NotVulnerable {
                        version: version.to_string(),
                    }
                }
            }
            _ if minor <= 1 => PhpAssessment::Vulnerable {
                version: version.to_string(),
                fixed_in: "8.2.36+ (8.1 is EOL)",
            },
            _ => PhpAssessment::NotVulnerable {
                version: version.to_string(),
            },
        }
    } else if major < 8 {
        PhpAssessment::Vulnerable {
            version: version.to_string(),
            fixed_in: "8.2.36+ (Legacy EOL)",
        }
    } else {
        // major > 8
        PhpAssessment::NotVulnerable {
            version: version.to_string(),
        }
    }
}

/// Validate an HTTP host string (domain or hostname with optional port)
/// strictly preventing CRLF injection, control characters, and whitespace.
pub fn validate_http_host(host: &str) -> anyhow::Result<()> {
    if host.is_empty() {
        anyhow::bail!("HTTP host cannot be empty");
    }
    if host.len() > 255 {
        anyhow::bail!("HTTP host exceeds 255 characters");
    }
    for b in host.bytes() {
        if b == b'\r' || b == b'\n' || b == b' ' || b.is_ascii_control() {
            anyhow::bail!("HTTP host contains invalid character (CRLF or control character)");
        }
        // Allow ascii alphanumeric, '-', '.', ':', '_'
        if !b.is_ascii_alphanumeric() && b != b'-' && b != b'.' && b != b':' && b != b'_' {
            anyhow::bail!("HTTP host contains invalid character: '{}'", b as char);
        }
    }
    Ok(())
}

/// Format the HTTP `Host:` header value, wrapping bare IPv6 addresses in `[...]` per RFC 9110.
pub fn format_host_header(ip: IpAddr, http_host: Option<&str>) -> String {
    match http_host {
        Some(h) if !h.trim().is_empty() => h.trim().to_string(),
        _ => match ip {
            IpAddr::V6(v6) => format!("[{}]", v6),
            IpAddr::V4(v4) => v4.to_string(),
        },
    }
}

/// Construct a non-intrusive HTTP HEAD request buffer with the specified Host header
pub fn build_http_head_request(host: &str) -> String {
    format!(
        "HEAD / HTTP/1.1\r\nHost: {}\r\nUser-Agent: ampscan/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        host,
        env!("CARGO_PKG_VERSION")
    )
}

/// Read HTTP response headers in a bounded loop until `\r\n\r\n` (or `\n\n`),
/// EOF, buffer cap (`8192` bytes), or a single overall deadline (`read_timeout`).
async fn read_http_headers<S: AsyncRead + Unpin>(stream: &mut S, read_timeout: Duration) -> String {
    const MAX_HEADER_BYTES: usize = 8192;
    let mut accumulated = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];

    let _ = tokio::time::timeout(read_timeout, async {
        loop {
            let remaining = MAX_HEADER_BYTES.saturating_sub(accumulated.len());
            if remaining == 0 {
                break;
            }
            let max_read = remaining.min(chunk.len());
            match stream.read(&mut chunk[..max_read]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    accumulated.extend_from_slice(&chunk[..n]);
                    if accumulated.windows(4).any(|w| w == b"\r\n\r\n")
                        || accumulated.windows(2).any(|w| w == b"\n\n")
                    {
                        break;
                    }
                }
            }
        }
    })
    .await;

    if let Some(pos) = accumulated.windows(4).position(|w| w == b"\r\n\r\n") {
        accumulated.truncate(pos + 4);
    } else if let Some(pos) = accumulated.windows(2).position(|w| w == b"\n\n") {
        accumulated.truncate(pos + 2);
    }

    String::from_utf8_lossy(&accumulated).to_string()
}

/// Execute a two-phase non-intrusive HTTP/HTTPS probe:
/// Phase 1: Fast TCP connect with capped timeout (max 1500ms).
/// Phase 2: Send HEAD / request (plaintext or TLS) and parse headers.
pub async fn execute_php_probe(
    ip: IpAddr,
    port: u16,
    is_tls: bool,
    timeout: Duration,
    http_host: Option<&str>,
) -> (PortStatus, Option<u64>, String) {
    let start = Instant::now();
    let dest = SocketAddr::new(ip, port);

    // Fast TCP connect capped at 1500ms to prevent semaphore starvation
    let connect_timeout = timeout.min(Duration::from_millis(1500));
    let stream = match tokio::time::timeout(connect_timeout, TcpStream::connect(dest)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if super::transport::is_fd_exhaustion(&e) {
                return (
                    PortStatus::Error(format!("CRITICAL_FD_EXHAUSTION: {}", e)),
                    None,
                    String::new(),
                );
            } else if e.kind() == io::ErrorKind::ConnectionRefused {
                return (PortStatus::Closed, None, "Connection refused".to_string());
            } else {
                return (
                    PortStatus::Inconclusive,
                    None,
                    "Connection unreachable".to_string(),
                );
            }
        }
        Err(_) => {
            return (
                PortStatus::Inconclusive,
                None,
                "Connection timeout".to_string(),
            );
        }
    };

    let latency_ms = start.elapsed().as_millis() as u64;

    // Send non-intrusive HEAD request using custom Host or direct IP
    let host_header = format_host_header(ip, http_host);
    let req = build_http_head_request(&host_header);

    let read_timeout = Duration::from_millis(1500);

    let raw_response = if !is_tls {
        let mut stream = stream;
        match tokio::time::timeout(read_timeout, stream.write_all(req.as_bytes())).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return (
                    PortStatus::OpenNoPhp,
                    Some(latency_ms),
                    format!("HTTP open, write error: {}", e),
                );
            }
            Err(_) => {
                return (
                    PortStatus::OpenNoPhp,
                    Some(latency_ms),
                    "HTTP open, write timeout".to_string(),
                );
            }
        }
        read_http_headers(&mut stream, read_timeout).await
    } else {
        let connector = shared_tls_connector();
        let server_name = match http_host {
            Some(h) if !h.trim().is_empty() => {
                let host_only = h.split(':').next().unwrap_or(h).trim();
                match ServerName::try_from(host_only.to_string()) {
                    Ok(sn) => sn,
                    Err(_) => {
                        return (
                            PortStatus::OpenNoPhp,
                            Some(latency_ms),
                            "HTTPS open (TLS hostname error)".to_string(),
                        );
                    }
                }
            }
            _ => match ServerName::try_from(ip.to_string()) {
                Ok(sn) => sn,
                Err(_) => {
                    return (
                        PortStatus::OpenNoPhp,
                        Some(latency_ms),
                        "HTTPS open (TLS hostname error)".to_string(),
                    );
                }
            },
        };

        match tokio::time::timeout(read_timeout, connector.connect(server_name, stream)).await {
            Ok(Ok(mut tls_stream)) => {
                match tokio::time::timeout(read_timeout, tls_stream.write_all(req.as_bytes())).await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        return (
                            PortStatus::OpenNoPhp,
                            Some(latency_ms),
                            format!("HTTPS open, write error: {}", e),
                        );
                    }
                    Err(_) => {
                        return (
                            PortStatus::OpenNoPhp,
                            Some(latency_ms),
                            "HTTPS open, write timeout".to_string(),
                        );
                    }
                }
                read_http_headers(&mut tls_stream, read_timeout).await
            }
            _ => {
                return (
                    PortStatus::OpenNoPhp,
                    Some(latency_ms),
                    "HTTPS open (TLS handshake failed / non-standard)".to_string(),
                );
            }
        }
    };

    let assessment = parse_php_version_from_headers(&raw_response);
    match assessment {
        PhpAssessment::Vulnerable { version, fixed_in } => (
            PortStatus::Open,
            Some(latency_ms),
            format!(
                "PHP Vulnerable: PHP {} (< {}) - CVE-2026-109618/19, CVE-2026-126714",
                version, fixed_in
            ),
        ),
        PhpAssessment::NotVulnerable { version } => (
            PortStatus::OpenProtected,
            Some(latency_ms),
            format!(
                "PHP {} (patched against CVE-2026-109618/19, CVE-2026-126714)",
                version
            ),
        ),
        PhpAssessment::NoPhpHeader => (
            PortStatus::OpenNoPhp,
            Some(latency_ms),
            "Web server open, no PHP banner detected".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_php_version_vulnerable_cases() {
        assert_eq!(
            assess_php_version("8.5.12"),
            PhpAssessment::Vulnerable {
                version: "8.5.12".to_string(),
                fixed_in: "8.5.13"
            }
        );
        assert_eq!(
            assess_php_version("8.4.27"),
            PhpAssessment::Vulnerable {
                version: "8.4.27".to_string(),
                fixed_in: "8.4.28"
            }
        );
        assert_eq!(
            assess_php_version("8.3.36"),
            PhpAssessment::Vulnerable {
                version: "8.3.36".to_string(),
                fixed_in: "8.3.37"
            }
        );
        assert_eq!(
            assess_php_version("8.2.35"),
            PhpAssessment::Vulnerable {
                version: "8.2.35".to_string(),
                fixed_in: "8.2.36"
            }
        );
        assert_eq!(
            assess_php_version("8.2.20"),
            PhpAssessment::Vulnerable {
                version: "8.2.20".to_string(),
                fixed_in: "8.2.36"
            }
        );
        assert_eq!(
            assess_php_version("8.1.2"),
            PhpAssessment::Vulnerable {
                version: "8.1.2".to_string(),
                fixed_in: "8.2.36+ (8.1 is EOL)"
            }
        );
        assert_eq!(
            assess_php_version("7.4.33"),
            PhpAssessment::Vulnerable {
                version: "7.4.33".to_string(),
                fixed_in: "8.2.36+ (Legacy EOL)"
            }
        );
        assert_eq!(
            assess_php_version("5.6.40"),
            PhpAssessment::Vulnerable {
                version: "5.6.40".to_string(),
                fixed_in: "8.2.36+ (Legacy EOL)"
            }
        );
    }

    #[test]
    fn test_php_version_patched_cases() {
        assert_eq!(
            assess_php_version("8.5.13"),
            PhpAssessment::NotVulnerable {
                version: "8.5.13".to_string()
            }
        );
        assert_eq!(
            assess_php_version("8.4.28"),
            PhpAssessment::NotVulnerable {
                version: "8.4.28".to_string()
            }
        );
        assert_eq!(
            assess_php_version("8.3.37"),
            PhpAssessment::NotVulnerable {
                version: "8.3.37".to_string()
            }
        );
        assert_eq!(
            assess_php_version("8.2.36"),
            PhpAssessment::NotVulnerable {
                version: "8.2.36".to_string()
            }
        );
        assert_eq!(
            assess_php_version("8.6.0"),
            PhpAssessment::NotVulnerable {
                version: "8.6.0".to_string()
            }
        );
    }

    #[test]
    fn test_cve_2026_126714_phpaftershell_regression() {
        // Versions previously considered patched under PHP2Shell (CVE-2026-109618/19)
        // must now be correctly assessed as Vulnerable under phpAfterShell (CVE-2026-126714).
        assert_eq!(
            assess_php_version("8.5.12"),
            PhpAssessment::Vulnerable {
                version: "8.5.12".to_string(),
                fixed_in: "8.5.13"
            }
        );
        assert_eq!(
            assess_php_version("8.4.27"),
            PhpAssessment::Vulnerable {
                version: "8.4.27".to_string(),
                fixed_in: "8.4.28"
            }
        );
        assert_eq!(
            assess_php_version("8.3.36"),
            PhpAssessment::Vulnerable {
                version: "8.3.36".to_string(),
                fixed_in: "8.3.37"
            }
        );
        assert_eq!(
            assess_php_version("8.2.35"),
            PhpAssessment::Vulnerable {
                version: "8.2.35".to_string(),
                fixed_in: "8.2.36"
            }
        );
    }

    #[test]
    fn test_parse_headers() {
        let headers_x_powered = "HTTP/1.1 200 OK\r\nDate: Sun, 01 Nov 2026\r\nX-Powered-By: PHP/8.2.20\r\nContent-Type: text/html\r\n\r\n";
        assert_eq!(
            parse_php_version_from_headers(headers_x_powered),
            PhpAssessment::Vulnerable {
                version: "8.2.20".to_string(),
                fixed_in: "8.2.36"
            }
        );

        let headers_server = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.62 (Debian) PHP/8.3.37\r\nContent-Type: text/html\r\n\r\n";
        assert_eq!(
            parse_php_version_from_headers(headers_server),
            PhpAssessment::NotVulnerable {
                version: "8.3.37".to_string()
            }
        );

        let headers_no_php =
            "HTTP/1.1 200 OK\r\nServer: nginx/1.26.0\r\nContent-Type: text/html\r\n\r\n";
        assert_eq!(
            parse_php_version_from_headers(headers_no_php),
            PhpAssessment::NoPhpHeader
        );
    }

    #[test]
    fn test_validate_http_host() {
        assert!(validate_http_host("exemplo.com.br").is_ok());
        assert!(validate_http_host("sub.dominio.org").is_ok());
        assert!(validate_http_host("localhost").is_ok());
        assert!(validate_http_host("cdn.site.com:8443").is_ok());
        assert!(validate_http_host("192.168.1.1").is_ok());

        // CRLF injection and invalid characters
        assert!(validate_http_host("site.com\r\nX-Injected: 1").is_err());
        assert!(validate_http_host("site.com\n").is_err());
        assert!(validate_http_host("site com").is_err());
        assert!(validate_http_host("").is_err());
        assert!(validate_http_host("   ").is_err());
        assert!(validate_http_host("bad*char.com").is_err());
    }

    #[test]
    fn test_build_http_head_request() {
        let req = build_http_head_request("meusite.com.br");
        assert!(req.starts_with("HEAD / HTTP/1.1\r\nHost: meusite.com.br\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
    }

    #[test]
    fn test_php_assessment_no_php_header_maps_to_open_no_php() {
        let headers_no_php =
            "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Type: text/html\r\n\r\n";
        let assessment = parse_php_version_from_headers(headers_no_php);
        assert_eq!(assessment, PhpAssessment::NoPhpHeader);

        let status = match assessment {
            PhpAssessment::Vulnerable { .. } => PortStatus::Open,
            PhpAssessment::NotVulnerable { .. } => PortStatus::OpenProtected,
            PhpAssessment::NoPhpHeader => PortStatus::OpenNoPhp,
        };
        assert_eq!(status, PortStatus::OpenNoPhp);
    }

    #[test]
    fn test_parse_headers_prioritizes_vulnerable_across_multiple_headers() {
        let headers = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.62 PHP/8.3.37\r\nX-Powered-By: PHP/8.2.20\r\n\r\n";
        assert_eq!(
            parse_php_version_from_headers(headers),
            PhpAssessment::Vulnerable {
                version: "8.2.20".to_string(),
                fixed_in: "8.2.36"
            }
        );
    }

    #[tokio::test]
    async fn test_read_http_headers_handles_fragmented_segments() {
        let (mut client, mut server) = tokio::io::duplex(256);
        tokio::spawn(async move {
            let _ = server.write_all(b"HTTP/1.1 200 OK\r\n").await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = server
                .write_all(b"Server: nginx\r\nX-Powered-By: PHP/8.2.20\r\n\r\n")
                .await;
        });

        let raw = read_http_headers(&mut client, Duration::from_millis(500)).await;
        assert_eq!(
            parse_php_version_from_headers(&raw),
            PhpAssessment::Vulnerable {
                version: "8.2.20".to_string(),
                fixed_in: "8.2.36"
            }
        );
    }

    #[test]
    fn test_validate_http_host_rejects_control_chars_paths_and_oversized() {
        assert!(validate_http_host("host.example\t80").is_err());
        assert!(validate_http_host("host.example\0").is_err());
        assert!(validate_http_host("host.example/admin").is_err());
        assert!(validate_http_host("host.example?a=1").is_err());
        assert!(validate_http_host(&"a".repeat(256)).is_err());
        assert!(validate_http_host(&"a".repeat(255)).is_ok());
    }

    #[tokio::test]
    async fn test_read_http_headers_truncates_at_8kb_without_delimiter() {
        let (mut client, mut server) = tokio::io::duplex(16384);
        tokio::spawn(async move {
            let chunk = vec![b'A'; 12 * 1024];
            let _ = server.write_all(&chunk).await;
        });

        let raw = read_http_headers(&mut client, Duration::from_millis(500)).await;
        assert_eq!(raw.len(), 8192);
    }

    #[test]
    fn test_format_host_header_brackets_ipv6() {
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(format_host_header(v6, None), "[2001:db8::1]");
        assert_eq!(format_host_header(v4, None), "192.0.2.1");
        assert_eq!(
            format_host_header(v6, Some(" vhost.example.com ")),
            "vhost.example.com"
        );
    }

    #[tokio::test]
    async fn test_read_http_headers_truncates_body_after_header_delimiter() {
        let (mut client, mut server) = tokio::io::duplex(512);
        tokio::spawn(async move {
            let _ = server
                .write_all(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nX-Powered-By: PHP/5.6.0\r\n")
                .await;
        });

        let raw = read_http_headers(&mut client, Duration::from_millis(500)).await;
        assert_eq!(raw, "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n");
        assert_eq!(
            parse_php_version_from_headers(&raw),
            PhpAssessment::NoPhpHeader
        );
    }
}
