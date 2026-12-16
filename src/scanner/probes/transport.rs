//! Network transport layer for UDP and TCP probes
//!
//! Handles connected UDP sockets (for kernel-level (ip, port) filtering and ICMP handling),
//! TCP connect probes, timeouts, retries and file descriptor exhaustion detection.

use crate::scanner::result::PortStatus;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Check whether an `io::Error` indicates process or system-wide file descriptor exhaustion (`EMFILE` / `ENFILE`).
pub(crate) fn is_fd_exhaustion(e: &io::Error) -> bool {
    e.raw_os_error()
        .is_some_and(|code| code == libc::ENFILE || code == libc::EMFILE)
}

async fn read_up_to<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
    target: usize,
    timeout: Duration,
) -> usize {
    let target = target.min(buf.len());
    let mut total = 0;
    let _ = tokio::time::timeout(timeout, async {
        while total < target {
            match stream.read(&mut buf[total..target]).await {
                Ok(0) | Err(_) => break,
                Ok(n) => total += n,
            }
        }
    })
    .await;
    total
}

/// Send a UDP probe using a connected socket with timeout and retries.
pub async fn send_udp_probe(
    ip: IpAddr,
    port: u16,
    payload: &[u8],
    timeout: Duration,
    retries: usize,
) -> io::Result<Option<(Vec<u8>, Duration)>> {
    let bind_addr: SocketAddr = match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };

    let max_attempts = retries + 1;
    let attempt_timeout = timeout;
    let mut last_err = None;

    for attempt in 1..=max_attempts {
        let socket = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                if is_fd_exhaustion(&e) {
                    return Err(e);
                }
                last_err = Some(e);
                break;
            }
        };
        let dest = SocketAddr::new(ip, port);

        // Connect socket to target (ip, port).
        // On Linux/Unix, a connected UDP socket:
        // 1. Filters out all incoming datagrams not from (ip, port) at kernel level.
        // 2. Delivers ICMP Port Unreachable / Refused errors as Err(ConnectionRefused) instead of raw packet data.
        if let Err(e) = socket.connect(dest).await {
            if is_fd_exhaustion(&e) {
                return Err(e);
            }
            last_err = Some(e);
            if attempt < max_attempts {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            continue;
        }

        let attempt_start = Instant::now();
        if let Err(e) = socket.send(payload).await {
            if is_fd_exhaustion(&e) {
                return Err(e);
            }
            last_err = Some(e);
            if attempt < max_attempts {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            continue;
        }

        let mut buf = vec![0u8; 4096];
        match tokio::time::timeout(attempt_timeout, socket.recv(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                let elapsed = attempt_start.elapsed();
                buf.truncate(n);
                return Ok(Some((buf, elapsed)));
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                if is_fd_exhaustion(&e) {
                    return Err(e);
                }
                last_err = Some(e);
            }
            Err(_) => {
                // Timeout on this attempt
            }
        }

        if attempt < max_attempts {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    // ICMP Port Unreachable / Refused / Timeout on UDP indicate closed/filtered port (not scanner failure).
    // Only return Err for critical OS errors (e.g. FD exhaustion).
    if let Some(e) = last_err {
        if is_fd_exhaustion(&e) {
            Err(e)
        } else {
            Ok(None)
        }
    } else {
        Ok(None)
    }
}

/// Send a UDP probe without `connect()` so responses arriving from an ephemeral source port
/// (e.g. TFTP RFC 1350 servers replying from TID port >1024/UDP) are accepted if `src.ip() == ip`.
pub async fn send_udp_probe_any_src_port(
    ip: IpAddr,
    port: u16,
    payload: &[u8],
    timeout: Duration,
    retries: usize,
) -> io::Result<Option<(Vec<u8>, Duration)>> {
    let bind_addr: SocketAddr = match ip {
        IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        IpAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
    };
    let dest = SocketAddr::new(ip, port);
    let max_attempts = retries + 1;
    let mut last_err = None;

    for attempt in 1..=max_attempts {
        let socket = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                if is_fd_exhaustion(&e) {
                    return Err(e);
                }
                last_err = Some(e);
                break;
            }
        };

        let attempt_start = Instant::now();
        if let Err(e) = socket.send_to(payload, dest).await {
            if is_fd_exhaustion(&e) {
                return Err(e);
            }
            last_err = Some(e);
            if attempt < max_attempts {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            continue;
        }

        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
                Ok(Ok((n, src))) if n > 0 && src.ip() == ip => {
                    let elapsed = attempt_start.elapsed();
                    buf.truncate(n);
                    return Ok(Some((buf, elapsed)));
                }
                Ok(Ok(_)) => {
                    // Ignore unrelated source IPs or 0-byte datagrams and keep waiting until deadline
                    continue;
                }
                Ok(Err(e)) => {
                    if is_fd_exhaustion(&e) {
                        return Err(e);
                    }
                    last_err = Some(e);
                    break;
                }
                Err(_) => break,
            }
        }

        if attempt < max_attempts {
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    if let Some(e) = last_err {
        if is_fd_exhaustion(&e) {
            Err(e)
        } else {
            Ok(None)
        }
    } else {
        Ok(None)
    }
}

/// Execute a TCP connection probe against a target IP and port.
pub async fn execute_tcp_probe(ip: IpAddr, port: u16, timeout: Duration) -> PortStatus {
    let dest = SocketAddr::new(ip, port);
    match tokio::time::timeout(timeout, TcpStream::connect(dest)).await {
        Ok(Ok(_stream)) => PortStatus::Open, // Connection accepted
        Ok(Err(e)) => map_tcp_connect_err(e),
        Err(_) => PortStatus::Inconclusive, // Timeout
    }
}

/// Classify a SOCKS5 greeting reply (RFC 1928 §3).
/// Returns `None` if the reply does not start with a valid SOCKS5 version byte (`0x05`).
pub fn classify_socks5_reply(
    buf: &[u8],
    treat_auth_as_open: bool,
) -> Option<(PortStatus, &'static str)> {
    if buf.len() < 2 || buf[0] != 0x05 {
        return None;
    }
    match buf[1] {
        0x00 => Some((PortStatus::Open, "SOCKS5 open proxy (no auth)")),
        0x02 | 0xFF => {
            if treat_auth_as_open {
                Some((
                    PortStatus::Open,
                    "SOCKS5 daemon confirmed (auth/ACL - possible compromise)",
                ))
            } else {
                Some((
                    PortStatus::OpenProtected,
                    "SOCKS5 daemon detected (auth/ACL required)",
                ))
            }
        }
        _ => None,
    }
}

/// Check whether `buf` is a valid 8-byte SOCKS4 reply (`VN=0x00`, `CD in 0x5A..=0x5D`).
pub fn is_valid_socks4_reply(buf: &[u8]) -> bool {
    buf.len() == 8 && buf[0] == 0x00 && matches!(buf[1], 0x5A..=0x5D)
}

fn map_tcp_connect_err(e: io::Error) -> PortStatus {
    if is_fd_exhaustion(&e) {
        PortStatus::Error(format!("CRITICAL_FD_EXHAUSTION: {}", e))
    } else if e.kind() == io::ErrorKind::ConnectionRefused {
        PortStatus::Closed
    } else {
        PortStatus::Inconclusive
    }
}

/// Execute an application-layer SOCKS5/SOCKS4 probe for MikroTik proxy ports (`MT4145` / `MT5678`).
///
/// 1. Sends a non-intrusive SOCKS5 greeting `[0x05, 0x01, 0x00]`.
/// 2. If not SOCKS5, opens a fresh TCP socket and sends a non-routable SOCKS4
///    `CONNECT 0.0.0.0:0` request `[0x04, 0x01, 0,0, 0,0,0,0, 0]` to detect SOCKS4-only daemons
///    (such as RouterOS v6 / Meris).
/// 3. If TCP accepts the connection without speaking SOCKS4/5 (e.g. tarpit/HTTP/SSH),
///    returns `PortStatus::OpenProtected` to avoid false positives.
pub async fn execute_socks_probe(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    treat_auth_as_open: bool,
) -> (PortStatus, Option<u64>, Option<String>) {
    let dest = SocketAddr::new(ip, port);
    let io_timeout = timeout.min(Duration::from_millis(1500));
    let start = Instant::now();

    let mut stream = match tokio::time::timeout(timeout, TcpStream::connect(dest)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return (map_tcp_connect_err(e), None, None),
        Err(_) => return (PortStatus::Inconclusive, None, None),
    };

    // Step 1: SOCKS5 greeting [VER=5, NMETHODS=1, NO_AUTH=0]
    let socks5_greeting = [0x05u8, 0x01, 0x00];
    if tokio::time::timeout(io_timeout, stream.write_all(&socks5_greeting))
        .await
        .is_ok_and(|r| r.is_ok())
    {
        let mut buf = [0u8; 8];
        let n = read_up_to(&mut stream, &mut buf, 2, io_timeout).await;
        if let Some((status, desc)) = classify_socks5_reply(&buf[..n], treat_auth_as_open) {
            return (
                status,
                Some(start.elapsed().as_millis() as u64),
                Some(desc.to_string()),
            );
        }
    }
    drop(stream);

    // Step 2: SOCKS4 fallback on a fresh TCP connection (RouterOS v6 / Meris speaks SOCKS4 only)
    match tokio::time::timeout(io_timeout, TcpStream::connect(dest)).await {
        Ok(Ok(mut stream4)) => {
            let socks4_req = [0x04u8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
            if tokio::time::timeout(io_timeout, stream4.write_all(&socks4_req))
                .await
                .is_ok_and(|r| r.is_ok())
            {
                let mut buf = [0u8; 16];
                let n = read_up_to(&mut stream4, &mut buf, 8, io_timeout).await;
                if is_valid_socks4_reply(&buf[..n]) {
                    let desc = if treat_auth_as_open {
                        "SOCKS4 daemon confirmed (Meris botnet IoC)"
                    } else if buf[1] == 0x5A {
                        "SOCKS4 open proxy confirmed"
                    } else {
                        "SOCKS4 daemon confirmed on non-standard port"
                    };
                    return (
                        PortStatus::Open,
                        Some(start.elapsed().as_millis() as u64),
                        Some(desc.to_string()),
                    );
                }
            }
        }
        Ok(Err(e)) if is_fd_exhaustion(&e) => {
            return (
                PortStatus::Error(format!("CRITICAL_FD_EXHAUSTION: {}", e)),
                None,
                None,
            );
        }
        _ => {}
    }

    // TCP port accepted connection, but did not speak SOCKS4/5
    (
        PortStatus::OpenProtected,
        Some(start.elapsed().as_millis() as u64),
        Some("TCP port open (non-SOCKS service)".to_string()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_socks5_reply_classification() {
        assert_eq!(
            classify_socks5_reply(&[0x05, 0x00], false),
            Some((PortStatus::Open, "SOCKS5 open proxy (no auth)"))
        );
        assert_eq!(
            classify_socks5_reply(&[0x05, 0x02], false),
            Some((
                PortStatus::OpenProtected,
                "SOCKS5 daemon detected (auth/ACL required)"
            ))
        );
        assert_eq!(
            classify_socks5_reply(&[0x05, 0xFF], true),
            Some((
                PortStatus::Open,
                "SOCKS5 daemon confirmed (auth/ACL - possible compromise)"
            ))
        );
        // Non-SOCKS5 banners (HTTP/SSH) must return None
        assert_eq!(classify_socks5_reply(b"HTTP/1.1 400", false), None);
        assert_eq!(classify_socks5_reply(b"SSH-2.0", true), None);
    }

    #[test]
    fn test_socks4_reply_validation() {
        assert!(is_valid_socks4_reply(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]));
        assert!(is_valid_socks4_reply(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]));
        assert!(!is_valid_socks4_reply(&[0x00, 0x5A, 0])); // truncated
        assert!(!is_valid_socks4_reply(b"HTTP/1.1")); // non-SOCKS
    }

    #[tokio::test]
    async fn test_read_up_to_handles_fragmented_socks4_reply() {
        let (mut client, mut server) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let _ = server.write_all(&[0x00, 0x5A]).await;
            tokio::time::sleep(Duration::from_millis(15)).await;
            let _ = server
                .write_all(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
                .await;
        });

        let mut buf = [0u8; 16];
        let n = read_up_to(&mut client, &mut buf, 8, Duration::from_millis(500)).await;
        assert_eq!(n, 8);
        assert!(is_valid_socks4_reply(&buf[..n]));
    }
}
