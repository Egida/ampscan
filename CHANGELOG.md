# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.6.5] - 2026-12-16

### Security
- **Mandatory TUI User Authentication (`src/main.rs`, `src/cli/auth_helper.rs`)**:
  - Added `open_and_auth_with_key()` and enforced Argon2id administrator authentication before launching `ampscan tui`, aligning TUI access control with CLI `--db-path` commands.
- **Trusted Config Loading, Symlink-Safe PDF Write & DB File Pre-Creation (`src/report/config.rs`, `src/report/writer.rs`, `src/report/mod.rs`, `src/db/mod.rs`)**:
  - Added `is_trusted_config_file()` verifying regular-file type, ownership (`uid == euid` or `root`), and non-group/world-writable permissions (`mode & 0o022 == 0`) before loading `config.toml`.
  - Hardened `PdfWriter::save()` on Unix with `O_NOFOLLOW` and `0600` file permissions; enforced regular-file checks, `5 MiB` file cap, and `4096x4096` PNG dimension bounds for report logos.
  - Added `precreate_db_file_secure()` (`0600`) prior to SQLCipher `Connection::open()` to eliminate creation-time umask TOCTOU windows.
- **Single-Threaded Key Ingestion, `Zeroizing` Passwords & HTTP Write Timeouts (`src/main.rs`, `src/auth.rs`, `src/db/mod.rs`, `src/scanner/probes/http.rs`)**:
  - Refactored `main()` and `cmd_scan()` to read and scrub `AMPSCAN_DB_KEY` before spawning the multi-threaded Tokio runtime, and updated `get_db_key()`, `prompt_password()`, and `prompt_new_password()` to return `zeroize::Zeroizing<String>`.
  - Wrapped plaintext and TLS HTTP `write_all` probe requests in `tokio::time::timeout`.
- **CI/CD Least-Privilege Permissions & Dependency Updates (`.github/workflows/`, `Cargo.lock`)**:
  - Restricted top-level GitHub Actions permissions to `contents: read` (scoping `contents: write` solely to release jobs) and added `curl -sSfL` for `cross` download.
  - Updated `serde`, `serde_core`, `serde_derive` (`1.0.230`), `pin-project-lite` (`0.2.19`), `tokio` (`1.54.2`), and `rustix` (`1.1.6`), eliminating all yanked/unsound warnings in `cargo audit` (`0` CVEs).

### Fixed
- **TUI Deadlock & Settings Hotkeys (`src/tui/events.rs`, `src/tui/mod.rs`, `src/scanner/mod.rs`)**:
  - Prevented `Semaphore::new(0)` deadlock and zero-second timeouts by rejecting `0` inputs in TUI `Settings`, clamping parsed scan parameters via `parse_tui_scan_params()`, and enforcing `concurrency.max(1)` / non-zero timeout in `run_scan_with_channel()`.
  - Fixed `Tab::Settings` event handling so global hotkeys (`f`, `s`, `q`) remain functional outside `'p'`/`'P'` and numeric fields.
- **PDF Patched PHP Telemetry & JPEG Support (`src/report/mod.rs`, `Cargo.toml`)**:
  - Updated `format_finding_description()` to preserve `(patched against ...)` PHP version telemetry in `Open/Protected IP Details`.
  - Enabled `"jpeg"` feature in `printpdf` and `image` crates so JPEG company logos decode cleanly as documented in `config.toml`.
- **SSDP Validator, IPv6 HTTP `Host:` Header & Header Boundary Truncation (`src/scanner/probes/validate.rs`, `src/scanner/probes/http.rs`)**:
  - Required `HTTP/1.x 200` status line and SSDP header presence in `assess_udp_response("ssdp", ...)`, rejecting echoed `M-SEARCH` probes and IP/ICMP reflections.
  - Added `format_host_header()` to wrap bare IPv6 addresses in `[...]` per RFC 9110 and truncated `read_http_headers()` at the first `\r\n\r\n` or `\n\n` delimiter.
- **Database Safety, `ulimit` Reporting & Socket/Terminal Resilience (`src/cli/commands/init.rs`, `src/db/prefix_repo.rs`, `src/sys_limits.rs`, `src/scanner/probes/icmp.rs`, `src/scanner/probes/transport.rs`, `src/tui/mod.rs`)**:
  - Required `--force` on `ampscan init` before overwriting an existing database and moved legacy port description updates into versioned migration 2.
  - Made `prefix_repo::update_prefix()` validate all fields atomically before locking/writing and error on nonexistent IDs (`rows == 0`).
  - Fixed unreachable hard-limit warning in `evaluate_fd_limits()`, suppressed scanner `eprintln!` when TUI is active, added RAII `TerminalGuard` in `run_tui()`, set `SOCK_RAW` ICMP sockets non-blocking with `EINTR`/`WouldBlock` handling, and added fragmented `read_up_to()` + `EMFILE`/`ENFILE` propagation for SOCKS4 fallback.

### Performance
- **Eliminated Quadratic $O(N \cdot M)$ Scans (`src/tui/app.rs`, `src/report/mod.rs`)**:
  - Indexed TUI probe logs via `logs_by_ip` so `App::mark_hosts_alive()` updates only the target IP's entries in $O(P)$ instead of scanning all logs twice per ICMP host.
  - Pre-grouped `render_ip_details_section()` results by IP via `BTreeMap` in a single $O(|R|)$ pass.
- **Async Offloading, Shared TLS Connector & Single CIDR Expansion (`src/tui/mod.rs`, `src/tui/events.rs`, `src/scanner/probes/http.rs`, `src/scanner/mod.rs`)**:
  - Offloaded TUI SQLite queries, PDF generation (`TuiEvent::PdfFinished`), and `crossterm::event::poll` to `tokio::task::spawn_blocking`, and invoked `try_raise_fd_limit_quiet()` when running from the TUI.
  - Cached `TlsConnector` in `OnceLock` and removed redundant CIDR `Vec<IpAddr>` expansion in `scan_target_with_channel()`.

### Changed
- **Code Quality & Cleanup (`src/tui/app.rs`, `src/db/`, `src/scanner/result.rs`, `src/report/text.rs`)**:
  - Removed unused `App::selected_prefix_index`, `App::selected_port_index`, `db::get_db_path`, `db::zeroize_key`, `port_repo::update_port`, `port_repo::delete_port`, `ScanReport::detected_ips`, and `truncate_str`.
  - Introduced `TuiConfig`, unified `is_fd_exhaustion()` using `libc::ENFILE`/`libc::EMFILE`, and documented all 8 `unsafe` blocks with `// SAFETY:` invariants.

### Tests
- Expanded unit test suite from `67` to `79` passing tests covering zero-concurrency deadlock prevention, TUI Settings clamping/hotkeys, `O(P)` `mark_hosts_alive`, SSDP echo/reflection rejection, IPv6 `Host:` bracketing, HTTP header delimiter truncation, fragmented SOCKS4 reads, `init --force`, atomic `update_prefix`, `evaluate_fd_limits`, trusted config checks, and `0600`/`O_NOFOLLOW` PDF writes.

## [1.6.4] - 2026-12-07

### Fixed
- **Dynamic Terminal Width Wrapping for CLI Tables (`src/cli/commands/`)**:
  - Added shared `new_cli_table()` helper in `src/cli/commands/mod.rs` enabling `comfy_table::ContentArrangement::Dynamic` across `port list`, `prefix list`, `user list`, and `scan` terminal summary tables.
  - Prevents horizontal line-wrap border corruption in `ampscan port list` when long protocol descriptions (`SIP` 135 chars, `DB2` 118 chars, `MSSQL` 97 chars, `STUN` 94 chars, `XDMCP` 92 chars) exceed the terminal width, wrapping text cleanly inside the `Description` cell while preserving narrow columns.

### Security
- **Dependency Advisory Fix (`Cargo.lock`)**:
  - Upgraded `serde_json` from `1.0.151` to `1.0.157`, resolving `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650` (`0` vulnerabilities in `cargo audit`).

### Tests
- Expanded unit test suite to `67` passing tests (`test_port_list_table_wraps_within_terminal_width` verifying all 27 default ports render within `100` and `120` terminal columns without breaking `DVR-DHCPDiscover` or overflowing borders).

## [1.6.3] - 2026-12-04

### Fixed
- **Copy-Paste-Safe `Manual Validation Procedures` in PDF Reports (`src/report/text.rs`, `src/report/procedures.rs`)**:
  - Replaced plain whitespace splitting in `wrap_command()` with quote-aware `split_shell_tokens()`, ensuring `'...'` and `"..."` literals are never split mid-string and appending POSIX ` \` shell line continuations to wrapped lines (`<= 100` columns).
  - Updated `get_manual_command()` to split long payloads (`RPC`, `SNMP`, `NETBIOS`, `RIPv1`, `LDAP`/`CLDAP`, `SLP`, `SSDP`, `STUN`, `SIP`, `CoAP`) into short `printf '%b'` quoted arguments, preserving single-datagram UDP transmission and eliminating bare `\n`/indentation corruption when copying multi-line commands from PDF viewers.
  - Replaced external `rpcinfo -T udp -p` (`RPC`, which triggers TCP `111` in `libtirpc` when `-p` is used) and `snmpget` (`SNMP`) dependencies with standalone pure-UDP `printf '%b' ... | nc -u -w 3 ... | xxd` probes matching `build_rpc_payload()` and `build_snmp_payload()`.
- **UDP `nc` vs `socat` Guidance (`src/report/mod.rs`, `README.md`)**:
  - Added an inline tip under `Manual Validation Procedures` and in `README.md` noting `socat -T 3 - UDP:<IP>:<PORT>` as a drop-in fallback on systems where `nc -u` exits early on stdin EOF.

### Tests
- Expanded unit test suite to `66` passing tests (`test_wrap_command_preserves_single_quoted_tokens` and `test_wrapped_pdf_commands_never_break_quotes_and_preserve_payloads` verifying byte-for-byte payload integrity across all 27 default services after simulated PDF line wrapping).

## [1.6.2] - 2026-12-02

### Changed
- **Neutral Service Descriptions in PDF `Open/Protected` Sections (`src/report/mod.rs`)**:
  - Added `sanitize_protected_service_label()` and `format_finding_description()` so every service rendered under **`Open/Protected Port Details`** and **`Open/Protected IP Details`** (all 27 default services, `HTTP`/`HTTPS`, and custom entries) displays a neutral open/protected description (e.g., `Domain Name System (Open/Protected service)`, `Open TCP service (Protected / non-SOCKS)` for `MT4145`/`MT5678`) instead of amplification/botnet vulnerability warnings.
  - Preserved safe diagnostic telemetry (`[...]`) on per-IP entries and patched PHP version status (`Not Vulnerable`) in `Open/Protected IP Details`, while keeping port-level headings clean and normalized.
- **`Manual Validation Procedures` Coverage for `Open/Protected` Findings (`src/report/mod.rs`)**:
  - Added `collect_manual_validation_services()` to include both `PortStatus::Open` and `PortStatus::OpenProtected` services when rendering terminal verification commands (excluding `OpenNoPhp`, `Closed`, and `Inconclusive`), and updated the section intro text accordingly.

### Tests
- Expanded unit test suite to `64` passing tests (`test_open_protected_descriptions_are_neutral_across_all_services` verifying neutral phrasing across all 27 default ports, `HTTP`/`HTTPS`, and custom risky descriptions; `test_manual_validation_services_include_open_and_open_protected`).

## [1.6.1] - 2026-12-02

### Changed
- **`MT4145` (`4145/tcp`) SOCKS Classification (`src/scanner/probes/mod.rs`, `src/scanner/probes/transport.rs`)**:
  - Any confirmed SOCKS4/5 daemon on `4145/tcp` (even when SOCKS5 replies `0x02`/`0xFF` auth/ACL required) now classifies as `PortStatus::Open` (`OPEN (VULNERABLE)`), since an active SOCKS daemon on `4145/tcp` is an indicator of potential MikroTik compromise; non-SOCKS TCP services/tarpits continue to map to `OpenProtected`.

### Improved
- **Manual Verification Procedures (`src/report/procedures.rs` & `README.md`)**:
  - **`MT4145` (`4145/tcp`) & `MT5678` (`5678/tcp`)**: Replaced bare `nc -z` TCP connect checks with chained SOCKS5 greeting + SOCKS4 `CONNECT 0.0.0.0:0` hex verification (`| xxd`) using a single `<IP>` placeholder, distinguishing real SOCKS4/5 daemons from generic open ports/tarpits.
  - **`DNS` (`53/udp`) & `mDNS` (`5353/udp`)**: Replaced `+short` with `+noall +comments +answer` so `status` (`NOERROR`/`REFUSED`) and `ra` (*Recursion Available*) flags are explicitly visible.
  - **`SLP` (`427/udp`)**: Added `| xxd` output formatting so binary SLPv2 `SrvRply` headers do not dump raw bytes to the terminal.
  - **`TFTP` (`69/udp`)**: Replaced `tftp <IP> -c get a.pdf` with portable `curl -v -m 3 tftp://<IP>/a.pdf -o /dev/null`, supporting RFC 1350 ephemeral response ports (`>1024/udp`) without writing files to disk.

## [1.6.0] - 2026-12-02

### Added
- **4 Additional Shadowserver-Aligned UDP Amplification Vectors (`23 → 27` default ports)**:
  - **`STUN` (`3478/udp`)**: Sends Shadowserver's 20-byte RFC 5389 `Binding Request` (`0x0001`, Magic Cookie `0x2112A442`, zeroed TXID) and validates cookie/TXID; `Binding Success` (`0x0101`, `> 20` bytes) maps to `Open`, while `Binding Error` (`0x0111`) maps to `OpenProtected` ([Accessible STUN Service Report](https://www.shadowserver.org/what-we-do/network-reporting/accessible-stun-service-report/)).
  - **`MSSQL` (`1434/udp`)**: Sends Shadowserver's 1-byte SSRP `CLNT_BCAST_EX` (`0x02`) probe and validates `SVR_RESP` (`0x05`) with non-zero little-endian payload length ([Open MS-SQL Server Resolution Service Report](https://www.shadowserver.org/what-we-do/network-reporting/open-ms-sql-server-resolution-service-report/)).
  - **`XDMCP` (`177/udp`)**: Sends Shadowserver's 7-byte XDMCP v1 `Query` (`0x0001 0x0002 0x0001 0x00`) and validates both `Willing` (`0x0005`) and `Unwilling` (`0x0006`) replies (`> 7` bytes -> `Open`, [Accessible XDMCP Service Report](https://www.shadowserver.org/what-we-do/network-reporting/accessible-xdmcp-service-report/)).
  - **`DB2` (`523/udp`)**: Sends `DB2GETADDR\x00SQL08020\x00` (`20` bytes) and validates `DB2RETADDR` replies (`> 20` bytes -> `Open`, avoiding false collision of `'D' = 0x44` with `0x4x` IP reflection checks, [Open DB2 Discovery Service Report](https://www.shadowserver.org/what-we-do/network-reporting/open-db2-discovery-service-report/)).
  - Added POSIX manual verification commands in `src/report/procedures.rs`, SQLCipher `schema_version = 3` migration (`src/db/mod.rs`), and unit tests across `payloads.rs`, `validate.rs`, `default_ports.rs`, and `procedures.rs`.
- **Open/Protected Breakdown Sections in PDF Report (`src/report/mod.rs`, `src/scanner/result.rs`)**:
  - Added `ScanReport::protected_results()` and `ScanReport::protected_ips()`.
  - Added `Open/Protected Port Details` and `Open/Protected IP Details` sections immediately after `Vulnerable IP Details` (plus Executive Summary counts), rendering cleanly even when zero vulnerable ports are found.

## [1.5.9] - 2026-12-02

### Changed
- **SIP Amplification Validator & Compact RFC 3261 Probe (`5060/udp`)**:
  - Updated `build_sip_payload()` (`src/scanner/probes/payloads.rs`) to send a compact RFC 3261 §7.3.3 `OPTIONS` datagram (`199` bytes using compact headers `v:`, `f:`, `t:`, `i:`, `l:`), aligned with non-intrusive Shadowserver SIP scanning methodology (`OPTIONS` only, no `INVITE`).
  - Replaced generic SIP acceptance with `execute_sip_probe()` / `assess_sip_response()` (`src/scanner/probes/validate.rs`), measuring the Bandwidth Amplification Factor (BAF = `resp_bytes / req_bytes`) against `SIP_AMP_BAF_THRESHOLD = 1.5` to distinguish actively amplifying services (`Open`) from low-amplification responses (`OpenProtected`), while preserving `SIP/2.0` & `SIP/1.0` status-line validation (`100..=699`) and echo/ICMP reflection filtering.
  - Added per-IP SIP telemetry (`[SIP/2.0 <code> <reason> | <req>B -> <resp>B | BAF <x>x]`) in CLI and PDF IP details (`src/scanner/probes/mod.rs`), while normalizing port-level headers in `src/report/mod.rs`.
  - Simplified the manual `SIP` verification command in `src/report/procedures.rs` to match the `199`-byte compact payload with a single `<IP>` placeholder.
- **Shadowserver Probe & Methodology Alignment**:
  - Aligned `QOTD` (`17/udp`) and `CHARGEN` (`19/udp`) probes and PDF manual commands with Shadowserver's 1-byte `\r` (`0x0D`) payload instead of 0-byte datagrams.
  - Aligned `WS-DISCOVERY` (`3702/udp`) probe and PDF manual command with Shadowserver/Phenomite's 5-byte `<:/>\n` payload.
  - Added SQLCipher schema migration `v2` (`src/db/mod.rs`) to automatically upgrade existing databases (`probe_type`, `probe_payload`, and descriptions).
  - Reference documentation:
    - [Shadowserver Network Reporting Index](https://www.shadowserver.org/what-we-do/network-reporting/)
    - [Accessible SIP Report](https://www.shadowserver.org/what-we-do/network-reporting/accessible-sip-report/)
    - [Accessible WS-Discovery Service Report](https://www.shadowserver.org/what-we-do/network-reporting/accessible-ws-discovery-service-report/)
    - [Open QOTD Report](https://www.shadowserver.org/what-we-do/network-reporting/open-qotd-report/) & [Open CharGen Report](https://www.shadowserver.org/what-we-do/network-reporting/open-chargen-report/)
    - [Accessible CoAP](https://www.shadowserver.org/what-we-do/network-reporting/accessible-coap-report/), [Accessible SLP](https://www.shadowserver.org/what-we-do/network-reporting/accessible-slp-service-report/), [Open LDAP](https://www.shadowserver.org/what-we-do/network-reporting/open-ldap-report/), [Open Portmapper](https://www.shadowserver.org/what-we-do/network-reporting/open-portmapper-report/), [Open TFTP](https://www.shadowserver.org/what-we-do/network-reporting/open-accessible-tftp-report/), [Open SNMP](https://www.shadowserver.org/what-we-do/network-reporting/open-snmp-report/), and [Open Memcached](https://www.shadowserver.org/what-we-do/network-reporting/open-memcached-report/)
    - [Accessible SOCKS 4/5 Proxy Report](https://www.shadowserver.org/what-we-do/network-reporting/accessible-socks4-5-proxy-report/) & [Accessible MikroTik Service Report](https://www.shadowserver.org/what-we-do/network-reporting/accessible-mikrotik-service-report/)

### Fixed
- **Amplification & Shadowserver-Aligned Classification Across UDP Protocols (`src/scanner/probes/validate.rs`)**:
  - Added `assess_udp_response()` to prevent empty/denied responses (`BAF <= 1.0x`) from being misreported as `OPEN (VULNERABLE)`:
    - `CLDAP` (`389/udp`): requires `SearchResultEntry` (`0x64`) with `resp.len() > 39` for `Open`; standalone/empty `SearchResultDone` (`0x65`) maps to `OpenProtected`.
    - `CoAP` (`5683/udp`): dedicated `assess_coap_response()` fixes the `0x4x`/`0x6x` IP-reflection collision that previously dropped legitimate CoAP `CON`/`ACK` packets, validates RFC 7252 `Ver=1` + `TKL=0`, and requires `2.xx` + `BAF >= 1.5x` for `Open` (errors/`4.xx` map to `OpenProtected`).
    - `SLP` (`427/udp`): dedicated `assess_slp_response()` validates SLPv2 `SrvRply`/`SAAdvert` (`XID=0x0001`), `error_code == 0`, and `BAF >= 1.5x` (`Open` vs `OpenProtected`).
    - `RPC` (`111/udp`): requires `MSG_ACCEPTED (0)` + `SUCCESS (0)` and `resp.len() > 40` for `Open`; denied/empty replies map to `OpenProtected`.
    - `RIPv1` (`520/udp`): requires `BAF >= 1.5x` (at least one route entry beyond empty 24-byte header) for `Open`.
    - `TFTP` (`69/udp`): added `execute_tftp_probe()` / `send_udp_probe_any_src_port()` (`src/scanner/probes/transport.rs`) so RFC 1350 responses returning from ephemeral UDP ports (`>1024`) are accepted, classifying both `DATA` (`opcode 3`) and `ERROR` (`opcode 5`) as `Open` with telemetry per Shadowserver's Open TFTP Report.
    - `SNMP` (`161/udp`): aligns with Shadowserver's Open SNMP Report — any `GetResponse` (`0xA2`, proving `"public"` community acceptance even on `noSuchName`) maps to `Open`, while `Report-PDU` (`0xA8`) maps to `OpenProtected`.
    - `Memcached` (`11211/udp`): requires `"STAT "` or binary reply `> 14` bytes for `Open`; bare `"END"` maps to `OpenProtected`.
- **Application-Layer SOCKS4/5 Probing for MikroTik Ports (`4145/tcp` & `5678/tcp`)**:
  - Replaced bare TCP `connect` on `MT4145` (`socks`) and `MT5678` (`socks_meris`) with `execute_socks_probe()` (`src/scanner/probes/transport.rs`), performing a non-intrusive SOCKS5 greeting (`[0x05, 0x01, 0x00]`) and SOCKS4 fallback (`CONNECT 0.0.0.0:0`). Non-SOCKS TCP services/tarpits are classified as `OpenProtected`; confirmed SOCKS4/5 on `5678/tcp` maps to `Open` (Meris botnet IoC), while authenticated SOCKS5 on `4145/tcp` maps to `OpenProtected`.

### Tests
- Expanded unit test suite from `55` to `59` passing tests (`validate.rs` SIP BAF/`1.0`/`1.5x` & 8 UDP protocol assessments, `transport.rs` SOCKS5/SOCKS4 classification, `payloads.rs` `199`-byte SIP & `slp`/`coap` dispatch, and `procedures.rs` compact commands).

## [1.5.8] - 2026-11-30

### Security
- **SQLCipher File Permissions (`0600`)**:
  - Added `restrict_db_permissions()` in `src/db/mod.rs` (`#[cfg(unix)]`) to enforce `0600` permissions on the `.db` file and its `-wal` / `-shm` companion files during `open_database()`.
- **TUI Secret Zeroization & Pre-Startup Validation**:
  - Switched `App::db_key` to `zeroize::Zeroizing<String>` (`src/tui/app.rs`) and validated `AMPSCAN_DB_KEY` / database opening prior to entering terminal raw mode (`src/tui/mod.rs`), failing cleanly instead of opening an empty TUI on missing/invalid keys.
- **Bounded TUI Event Channel**:
  - Replaced `mpsc::unbounded_channel` with bounded `mpsc::channel(4096)` (`TUI_EVENT_CHANNEL_CAPACITY`) for `TuiEvent` streaming across `src/tui/mod.rs` and `src/scanner/mod.rs`.

### Fixed
- **SIP Validator & PDF Manual Command Alignment (`5060/udp`)**:
  - Hardened `validate_udp_response("sip", ...)` in `src/scanner/probes/validate.rs` to reject IP/ICMP reflections (`0x4x`/`0x6x`) and echoed `OPTIONS` requests, requiring a genuine `SIP/2.0 ` status line.
  - Updated `SIP` manual command in `src/report/procedures.rs` to match `build_sip_payload()` (`Via: SIP/2.0/UDP 127.0.0.1:5060`, `sip:ping@target`, `Accept: application/sdp`), preventing loop-detection drops on Kamailio/OpenSIPS proxies.
- **Production Panic Removal & CLI Help Accuracy**:
  - Removed residual `.unwrap()` calls in `src/scanner/probes/transport.rs` (`Ipv4Addr::UNSPECIFIED` / `Ipv6Addr::UNSPECIFIED`) and `src/scanner/mod.rs` (`IpNet::from(ip)`).
  - Updated `--prefix` help text in `src/cli/args.rs` to accurately reflect default ports vs `--db-path`.

### Tests
- Expanded unit test suite from `47` to `55` passing tests:
  - `src/db/mod.rs`: SQLCipher schema creation, `0600` permissions check, wrong-key rejection, `lock_db` poison recovery, and prefix/user CRUD bounds.
  - `src/scanner/probes/http.rs`: `validate_http_host` control-char/path/length bounds and `8192`-byte header truncation.
  - `src/report/procedures.rs` & `src/report/mod.rs`: POSIX verification across all 23 default ports + HTTP/HTTPS and full `PortStatus` PDF generation coverage.
  - `src/scanner/probes/validate.rs`: SIP echo/reflection rejection and status-line regression test.

## [1.5.7] - 2026-11-26

### Added
- **Unified Host Reachability & Alive-IP Closure (`CLI` + `TUI`)**:
  - Added `ensure_root_privileges()` in `src/sys_limits.rs` / `src/main.rs` to abort immediately with a clear error if executed without root privileges (`euid != 0` on Unix).
  - `apply_alive_ip_closure` now recognizes `PortStatus::Closed` (TCP RST / `ConnectionRefused`) as proof that the host is UP, closing silent UDP ports on that host instead of leaving them `Inconclusive`.
  - Added streaming **per-IP ICMP Echo (IPv4 & IPv6)** reachability fallback (`src/scanner/probes/icmp.rs`, `SOCK_DGRAM` async with `SOCK_RAW` fallback) triggered immediately as each silent IP finishes its port probes—running in parallel with the rest of the scan instead of stalling at 100%; hosts responding to ICMP Echo are marked `Closed` across both CLI and TUI (`TuiEvent::HostsAlive`). Hosts with zero port and zero ICMP responses remain `Inconclusive`.

### Removed
- **Windows Target Support**:
  - Removed `x86_64-pc-windows-msvc` from `.github/workflows/release.yml` and Windows-specific `rusqlite` target dependency from `Cargo.toml`. AmpScan now targets Unix/POSIX platforms (Linux x86_64/ARM64, macOS x86_64/ARM64, FreeBSD x86_64) with root enforcement and full ICMP reachability support.

### Fixed
- **mDNS Validator Hardening (`5353/udp`)**:
  - Updated `validate_udp_response("mdns", ...)` in `src/scanner/probes/validate.rs` to require `QR = 1`, `Opcode = 0`, `RCODE = 0` (`NoError`), and at least one response record (`ANCOUNT + NSCOUNT + ARCOUNT > 0`) while keeping `TXID` unlocked per RFC 6762 §18.1.
  - Added regression test `test_mdns_validation_rejects_errors_empty_and_accepts_valid_response`.
- **PDF Manual Verification Commands (`src/report/procedures.rs`)**:
  - Updated `mDNS` command to include `+norecurse +noedns` (`dig +short +norecurse +noedns -p 5353 @<IP> -t PTR _services._dns-sd._udp.local`), matching `ampscan`'s RFC 6762 probe and avoiding silent drops on strict embedded responders.
  - Updated `DNS` command from `-t ANY` to `-t A` to match `ampscan`'s `A google.com` probe and avoid RFC 8482 `HINFO` minimal responses.
  - Updated `DVR-DHCPDiscover` (`37810/udp`) command from bash-specific `echo -ne` to POSIX-portable `printf '\\xff'`.

## [1.5.6] - 2026-11-26

### Added
- **TUI Dashboard & Results Viewer Enhancements**:
  - Added live/final `Scan Duration` (`HH:MM:SS`) to the Dashboard `Findings Summary`.
  - Added conditional `HTTP/HTTPS Open (No PHP)` counter in Dashboard (visible when `--check-php` / `P` is enabled or findings exist).
  - Added `Protocol` column (`TCP`/`UDP`) to the Results Viewer table and isolated `port_stats` by `(port, protocol)` while excluding `OpenNoPhp` from `Vuln`/`Prot` counters.

### Fixed
- **Protocol Validators Hardening**:
  - Added dedicated `execute_ntp_probe` / `assess_ntp_response` rejecting arbitrary payloads and ICMP reflections (`0x4x`/`0x6x`) and mapping `E=1` refusals to `OpenProtected`.
  - Fixed MS-RDPEUDP validator to inspect `uFlags` at bytes `6..8` (`RDPUDP_FLAG_SYN` / `RDPUDP_FLAG_ACK`) instead of byte 0 / length fallback.
  - Added `XID`/`TXID` matching for `rpc`/`netbios` and structural ASN.1/BER TLV parsing (with long-form length support) for `snmp`/`ldap`.
- **HTTP/HTTPS Probe & TUI/CLI Consistency**:
  - Implemented bounded header read loop (`\r\n\r\n`, 8 KB cap) and full multi-header PHP evaluation prioritizing `Vulnerable`.
  - Removed silent `"target"` SNI fallback; invalid TLS hostnames now report `OpenNoPhp`.
  - Synchronized `alive_ips` closure and `last_scanned_prefixes` in TUI; enforced `protocol == "tcp"` on 80/443 injection; aligned CLI limits (`concurrency` `1..=10000`, `timeout` `1..=60`, `retries` `0..=10`).
  - Removed dead code (`custom_prefix_input`, `has_php_findings`, unused `truncate`, `_USABLE_W`, duplicate `ScanStarted`).

## [1.5.5] - 2026-11-24

### Changed
- **Strict Web Classification (Protected vs. No PHP Detected)**:
  - Introduced canonical probe status `PortStatus::OpenNoPhp` (`OPEN (NO PHP DETECTED)`).
  - Web ports 80/tcp and 443/tcp responding without an explicit PHP version header are now classified as `Open (No PHP detected)` and are never declared as `OpenProtected`.
  - Only responses exposing explicit patched PHP versions ($\ge 8.2.36, 8.3.37, 8.4.28, 8.5.13$) are marked as `Protected`.
  - CLI `scan single` output updated with detailed finding suffixes and clean zero-protected counts when no PHP is identified.
  - TUI Findings table and Dashboard render `Open (No PHP)` without inflating protected or vulnerable statistics.
  - PDF Report: PHP Security Advisory and details are generated **strictly when vulnerable PHP is identified** (`has_vulnerable_php()`), ensuring non-vulnerable web ports never pollute executive reports.

## [1.5.4] - 2026-11-22

### Changed
- **PDF Report Layout Reorganization**:
  - Removed the legacy flat column table `"Detailed Results - Vulnerable Ports"`.
  - Removed obsolete column positioning constants (`COL_IP`, `COL_PORT`, `COL_PROTO`, `COL_SVC`, `COL_DESC`, `DESC_MAX_CHARS`) from `src/report/writer.rs`.
  - Introduced new `"Vulnerable Port Details"` section grouping open amplification results by port:
    - Bold subheading with formatted port, protocol, service and description: `Port: {port}/{protocol} ({service}) - {description}`.
    - Bulleted listing of affected IP addresses (`* <IP>`) under each port header without latency metrics, matching the inverted format of the `"Vulnerable IP Details"` section.
  - Retained `"Vulnerable IP Details"` section intact.
  - Added dedicated unit regression test `test_generate_pdf_vulnerable_port_and_ip_details`.

### Fixed
- **PDF Report PHP Advisory Heading Truncation**:
  - Restructured long PHP Security Advisory heading to prevent horizontal clipping off the right margin of the A4 page. Split into main section heading `PHP Security Advisory` (16pt bold) and descriptive CVE subheading `CVE-2026-109618 / CVE-2026-109619 / CVE-2026-126714` (12pt bold).
- **TUI Results Viewer Cursor Navigation & Viewport Scrolling**:
  - Eliminated cursor locking at screen midpoint (`half_view` centering artifact) in the Results Viewer tab. Cursor now navigates freely top-to-bottom across the full visible viewport height, only triggering viewport scroll when crossing viewport boundaries.
  - Added full PageUp (`PageUp`, `Ctrl+B`, `Ctrl+U`) and PageDown (`PageDown`, `Ctrl+F`, `Ctrl+D`) pagination using the dynamic visible viewport row count.
  - Added `Home` (jump to first finding) and `End` (jump to last finding) navigation support.
  - Isolated global `[F]` (Full Scan) and `[S]` (Single Scan) trigger keys to prevent conflict with terminal control combinations (`Ctrl+F`).
  - Added dedicated regression unit test `test_findings_viewport_free_scrolling_and_page_nav`.

## [1.5.3] - 2026-11-21

### Added
- **Detection of CVE-2026-126714 (phpAfterShell)**:
  - Updated passive HTTP/HTTPS PHP probe (`--check-php`) to detect CVE-2026-126714 ("phpAfterShell" - session file corruption RCE, CVSS 9.2).
  - Elevated patch thresholds across all active branches to match official upstream PHP Foundation security fixes:
    - Branch 8.5: Patched in `8.5.13` (vulnerable if `< 8.5.13`).
    - Branch 8.4: Patched in `8.4.28` (vulnerable if `< 8.4.28`).
    - Branch 8.3: Patched in `8.3.37` (vulnerable if `< 8.3.37`).
    - Branch 8.2: Patched in `8.2.36` (vulnerable if `< 8.2.36`).
    - Legacy branches ($\le$ 8.1) remain EOL and permanently vulnerable.
  - Added dedicated regression unit test `test_cve_2026_126714_phpaftershell_regression` to verify intermediate versions (8.5.12, 8.4.27, 8.3.36, 8.2.35) are strictly reported as `Vulnerable`.
  - Updated PDF executive advisory section, CLI diagnostic profiles, and TUI labels to reflect both PHP2Shell and phpAfterShell CVEs.

### Security
- **SQLite / SQLCipher Upstream Security Remediation**:
  - Upgraded `rusqlite` to `0.43.0` and `sqlcipher-src` to `420.0.0`, eliminating C SQLite vulnerabilities RUSTSEC-2026-0459 and RUSTSEC-2026-0502 (CVE-2026-119375) with zero known security advisories remaining on `cargo audit`.

## [1.5.2] - 2026-11-04

### Fixed
- **Reactive Port Database & Statistics Synchronization in TUI**:
  - Resolved state desynchronization bug where dynamically toggling PHP2Shell (`P` key in Settings tab) did not update the registered signatures in the Port Database tab or the side-by-side Port Statistics panel.
  - Added `sync_php_ports()` and `toggle_check_php()` to `App` to dynamically insert or remove `80/tcp` (`php_http`) and `443/tcp` (`php_https`) in real time, keeping ports sorted by port number.
  - Added dedicated regression unit test `test_toggle_check_php_updates_port_database_dynamically`.

## [1.5.1] - 2026-11-03

### Added
- **Custom Virtual Host & TLS SNI Routing (`--http-host`)**:
  - Added `--http-host <HOST>` parameter to `scan single`, `scan run`, and `tui` commands.
  - Injects the specified domain into the `Host: <HOST>` HTTP header and into the TLS `Client Hello` Server Name Indication (SNI) extension via `tokio-rustls`.
  - Enables non-intrusive auditing of backends protected by CDNs (Cloudflare, Fastly, Akamai) or shared reverse proxies, bypassing default vhost fallback (HTTP 400/403).
  - RFC 6066 compliance: automatically strips port numbers from the SNI extension if supplied (e.g., `domain.com:8443` -> SNI `domain.com`).
  - Integrated into PDF executive reports, CLI summary displays, and TUI Settings and Single Target tabs.

### Changed
- **Zero-DB Mode for Ad-hoc Inspection (`scan single` and `scan run --prefix`)**:
  - Removed mandatory `--db-path`, `AMPSCAN_DB_KEY`, and user authentication for ad-hoc diagnostics on single target IPs (`scan single`) or manual subnets (`scan run --prefix`).
  - Loads the built-in 23 DDoS amplification signatures (`DEFAULT_PORTS`) directly in memory with zero disk I/O.
  - Automatically injects ports `80/tcp` (HTTP) and `443/tcp` (HTTPS) when `--check-php` is enabled.
  - Preserves optional `--db-path` usage to test custom/database-enabled ports when explicitly provided.

### Security
- **Strict CRLF / Header Injection Defense**:
  - Added `validate_http_host` to enforce RFC 1123/3986 compliance and reject any `\r`, `\n`, control characters, spaces, or malformed characters before socket creation.

## [1.5.0] - 2026-11-01

### Added
- **Passive HTTP/HTTPS PHP2Shell Vulnerability Auditing (`--check-php`)**:
  - Added non-intrusive banner inspection for ports `80/tcp` (HTTP) and `443/tcp` (HTTPS) to detect critical PHP vulnerabilities:
    - **CVE-2026-109618**: Out-Of-Memory memory corruption.
    - **CVE-2026-109619**: Worker process Use-After-Free condition.
  - **Two-Phase Probing Model** (`src/scanner/probes/http.rs`):
    - Fast TCP connection check capped at 1,500ms preventing semaphore starvation on silent firewall `DROP` packets.
    - Zero active exploit payloads: inspects `X-Powered-By` and `Server` headers via RFC-compliant `HEAD / HTTP/1.1`.
    - Integrated pure Rust TLS client (`tokio-rustls` with permissive IP certificate verifier) for HTTPS inspection on direct IP addresses.
  - **SemVer Vulnerability Assessment**:
    - Validates PHP versions against upstream PHP Foundation fixes: Branch 8.5 (< 8.5.12), Branch 8.4 (< 8.4.27), Branch 8.3 (< 8.3.36), Branch 8.2 (< 8.2.35), and legacy EOL branches (<= 8.1).
  - **CLI & TUI Integration**:
    - Global `--check-php` CLI parameter available on `scan run`, `scan single`, and `tui`.
    - Live dynamic toggle in TUI: press `P` in the Settings tab to toggle PHP2Shell checking on the fly.
  - **Executive PDF Reporting & Client Mitigation**:
    - Automatic generation of dedicated PHP2Shell advisory section in PDF reports.
    - Documented guidance on Linux distribution backports (Debian, Ubuntu, RHEL) and actionable client mitigations: `pm.max_requests = 1` in PHP-FPM (`www.conf`) and `expose_php = Off` in `php.ini`.

## [1.4.8] - 2026-10-17

### Changed
- **Architectural Modularization & Decoupling**:
  - Refactored large monolithic source files into clean, domain-driven submodules with strict Single Responsibility Principle (SRP):
    - `src/main.rs` (reduced from 913 to 96 lines): Trimmed into a clean entrypoint and command dispatcher. CLI argument schemas, authentication helpers, and subcommand handlers moved to `src/cli/` (`args.rs`, `auth_helper.rs`, and `commands/`).
    - `src/report.rs` (860 lines) decomposed into `src/report/`:
      - `config.rs`: `AppConfig`, `CompanyConfig`, and configuration loader.
      - `writer.rs`: `PdfWriter` primitives, layout constants, and cursor coordination.
      - `text.rs`: Transliteration (`sanitize`), command and text wrapping with dedicated unit tests.
      - `procedures.rs`: Protocol-to-CLI manual verification command dictionary (`get_manual_command`).
      - `mod.rs`: High-level executive report orchestrator (`generate_pdf`).
    - `src/scanner/probes.rs` (856 lines) decomposed into `src/scanner/probes/`:
      - `transport.rs`: Low-level connected socket networking (`send_udp_probe`, `execute_tcp_probe`) and file descriptor exhaustion detection.
      - `validate.rs`: Protocol response validators, Transaction ID validation, and IP version reflection filters (`0x4x`/`0x6x`).
      - `payloads.rs`: All 13 protocol binary payload constructors and comprehensive unit tests.
      - `mod.rs`: Main probe execution dispatcher (`execute_probe`).
    - `src/tui/ui.rs` (560 lines) decomposed into `src/tui/ui/`:
      - Dedicated view components for each tab: `dashboard.rs`, `results.rs` (with 68%/32% split), `cidr_scan.rs`, `single_target.rs`, `port_database.rs`, and `settings.rs`.
      - `mod.rs`: Frame orchestrator, tabs header, and hotkey footer.
    - `src/db/port_repo.rs` (reduced from 274 to 136 lines):
      - Isolated static definition of 23 amplification ports into `src/db/default_ports.rs`, leaving `port_repo.rs` focused strictly on SQL CRUD operations.
  - Zero functional regressions or breaking API changes: all public interfaces re-exported via `pub use`.

## [1.4.7] - 2026-08-23

### Added
- **Shadowserver & CISA Amplification Vectors**:
  - **MS-RDPEUDP (`3389/udp`)**: Added SYN datagram probe construction (`RDPUDP_FLAG_SYN 0x0001` + `snSourcePackets` + `uUpStreamMtu`), testing for volumetric amplification up to 85.9x.
  - **SIP (`5060/udp`)**: Added RFC 3261-compliant `OPTIONS` ping probe to detect exposed PBX/VoIP systems vulnerable to 15x–30x reflection and brute-force scanning.
  - Expanded amplification vector coverage to **23 ports** (21 UDP and 2 TCP).
  - Added CLI manual validation commands (`printf` + `nc` + `xxd`) for `MS-RDPEUDP` and `SIP` to PDF executive reports.

## [1.4.6] - 2026-08-11

### Optimized
- **TUI Performance & CPU Usage**:
  - Reduced Results Viewer rendering complexity from $O(42N)$ to **$O(1)$ constant time** using indexed `filtered_log_indices` and `port_stats` hash maps.
  - Capped frame rate at 60 FPS (16ms rest between ticks), reducing idle CPU usage from ~100% to ~1–3%.
  - Batch event processing (up to 2,000 events/tick) on `mpsc` queue for fluid rendering and keyboard responsiveness under high concurrency scans.
- **Results Viewer Redesign**:
  - Horizontal split layout: 68% scrollable verified findings table and 32% live `Port Statistics` panel with real-time `VULNERABLE` and `Open/Protected` counters.

## [1.4.5] - 2026-08-10

### Fixed
- **Target Scan Input Handling**:
  - Fixed keyboard event handling so `s`/`S` and `q`/`Q`/`Esc` keys trigger actions without corrupting the target IP text input.
  - Added strict input character filtering allowing only valid IP/CIDR characters.
  - Added automatic fallback to `/32` (IPv4) and `/128` (IPv6) for standalone IP targets in subnet scanner.

## [1.4.4] - 2026-08-08

### Fixed
- **Network Engine & Dual-Stack Resiliency**:
  - Implemented connected UDP sockets (`socket.connect`) for IPv4 and IPv6 to filter responses strictly by `(ip, port)` tuple at the Linux kernel level.
  - Added IP version signature filters (`0x4x` / `0x6x`) to eliminate false positives from ICMP/ICMPv6 error reflection under high concurrency.
  - Removed static 1000ms latency cap, allowing scans to honor configured probe timeouts dynamically.
