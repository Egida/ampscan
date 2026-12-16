//! PDF Report Generation
//!
//! This module generates formatted PDF reports using the `printpdf` crate based
//! on the `ScanReport` data containing network scan results.

pub mod config;
pub mod procedures;
pub mod text;
pub mod writer;

pub use config::{AppConfig, CompanyConfig};

use crate::scanner::result::{PortStatus, ScanReport};
use anyhow::Result;
use printpdf::{Mm, Op, RawImage, XObjectTransform};
use procedures::get_manual_command;
use text::{wrap_command, wrap_text};
use writer::*;

const MAX_LOGO_BYTES: u64 = 5 * 1024 * 1024;
const MAX_LOGO_DIM: u32 = 4096;

/// Generate a PDF report from scan results.
pub fn generate_pdf(
    report: &ScanReport,
    output_path: &str,
    client_name: Option<&str>,
    recipient: Option<&str>,
    config: &AppConfig,
) -> Result<()> {
    let mut w = PdfWriter::new()?;

    // ── Logo and Company Header ────────────────────────────────────
    let mut logo_rendered = false;
    if let Some(ref company) = config.company {
        if let Some(ref logo_path) = company.logo_path {
            let trimmed_logo = logo_path.trim();
            if !trimmed_logo.is_empty() {
                let load_res = (|| -> Result<RawImage> {
                    let meta = std::fs::symlink_metadata(trimmed_logo)?;
                    if !meta.file_type().is_file() {
                        anyhow::bail!("Logo path must be a regular file (not a symlink or FIFO)");
                    }
                    if meta.len() > MAX_LOGO_BYTES {
                        anyhow::bail!(
                            "Logo file exceeds {} bytes limit ({} bytes)",
                            MAX_LOGO_BYTES,
                            meta.len()
                        );
                    }

                    let bytes = std::fs::read(trimmed_logo)?;
                    let img_reader = ::image::ImageReader::new(std::io::Cursor::new(&bytes))
                        .with_guessed_format()?;
                    let format = img_reader
                        .format()
                        .ok_or_else(|| anyhow::anyhow!("Undetected image format"))?;

                    match format {
                        ::image::ImageFormat::Png => {
                            let dynamic_img = img_reader.decode()?;
                            let (width, height) =
                                <::image::DynamicImage as ::image::GenericImageView>::dimensions(
                                    &dynamic_img,
                                );
                            if width > MAX_LOGO_DIM || height > MAX_LOGO_DIM {
                                anyhow::bail!(
                                    "Logo image dimensions ({}x{}) exceed {}x{} limit",
                                    width,
                                    height,
                                    MAX_LOGO_DIM,
                                    MAX_LOGO_DIM
                                );
                            }
                            let mut white_bg = ::image::ImageBuffer::from_pixel(
                                width,
                                height,
                                ::image::Rgba([255u8, 255u8, 255u8, 255u8]),
                            );
                            ::image::imageops::overlay(
                                &mut white_bg,
                                &dynamic_img.to_rgba8(),
                                0,
                                0,
                            );

                            let rgb_img = ::image::DynamicImage::ImageRgba8(white_bg).into_rgb8();

                            let mut buffer = std::io::Cursor::new(Vec::new());
                            rgb_img.write_to(&mut buffer, ::image::ImageFormat::Png)?;
                            let png_bytes = buffer.into_inner();
                            let mut warnings = Vec::new();
                            RawImage::decode_from_bytes(&png_bytes, &mut warnings)
                                .map_err(|e| anyhow::anyhow!("PNG error: {:?}", e))
                        }
                        ::image::ImageFormat::Jpeg => {
                            let mut warnings = Vec::new();
                            RawImage::decode_from_bytes(&bytes, &mut warnings)
                                .map_err(|e| anyhow::anyhow!("JPEG error: {:?}", e))
                        }
                        _ => anyhow::bail!("Unsupported image format: {:?}", format),
                    }
                })();

                match load_res {
                    Ok(raw_image) => {
                        let scale = company.logo_scale.unwrap_or(0.15);
                        let logo_height = scale * 30.0; // Dynamic spacing calculation
                        w.ensure_space(logo_height + 5.0);

                        let image_id = w.doc.add_image(&raw_image);
                        let page = &mut w.doc.pages[w.page_index];
                        page.ops.push(Op::UseXobject {
                            id: image_id,
                            transform: XObjectTransform {
                                translate_x: Some(Mm(MARGIN).into()),
                                translate_y: Some(Mm(w.y - logo_height).into()),
                                scale_x: Some(scale),
                                scale_y: Some(scale),
                                ..Default::default()
                            },
                        });
                        w.skip(logo_height + 5.0);
                        logo_rendered = true;
                    }
                    Err(e) => {
                        eprintln!("Warning: Failed to load logo '{}': {}", logo_path, e);
                    }
                }
            }
        }
    }

    if !logo_rendered {
        w.skip(10.0);
    }

    // Company metadata at the top
    if let Some(ref company) = config.company {
        if let Some(ref name) = company.name {
            w.text(name, HEADING_SIZE, HEADING_LH, true);
        }
        if let Some(ref cnpj) = company.cnpj {
            w.text(&format!("CNPJ: {}", cnpj), SMALL_SIZE, SMALL_LH, false);
        }
        if let Some(ref addr) = company.address {
            w.text(addr, SMALL_SIZE, SMALL_LH, false);
        }
        if let Some(rec) = recipient {
            w.skip(2.0);
            w.text(
                &format!("Recipient: {}", rec),
                SUBHEADING_SIZE,
                SUBHEADING_LH,
                true,
            );
        }
        w.skip(5.0);
        w.hline();
    }

    // ── Cover Page Title ───────────────────────────────────────────
    w.skip(20.0);
    w.text("AmpScan", TITLE_SIZE, TITLE_LH, true);
    w.skip(4.0);
    w.text(
        "DDoS Amplification Ports Report",
        HEADING_SIZE,
        HEADING_LH,
        false,
    );
    w.skip(15.0);

    // Client metadata
    if let Some(client) = client_name {
        w.text(
            &format!("Client: {}", client),
            SUBHEADING_SIZE,
            SUBHEADING_LH,
            true,
        );
        w.skip(5.0);
    }

    // Scan Details
    w.text(
        &format!("Scan ID: {}", report.scan_id),
        BODY_SIZE,
        BODY_LH,
        false,
    );

    // Emission Date and Time in UTC
    let emission_time = chrono::Utc::now();
    let emission_str = emission_time.format("%d/%m/%Y %H:%M:%S UTC").to_string();
    w.text(
        &format!("Emission Date: {}", emission_str),
        BODY_SIZE,
        BODY_LH,
        false,
    );

    w.text(
        &format!(
            "Scan Start Date: {}",
            report.started_at.format("%d/%m/%Y %H:%M:%S UTC")
        ),
        BODY_SIZE,
        BODY_LH,
        false,
    );
    if let Some(ref finished) = report.finished_at {
        let duration = *finished - report.started_at;
        w.text(
            &format!("Duration: {}s", duration.num_seconds()),
            BODY_SIZE,
            BODY_LH,
            false,
        );
    }
    let prefixes_text = format!("Scanned prefixes: {}", report.prefixes_scanned.join(", "));
    for line in wrap_text(&prefixes_text, 90) {
        w.text(&line, BODY_SIZE, BODY_LH, false);
    }
    w.text(
        &format!("Total tested IPs: {}", report.total_ips),
        BODY_SIZE,
        BODY_LH,
        false,
    );
    w.text(
        &format!("Total executed probes: {}", report.total_probes),
        BODY_SIZE,
        BODY_LH,
        false,
    );
    if report.check_php {
        let profile_str = match &report.http_host {
            Some(h) => format!(
                "Audit Profile: Full Amplification + PHP2Shell (Target Vhost/SNI: {})",
                h
            ),
            None => {
                "Audit Profile: Full Amplification + PHP RCE (CVE-2026-109618/19, CVE-2026-126714)"
                    .to_string()
            }
        };
        w.text(&profile_str, BODY_SIZE, BODY_LH, true);
    }

    // ── Executive Summary ──────────────────────────────────────────
    w.skip(15.0);
    w.text("Executive Summary", HEADING_SIZE, HEADING_LH, true);
    w.hline();

    let vuln_results = report.vulnerable_results();
    let vuln_count = vuln_results.len();
    let vuln_ips = report.vulnerable_ips();
    let prot_results = report.protected_results();
    let prot_count = prot_results.len();
    let prot_ips = report.protected_ips();

    w.text(
        &format!("Vulnerable ports found: {}", vuln_count),
        SUBHEADING_SIZE,
        SUBHEADING_LH,
        true,
    );
    w.text(
        &format!("IPs with at least one vulnerable port: {}", vuln_ips.len()),
        SUBHEADING_SIZE,
        SUBHEADING_LH,
        true,
    );
    w.text(
        &format!("Open/Protected ports found: {}", prot_count),
        SUBHEADING_SIZE,
        SUBHEADING_LH,
        true,
    );
    w.text(
        &format!(
            "IPs with at least one open/protected port: {}",
            prot_ips.len()
        ),
        SUBHEADING_SIZE,
        SUBHEADING_LH,
        true,
    );

    if vuln_count == 0 && prot_count == 0 {
        w.skip(10.0);
        w.text(
            "No vulnerable or open/protected amplification ports were found in the tested prefixes.",
            BODY_SIZE,
            BODY_LH,
            false,
        );
        w.save(output_path)?;
        return Ok(());
    }

    if vuln_count == 0 {
        w.skip(8.0);
        w.text(
            "No vulnerable amplification ports were found in the tested prefixes.",
            BODY_SIZE,
            BODY_LH,
            false,
        );
    } else {
        // ── Breakdown by Service ───────────────────────────────────
        w.skip(10.0);
        w.text(
            "Distribution by Service",
            SUBHEADING_SIZE,
            SUBHEADING_LH,
            true,
        );
        w.skip(3.0);

        let by_service = report.vulnerable_by_service();

        // Table header
        w.ensure_space(BODY_LH * 2.0);
        w.text_at("Service", BODY_SIZE, MARGIN, true);
        w.text_at("Occurrences", BODY_SIZE, MARGIN + 60.0, true);
        w.skip(BODY_LH);
        w.hline();

        for (service, count) in &by_service {
            w.ensure_space(BODY_LH + 2.0);
            w.text_at(service, BODY_SIZE, MARGIN, false);
            w.text_at(&count.to_string(), BODY_SIZE, MARGIN + 60.0, false);
            w.skip(BODY_LH);
        }

        render_port_details_section(
            &mut w,
            "Vulnerable Port Details",
            &vuln_results,
            &PortStatus::Open,
        );
        render_ip_details_section(
            &mut w,
            "Vulnerable IP Details",
            &vuln_ips,
            &report.results,
            &PortStatus::Open,
        );
    }

    if prot_count > 0 {
        render_port_details_section(
            &mut w,
            "Open/Protected Port Details",
            &prot_results,
            &PortStatus::OpenProtected,
        );
        render_ip_details_section(
            &mut w,
            "Open/Protected IP Details",
            &prot_ips,
            &report.results,
            &PortStatus::OpenProtected,
        );
    }

    // ── Manual Validation Procedures ───────────────────────────────
    let open_services = collect_manual_validation_services(&report.results);

    if !open_services.is_empty() {
        w.new_page();
        w.text(
            "Manual Validation Procedures",
            HEADING_SIZE,
            HEADING_LH,
            true,
        );
        w.hline();
        w.text(
            "To manually verify the identified open or vulnerable ports, you can execute the following commands from a terminal:",
            BODY_SIZE,
            BODY_LH,
            false,
        );
        for line in wrap_text(
            "Tip: Multi-line commands include trailing '\\' shell continuations. If nc exits before receiving a UDP reply on your OS, substitute 'nc -u -w 3 <IP> <PORT>' with 'socat -T 3 - UDP:<IP>:<PORT>'.",
            95,
        ) {
            w.text(&line, SMALL_SIZE, SMALL_LH, false);
        }
        w.skip(4.0);

        for (service, port, protocol) in &open_services {
            w.ensure_space(BODY_LH * 5.0 + 4.0);
            w.text(
                &format!("* Service: {}", service),
                SUBHEADING_SIZE,
                SUBHEADING_LH,
                true,
            );

            let command = get_manual_command(service, *port, protocol);

            // Wrap the command — two-level strategy:
            // (1) word wrap at spaces, (2) char-level break for long tokens
            // without spaces (e.g., hex payloads like SLP's \x02\x01...).
            // CMD_MAX_CHARS is calibrated for SMALL_SIZE (8pt) Helvetica at 170mm usable width.
            const CMD_MAX_CHARS: usize = 100;
            let cmd_lines = wrap_command(&format!("  {}", command), CMD_MAX_CHARS);
            let cmd_block_height = SMALL_LH * (cmd_lines.len() as f32) + SUBHEADING_LH + 6.0;
            w.ensure_space(cmd_block_height);

            w.text("  Command:", SMALL_SIZE, SMALL_LH, true);
            for line in &cmd_lines {
                w.text(line, SMALL_SIZE, SMALL_LH, false);
            }
            w.skip(3.0);
        }
    }

    // ── PHP Security Advisory & Mitigation Section (ONLY if vulnerable PHP was found) ──
    if report.has_vulnerable_php() {
        w.new_page();
        w.text("PHP Security Advisory", HEADING_SIZE, HEADING_LH, true);
        w.text(
            "CVE-2026-109618 / CVE-2026-109619 / CVE-2026-126714",
            SUBHEADING_SIZE,
            SUBHEADING_LH,
            true,
        );
        w.hline();
        w.skip(2.0);

        let advisory_p1 = "Critical vulnerabilities disclosed in October and November 2026 (CVSS 9.2) affect the core PHP interpreter from version 5.4 up to 8.5.12 (PHP2Shell CVE-2026-109618/19 and phpAfterShell CVE-2026-126714 session corruption RCE). AmpScan audited these ports and identified vulnerable PHP versions on web ports in the tested targets.";
        for line in wrap_text(advisory_p1, 95) {
            w.text(&line, BODY_SIZE, BODY_LH, false);
        }
        w.skip(4.0);

        w.text(
            "Official Upstream Patched Versions (PHP Foundation):",
            SUBHEADING_SIZE,
            SUBHEADING_LH,
            true,
        );
        w.text("  * Branch 8.5: PHP >= 8.5.13", BODY_SIZE, BODY_LH, false);
        w.text("  * Branch 8.4: PHP >= 8.4.28", BODY_SIZE, BODY_LH, false);
        w.text("  * Branch 8.3: PHP >= 8.3.37", BODY_SIZE, BODY_LH, false);
        w.text("  * Branch 8.2: PHP >= 8.2.36", BODY_SIZE, BODY_LH, false);
        w.text(
            "  * Versions 8.1, 7.x, 5.x: EOL (No upstream patch - upgrade immediately)",
            BODY_SIZE,
            BODY_LH,
            false,
        );
        w.skip(4.0);

        w.text(
            "Mitigation & Hardening Guidelines for Clients:",
            SUBHEADING_SIZE,
            SUBHEADING_LH,
            true,
        );
        w.text(
            "  1. Definitive OS Update: Run 'apt update && apt upgrade' (Debian/Ubuntu) or equivalent.",
            BODY_SIZE,
            BODY_LH,
            false,
        );
        let backport_note = "     Important Note on Linux Backports: Linux distributions (Debian, Ubuntu, RHEL) frequently backport security fixes while preserving package version strings. Advise clients to verify system package changelogs if the reported banner indicates a vulnerable upstream version.";
        for line in wrap_text(backport_note, 95) {
            w.text(&line, SMALL_SIZE, SMALL_LH, false);
        }
        w.text(
            "  2. PHP-FPM Pool Mitigation: Set 'pm.max_requests = 1' in www.conf to force worker recycling.",
            BODY_SIZE,
            BODY_LH,
            false,
        );
        w.text(
            "  3. Information Disclosure: Set 'expose_php = Off' in php.ini to prevent version discovery.",
            BODY_SIZE,
            BODY_LH,
            false,
        );
        w.skip(5.0);
    }

    // ── Disclaimer ─────────────────────────────────────────────────
    w.skip(20.0);
    w.ensure_space(20.0);
    w.text("Disclaimer", BODY_SIZE, BODY_LH, true);
    w.text(
        "This report was generated by the AmpScan tool for security audit purposes.",
        SMALL_SIZE,
        SMALL_LH,
        false,
    );
    w.text(
        "The use of this tool must be authorized by the network owner.",
        SMALL_SIZE,
        SMALL_LH,
        false,
    );
    w.text(
        "The authors are not responsible for any misuse.",
        SMALL_SIZE,
        SMALL_LH,
        false,
    );

    w.save(output_path)?;
    Ok(())
}

/// Collect all distinct `(service_name, port, protocol)` entries that belong to either
/// `Vulnerable` (`Open`) or `Open/Protected` (`OpenProtected`) findings for manual validation.
fn collect_manual_validation_services(
    results: &[crate::scanner::result::ProbeResult],
) -> std::collections::BTreeSet<(String, u16, String)> {
    results
        .iter()
        .filter(|r| matches!(r.status, PortStatus::Open | PortStatus::OpenProtected))
        .map(|r| (r.service_name.clone(), r.port, r.protocol.clone()))
        .collect()
}

fn sanitize_protected_service_label(service_name: &str, base_desc: &str) -> String {
    let upper = service_name.trim().to_uppercase();
    match upper.as_str() {
        "MT4145" | "MT5678" => "Open TCP service (Protected / non-SOCKS)".to_string(),
        "HTTP" => "Hypertext Transfer Protocol (Open/Protected service)".to_string(),
        "HTTPS" => "Hypertext Transfer Protocol Secure (Open/Protected service)".to_string(),
        _ => {
            let candidate = base_desc.split(" - ").next().unwrap_or(base_desc).trim();
            let lower = candidate.to_ascii_lowercase();
            let unsafe_hint = [
                "amplif",
                "vulnerab",
                "botnet",
                "meris",
                "exploit",
                "compromis",
                "open proxy",
                "attack",
                "ddos",
            ]
            .iter()
            .any(|kw| lower.contains(kw));
            let label = if candidate.is_empty() || unsafe_hint {
                service_name.trim()
            } else {
                candidate
            };
            format!("{} (Open/Protected service)", label)
        }
    }
}

/// Format a finding description safely depending on whether it belongs to the
/// `Vulnerable` section or the `Open/Protected` section.
fn format_finding_description(
    result: &crate::scanner::result::ProbeResult,
    is_protected_section: bool,
    include_telemetry: bool,
) -> String {
    let (base, telemetry) = match result.description.split_once(" [") {
        Some((b, rest)) => (b, Some(rest)),
        None => (result.description.as_str(), None),
    };

    if !is_protected_section {
        return if include_telemetry {
            result.description.clone()
        } else {
            base.to_string()
        };
    }

    let upper = result.service_name.trim().to_uppercase();
    if include_telemetry
        && matches!(upper.as_str(), "HTTP" | "HTTPS")
        && (result.description.contains("(patched against")
            || result.description.contains("Not Vulnerable"))
    {
        return result.description.clone();
    }

    let neutral = sanitize_protected_service_label(&result.service_name, base);
    if include_telemetry {
        if let Some(t) = telemetry {
            return format!("{} [{}", neutral, t);
        }
    }
    neutral
}

/// Render a per-port breakdown section (used for both Vulnerable and Open/Protected findings).
fn render_port_details_section(
    w: &mut PdfWriter,
    title: &str,
    results: &[&crate::scanner::result::ProbeResult],
    status_filter: &PortStatus,
) {
    w.new_page();
    w.text(title, HEADING_SIZE, HEADING_LH, true);
    w.hline();

    let is_protected = *status_filter == PortStatus::OpenProtected;
    let mut by_port: std::collections::BTreeMap<
        (u16, String, String),
        (String, std::collections::BTreeSet<std::net::IpAddr>),
    > = std::collections::BTreeMap::new();

    for r in results {
        let key = (r.port, r.protocol.to_uppercase(), r.service_name.clone());
        let base_desc = format_finding_description(r, is_protected, false);
        let entry = by_port
            .entry(key)
            .or_insert_with(|| (base_desc, std::collections::BTreeSet::new()));
        entry.1.insert(r.ip);
    }

    for ((port, protocol, service), (description, ips)) in &by_port {
        w.ensure_space(SUBHEADING_LH * 2.0 + SMALL_LH * 2.0);
        w.skip(4.0);

        let header = format!(
            "Port: {}/{} ({}) - {}",
            port, protocol, service, description
        );
        for line in &wrap_text(&header, 75) {
            w.text(line, SUBHEADING_SIZE, SUBHEADING_LH, true);
        }

        for ip in ips {
            w.ensure_space(SMALL_LH + 1.0);
            w.text(&format!("  * {}", ip), SMALL_SIZE, SMALL_LH, false);
        }
    }
}

/// Render a per-IP breakdown section (used for both Vulnerable and Open/Protected findings).
fn render_ip_details_section(
    w: &mut PdfWriter,
    title: &str,
    ips: &[std::net::IpAddr],
    results: &[crate::scanner::result::ProbeResult],
    status_filter: &PortStatus,
) {
    w.new_page();
    w.text(title, HEADING_SIZE, HEADING_LH, true);
    w.hline();

    let is_protected = *status_filter == PortStatus::OpenProtected;
    let mut by_ip: std::collections::BTreeMap<
        std::net::IpAddr,
        Vec<&crate::scanner::result::ProbeResult>,
    > = std::collections::BTreeMap::new();
    for r in results.iter().filter(|r| r.status == *status_filter) {
        by_ip.entry(r.ip).or_default().push(r);
    }

    for target_ip in ips {
        w.ensure_space(SUBHEADING_LH + BODY_LH * 3.0);
        w.skip(4.0);
        w.text(
            &format!("IP: {}", target_ip),
            SUBHEADING_SIZE,
            SUBHEADING_LH,
            true,
        );

        let Some(ip_results) = by_ip.get(target_ip) else {
            continue;
        };

        for r in ip_results {
            let prefix = format!(
                "  * {}/{} ({}) - ",
                r.port,
                r.protocol.to_uppercase(),
                r.service_name
            );
            let desc_width = 115usize.saturating_sub(prefix.len()).max(40);
            let formatted_desc = format_finding_description(r, is_protected, true);
            let desc_lines = wrap_text(&formatted_desc, desc_width);

            if let Some(first) = desc_lines.first() {
                w.text(&format!("{}{}", prefix, first), SMALL_SIZE, SMALL_LH, false);
            }

            let indent = " ".repeat(prefix.len());
            for line in desc_lines.iter().skip(1) {
                w.text(&format!("{}{}", indent, line), SMALL_SIZE, SMALL_LH, false);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::result::{PortStatus, ProbeResult, ScanReport};
    use chrono::Utc;
    use std::net::IpAddr;

    #[test]
    fn test_generate_pdf_vulnerable_port_and_ip_details() {
        let mut report = ScanReport::new(
            "test_scan_01".to_string(),
            vec!["45.185.48.0/24".to_string()],
        );
        report.results.push(ProbeResult {
            ip: "45.185.48.1".parse::<IpAddr>().unwrap(),
            port: 161,
            protocol: "udp".to_string(),
            service_name: "SNMP".to_string(),
            description: "Simple Network Management Protocol - 'public' community exposes data and amplifies up to 6.3x".to_string(),
            status: PortStatus::Open,
            response_time_ms: Some(15),
            timestamp: Utc::now(),
        });
        report.results.push(ProbeResult {
            ip: "45.185.48.104".parse::<IpAddr>().unwrap(),
            port: 161,
            protocol: "udp".to_string(),
            service_name: "SNMP".to_string(),
            description: "Simple Network Management Protocol - 'public' community exposes data and amplifies up to 6.3x".to_string(),
            status: PortStatus::Open,
            response_time_ms: Some(20),
            timestamp: Utc::now(),
        });
        report.results.push(ProbeResult {
            ip: "45.185.49.66".parse::<IpAddr>().unwrap(),
            port: 53,
            protocol: "udp".to_string(),
            service_name: "DNS".to_string(),
            description: "Domain Name System - open resolvers can amplify traffic up to 54x"
                .to_string(),
            status: PortStatus::Open,
            response_time_ms: Some(10),
            timestamp: Utc::now(),
        });
        report.check_php = true;
        report.finalize();

        let config = AppConfig::default();
        let tmp_pdf = std::env::temp_dir().join("test_ampscan_report_ports.pdf");
        let tmp_path = tmp_pdf.to_string_lossy().to_string();

        let res = generate_pdf(
            &report,
            &tmp_path,
            Some("Test Client"),
            Some("Admin"),
            &config,
        );
        assert!(res.is_ok(), "PDF generation failed: {:?}", res.err());
        assert!(tmp_pdf.exists());
        let _ = std::fs::remove_file(&tmp_pdf);
    }

    #[test]
    fn test_generate_pdf_handles_all_port_statuses_and_php_advisory() {
        let mut report = ScanReport::new(
            "test_scan_all_statuses".to_string(),
            vec!["192.0.2.0/24".to_string()],
        );
        let ip_vuln: IpAddr = "192.0.2.10".parse().unwrap();
        let ip_safe: IpAddr = "192.0.2.20".parse().unwrap();
        let ip_silent: IpAddr = "192.0.2.30".parse().unwrap();

        report.results = vec![
            ProbeResult {
                ip: ip_vuln,
                port: 80,
                protocol: "tcp".to_string(),
                service_name: "HTTP".to_string(),
                description: "PHP/8.2.20 detected (vulnerable to CVE-2026-109618)".to_string(),
                status: PortStatus::Open,
                response_time_ms: Some(12),
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip: ip_vuln,
                port: 53,
                protocol: "udp".to_string(),
                service_name: "DNS".to_string(),
                description: "Open DNS resolver".to_string(),
                status: PortStatus::Open,
                response_time_ms: Some(8),
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip: ip_safe,
                port: 123,
                protocol: "udp".to_string(),
                service_name: "NTP".to_string(),
                description: "NTP monlist protected".to_string(),
                status: PortStatus::OpenProtected,
                response_time_ms: Some(14),
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip: ip_safe,
                port: 443,
                protocol: "tcp".to_string(),
                service_name: "HTTPS".to_string(),
                description: "No PHP header".to_string(),
                status: PortStatus::OpenNoPhp,
                response_time_ms: Some(18),
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip: ip_safe,
                port: 161,
                protocol: "udp".to_string(),
                service_name: "SNMP".to_string(),
                description: "SNMP".to_string(),
                status: PortStatus::Closed,
                response_time_ms: None,
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip: ip_silent,
                port: 11211,
                protocol: "udp".to_string(),
                service_name: "Memcached".to_string(),
                description: "Memcached".to_string(),
                status: PortStatus::Inconclusive,
                response_time_ms: None,
                timestamp: Utc::now(),
            },
        ];
        report.total_ips = 3;
        report.total_probes = report.results.len();
        report.check_php = true;
        report.http_host = Some("vhost.example.com".to_string());
        report.finalize();

        assert!(report.has_vulnerable_php());
        assert_eq!(report.vulnerable_results().len(), 2);
        assert_eq!(report.protected_results().len(), 1);
        assert_eq!(report.protected_ips(), vec![ip_safe]);
        assert_eq!(report.detected_results().len(), 4);

        let config = AppConfig::default();
        let tmp_pdf = std::env::temp_dir().join(format!(
            "test_ampscan_all_statuses_{}.pdf",
            uuid::Uuid::new_v4()
        ));
        let tmp_path = tmp_pdf.to_string_lossy().to_string();

        let res = generate_pdf(
            &report,
            &tmp_path,
            Some("Homolog Client"),
            Some("SecOps"),
            &config,
        );
        assert!(res.is_ok(), "PDF generation failed: {:?}", res.err());
        let meta = std::fs::metadata(&tmp_pdf).unwrap();
        assert!(meta.len() > 0);
        let _ = std::fs::remove_file(&tmp_pdf);
    }

    #[test]
    fn test_generate_pdf_renders_open_protected_even_without_vulnerable_ports() {
        let mut report = ScanReport::new(
            "test_scan_protected_only".to_string(),
            vec!["198.51.100.0/24".to_string()],
        );
        let ip_prot: IpAddr = "198.51.100.42".parse().unwrap();
        report.results.push(ProbeResult {
            ip: ip_prot,
            port: 5060,
            protocol: "udp".to_string(),
            service_name: "SIP".to_string(),
            description:
                "Session Initiation Protocol [SIP/2.0 403 Forbidden | 199B -> 220B | BAF 1.11x]"
                    .to_string(),
            status: PortStatus::OpenProtected,
            response_time_ms: Some(9),
            timestamp: Utc::now(),
        });
        report.total_ips = 1;
        report.total_probes = 1;
        report.finalize();

        let config = AppConfig::default();
        let tmp_pdf = std::env::temp_dir().join(format!(
            "test_ampscan_protected_only_{}.pdf",
            uuid::Uuid::new_v4()
        ));
        let tmp_path = tmp_pdf.to_string_lossy().to_string();

        let res = generate_pdf(&report, &tmp_path, Some("SecTest"), None, &config);
        assert!(res.is_ok(), "PDF generation failed: {:?}", res.err());
        let bytes = std::fs::read(&tmp_pdf).expect("PDF readable");
        assert!(bytes.len() > 500);
        let _ = std::fs::remove_file(&tmp_pdf);
    }

    #[test]
    fn test_open_protected_descriptions_are_neutral_across_all_services() {
        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        let forbidden = [
            "amplify",
            "amplifies",
            "amplifying",
            "amplification",
            "open resolvers",
            "open proxy",
            "botnet",
            "meris",
            "extremely dangerous",
            "massive",
            "exposes",
            "compromised",
        ];

        for port_def in crate::db::default_ports::get_default_ports() {
            let mut raw_desc = port_def.description.clone();
            if port_def.name == "SIP" {
                raw_desc.push_str(" [SIP/2.0 403 Forbidden | 199B -> 220B | BAF 1.11x]");
            } else if matches!(port_def.name.as_str(), "MT4145" | "MT5678") {
                raw_desc.push_str(" [TCP port open (non-SOCKS service)]");
            }
            let r = ProbeResult {
                ip,
                port: port_def.port,
                protocol: port_def.protocol.clone(),
                service_name: port_def.name.clone(),
                description: raw_desc,
                status: PortStatus::OpenProtected,
                response_time_ms: Some(10),
                timestamp: Utc::now(),
            };

            let port_hdr = format_finding_description(&r, true, false);
            let ip_line = format_finding_description(&r, true, true);
            assert!(
                !port_hdr.contains(" ["),
                "Port header for {} kept telemetry: {}",
                port_def.name,
                port_hdr
            );
            for rendered in [&port_hdr, &ip_line] {
                let lower = rendered.to_ascii_lowercase();
                assert!(
                    lower.contains("open/protected") || lower.contains("protected"),
                    "Missing protected label for {}: {}",
                    port_def.name,
                    rendered
                );
                for kw in forbidden {
                    assert!(
                        !lower.contains(kw),
                        "Vulnerability phrasing '{}' leaked into Open/Protected for {}: {}",
                        kw,
                        port_def.name,
                        rendered
                    );
                }
            }
        }

        // Custom service whose entire text mentions amplification without " - "
        let custom = ProbeResult {
            ip,
            port: 9999,
            protocol: "udp".to_string(),
            service_name: "CustomProto".to_string(),
            description: "Exposed amplification vector without dash".to_string(),
            status: PortStatus::OpenProtected,
            response_time_ms: Some(5),
            timestamp: Utc::now(),
        };
        assert_eq!(
            format_finding_description(&custom, true, false),
            "CustomProto (Open/Protected service)"
        );

        // Patched PHP preserves safe version details in IP list, but stays neutral in Port header
        let php_ok = ProbeResult {
            ip,
            port: 443,
            protocol: "tcp".to_string(),
            service_name: "HTTPS".to_string(),
            description: "PHP 8.5.13 (patched against CVE-2026-109618/19, CVE-2026-126714)"
                .to_string(),
            status: PortStatus::OpenProtected,
            response_time_ms: Some(12),
            timestamp: Utc::now(),
        };
        assert_eq!(
            format_finding_description(&php_ok, true, false),
            "Hypertext Transfer Protocol Secure (Open/Protected service)"
        );
        let php_ip_line = format_finding_description(&php_ok, true, true);
        assert!(php_ip_line.contains("PHP 8.5.13"));
        assert!(php_ip_line.contains("patched against"));
    }

    #[test]
    fn test_manual_validation_services_include_open_and_open_protected() {
        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        let results = vec![
            ProbeResult {
                ip,
                port: 53,
                protocol: "udp".to_string(),
                service_name: "DNS".to_string(),
                description: "DNS".to_string(),
                status: PortStatus::Open,
                response_time_ms: Some(5),
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip,
                port: 5060,
                protocol: "udp".to_string(),
                service_name: "SIP".to_string(),
                description: "SIP".to_string(),
                status: PortStatus::OpenProtected,
                response_time_ms: Some(7),
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip,
                port: 4145,
                protocol: "tcp".to_string(),
                service_name: "MT4145".to_string(),
                description: "MT4145".to_string(),
                status: PortStatus::OpenProtected,
                response_time_ms: Some(9),
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip,
                port: 80,
                protocol: "tcp".to_string(),
                service_name: "HTTP".to_string(),
                description: "Web server open, no PHP banner detected".to_string(),
                status: PortStatus::OpenNoPhp,
                response_time_ms: Some(4),
                timestamp: Utc::now(),
            },
            ProbeResult {
                ip,
                port: 123,
                protocol: "udp".to_string(),
                service_name: "NTP".to_string(),
                description: "NTP".to_string(),
                status: PortStatus::Closed,
                response_time_ms: None,
                timestamp: Utc::now(),
            },
        ];

        let services = collect_manual_validation_services(&results);
        assert!(services.contains(&("DNS".to_string(), 53, "udp".to_string())));
        assert!(services.contains(&("SIP".to_string(), 5060, "udp".to_string())));
        assert!(services.contains(&("MT4145".to_string(), 4145, "tcp".to_string())));
        assert!(!services.contains(&("HTTP".to_string(), 80, "tcp".to_string())));
        assert!(!services.contains(&("NTP".to_string(), 123, "udp".to_string())));
    }
}
