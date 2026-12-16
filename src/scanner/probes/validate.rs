//! Protocol response validation logic
//!
//! Validates protocol structures (DNS transaction IDs & recursive flags,
//! SNMP SEQUENCE & GetResponse tags, NTP control modes, SSDP headers,
//! and IP reflection filters (0x4x/0x6x) against ICMP packet pollution).

use super::payloads::{
    build_dns_payload_with_txid, build_sip_payload, build_snmp_payload, build_tftp_payload,
};
use super::transport::{is_fd_exhaustion, send_udp_probe, send_udp_probe_any_src_port};
use crate::scanner::result::PortStatus;
use std::net::IpAddr;
use std::time::Duration;

/// Minimum Bandwidth Amplification Factor (resp_bytes / req_bytes) required to classify
/// a SIP UDP response as actively amplifying (`PortStatus::Open`) rather than `OpenProtected`.
pub const SIP_AMP_BAF_THRESHOLD: f64 = 1.5;

/// Parsed SIP response status-line (`SIP/2.0 200 OK`).
#[derive(Debug, PartialEq, Eq)]
pub struct SipStatusLine<'a> {
    pub version: &'a str,
    pub code: u16,
    pub reason: &'a str,
}

/// Assessment result for a SIP UDP probe, including measured BAF telemetry.
#[derive(Debug, PartialEq)]
pub struct SipAssessment {
    pub status: PortStatus,
    pub status_code: Option<u16>,
    pub status_summary: Option<String>,
    pub req_bytes: usize,
    pub resp_bytes: usize,
    pub baf: f64,
}

fn is_ip_reflection_header(resp: &[u8]) -> bool {
    !resp.is_empty() && matches!(resp[0] & 0xF0, 0x40 | 0x60)
}

fn map_udp_error(e: std::io::Error) -> (PortStatus, Option<u64>) {
    if is_fd_exhaustion(&e) {
        (
            PortStatus::Error(format!("CRITICAL_FD_EXHAUSTION: {}", e)),
            None,
        )
    } else {
        (PortStatus::Error(e.to_string()), None)
    }
}

/// Parse a single ASN.1/BER TLV element, supporting short and long-form lengths (0x81..=0x84).
/// Returns `(tag, value_slice, remaining_slice)`.
fn parse_ber_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (len, hdr_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || data.len() < 2 + num_octets {
            return None;
        }
        let mut len: usize = 0;
        for &b in &data[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_octets)
    };
    let end = hdr_len.checked_add(len)?;
    if data.len() < end {
        return None;
    }
    Some((tag, &data[hdr_len..end], &data[end..]))
}

/// Validate an NTP Control Message (Mode 6, OpCode 2 readvar) response.
pub fn assess_ntp_response(resp: &[u8]) -> PortStatus {
    if resp.len() < 12 || is_ip_reflection_header(resp) {
        return PortStatus::Inconclusive;
    }
    let vn = (resp[0] >> 3) & 0x07;
    let mode = resp[0] & 0x07;
    let is_response = (resp[1] & 0x80) != 0;
    let is_error = (resp[1] & 0x40) != 0;
    let opcode = resp[1] & 0x1F;

    if !(1..=4).contains(&vn) || mode != 6 || !is_response || opcode != 2 {
        return PortStatus::Inconclusive;
    }
    if is_error {
        PortStatus::OpenProtected
    } else if resp.len() > 12 {
        PortStatus::Open
    } else {
        PortStatus::Inconclusive
    }
}

pub async fn execute_ntp_probe(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    retries: usize,
) -> (PortStatus, Option<u64>) {
    let payload = super::payloads::build_ntp_payload();
    match send_udp_probe(ip, port, &payload, timeout, retries).await {
        Ok(Some((response, elapsed))) => {
            let lat_ms = elapsed.as_millis() as u64;
            let status = assess_ntp_response(&response);
            if matches!(status, PortStatus::Open | PortStatus::OpenProtected) {
                (status, Some(lat_ms))
            } else {
                (PortStatus::Inconclusive, None)
            }
        }
        Ok(None) => (PortStatus::Inconclusive, None),
        Err(e) => map_udp_error(e),
    }
}

pub async fn execute_dns_probe(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    retries: usize,
) -> (PortStatus, Option<u64>) {
    let (payload, txid) = build_dns_payload_with_txid();
    match send_udp_probe(ip, port, &payload, timeout, retries).await {
        Ok(Some((response, elapsed))) => {
            let lat_millis = elapsed.as_millis() as u64;

            // DNS Header MUST be at least 12 bytes
            if response.len() >= 12 {
                let resp_txid = u16::from_be_bytes([response[0], response[1]]);
                if resp_txid != txid {
                    // Mismatched transaction ID - stale packet or unrelated response
                    return (PortStatus::Inconclusive, None);
                }

                let qr = (response[2] & 0x80) != 0; // QR bit: 1 = Response
                if !qr {
                    return (PortStatus::Inconclusive, None);
                }

                let rcode = response[3] & 0x0F;
                let ra = (response[3] & 0x80) != 0; // Recursion Available

                // RCODE 0 = NoError (with RA=1 -> Open)
                if rcode == 0 && ra {
                    (PortStatus::Open, Some(lat_millis))
                } else {
                    (PortStatus::OpenProtected, Some(lat_millis))
                }
            } else {
                (PortStatus::Inconclusive, None)
            }
        }
        Ok(None) => (PortStatus::Inconclusive, None),
        Err(e) => map_udp_error(e),
    }
}

pub fn assess_snmp_response(_req_len: usize, resp: &[u8]) -> PortStatus {
    // Valid SNMPv2c response: SEQUENCE { version INTEGER, community OCTET STRING, PDU }
    // Per Shadowserver Open SNMP Report methodology, any GetResponse-PDU (0xA2) proves
    // the "public" community is accepted over 161/UDP (even when sysDescr returns noSuchName).
    // Report-PDU (0xA8) without community acceptance maps to OpenProtected.
    let pdu_tag = (|| -> Option<u8> {
        let (seq_tag, seq_val, _) = parse_ber_tlv(resp)?;
        if seq_tag != 0x30 {
            return None;
        }
        let (ver_tag, _, rest) = parse_ber_tlv(seq_val)?;
        if ver_tag != 0x02 {
            return None;
        }
        let (comm_tag, _, rest) = parse_ber_tlv(rest)?;
        if comm_tag != 0x04 {
            return None;
        }
        let (tag, _, _) = parse_ber_tlv(rest)?;
        (tag == 0xA2 || tag == 0xA8).then_some(tag)
    })();

    match pdu_tag {
        Some(0xA2) if resp.len() >= 15 => PortStatus::Open,
        Some(0xA8) if resp.len() >= 15 => PortStatus::OpenProtected,
        _ => PortStatus::Inconclusive,
    }
}

pub async fn execute_snmp_probe(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    retries: usize,
) -> (PortStatus, Option<u64>) {
    let payload = build_snmp_payload();
    match send_udp_probe(ip, port, &payload, timeout, retries).await {
        Ok(Some((response, elapsed))) => {
            let lat_ms = elapsed.as_millis() as u64;
            let status = assess_snmp_response(payload.len(), &response);
            if matches!(status, PortStatus::Open | PortStatus::OpenProtected) {
                (status, Some(lat_ms))
            } else {
                (PortStatus::Inconclusive, None)
            }
        }
        Ok(None) => (PortStatus::Inconclusive, None),
        Err(e) => map_udp_error(e),
    }
}

/// Parse a SIP status-line (`SIP/2.0 <code 100..=699> [reason]`).
/// Rejects echoed `OPTIONS ...` requests and ICMP/IP reflection headers.
pub fn parse_sip_status_line(resp: &[u8]) -> Option<SipStatusLine<'_>> {
    if resp.is_empty() || is_ip_reflection_header(resp) {
        return None;
    }
    let line_end = resp
        .iter()
        .take(256)
        .position(|&b| b == b'\r' || b == b'\n')
        .unwrap_or_else(|| resp.len().min(256));
    let line = std::str::from_utf8(&resp[..line_end]).ok()?.trim_end();
    let prefix = line.get(..8)?;
    if !prefix.eq_ignore_ascii_case("SIP/2.0 ") && !prefix.eq_ignore_ascii_case("SIP/1.0 ") {
        return None;
    }
    let code_str = line.get(8..11)?;
    let code: u16 = code_str.parse().ok()?;
    if !(100..=699).contains(&code) {
        return None;
    }
    let rest = line.get(11..).unwrap_or("");
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    Some(SipStatusLine {
        version: &line[..7],
        code,
        reason: rest.trim_start(),
    })
}

/// Assess a SIP UDP response against the sent request size using `SIP_AMP_BAF_THRESHOLD`.
pub fn assess_sip_response(req_len: usize, resp: &[u8]) -> SipAssessment {
    let Some(parsed) = (req_len > 0).then(|| parse_sip_status_line(resp)).flatten() else {
        return SipAssessment {
            status: PortStatus::Inconclusive,
            status_code: None,
            status_summary: None,
            req_bytes: req_len,
            resp_bytes: resp.len(),
            baf: 0.0,
        };
    };

    let baf = resp.len() as f64 / req_len as f64;
    let status = if baf >= SIP_AMP_BAF_THRESHOLD {
        PortStatus::Open
    } else {
        PortStatus::OpenProtected
    };
    let summary = if parsed.reason.is_empty() {
        format!(
            "{} {} | {}B -> {}B | BAF {:.2}x",
            parsed.version,
            parsed.code,
            req_len,
            resp.len(),
            baf
        )
    } else {
        format!(
            "{} {} {} | {}B -> {}B | BAF {:.2}x",
            parsed.version,
            parsed.code,
            parsed.reason,
            req_len,
            resp.len(),
            baf
        )
    };

    SipAssessment {
        status,
        status_code: Some(parsed.code),
        status_summary: Some(summary),
        req_bytes: req_len,
        resp_bytes: resp.len(),
        baf,
    }
}

pub async fn execute_sip_probe(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    retries: usize,
) -> (PortStatus, Option<u64>, Option<String>) {
    let payload = build_sip_payload();
    match send_udp_probe(ip, port, &payload, timeout, retries).await {
        Ok(Some((response, elapsed))) => {
            let lat_ms = elapsed.as_millis() as u64;
            let assessment = assess_sip_response(payload.len(), &response);
            if matches!(
                assessment.status,
                PortStatus::Open | PortStatus::OpenProtected
            ) {
                (assessment.status, Some(lat_ms), assessment.status_summary)
            } else {
                (PortStatus::Inconclusive, None, None)
            }
        }
        Ok(None) => (PortStatus::Inconclusive, None, None),
        Err(e) => {
            let (st, lat) = map_udp_error(e);
            (st, lat, None)
        }
    }
}

pub async fn execute_tftp_probe(
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    retries: usize,
) -> (PortStatus, Option<u64>, Option<String>) {
    let payload = build_tftp_payload();
    // Per RFC 1350 and Shadowserver Open TFTP Report, TFTP servers often reply
    // from an ephemeral UDP source port (>1024) rather than port 69.
    match send_udp_probe_any_src_port(ip, port, &payload, timeout, retries).await {
        Ok(Some((response, elapsed))) => {
            let lat_ms = elapsed.as_millis() as u64;
            if response.len() >= 4 {
                let opcode = u16::from_be_bytes([response[0], response[1]]);
                match opcode {
                    3 => (
                        PortStatus::Open,
                        Some(lat_ms),
                        Some(format!(
                            "TFTP DATA opcode 3 | {}B -> {}B",
                            payload.len(),
                            response.len()
                        )),
                    ),
                    5 => (
                        PortStatus::Open,
                        Some(lat_ms),
                        Some(format!(
                            "TFTP ERROR opcode 5 (exposed daemon) | {}B -> {}B",
                            payload.len(),
                            response.len()
                        )),
                    ),
                    _ => (PortStatus::Inconclusive, None, None),
                }
            } else {
                (PortStatus::Inconclusive, None, None)
            }
        }
        Ok(None) => (PortStatus::Inconclusive, None, None),
        Err(e) => {
            let (st, lat) = map_udp_error(e);
            (st, lat, None)
        }
    }
}

pub async fn execute_udp_probe(
    ip: IpAddr,
    port: u16,
    probe_type: &str,
    payload: &[u8],
    timeout: Duration,
    retries: usize,
) -> (PortStatus, Option<u64>) {
    match send_udp_probe(ip, port, payload, timeout, retries).await {
        Ok(Some((response, elapsed))) => {
            let lat_ms = elapsed.as_millis() as u64;
            let status = assess_udp_response(probe_type, payload.len(), &response);
            if matches!(status, PortStatus::Open | PortStatus::OpenProtected) {
                (status, Some(lat_ms))
            } else {
                (PortStatus::Inconclusive, None)
            }
        }
        Ok(None) => (PortStatus::Inconclusive, None),
        Err(e) => map_udp_error(e),
    }
}

fn has_baf_at_least(req_len: usize, resp_len: usize, num: usize, den: usize) -> bool {
    req_len == 0 || resp_len.saturating_mul(den) >= req_len.saturating_mul(num)
}

fn assess_coap_response(req_len: usize, resp: &[u8]) -> PortStatus {
    // CoAP responses from our TKL=0 probe MUST echo TKL=0 (RFC 7252 §5.3.1),
    // which naturally separates them from 0x45 IPv4 headers (nibble 5 != 0).
    // Still guard explicitly against wrapped IPv4/IPv6 ICMP reflections.
    const COAP_REQ_HDR: [u8; 4] = [0x40, 0x01, 0x7D, 0x70];
    if resp.len() < 4 {
        return PortStatus::Inconclusive;
    }
    if (resp.len() >= 28
        && (resp[0] & 0xF0) == 0x40
        && resp[9] == 17
        && resp[28..].starts_with(&COAP_REQ_HDR))
        || (resp.len() >= 48
            && (resp[0] & 0xF0) == 0x60
            && resp[6] == 17
            && resp[48..].starts_with(&COAP_REQ_HDR))
    {
        return PortStatus::Inconclusive;
    }
    let ver = (resp[0] >> 6) & 0x03;
    let msg_type = (resp[0] >> 4) & 0x03;
    let tkl = resp[0] & 0x0F;
    if ver != 1 || tkl != 0 {
        return PortStatus::Inconclusive;
    }
    let code = resp[1];
    let code_class = (code >> 5) & 0x07;
    let code_detail = code & 0x1F;
    let valid_code = (code_class == 2 && (1..=5).contains(&code_detail))
        || code_class == 4
        || code_class == 5
        || (code == 0 && (msg_type == 2 || msg_type == 3) && resp[2..4] == [0x7D, 0x70]);
    if !valid_code {
        return PortStatus::Inconclusive;
    }

    if code_class == 2 && has_baf_at_least(req_len, resp.len(), 3, 2) {
        PortStatus::Open
    } else {
        PortStatus::OpenProtected
    }
}

fn assess_slp_response(req_len: usize, resp: &[u8]) -> PortStatus {
    // SLPv2 header >= 14 bytes: ver=2, func=2 (SrvRply) or 11 (SAAdvert), XID=0x0001
    if resp.len() < 14 || is_ip_reflection_header(resp) {
        return PortStatus::Inconclusive;
    }
    if resp[0] != 2 || !matches!(resp[1], 2 | 11) || resp[10..12] != [0x00, 0x01] {
        return PortStatus::Inconclusive;
    }
    let err_ok = resp[1] != 2 || resp[12..14] == [0x00, 0x00];
    if err_ok && has_baf_at_least(req_len, resp.len(), 3, 2) {
        PortStatus::Open
    } else {
        PortStatus::OpenProtected
    }
}

fn assess_rpc_response(req_len: usize, resp: &[u8]) -> PortStatus {
    // RPC reply MUST be >= 16 bytes, match XID (0x00000001) and MsgType = 1 (Reply).
    if resp.len() < 16
        || resp[0..4] != [0x00, 0x00, 0x00, 0x01]
        || u32::from_be_bytes([resp[4], resp[5], resp[6], resp[7]]) != 1
    {
        return PortStatus::Inconclusive;
    }
    if resp.len() < 24 {
        return if req_len == 0 {
            PortStatus::Open
        } else {
            PortStatus::OpenProtected
        };
    }
    let reply_stat = u32::from_be_bytes([resp[8], resp[9], resp[10], resp[11]]);
    if reply_stat != 0 {
        // MSG_DENIED
        return PortStatus::OpenProtected;
    }
    let verf_len = u32::from_be_bytes([resp[16], resp[17], resp[18], resp[19]]) as usize;
    let padded_verf = verf_len.checked_add(3).map(|v| v & !3);
    let accept_stat = padded_verf
        .and_then(|pv| 20usize.checked_add(pv))
        .and_then(|off| off.checked_add(4).map(|end| (off, end)))
        .filter(|&(_, end)| end <= resp.len())
        .map(|(off, _)| {
            u32::from_be_bytes([resp[off], resp[off + 1], resp[off + 2], resp[off + 3]])
        });

    if accept_stat == Some(0) && (req_len == 0 || resp.len() > req_len) {
        PortStatus::Open
    } else {
        PortStatus::OpenProtected
    }
}

fn assess_stun_response(req_len: usize, resp: &[u8]) -> PortStatus {
    // RFC 5389: header >= 20 bytes, first two bits == 0, Magic Cookie 0x2112A442,
    // and Transaction ID matching our zeroed 12-byte request TXID.
    if resp.len() < 20
        || (resp[0] & 0xC0) != 0
        || resp[4..8] != [0x21, 0x12, 0xA4, 0x42]
        || resp[8..20] != [0u8; 12]
    {
        return PortStatus::Inconclusive;
    }
    let msg_type = u16::from_be_bytes([resp[0], resp[1]]);
    match msg_type {
        0x0101 if req_len == 0 || resp.len() > req_len => PortStatus::Open,
        0x0101 | 0x0111 => PortStatus::OpenProtected,
        _ => PortStatus::Inconclusive,
    }
}

fn assess_mssql_response(req_len: usize, resp: &[u8]) -> PortStatus {
    // SSRP SVR_RESP (0x05) followed by 2-byte little-endian data length
    if resp.len() < 4 || resp[0] != 0x05 {
        return PortStatus::Inconclusive;
    }
    let data_len = u16::from_le_bytes([resp[1], resp[2]]);
    if data_len > 0 && (req_len == 0 || resp.len() > req_len) {
        PortStatus::Open
    } else {
        PortStatus::OpenProtected
    }
}

fn assess_xdmcp_response(req_len: usize, resp: &[u8]) -> PortStatus {
    // XDMCP v1 Willing (0x0005) or Unwilling (0x0006) — both amplify ~7x per Shadowserver
    if resp.len() < 6 || resp[0..2] != [0x00, 0x01] {
        return PortStatus::Inconclusive;
    }
    let opcode = u16::from_be_bytes([resp[2], resp[3]]);
    if !matches!(opcode, 0x0005 | 0x0006) {
        return PortStatus::Inconclusive;
    }
    if req_len == 0 || resp.len() > req_len {
        PortStatus::Open
    } else {
        PortStatus::OpenProtected
    }
}

fn assess_db2_response(req_len: usize, resp: &[u8]) -> PortStatus {
    // DB2 Discovery replies start with "DB2RETADDR" ('D'=0x44 must not trigger 0x4x IP filter)
    if !resp.starts_with(b"DB2RETADDR") {
        return PortStatus::Inconclusive;
    }
    if req_len == 0 || resp.len() > req_len {
        PortStatus::Open
    } else {
        PortStatus::OpenProtected
    }
}

/// Validate and classify protocol-specific UDP response payload structure and amplification.
/// Passing `req_len == 0` performs structural validation without enforcing byte-ratio thresholds.
pub fn assess_udp_response(probe_type: &str, req_len: usize, resp: &[u8]) -> PortStatus {
    if resp.is_empty() {
        return PortStatus::Inconclusive;
    }

    match probe_type {
        "ntp" => assess_ntp_response(resp),
        "snmp" => assess_snmp_response(req_len, resp),
        "sip" => {
            if req_len > 0 {
                assess_sip_response(req_len, resp).status
            } else if parse_sip_status_line(resp).is_some() {
                PortStatus::Open
            } else {
                PortStatus::Inconclusive
            }
        }
        "ssdp" => {
            let resp_lower = String::from_utf8_lossy(resp).to_ascii_lowercase();
            let first_line = resp_lower.lines().next().unwrap_or("");
            let is_ok_status =
                first_line.starts_with("http/1.1 200") || first_line.starts_with("http/1.0 200");
            let has_ssdp_hdr = resp_lower.contains("\nst:")
                || resp_lower.contains("\nusn:")
                || resp_lower.contains("\nlocation:")
                || resp_lower.contains("\next:")
                || resp_lower.contains("\nserver:");
            if is_ok_status && has_ssdp_hdr {
                PortStatus::Open
            } else {
                PortStatus::Inconclusive
            }
        }
        "memcached" => {
            let resp_str = String::from_utf8_lossy(resp);
            let has_stats = resp_str.contains("STAT ");
            let is_bin = resp.len() >= 4 && resp[0] == 0x81;
            if (has_stats || is_bin) && (req_len == 0 || resp.len() > req_len) {
                PortStatus::Open
            } else if has_stats || resp_str.contains("END") || is_bin {
                PortStatus::OpenProtected
            } else {
                PortStatus::Inconclusive
            }
        }
        "rpc" => assess_rpc_response(req_len, resp),
        "ldap" => {
            if resp.len() < 10 {
                return PortStatus::Inconclusive;
            }
            let op_tag = (|| -> Option<u8> {
                let (seq_tag, seq_val, _) = parse_ber_tlv(resp)?;
                if seq_tag != 0x30 {
                    return None;
                }
                let (msg_id_tag, _, rest) = parse_ber_tlv(seq_val)?;
                if msg_id_tag != 0x02 {
                    return None;
                }
                let (tag, _, _) = parse_ber_tlv(rest)?;
                (tag == 0x64 || tag == 0x65).then_some(tag)
            })();
            match op_tag {
                Some(0x64) if req_len == 0 || resp.len() > req_len => PortStatus::Open,
                Some(0x64 | 0x65) => PortStatus::OpenProtected,
                _ => PortStatus::Inconclusive,
            }
        }
        "netbios" => {
            if resp.len() >= 50 && resp[0..2] == [0x00, 0x01] {
                let flags = u16::from_be_bytes([resp[2], resp[3]]);
                if (flags & 0x8000) != 0 {
                    PortStatus::Open
                } else {
                    PortStatus::Inconclusive
                }
            } else {
                PortStatus::Inconclusive
            }
        }
        "mdns" => {
            if resp.len() >= 12 && !is_ip_reflection_header(resp) {
                let flags = u16::from_be_bytes([resp[2], resp[3]]);
                let is_qr = (flags & 0x8000) != 0;
                let is_std_query = (flags & 0x7800) == 0;
                let is_noerror = (flags & 0x000F) == 0;
                let an_count = u16::from_be_bytes([resp[6], resp[7]]);
                let ns_count = u16::from_be_bytes([resp[8], resp[9]]);
                let ar_count = u16::from_be_bytes([resp[10], resp[11]]);
                if is_qr
                    && is_std_query
                    && is_noerror
                    && (an_count > 0 || ns_count > 0 || ar_count > 0)
                {
                    PortStatus::Open
                } else {
                    PortStatus::Inconclusive
                }
            } else {
                PortStatus::Inconclusive
            }
        }
        "tftp" => {
            if resp.len() >= 4 {
                let opcode = u16::from_be_bytes([resp[0], resp[1]]);
                match opcode {
                    3 | 5 => PortStatus::Open,
                    _ => PortStatus::Inconclusive,
                }
            } else {
                PortStatus::Inconclusive
            }
        }
        "ripv1" => {
            if resp.len() >= 24 && resp[0] == 0x02 && (resp[1] == 0x01 || resp[1] == 0x02) {
                if has_baf_at_least(req_len, resp.len(), 3, 2) {
                    PortStatus::Open
                } else {
                    PortStatus::OpenProtected
                }
            } else {
                PortStatus::Inconclusive
            }
        }
        "coap" => assess_coap_response(req_len, resp),
        "slp" => assess_slp_response(req_len, resp),
        "stun" => assess_stun_response(req_len, resp),
        "mssql" => assess_mssql_response(req_len, resp),
        "xdmcp" => assess_xdmcp_response(req_len, resp),
        "db2" => assess_db2_response(req_len, resp),
        "rdpeudp" => {
            if resp.len() < 16 || is_ip_reflection_header(resp) {
                return PortStatus::Inconclusive;
            }
            let flags = u16::from_le_bytes([resp[6], resp[7]]);
            const RDPUDP_FLAG_SYN: u16 = 0x0001;
            const RDPUDP_FLAG_ACK: u16 = 0x0004;
            if (flags & (RDPUDP_FLAG_SYN | RDPUDP_FLAG_ACK)) != 0 {
                PortStatus::Open
            } else {
                PortStatus::Inconclusive
            }
        }
        "udp_payload" => {
            if resp.len() >= 12 && !is_ip_reflection_header(resp) && resp.iter().any(|&b| b != 0) {
                PortStatus::Open
            } else {
                PortStatus::Inconclusive
            }
        }
        _ => {
            if resp.len() >= 8 && !is_ip_reflection_header(resp) && resp.iter().any(|&b| b != 0) {
                PortStatus::Open
            } else {
                PortStatus::Inconclusive
            }
        }
    }
}

/// Validate protocol-specific response payload structure (returns true for `Open` or `OpenProtected`).
pub fn validate_udp_response(probe_type: &str, resp: &[u8]) -> bool {
    matches!(
        assess_udp_response(probe_type, 0, resp),
        PortStatus::Open | PortStatus::OpenProtected
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ntp_assessment_rejects_garbage_and_handles_error_bit() {
        // Arbitrary ASCII starting with 'H' (0x48) >= 12 bytes must NOT be Open
        assert_eq!(
            assess_ntp_response(b"HTTP/1.1 200 OK"),
            PortStatus::Inconclusive
        );
        // ICMPv6 reflection (0x68) must NOT be Open
        assert_eq!(assess_ntp_response(&[0x68; 16]), PortStatus::Inconclusive);
        // Valid NTP Mode 6 Control Response (VN=2, Mode=6 -> 0x16, R=1 E=0 OpCode=2 -> 0x82) with payload
        let mut vuln = vec![0x16, 0x82, 0, 1, 0, 0, 0, 0, 0, 0, 0, 8];
        vuln.extend_from_slice(b"version=");
        assert_eq!(assess_ntp_response(&vuln), PortStatus::Open);

        // Protected NTP Mode 6 Control Response with Error bit E=1 (0xC2)
        let prot = vec![0x16, 0xC2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(assess_ntp_response(&prot), PortStatus::OpenProtected);
    }

    #[test]
    fn test_rdpeudp_validation_checks_uflags_offset() {
        // Random 16-byte payload with uFlags=0x0000 at bytes 6..8 must fail
        let fake = [0x01u8, 0, 0, 0, 0, 0, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
        assert!(!validate_udp_response("rdpeudp", &fake));

        // Valid SYN+ACK flags (0x0005) at bytes 6..8 (LE) must pass
        let valid = [0x00u8, 0, 0, 0, 1, 0, 0x05, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
        assert!(validate_udp_response("rdpeudp", &valid));
    }

    #[test]
    fn test_rpc_netbios_and_ber_validators() {
        // RPC: wrong XID must fail, matching XID + Reply (1) must pass
        let bad_rpc = [0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(!validate_udp_response("rpc", &bad_rpc));
        let ok_rpc = [0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(validate_udp_response("rpc", &ok_rpc));

        // NetBIOS: wrong TXID must fail, matching TXID (0x0001) + QR=1 must pass
        let mut nb = vec![0u8; 50];
        nb[0] = 0x00;
        nb[1] = 0x02;
        nb[2] = 0x80;
        assert!(!validate_udp_response("netbios", &nb));
        nb[1] = 0x01;
        assert!(validate_udp_response("netbios", &nb));

        // LDAP: ASCII '0...d...e' must fail BER validation
        assert!(!validate_udp_response("ldap", b"0123456789de"));
        // Valid CLDAP SearchResultDone (0x65)
        let ok_ldap = [
            0x30, 0x0C, 0x02, 0x01, 0x01, 0x65, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        assert!(validate_udp_response("ldap", &ok_ldap));
    }

    #[test]
    fn test_mdns_validation_rejects_errors_empty_and_accepts_valid_response() {
        // Non-mDNS / REFUSED (QR=1, RCODE=5) with 1 answer must fail
        let refused = [0x00, 0x00, 0x84, 0x05, 0, 1, 0, 1, 0, 0, 0, 0];
        assert!(!validate_udp_response("mdns", &refused));

        // Empty mDNS response (QR=1, NOERROR, 0 answers/authority/additional) must fail
        let empty = [0x00, 0x00, 0x84, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(!validate_udp_response("mdns", &empty));

        // Non-standard opcode (Opcode=1, IQUERY) must fail
        let bad_opcode = [0x00, 0x00, 0x88, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        assert!(!validate_udp_response("mdns", &bad_opcode));

        // Valid mDNS response (arbitrary TXID per RFC 6762 §18.1, QR=1 AA=1, NOERROR, ANCOUNT=1)
        let valid = [0x02, 0x08, 0x84, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        assert!(validate_udp_response("mdns", &valid));
    }

    #[test]
    fn test_sip_validation_rejects_echo_and_reflection_accepts_status_line() {
        // Echoed OPTIONS request must fail
        let echoed_req = b"OPTIONS sip:ping@target SIP/2.0\r\nCSeq: 1 OPTIONS\r\n\r\n";
        assert!(!validate_udp_response("sip", echoed_req));

        // IPv4-prefixed ICMP reflection containing SIP/2.0 must fail
        let mut ip_reflected = vec![0x45u8; 20];
        ip_reflected.extend_from_slice(b"SIP/2.0 200 OK\r\n");
        assert!(!validate_udp_response("sip", &ip_reflected));

        // Genuine SIP status-line responses (200 OK / 476 Unresolvable destination) must pass
        assert!(validate_udp_response(
            "sip",
            b"SIP/2.0 476 Unresolvable destination (476/TM)\r\nCSeq: 1 OPTIONS\r\n\r\n"
        ));
        assert!(validate_udp_response(
            "sip",
            b"SIP/2.0 200 OK\r\nCSeq: 1 OPTIONS\r\n\r\n"
        ));
    }

    #[test]
    fn test_sip_assessment_distinguishes_baf_and_versions() {
        let req_len = build_sip_payload().len();
        assert_eq!(req_len, 199);

        // Real 401 Unauthorized of 390 bytes (~1.96x) >= 1.5x -> Open
        let auth_resp = vec![b'A'; 390 - 28];
        let mut resp_401 = b"SIP/2.0 401 Unauthorized\r\n\r\n".to_vec();
        resp_401.extend_from_slice(&auth_resp);
        let a_401 = assess_sip_response(req_len, &resp_401);
        assert_eq!(a_401.status, PortStatus::Open);
        assert_eq!(a_401.status_code, Some(401));
        assert!(a_401.baf >= SIP_AMP_BAF_THRESHOLD);
        assert!(a_401
            .status_summary
            .as_deref()
            .unwrap()
            .contains("SIP/2.0 401 Unauthorized"));

        // Short error response < 1.5x (e.g. 220 bytes = 1.11x) -> OpenProtected
        let mut resp_short = b"SIP/2.0 403 Forbidden\r\n".to_vec();
        resp_short.resize(220, b' ');
        let a_short = assess_sip_response(req_len, &resp_short);
        assert_eq!(a_short.status, PortStatus::OpenProtected);

        // Legacy SIP/1.0 status line must also parse cleanly
        assert!(parse_sip_status_line(b"SIP/1.0 200 OK\r\n").is_some());
        // Malformed status code must be rejected
        assert!(parse_sip_status_line(b"SIP/2.0 2000 Weird\r\n").is_none());
    }

    #[test]
    fn test_hardened_udp_validators_distinguish_open_vs_protected() {
        // CLDAP: SearchResultDone (0x65) empty -> OpenProtected; SearchResultEntry (0x64) > 39B -> Open
        let cldap_done = [
            0x30, 0x0C, 0x02, 0x01, 0x01, 0x65, 0x07, 0x0A, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
        ];
        assert_eq!(
            assess_udp_response("ldap", 39, &cldap_done),
            PortStatus::OpenProtected
        );
        let mut cldap_entry = vec![0x30, 0x30, 0x02, 0x01, 0x01, 0x64, 0x2B];
        cldap_entry.resize(50, 0x04);
        assert_eq!(
            assess_udp_response("ldap", 39, &cldap_entry),
            PortStatus::Open
        );

        // CoAP: 0x45 IPv4 ICMP reflection of our CoAP header must be Inconclusive
        let mut coap_icmp = vec![0x45u8; 28];
        coap_icmp[9] = 17; // UDP
        coap_icmp.extend_from_slice(&[0x40, 0x01, 0x7D, 0x70]);
        assert_eq!(
            assess_udp_response("coap", 21, &coap_icmp),
            PortStatus::Inconclusive
        );
        // CoAP ACK 2.05 Content (0x60, 0x45) with >= 32 bytes -> Open; 4.04 (0x60, 0x84) -> OpenProtected
        let mut coap_ok = vec![0x60, 0x45, 0x7D, 0x70, 0xFF];
        coap_ok.resize(40, b'a');
        assert_eq!(assess_udp_response("coap", 21, &coap_ok), PortStatus::Open);
        let coap_404 = [0x60, 0x84, 0x7D, 0x70];
        assert_eq!(
            assess_udp_response("coap", 21, &coap_404),
            PortStatus::OpenProtected
        );

        // SLP: SrvRply (ver=2, func=2, XID=0x0001, err=0) >= 81B -> Open; error/short -> OpenProtected
        let mut slp_ok = vec![2, 2, 0, 0, 90, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x00];
        slp_ok.resize(90, b'x');
        assert_eq!(assess_udp_response("slp", 54, &slp_ok), PortStatus::Open);
        let slp_err = [2, 2, 0, 0, 16, 0, 0, 0, 0, 0, 0x00, 0x01, 0x00, 0x03, 0, 0];
        assert_eq!(
            assess_udp_response("slp", 54, &slp_err),
            PortStatus::OpenProtected
        );

        // RPC: MSG_DENIED -> OpenProtected; MSG_ACCEPTED + SUCCESS > 40B -> Open
        let rpc_denied = [
            0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(
            assess_udp_response("rpc", 40, &rpc_denied),
            PortStatus::OpenProtected
        );
        let mut rpc_ok = vec![
            0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        rpc_ok.resize(64, 0);
        assert_eq!(assess_udp_response("rpc", 40, &rpc_ok), PortStatus::Open);

        // RIPv1: 24B empty header -> OpenProtected; 44B (2 RTEs) -> Open
        let mut rip_empty = vec![0x02, 0x01, 0x00, 0x00];
        rip_empty.resize(24, 0);
        assert_eq!(
            assess_udp_response("ripv1", 24, &rip_empty),
            PortStatus::OpenProtected
        );
        let mut rip_routes = vec![0x02, 0x01, 0x00, 0x00];
        rip_routes.resize(44, 1);
        assert_eq!(
            assess_udp_response("ripv1", 24, &rip_routes),
            PortStatus::Open
        );

        // TFTP: both DATA (3) and ERROR (5) indicate an exposed TFTP service per Shadowserver
        assert_eq!(
            assess_udp_response("tftp", 13, &[0x00, 0x03, 0x00, 0x01, b'x']),
            PortStatus::Open
        );
        assert_eq!(
            assess_udp_response("tftp", 13, &[0x00, 0x05, 0x00, 0x01, b'n', b'o', 0]),
            PortStatus::Open
        );

        // SNMP: Report-PDU (0xA8) -> OpenProtected; GetResponse (0xA2, even 43B noSuchName) -> Open per Shadowserver
        let snmp_report = [
            0x30, 0x0F, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xA8,
            0x02, 0x05, 0x00,
        ];
        assert_eq!(
            assess_udp_response("snmp", 43, &snmp_report),
            PortStatus::OpenProtected
        );
        let mut snmp_nosuchname = vec![
            0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xA2,
            0x1C,
        ];
        snmp_nosuchname.resize(43, 0);
        assert_eq!(
            assess_udp_response("snmp", 43, &snmp_nosuchname),
            PortStatus::Open
        );

        // Memcached: bare "END\r\n" -> OpenProtected; "STAT ..." > 14B -> Open
        assert_eq!(
            assess_udp_response("memcached", 14, b"\x00\x00\x00\x00\x00\x01\x00\x00END\r\n"),
            PortStatus::OpenProtected
        );
        assert_eq!(
            assess_udp_response(
                "memcached",
                14,
                b"\x00\x00\x00\x00\x00\x01\x00\x00STAT pid 123\r\nEND\r\n"
            ),
            PortStatus::Open
        );
    }

    #[test]
    fn test_stun_mssql_xdmcp_db2_validators() {
        // STUN: Binding Success > 20B with cookie & matching TXID -> Open; Binding Error -> OpenProtected
        let mut stun_ok = vec![0x01, 0x01, 0x00, 0x0C, 0x21, 0x12, 0xA4, 0x42];
        stun_ok.extend_from_slice(&[0u8; 12]); // TXID
        stun_ok.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(assess_udp_response("stun", 20, &stun_ok), PortStatus::Open);

        let mut stun_err = vec![0x01, 0x11, 0x00, 0x08, 0x21, 0x12, 0xA4, 0x42];
        stun_err.extend_from_slice(&[0u8; 12]);
        stun_err.extend_from_slice(&[0u8; 8]);
        assert_eq!(
            assess_udp_response("stun", 20, &stun_err),
            PortStatus::OpenProtected
        );
        // Wrong magic cookie -> Inconclusive
        let mut stun_bad = stun_ok.clone();
        stun_bad[4] = 0x00;
        assert_eq!(
            assess_udp_response("stun", 20, &stun_bad),
            PortStatus::Inconclusive
        );

        // MSSQL: 0x05 SVR_RESP with non-zero length -> Open; wrong type -> Inconclusive
        let mut mssql_ok = vec![0x05, 0x14, 0x00];
        mssql_ok.extend_from_slice(b"ServerName;SQL;.;");
        assert_eq!(assess_udp_response("mssql", 1, &mssql_ok), PortStatus::Open);
        assert_eq!(
            assess_udp_response("mssql", 1, &[0x02, 0x00, 0x00, 0x00]),
            PortStatus::Inconclusive
        );

        // XDMCP: Willing (0x0005) and Unwilling (0x0006) > 7B -> Open; invalid opcode -> Inconclusive
        let mut xdmcp_willing = vec![0x00, 0x01, 0x00, 0x05, 0x00, 0x04];
        xdmcp_willing.extend_from_slice(b"host");
        assert_eq!(
            assess_udp_response("xdmcp", 7, &xdmcp_willing),
            PortStatus::Open
        );
        let mut xdmcp_unwilling = vec![0x00, 0x01, 0x00, 0x06, 0x00, 0x04];
        xdmcp_unwilling.extend_from_slice(b"deny");
        assert_eq!(
            assess_udp_response("xdmcp", 7, &xdmcp_unwilling),
            PortStatus::Open
        );
        assert_eq!(
            assess_udp_response(
                "xdmcp",
                7,
                &[0x00, 0x01, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00]
            ),
            PortStatus::Inconclusive
        );

        // DB2: "DB2RETADDR..." > 20B -> Open (must NOT be rejected by 0x44 IP header heuristic)
        let mut db2_ok = b"DB2RETADDR\x00SQL08020\x00".to_vec();
        db2_ok.extend_from_slice(b"db2host\x0050000\x00");
        assert_eq!(assess_udp_response("db2", 20, &db2_ok), PortStatus::Open);
        assert_eq!(
            assess_udp_response("db2", 20, b"RANDOM_GARBAGE_DATA_LONG"),
            PortStatus::Inconclusive
        );
    }

    #[test]
    fn test_ssdp_rejects_echo_and_ip_reflection_accepts_200_ok() {
        // Echoed M-SEARCH probe must not trigger Open
        let echoed =
            b"M-SEARCH * HTTP/1.1\r\nHost:239.255.255.250:1900\r\nST:upnp:rootdevice\r\n\r\n";
        assert_eq!(
            assess_udp_response("ssdp", echoed.len(), echoed),
            PortStatus::Inconclusive
        );

        // IPv4 ICMP reflection wrapping HTTP/1.1 200 must be rejected
        let mut ip_reflected = vec![0x45u8; 20];
        ip_reflected.extend_from_slice(b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\n\r\n");
        assert_eq!(
            assess_udp_response("ssdp", 90, &ip_reflected),
            PortStatus::Inconclusive
        );

        // Genuine SSDP HTTP/1.1 200 OK response with LOCATION/ST headers
        let ok = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: http://192.0.2.1:49152/desc.xml\r\nST: upnp:rootdevice\r\nUSN: uuid:123::upnp:rootdevice\r\n\r\n";
        assert_eq!(assess_udp_response("ssdp", 90, ok), PortStatus::Open);
    }
}
