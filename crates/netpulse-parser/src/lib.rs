pub mod cursor;
pub mod dhcp;
pub mod dns;
pub mod http;
pub mod icmp;
pub mod ip;
pub mod l2;
pub mod model;
pub mod tls;
pub mod transport;

use crate::cursor::{ByteCursor, ParseError};
use crate::l2::{NextNetworkProto, ethertype_name, parse_arp, parse_link_layer};
use netpulse_capture::RawPacket;

pub use model::{
    ArpSummary, DecodedField, DecodedPacket, DhcpSummary, DnsAnswer, DnsQuestion, DnsSummary,
    FieldSpan, HttpSummary, ParsedMetadata, ProtocolLayer, TlsSummary, TransportProtocol,
    format_mac,
};

/// Dissect a `RawPacket` safely from Link Layer up to Application metadata.
/// Truncated or malformed frames never panic; errors are captured as structured warnings.
pub fn parse_packet(raw: &RawPacket) -> DecodedPacket {
    let mut cursor = ByteCursor::new(&raw.data);
    let mut layers = Vec::new();
    let mut meta = ParsedMetadata::default();

    if let Err(err) = parse_layers(raw, &mut cursor, &mut layers, &mut meta) {
        meta.warnings.push(err.to_string());
        if meta.info.is_empty() {
            meta.info = format!("Malformed/Truncated frame: {err}");
        }
    }

    DecodedPacket {
        index: raw.index,
        timestamp_ns: raw.timestamp_ns,
        captured_len: raw.captured_len,
        original_len: raw.original_len,
        raw_len: raw.data.len(),
        layers,
        metadata: meta,
    }
}

fn parse_layers<'a>(
    raw: &RawPacket,
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<(), ParseError> {
    let Some(next_net) = parse_link_layer(raw.link_type, cursor, layers, meta)? else {
        return Ok(());
    };

    let next_transport = match next_net {
        NextNetworkProto::Arp => {
            parse_arp(cursor, layers, meta)?;
            return Ok(());
        }
        NextNetworkProto::Ipv4 => ip::parse_ipv4(cursor, layers, meta)?,
        NextNetworkProto::Ipv6 => ip::parse_ipv6(cursor, layers, meta)?,
        NextNetworkProto::Other(et) => {
            meta.top_protocol = ethertype_name(et).to_string();
            meta.info = format!("EtherType 0x{et:04x} ({} bytes)", cursor.remaining());
            meta.payload_span = Some(cursor.remaining_span());
            return Ok(());
        }
    };

    let Some((transport, mut l4_cursor)) = next_transport else {
        return Ok(());
    };

    match transport {
        TransportProtocol::Icmp => icmp::parse_icmpv4(&mut l4_cursor, layers, meta)?,
        TransportProtocol::Icmpv6 => icmp::parse_icmpv6(&mut l4_cursor, layers, meta)?,
        TransportProtocol::Tcp => {
            let mut app = transport::parse_tcp(&mut l4_cursor, layers, meta)?;
            parse_tcp_application(&mut app, layers, meta);
        }
        TransportProtocol::Udp => {
            let mut app = transport::parse_udp(&mut l4_cursor, layers, meta)?;
            parse_udp_application(&mut app, layers, meta);
        }
        TransportProtocol::Other(proto) => {
            meta.info = format!("IP Protocol {proto} ({} bytes)", l4_cursor.remaining());
            meta.payload_span = Some(l4_cursor.remaining_span());
        }
    }

    Ok(())
}

fn parse_udp_application<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) {
    if cursor.is_empty() {
        return;
    }
    let sport = meta.src_port.unwrap_or(0);
    let dport = meta.dst_port.unwrap_or(0);

    if sport == 53
        || dport == 53
        || sport == 5353
        || dport == 5353
        || sport == 5355
        || dport == 5355
    {
        let label = match (sport, dport) {
            (5353, _) | (_, 5353) => "MDNS",
            (5355, _) | (_, 5355) => "LLMNR",
            _ => "DNS",
        };
        if let Err(err) = dns::parse_dns(cursor, layers, meta, label) {
            meta.warnings.push(format!("{label} parse error: {err}"));
        }
    } else if (sport == 67 && dport == 68) || (sport == 68 && dport == 67) {
        if let Err(err) = dhcp::parse_dhcp(cursor, layers, meta) {
            meta.warnings.push(format!("DHCP parse error: {err}"));
        }
    } else if sport == 443 || dport == 443 {
        // QUIC / HTTP3 over UDP 443 carries encrypted payloads.
        meta.top_protocol = "QUIC".to_string();
        meta.is_encrypted = true;
        meta.info = format!(
            "{sport} -> {dport} QUIC Protected Payload ({} bytes)",
            cursor.remaining()
        );
    }
}

fn parse_tcp_application<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) {
    if cursor.is_empty() {
        return;
    }
    let sport = meta.src_port.unwrap_or(0);
    let dport = meta.dst_port.unwrap_or(0);

    if (sport == 53 || dport == 53) && cursor.remaining() >= 14 {
        let mut dns_tcp = *cursor;
        if let Ok((len, _)) = dns_tcp.read_u16_be("DNS-over-TCP length")
            && (len as usize) <= dns_tcp.remaining()
            && let Ok(mut framed) = dns_tcp.take_subslice(len as usize, "DNS-over-TCP body")
            && let Err(err) = dns::parse_dns(&mut framed, layers, meta, "DNS")
        {
            meta.warnings.push(format!("DNS/TCP parse error: {err}"));
        }
        return;
    }

    if tls::try_parse_tls(cursor, layers, meta) {
        return;
    }

    let _ = http::try_parse_http(cursor, layers, meta);
}

#[cfg(test)]
mod tests {
    use super::*;
    use netpulse_capture::LinkType;
    use std::net::IpAddr;

    fn make_raw(data: Vec<u8>) -> RawPacket {
        RawPacket {
            index: 1,
            timestamp_ns: 1_700_000_000_000_000_000,
            captured_len: data.len() as u32,
            original_len: data.len() as u32,
            link_type: LinkType::Ethernet,
            data,
        }
    }

    fn eth_ipv4_header(proto: u8, payload_len: u16) -> Vec<u8> {
        let mut pkt = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, // dst mac
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, // src mac
            0x08, 0x00, // EtherType IPv4
            // IPv4 20-byte header
            0x45, 0x00,
        ];
        let total = 20 + payload_len;
        pkt.extend_from_slice(&total.to_be_bytes());
        pkt.extend_from_slice(&[
            0x12, 0x34, // ID
            0x40, 0x00, // DF
            64, proto, // TTL, proto
            0x00, 0x00, // checksum
            192, 168, 1, 5, // src IP
            8, 8, 8, 8, // dst IP
        ]);
        pkt
    }

    #[test]
    fn parses_ethernet_ipv4_udp_dns_query() {
        let dns = vec![
            0xab, 0xcd, // tx id
            0x01, 0x00, // standard query RD=1
            0x00, 0x01, // 1 question
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // counts
            // example.com
            7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00,
            0x01, // QTYPE A
            0x00, 0x01, // QCLASS IN
        ];
        let mut pkt = eth_ipv4_header(17, (8 + dns.len()) as u16);
        pkt.extend_from_slice(&55123u16.to_be_bytes());
        pkt.extend_from_slice(&53u16.to_be_bytes());
        pkt.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&dns);

        let decoded = parse_packet(&make_raw(pkt));
        assert_eq!(decoded.metadata.top_protocol, "DNS");
        assert_eq!(
            decoded.metadata.src_ip,
            Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 5)))
        );
        assert_eq!(decoded.metadata.dst_port, Some(53));
        let dns_meta = decoded.metadata.dns.expect("dns parsed");
        assert_eq!(dns_meta.transaction_id, 0xabcd);
        assert_eq!(dns_meta.questions[0].name, "example.com");
        assert_eq!(dns_meta.questions[0].qtype, "A");
        assert_eq!(decoded.layers.len(), 4);
    }

    #[test]
    fn rejects_dns_pointer_loop_without_panicking() {
        let dns = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0,
            0x0c, // pointer directly back to offset 12 (infinite loop!)
            0x00, 0x01, 0x00, 0x01,
        ];
        let mut pkt = eth_ipv4_header(17, (8 + dns.len()) as u16);
        pkt.extend_from_slice(&12345u16.to_be_bytes());
        pkt.extend_from_slice(&53u16.to_be_bytes());
        pkt.extend_from_slice(&((8 + dns.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&dns);

        let decoded = parse_packet(&make_raw(pkt));
        assert!(!decoded.metadata.warnings.is_empty());
    }

    #[test]
    fn parses_tls_client_hello_sni_and_labels_app_data_encrypted() {
        // Construct minimal ClientHello with SNI = "api.github.com" + supported_versions = TLS 1.3
        let sni_host = b"api.github.com";
        let mut sni_ext = Vec::new();
        let entry_len = (3 + sni_host.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(entry_len + 2).to_be_bytes());
        sni_ext.extend_from_slice(&entry_len.to_be_bytes());
        sni_ext.push(0); // host_name
        sni_ext.extend_from_slice(&(sni_host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_host);

        let mut sv_ext = Vec::new();
        sv_ext.extend_from_slice(&0x002bu16.to_be_bytes());
        sv_ext.extend_from_slice(&3u16.to_be_bytes());
        sv_ext.push(2);
        sv_ext.extend_from_slice(&0x0304u16.to_be_bytes());

        let mut exts = Vec::new();
        exts.extend_from_slice(&sni_ext);
        exts.extend_from_slice(&sv_ext);

        let mut ch_body = Vec::new();
        ch_body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy TLS 1.2
        ch_body.extend_from_slice(&[0xaa; 32]); // random
        ch_body.push(0); // session id len
        ch_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        ch_body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        ch_body.push(1); // compression len
        ch_body.push(0);
        ch_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch_body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(1); // ClientHello
        let hs_len = ch_body.len();
        hs.push(((hs_len >> 16) & 0xff) as u8);
        hs.push(((hs_len >> 8) & 0xff) as u8);
        hs.push((hs_len & 0xff) as u8);
        hs.extend_from_slice(&ch_body);

        let mut tls_rec = Vec::new();
        tls_rec.push(22); // Handshake
        tls_rec.extend_from_slice(&0x0301u16.to_be_bytes());
        tls_rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        tls_rec.extend_from_slice(&hs);

        let mut pkt = eth_ipv4_header(6, (20 + tls_rec.len()) as u16);
        pkt.extend_from_slice(&50000u16.to_be_bytes());
        pkt.extend_from_slice(&443u16.to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&0x5018u16.to_be_bytes()); // doff=5, PSH+ACK
        pkt.extend_from_slice(&64240u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&tls_rec);

        let decoded = parse_packet(&make_raw(pkt));
        let tls = decoded.metadata.tls.expect("tls parsed");
        assert_eq!(tls.sni.as_deref(), Some("api.github.com"));
        assert_eq!(
            tls.negotiated_or_offered_version.as_deref(),
            Some("TLSv1.3")
        );
        assert!(!decoded.metadata.is_encrypted);

        // Now test Application Data (23) -> explicitly labeled encrypted.
        let app_rec = vec![23, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];
        let mut pkt2 = eth_ipv4_header(6, (20 + app_rec.len()) as u16);
        pkt2.extend_from_slice(&50000u16.to_be_bytes());
        pkt2.extend_from_slice(&443u16.to_be_bytes());
        pkt2.extend_from_slice(&1u32.to_be_bytes());
        pkt2.extend_from_slice(&1u32.to_be_bytes());
        pkt2.extend_from_slice(&0x5018u16.to_be_bytes());
        pkt2.extend_from_slice(&64240u16.to_be_bytes());
        pkt2.extend_from_slice(&0u16.to_be_bytes());
        pkt2.extend_from_slice(&0u16.to_be_bytes());
        pkt2.extend_from_slice(&app_rec);

        let decoded2 = parse_packet(&make_raw(pkt2));
        assert!(decoded2.metadata.is_encrypted);
        assert!(decoded2.metadata.info.contains("Encrypted"));
    }

    #[test]
    fn handles_truncated_and_empty_packets_safely() {
        for len in 0..=25 {
            let data = vec![0x45u8; len];
            let decoded = parse_packet(&make_raw(data));
            assert_eq!(decoded.raw_len, len);
        }
    }

    #[test]
    fn parses_arp_request_and_populates_summary() {
        let mut pkt = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // broadcast
            0x02, 0x00, 0x00, 0x00, 0x00, 0x01, // sender mac
            0x08, 0x06, // ARP
        ];
        pkt.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
        pkt.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
        pkt.push(6);
        pkt.push(4);
        pkt.extend_from_slice(&1u16.to_be_bytes()); // Request
        pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        pkt.extend_from_slice(&[192, 168, 1, 5]);
        pkt.extend_from_slice(&[0x00; 6]);
        pkt.extend_from_slice(&[192, 168, 1, 1]);

        let decoded = parse_packet(&make_raw(pkt));
        assert_eq!(decoded.metadata.top_protocol, "ARP");
        let arp = decoded.metadata.arp.expect("arp");
        assert!(arp.operation.starts_with("Request"));
        assert_eq!(
            arp.target_ip,
            Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 168, 1, 1)))
        );
    }

    #[test]
    fn parses_ipv6_icmpv6_echo_and_raw_ip_link_type() {
        let mut v6 = vec![
            0x60, 0x00, 0x00, 0x00, // version=6
            0x00, 0x08, // payload len = 8
            58,   // next header = ICMPv6
            64,   // hop limit
        ];
        v6.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        // ICMPv6 Echo Request
        v6.extend_from_slice(&[128, 0, 0, 0, 0x00, 0x2a, 0x00, 0x01]);

        let raw = RawPacket {
            index: 2,
            timestamp_ns: 1_700_000_000_000_000_000,
            captured_len: v6.len() as u32,
            original_len: v6.len() as u32,
            link_type: LinkType::RawIp,
            data: v6,
        };
        let decoded = parse_packet(&raw);
        assert_eq!(decoded.metadata.top_protocol, "ICMPv6");
        assert!(decoded.metadata.info.contains("Echo (ping) request"));
        assert!(decoded.metadata.info.contains("seq=1"));
    }

    #[test]
    fn parses_cleartext_http_and_redacts_sensitive_headers() {
        let http = b"GET /status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer secret-token\r\nCookie: sid=xyz\r\n\r\n";
        let mut pkt = eth_ipv4_header(6, (20 + http.len()) as u16);
        pkt.extend_from_slice(&51000u16.to_be_bytes());
        pkt.extend_from_slice(&80u16.to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&0x5018u16.to_be_bytes());
        pkt.extend_from_slice(&65535u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(http);

        let decoded = parse_packet(&make_raw(pkt));
        assert_eq!(decoded.metadata.top_protocol, "HTTP");
        assert!(!decoded.metadata.is_encrypted);
        let http_layer = decoded.layers.last().expect("http layer");
        let auth = http_layer
            .fields
            .iter()
            .find(|f| f.name == "Authorization")
            .expect("auth field");
        assert_eq!(auth.value, "[REDACTED]");
        let cookie = http_layer
            .fields
            .iter()
            .find(|f| f.name == "Cookie")
            .expect("cookie field");
        assert_eq!(cookie.value, "[REDACTED]");
    }

    #[test]
    fn parses_dhcp_discover_with_hostname_and_mac() {
        let mut dhcp = vec![0u8; 240];
        dhcp[0] = 1; // Boot Request
        dhcp[1] = 1; // Ethernet
        dhcp[2] = 6; // HLEN
        dhcp[28..34].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11]); // CHADDR
        dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]); // magic cookie
        // Option 53: DHCP Discover (1)
        dhcp.extend_from_slice(&[53, 1, 1]);
        // Option 12: Host Name "Phone-Test"
        dhcp.push(12);
        dhcp.push(10);
        dhcp.extend_from_slice(b"Phone-Test");
        dhcp.push(255); // End

        let mut pkt = eth_ipv4_header(17, (8 + dhcp.len()) as u16);
        pkt.extend_from_slice(&68u16.to_be_bytes());
        pkt.extend_from_slice(&67u16.to_be_bytes());
        pkt.extend_from_slice(&((8 + dhcp.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&dhcp);

        let decoded = parse_packet(&make_raw(pkt));
        assert_eq!(decoded.metadata.top_protocol, "DHCP");
        let d = decoded.metadata.dhcp.expect("dhcp");
        assert_eq!(d.message_type, "Discover");
        assert_eq!(d.hostname.as_deref(), Some("Phone-Test"));
        assert_eq!(d.client_mac, Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11]));
    }
}
