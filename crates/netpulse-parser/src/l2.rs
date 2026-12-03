use crate::cursor::{ByteCursor, ParseError};
use crate::model::{
    ArpSummary, DecodedField, FieldSpan, ParsedMetadata, ProtocolLayer, format_mac,
};
use netpulse_capture::LinkType;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextNetworkProto {
    Ipv4,
    Ipv6,
    Arp,
    Other(u16),
}

pub fn parse_link_layer<'a>(
    link_type: LinkType,
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<Option<NextNetworkProto>, ParseError> {
    match link_type {
        LinkType::Ethernet => parse_ethernet(cursor, layers, meta).map(Some),
        LinkType::NullLoopback => parse_null_loopback(cursor, layers, meta).map(Some),
        LinkType::RawIp => parse_raw_ip(cursor, layers, meta).map(Some),
        LinkType::LinuxSll => parse_linux_sll(cursor, layers, meta).map(Some),
        LinkType::LinuxSll2 => parse_linux_sll2(cursor, layers, meta).map(Some),
        LinkType::Unknown(dlt) => {
            meta.warnings
                .push(format!("Unsupported data link type (DLT {dlt})"));
            meta.top_protocol = format!("DLT({dlt})");
            meta.info = format!("Unsupported link encapsulation DLT {dlt}");
            meta.payload_span = Some(cursor.remaining_span());
            Ok(None)
        }
    }
}

fn parse_ethernet<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<NextNetworkProto, ParseError> {
    let layer_start = cursor.offset();
    let (dst_mac, dst_span) = cursor.read_array::<6>("Ethernet destination MAC")?;
    let (src_mac, src_span) = cursor.read_array::<6>("Ethernet source MAC")?;
    let (mut ethertype, mut type_span) = cursor.read_u16_be("Ethernet EtherType")?;

    meta.dst_mac = Some(dst_mac);
    meta.src_mac = Some(src_mac);

    let mut fields = vec![
        DecodedField::new("Destination", format_mac(dst_mac), Some(dst_span)),
        DecodedField::new("Source", format_mac(src_mac), Some(src_span)),
        DecodedField::new(
            "Type",
            format!("{} (0x{:04x})", ethertype_name(ethertype), ethertype),
            Some(type_span),
        ),
    ];

    // Handle up to 2 IEEE 802.1Q / 802.1ad VLAN tags cleanly.
    for _ in 0..2 {
        if ethertype != 0x8100 && ethertype != 0x88a8 {
            break;
        }
        let vlan_start = cursor.offset();
        let (tci, tci_span) = cursor.read_u16_be("VLAN TCI")?;
        let (inner_type, inner_span) = cursor.read_u16_be("VLAN encapsulated EtherType")?;
        let vlan_id = tci & 0x0fff;
        let pcp = (tci >> 13) & 0x07;
        fields.push(DecodedField::with_children(
            "802.1Q Virtual LAN",
            format!("ID={vlan_id}, Priority={pcp}"),
            Some(FieldSpan::new(vlan_start, inner_span.end)),
            vec![
                DecodedField::new("VLAN ID", vlan_id.to_string(), Some(tci_span)),
                DecodedField::new(
                    "Inner Type",
                    format!("{} (0x{:04x})", ethertype_name(inner_type), inner_type),
                    Some(inner_span),
                ),
            ],
        ));
        ethertype = inner_type;
        type_span = inner_span;
    }

    let _ = type_span;
    let layer_end = cursor.offset();
    layers.push(ProtocolLayer {
        name: "Ethernet II".to_string(),
        short_name: "ETH".to_string(),
        summary: format!("Src: {}, Dst: {}", format_mac(src_mac), format_mac(dst_mac)),
        span: FieldSpan::new(layer_start, layer_end),
        fields,
    });

    Ok(map_ethertype(ethertype))
}

fn parse_null_loopback<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<NextNetworkProto, ParseError> {
    let (raw, span) = cursor.read_array::<4>("Null/Loopback family")?;
    // Npcap/Windows & BSD write host-endian AF_INET=2, AF_INET6=23/24/28/30, or big-endian.
    let le = u32::from_le_bytes(raw);
    let be = u32::from_be_bytes(raw);
    let family = if le <= 64 { le } else { be };

    let next = match family {
        2 => NextNetworkProto::Ipv4,
        23 | 24 | 28 | 30 => NextNetworkProto::Ipv6,
        _ => {
            meta.warnings
                .push(format!("Unknown Null/Loopback address family {family}"));
            NextNetworkProto::Other(family as u16)
        }
    };

    layers.push(ProtocolLayer {
        name: "Null/Loopback".to_string(),
        short_name: "LOOP".to_string(),
        summary: format!("Family: {family}"),
        span,
        fields: vec![DecodedField::new(
            "Family",
            format!("{family} ({:?})", next),
            Some(span),
        )],
    });

    Ok(next)
}

fn parse_raw_ip<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<NextNetworkProto, ParseError> {
    let slice = cursor.remaining_slice();
    if slice.is_empty() {
        return Err(ParseError::Truncated {
            context: "Raw IP version nibble",
            needed: 1,
            available: 0,
            offset: cursor.offset(),
        });
    }
    let version = slice[0] >> 4;
    let span = FieldSpan::new(cursor.offset(), cursor.offset() + 1);
    layers.push(ProtocolLayer {
        name: "Raw IP Encapsulation".to_string(),
        short_name: "RAW".to_string(),
        summary: format!("IPv{version}"),
        span,
        fields: vec![DecodedField::new(
            "Detected Version",
            format!("IPv{version}"),
            Some(span),
        )],
    });
    match version {
        4 => Ok(NextNetworkProto::Ipv4),
        6 => Ok(NextNetworkProto::Ipv6),
        other => {
            meta.warnings
                .push(format!("Unexpected Raw IP version nibble {other}"));
            Ok(NextNetworkProto::Other(other as u16))
        }
    }
}

fn parse_linux_sll<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<NextNetworkProto, ParseError> {
    let start = cursor.offset();
    let (pkt_type, pkt_type_span) = cursor.read_u16_be("SLL packet type")?;
    let (_arphrd, _) = cursor.read_u16_be("SLL ARPHRD type")?;
    let (addr_len, _) = cursor.read_u16_be("SLL address length")?;
    let (addr_bytes, addr_span) = cursor.read_array::<8>("SLL link address")?;
    let (proto, proto_span) = cursor.read_u16_be("SLL protocol")?;
    let end = cursor.offset();

    if addr_len == 6 {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&addr_bytes[..6]);
        meta.src_mac = Some(mac);
    }

    layers.push(ProtocolLayer {
        name: "Linux Cooked Capture v1".to_string(),
        short_name: "SLL".to_string(),
        summary: format!("Proto: {} (0x{:04x})", ethertype_name(proto), proto),
        span: FieldSpan::new(start, end),
        fields: vec![
            DecodedField::new("Packet Type", pkt_type.to_string(), Some(pkt_type_span)),
            DecodedField::new(
                "Source Address",
                hex_colon(&addr_bytes[..(addr_len as usize).min(8)]),
                Some(addr_span),
            ),
            DecodedField::new(
                "Protocol",
                format!("{} (0x{:04x})", ethertype_name(proto), proto),
                Some(proto_span),
            ),
        ],
    });
    Ok(map_ethertype(proto))
}

fn parse_linux_sll2<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<NextNetworkProto, ParseError> {
    let start = cursor.offset();
    let (proto, proto_span) = cursor.read_u16_be("SLL2 protocol")?;
    let _ = cursor.skip(2, "SLL2 reserved")?;
    let (iface_idx, _) = cursor.read_u32_be("SLL2 interface index")?;
    let (_arphrd, _) = cursor.read_u16_be("SLL2 ARPHRD")?;
    let (pkt_type, _) = cursor.read_u8("SLL2 packet type")?;
    let (addr_len, _) = cursor.read_u8("SLL2 address length")?;
    let (addr_bytes, addr_span) = cursor.read_array::<8>("SLL2 link address")?;
    let end = cursor.offset();

    if addr_len == 6 {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&addr_bytes[..6]);
        meta.src_mac = Some(mac);
    }

    layers.push(ProtocolLayer {
        name: "Linux Cooked Capture v2".to_string(),
        short_name: "SLL2".to_string(),
        summary: format!("IfIndex={iface_idx}, Type={pkt_type}"),
        span: FieldSpan::new(start, end),
        fields: vec![
            DecodedField::new(
                "Protocol",
                format!("{} (0x{:04x})", ethertype_name(proto), proto),
                Some(proto_span),
            ),
            DecodedField::new(
                "Source Address",
                hex_colon(&addr_bytes[..(addr_len as usize).min(8)]),
                Some(addr_span),
            ),
        ],
    });
    Ok(map_ethertype(proto))
}

/// Parse Address Resolution Protocol (ARP, RFC 826).
pub fn parse_arp<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<(), ParseError> {
    let start = cursor.offset();
    let (htype, htype_span) = cursor.read_u16_be("ARP hardware type")?;
    let (ptype, ptype_span) = cursor.read_u16_be("ARP protocol type")?;
    let (hlen, hlen_span) = cursor.read_u8("ARP hardware size")?;
    let (plen, plen_span) = cursor.read_u8("ARP protocol size")?;
    let (oper, oper_span) = cursor.read_u16_be("ARP opcode")?;

    let op_str = match oper {
        1 => "Request (1)",
        2 => "Reply (2)",
        3 => "RARP Request (3)",
        4 => "RARP Reply (4)",
        _ => "Unknown",
    };

    let (sha_bytes, sha_span) = cursor.read_slice(hlen as usize, "ARP sender hardware addr")?;
    let (spa_bytes, spa_span) = cursor.read_slice(plen as usize, "ARP sender protocol addr")?;
    let (tha_bytes, tha_span) = cursor.read_slice(hlen as usize, "ARP target hardware addr")?;
    let (tpa_bytes, tpa_span) = cursor.read_slice(plen as usize, "ARP target protocol addr")?;
    let end = cursor.offset();

    let sender_mac = <[u8; 6]>::try_from(sha_bytes).ok();
    let target_mac = <[u8; 6]>::try_from(tha_bytes).ok();
    let sender_ip = <[u8; 4]>::try_from(spa_bytes)
        .ok()
        .map(|b| IpAddr::V4(Ipv4Addr::from(b)));
    let target_ip = <[u8; 4]>::try_from(tpa_bytes)
        .ok()
        .map(|b| IpAddr::V4(Ipv4Addr::from(b)));

    meta.src_ip = sender_ip;
    meta.dst_ip = target_ip;
    meta.top_protocol = "ARP".to_string();

    let info = match (oper, sender_ip, sender_mac, target_ip) {
        (1, Some(sip), _, Some(tip)) => format!("Who has {tip}? Tell {sip}"),
        (2, Some(sip), Some(smac), _) => format!("{sip} is at {}", format_mac(smac)),
        _ => format!("ARP {op_str}"),
    };
    meta.info = info.clone();
    meta.arp = Some(ArpSummary {
        operation: op_str.to_string(),
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    });

    layers.push(ProtocolLayer {
        name: "Address Resolution Protocol".to_string(),
        short_name: "ARP".to_string(),
        summary: info,
        span: FieldSpan::new(start, end),
        fields: vec![
            DecodedField::new("Hardware Type", htype.to_string(), Some(htype_span)),
            DecodedField::new(
                "Protocol Type",
                format!("0x{:04x}", ptype),
                Some(ptype_span),
            ),
            DecodedField::new("Hardware Size", hlen.to_string(), Some(hlen_span)),
            DecodedField::new("Protocol Size", plen.to_string(), Some(plen_span)),
            DecodedField::new("Opcode", op_str, Some(oper_span)),
            DecodedField::new(
                "Sender MAC",
                sender_mac
                    .map(format_mac)
                    .unwrap_or_else(|| hex_colon(sha_bytes)),
                Some(sha_span),
            ),
            DecodedField::new(
                "Sender IP",
                sender_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| hex_colon(spa_bytes)),
                Some(spa_span),
            ),
            DecodedField::new(
                "Target MAC",
                target_mac
                    .map(format_mac)
                    .unwrap_or_else(|| hex_colon(tha_bytes)),
                Some(tha_span),
            ),
            DecodedField::new(
                "Target IP",
                target_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| hex_colon(tpa_bytes)),
                Some(tpa_span),
            ),
        ],
    });
    Ok(())
}

fn map_ethertype(et: u16) -> NextNetworkProto {
    match et {
        0x0800 => NextNetworkProto::Ipv4,
        0x86dd => NextNetworkProto::Ipv6,
        0x0806 => NextNetworkProto::Arp,
        other => NextNetworkProto::Other(other),
    }
}

pub fn ethertype_name(et: u16) -> &'static str {
    match et {
        0x0800 => "IPv4",
        0x0806 => "ARP",
        0x8100 => "802.1Q VLAN",
        0x86dd => "IPv6",
        0x88a8 => "802.1ad QinQ",
        0x88cc => "LLDP",
        0x888e => "802.1X EAPOL",
        _ => "Unknown",
    }
}

fn hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}
