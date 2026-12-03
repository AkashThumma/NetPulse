use crate::cursor::{ByteCursor, ParseError};
use crate::model::{
    DecodedField, DhcpSummary, FieldSpan, ParsedMetadata, ProtocolLayer, format_mac,
};
use std::net::{IpAddr, Ipv4Addr};

pub fn parse_dhcp<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<(), ParseError> {
    let start = cursor.offset();
    if cursor.remaining() < 240 {
        return Err(ParseError::Truncated {
            context: "DHCP fixed header",
            needed: 240,
            available: cursor.remaining(),
            offset: start,
        });
    }

    let (op, op_span) = cursor.read_u8("DHCP op")?;
    let (_htype, _) = cursor.read_u8("DHCP htype")?;
    let (hlen, _) = cursor.read_u8("DHCP hlen")?;
    let (_hops, _) = cursor.read_u8("DHCP hops")?;
    let (xid, xid_span) = cursor.read_u32_be("DHCP xid")?;
    let (_secs, _) = cursor.read_u16_be("DHCP secs")?;
    let (_flags, _) = cursor.read_u16_be("DHCP flags")?;
    let (ciaddr_b, _) = cursor.read_array::<4>("DHCP ciaddr")?;
    let (yiaddr_b, yi_span) = cursor.read_array::<4>("DHCP yiaddr")?;
    let (_siaddr_b, _) = cursor.read_array::<4>("DHCP siaddr")?;
    let (_giaddr_b, _) = cursor.read_array::<4>("DHCP giaddr")?;
    let (chaddr_b, ch_span) = cursor.read_array::<16>("DHCP chaddr")?;
    let _ = cursor.skip(192, "DHCP sname/file")?;
    let (cookie, cookie_span) = cursor.read_array::<4>("DHCP magic cookie")?;
    if cookie != [99, 130, 83, 99] {
        return Err(ParseError::Malformed("Invalid DHCP magic cookie".into()));
    }

    let client_mac = (hlen == 6).then(|| {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&chaddr_b[..6]);
        mac
    });
    let your_ip = Ipv4Addr::from(yiaddr_b);
    let client_ip = Ipv4Addr::from(ciaddr_b);

    let mut message_type = if op == 1 {
        "Request".to_string()
    } else {
        "Reply".to_string()
    };
    let mut hostname = None;
    let mut requested_ip = None;

    let mut fields = vec![
        DecodedField::new(
            "Message Op",
            if op == 1 {
                "Boot Request (1)"
            } else {
                "Boot Reply (2)"
            },
            Some(op_span),
        ),
        DecodedField::new("Transaction ID", format!("0x{xid:08x}"), Some(xid_span)),
        DecodedField::new("Your IP (yiaddr)", your_ip.to_string(), Some(yi_span)),
        DecodedField::new("Magic Cookie", "0x63825363 (DHCP)", Some(cookie_span)),
    ];
    if let Some(mac) = client_mac {
        fields.push(DecodedField::new(
            "Client MAC",
            format_mac(mac),
            Some(FieldSpan::new(ch_span.start, ch_span.start + 6)),
        ));
    }

    while cursor.remaining() >= 1 {
        let (opt_code, _) = cursor.read_u8("DHCP option code")?;
        if opt_code == 255 {
            break;
        }
        if opt_code == 0 {
            continue;
        }
        if cursor.remaining() < 1 {
            break;
        }
        let (opt_len, _) = cursor.read_u8("DHCP option len")?;
        let opt_start = cursor.offset();
        let actual_len = (opt_len as usize).min(cursor.remaining());
        let (val, val_span) = cursor.read_slice(actual_len, "DHCP option value")?;
        match opt_code {
            53 if !val.is_empty() => {
                message_type = match val[0] {
                    1 => "Discover",
                    2 => "Offer",
                    3 => "Request",
                    4 => "Decline",
                    5 => "ACK",
                    6 => "NAK",
                    7 => "Release",
                    8 => "Inform",
                    _ => "Other",
                }
                .to_string();
                fields.push(DecodedField::new(
                    "Option 53: Message Type",
                    message_type.clone(),
                    Some(FieldSpan::new(opt_start.saturating_sub(2), val_span.end)),
                ));
            }
            12 if !val.is_empty() => {
                let h = String::from_utf8_lossy(val)
                    .trim_end_matches('\0')
                    .to_string();
                hostname = Some(h.clone());
                fields.push(DecodedField::new("Option 12: Host Name", h, Some(val_span)));
            }
            50 if val.len() == 4 => {
                let ip = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
                requested_ip = Some(IpAddr::V4(ip));
                fields.push(DecodedField::new(
                    "Option 50: Requested IP",
                    ip.to_string(),
                    Some(val_span),
                ));
            }
            _ => {}
        }
    }

    let summary_ip = requested_ip
        .or_else(|| (!your_ip.is_unspecified()).then_some(IpAddr::V4(your_ip)))
        .or_else(|| (!client_ip.is_unspecified()).then_some(IpAddr::V4(client_ip)));

    let info = match (&hostname, summary_ip) {
        (Some(h), Some(ip)) => format!("DHCP {message_type} ({h}, {ip})"),
        (Some(h), None) => format!("DHCP {message_type} ({h})"),
        (None, Some(ip)) => format!("DHCP {message_type} ({ip})"),
        (None, None) => format!("DHCP {message_type} xid=0x{xid:08x}"),
    };

    meta.top_protocol = "DHCP".to_string();
    meta.info = info.clone();
    meta.dhcp = Some(DhcpSummary {
        message_type,
        client_mac,
        client_ip: summary_ip,
        hostname,
    });

    layers.push(ProtocolLayer {
        name: "Dynamic Host Configuration Protocol".to_string(),
        short_name: "DHCP".to_string(),
        summary: info,
        span: FieldSpan::new(start, cursor.offset()),
        fields,
    });
    Ok(())
}
