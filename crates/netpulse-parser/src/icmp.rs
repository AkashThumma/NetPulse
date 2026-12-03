use crate::cursor::{ByteCursor, ParseError};
use crate::model::{DecodedField, FieldSpan, ParsedMetadata, ProtocolLayer};
use std::net::Ipv6Addr;

pub fn parse_icmpv4<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<(), ParseError> {
    let start = cursor.offset();
    let (icmp_type, type_span) = cursor.read_u8("ICMP type")?;
    let (code, code_span) = cursor.read_u8("ICMP code")?;
    let (checksum, csum_span) = cursor.read_u16_be("ICMP checksum")?;
    let (rest, rest_span) = cursor.read_array::<4>("ICMP header body")?;
    let end = cursor.offset();

    let desc = match icmp_type {
        0 => "Echo (ping) reply",
        3 => match code {
            0 => "Destination network unreachable",
            1 => "Destination host unreachable",
            2 => "Destination protocol unreachable",
            3 => "Destination port unreachable",
            4 => "Fragmentation needed and DF set",
            _ => "Destination unreachable",
        },
        5 => "Redirect",
        8 => "Echo (ping) request",
        11 => "Time exceeded",
        _ => "Other ICMPv4",
    };

    let mut fields = vec![
        DecodedField::new("Type", format!("{icmp_type} ({desc})"), Some(type_span)),
        DecodedField::new("Code", code.to_string(), Some(code_span)),
        DecodedField::new("Checksum", format!("0x{checksum:04x}"), Some(csum_span)),
    ];

    let info = if icmp_type == 0 || icmp_type == 8 {
        let id = u16::from_be_bytes([rest[0], rest[1]]);
        let seq = u16::from_be_bytes([rest[2], rest[3]]);
        fields.push(DecodedField::new(
            "Identifier",
            format!("0x{id:04x} ({id})"),
            Some(FieldSpan::new(rest_span.start, rest_span.start + 2)),
        ));
        fields.push(DecodedField::new(
            "Sequence Number",
            seq.to_string(),
            Some(FieldSpan::new(rest_span.start + 2, rest_span.end)),
        ));
        format!("{desc} id=0x{id:04x}, seq={seq}")
    } else {
        fields.push(DecodedField::new(
            "Header Data",
            format!("{:02x?}", rest),
            Some(rest_span),
        ));
        format!("{desc} (type={icmp_type}, code={code})")
    };

    if !cursor.is_empty() {
        meta.payload_span = Some(cursor.remaining_span());
        fields.push(DecodedField::new(
            "Data",
            format!("{} bytes", cursor.remaining()),
            meta.payload_span,
        ));
    }

    meta.top_protocol = "ICMP".to_string();
    meta.info = info.clone();
    layers.push(ProtocolLayer {
        name: "Internet Control Message Protocol".to_string(),
        short_name: "ICMP".to_string(),
        summary: info,
        span: FieldSpan::new(start, end),
        fields,
    });
    Ok(())
}

pub fn parse_icmpv6<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<(), ParseError> {
    let start = cursor.offset();
    let (icmp_type, type_span) = cursor.read_u8("ICMPv6 type")?;
    let (code, code_span) = cursor.read_u8("ICMPv6 code")?;
    let (checksum, csum_span) = cursor.read_u16_be("ICMPv6 checksum")?;
    let (rest, rest_span) = cursor.read_array::<4>("ICMPv6 header body")?;

    let desc = match icmp_type {
        1 => "Destination Unreachable",
        2 => "Packet Too Big",
        3 => "Time Exceeded",
        128 => "Echo (ping) request",
        129 => "Echo (ping) reply",
        133 => "Router Solicitation",
        134 => "Router Advertisement",
        135 => "Neighbor Solicitation",
        136 => "Neighbor Advertisement",
        _ => "ICMPv6 Message",
    };

    let mut fields = vec![
        DecodedField::new("Type", format!("{icmp_type} ({desc})"), Some(type_span)),
        DecodedField::new("Code", code.to_string(), Some(code_span)),
        DecodedField::new("Checksum", format!("0x{checksum:04x}"), Some(csum_span)),
    ];

    let mut info = format!("{desc} (type={icmp_type}, code={code})");
    if icmp_type == 128 || icmp_type == 129 {
        let id = u16::from_be_bytes([rest[0], rest[1]]);
        let seq = u16::from_be_bytes([rest[2], rest[3]]);
        fields.push(DecodedField::new(
            "Identifier",
            format!("0x{id:04x} ({id})"),
            Some(FieldSpan::new(rest_span.start, rest_span.start + 2)),
        ));
        fields.push(DecodedField::new(
            "Sequence Number",
            seq.to_string(),
            Some(FieldSpan::new(rest_span.start + 2, rest_span.end)),
        ));
        info = format!("{desc} id=0x{id:04x}, seq={seq}");
    } else if (icmp_type == 135 || icmp_type == 136) && cursor.remaining() >= 16 {
        let (target_bytes, target_span) = cursor.read_array::<16>("ICMPv6 target address")?;
        let target = Ipv6Addr::from(target_bytes);
        fields.push(DecodedField::new(
            "Target Address",
            target.to_string(),
            Some(target_span),
        ));
        info = format!("{desc} for {target}");
    }

    let end = cursor.offset();
    if !cursor.is_empty() {
        meta.payload_span = Some(cursor.remaining_span());
    }

    meta.top_protocol = "ICMPv6".to_string();
    meta.info = info.clone();
    layers.push(ProtocolLayer {
        name: "Internet Control Message Protocol v6".to_string(),
        short_name: "ICMPv6".to_string(),
        summary: info,
        span: FieldSpan::new(start, end),
        fields,
    });
    Ok(())
}
