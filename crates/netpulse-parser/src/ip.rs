use crate::cursor::{ByteCursor, ParseError};
use crate::model::{DecodedField, FieldSpan, ParsedMetadata, ProtocolLayer, TransportProtocol};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn parse_ipv4<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<Option<(TransportProtocol, ByteCursor<'a>)>, ParseError> {
    let start = cursor.offset();
    let (ver_ihl, ver_ihl_span) = cursor.read_u8("IPv4 version/IHL")?;
    let version = ver_ihl >> 4;
    let ihl_words = ver_ihl & 0x0f;
    if version != 4 {
        return Err(ParseError::Malformed(format!(
            "Expected IPv4 version 4, got {version}"
        )));
    }
    let header_len = (ihl_words as usize) * 4;
    if header_len < 20 {
        return Err(ParseError::Malformed(format!(
            "Invalid IPv4 IHL {ihl_words} ({header_len} bytes < 20)"
        )));
    }

    let (dscp_ecn, dscp_span) = cursor.read_u8("IPv4 DSCP/ECN")?;
    let (total_len, total_len_span) = cursor.read_u16_be("IPv4 total length")?;
    let (ident, ident_span) = cursor.read_u16_be("IPv4 identification")?;
    let (flags_frag, flags_span) = cursor.read_u16_be("IPv4 flags/fragment offset")?;
    let (ttl, ttl_span) = cursor.read_u8("IPv4 TTL")?;
    let (proto, proto_span) = cursor.read_u8("IPv4 protocol")?;
    let (checksum, csum_span) = cursor.read_u16_be("IPv4 header checksum")?;
    let (src_bytes, src_span) = cursor.read_array::<4>("IPv4 source address")?;
    let (dst_bytes, dst_span) = cursor.read_array::<4>("IPv4 destination address")?;

    let options_len = header_len - 20;
    let mut options_field = None;
    if options_len > 0 {
        let (opt_bytes, opt_span) = cursor.read_slice(options_len, "IPv4 options")?;
        options_field = Some(DecodedField::new(
            "Options",
            format!("{} bytes", opt_bytes.len()),
            Some(opt_span),
        ));
    }
    let end = cursor.offset();

    let src_ip = Ipv4Addr::from(src_bytes);
    let dst_ip = Ipv4Addr::from(dst_bytes);
    let transport = map_ip_proto(proto);

    meta.src_ip = Some(IpAddr::V4(src_ip));
    meta.dst_ip = Some(IpAddr::V4(dst_ip));
    meta.transport = Some(transport);
    meta.top_protocol = transport.to_string();

    let df = (flags_frag & 0x4000) != 0;
    let mf = (flags_frag & 0x2000) != 0;
    let frag_offset = (flags_frag & 0x1fff) * 8;

    let mut fields = vec![
        DecodedField::new(
            "Version / Header Length",
            format!("IPv4, {header_len} bytes (IHL={ihl_words})"),
            Some(ver_ihl_span),
        ),
        DecodedField::new(
            "Differentiated Services",
            format!("DSCP={}, ECN={}", dscp_ecn >> 2, dscp_ecn & 0x03),
            Some(dscp_span),
        ),
        DecodedField::new("Total Length", total_len.to_string(), Some(total_len_span)),
        DecodedField::new(
            "Identification",
            format!("0x{ident:04x} ({ident})"),
            Some(ident_span),
        ),
        DecodedField::new(
            "Flags / Fragment Offset",
            format!("DF={df}, MF={mf}, Offset={frag_offset}"),
            Some(flags_span),
        ),
        DecodedField::new("Time to Live", ttl.to_string(), Some(ttl_span)),
        DecodedField::new(
            "Protocol",
            format!("{transport} ({proto})"),
            Some(proto_span),
        ),
        DecodedField::new(
            "Header Checksum",
            format!("0x{checksum:04x}"),
            Some(csum_span),
        ),
        DecodedField::new("Source Address", src_ip.to_string(), Some(src_span)),
        DecodedField::new("Destination Address", dst_ip.to_string(), Some(dst_span)),
    ];
    if let Some(opt) = options_field {
        fields.push(opt);
    }

    layers.push(ProtocolLayer {
        name: "Internet Protocol Version 4".to_string(),
        short_name: "IPv4".to_string(),
        summary: format!("Src: {src_ip}, Dst: {dst_ip}, Proto: {transport}"),
        span: FieldSpan::new(start, end),
        fields,
    });

    if (total_len as usize) < header_len {
        meta.warnings.push(format!(
            "IPv4 total length ({total_len}) smaller than header length ({header_len})"
        ));
        return Ok(None);
    }

    let declared_payload = (total_len as usize) - header_len;
    if declared_payload > cursor.remaining() {
        meta.warnings.push(format!(
            "IPv4 payload truncated: declared {declared_payload} bytes, captured {}",
            cursor.remaining()
        ));
    }

    // Non-first IP fragments do not start with a transport header.
    if frag_offset > 0 {
        meta.info = format!("IPv4 fragment offset={frag_offset} proto={transport}");
        meta.payload_span = Some(cursor.bounded_tail(declared_payload).remaining_span());
        return Ok(None);
    }

    let payload_cursor = cursor.bounded_tail(declared_payload);
    Ok(Some((transport, payload_cursor)))
}

pub fn parse_ipv6<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<Option<(TransportProtocol, ByteCursor<'a>)>, ParseError> {
    let start = cursor.offset();
    let (v_tc_fl, v_span) = cursor.read_u32_be("IPv6 version/TC/flow")?;
    let version = (v_tc_fl >> 28) as u8;
    if version != 6 {
        return Err(ParseError::Malformed(format!(
            "Expected IPv6 version 6, got {version}"
        )));
    }
    let traffic_class = ((v_tc_fl >> 20) & 0xff) as u8;
    let flow_label = v_tc_fl & 0x000f_ffff;

    let (payload_len, plen_span) = cursor.read_u16_be("IPv6 payload length")?;
    let (mut next_hdr, nh_span) = cursor.read_u8("IPv6 next header")?;
    let (hop_limit, hl_span) = cursor.read_u8("IPv6 hop limit")?;
    let (src_bytes, src_span) = cursor.read_array::<16>("IPv6 source address")?;
    let (dst_bytes, dst_span) = cursor.read_array::<16>("IPv6 destination address")?;
    let end = cursor.offset();

    let src_ip = Ipv6Addr::from(src_bytes);
    let dst_ip = Ipv6Addr::from(dst_bytes);
    meta.src_ip = Some(IpAddr::V6(src_ip));
    meta.dst_ip = Some(IpAddr::V6(dst_ip));

    if (payload_len as usize) > cursor.remaining() {
        meta.warnings.push(format!(
            "IPv6 payload truncated: declared {payload_len} bytes, captured {}",
            cursor.remaining()
        ));
    }

    let mut payload_cursor = cursor.bounded_tail(payload_len as usize);
    let mut fields = vec![
        DecodedField::new(
            "Version / TC / Flow Label",
            format!("IPv6, TC=0x{traffic_class:02x}, Flow=0x{flow_label:05x}"),
            Some(v_span),
        ),
        DecodedField::new("Payload Length", payload_len.to_string(), Some(plen_span)),
        DecodedField::new(
            "Next Header",
            format!("{} ({next_hdr})", map_ip_proto(next_hdr)),
            Some(nh_span),
        ),
        DecodedField::new("Hop Limit", hop_limit.to_string(), Some(hl_span)),
        DecodedField::new("Source Address", src_ip.to_string(), Some(src_span)),
        DecodedField::new("Destination Address", dst_ip.to_string(), Some(dst_span)),
    ];

    // Walk standard IPv6 extension headers with bounded iteration limit.
    let mut is_non_initial_frag = false;
    for _ in 0..8 {
        match next_hdr {
            0 | 43 | 60 => {
                // Hop-by-Hop (0), Routing (43), Destination Options (60)
                let ext_start = payload_cursor.offset();
                let (nh, _) = payload_cursor.read_u8("IPv6 ext next header")?;
                let (hdr_ext_len, _) = payload_cursor.read_u8("IPv6 ext length")?;
                let total_ext = (hdr_ext_len as usize + 1) * 8;
                let rest = total_ext.saturating_sub(2);
                let _ = payload_cursor.skip(rest, "IPv6 ext header body")?;
                fields.push(DecodedField::new(
                    "Extension Header",
                    format!("Type {next_hdr} ({total_ext} bytes)"),
                    Some(FieldSpan::new(ext_start, payload_cursor.offset())),
                ));
                next_hdr = nh;
            }
            44 => {
                // Fragment Header (fixed 8 bytes)
                let ext_start = payload_cursor.offset();
                let (nh, _) = payload_cursor.read_u8("IPv6 frag next header")?;
                let _ = payload_cursor.read_u8("IPv6 frag reserved")?;
                let (frag_off_flags, _) = payload_cursor.read_u16_be("IPv6 frag offset")?;
                let _ = payload_cursor.read_u32_be("IPv6 frag ID")?;
                let offset = frag_off_flags & 0xfff8;
                if offset > 0 {
                    is_non_initial_frag = true;
                }
                fields.push(DecodedField::new(
                    "Fragment Header",
                    format!("Offset={offset}, Next={nh}"),
                    Some(FieldSpan::new(ext_start, payload_cursor.offset())),
                ));
                next_hdr = nh;
            }
            _ => break,
        }
    }

    let transport = map_ip_proto(next_hdr);
    meta.transport = Some(transport);
    meta.top_protocol = transport.to_string();

    layers.push(ProtocolLayer {
        name: "Internet Protocol Version 6".to_string(),
        short_name: "IPv6".to_string(),
        summary: format!("Src: {src_ip}, Dst: {dst_ip}, Next: {transport}"),
        span: FieldSpan::new(start, end),
        fields,
    });

    if is_non_initial_frag {
        meta.info = format!("IPv6 fragment proto={transport}");
        meta.payload_span = Some(payload_cursor.remaining_span());
        return Ok(None);
    }

    Ok(Some((transport, payload_cursor)))
}

fn map_ip_proto(proto: u8) -> TransportProtocol {
    match proto {
        1 => TransportProtocol::Icmp,
        6 => TransportProtocol::Tcp,
        17 => TransportProtocol::Udp,
        58 => TransportProtocol::Icmpv6,
        other => TransportProtocol::Other(other),
    }
}
