use crate::cursor::{ByteCursor, ParseError};
use crate::model::{DecodedField, FieldSpan, ParsedMetadata, ProtocolLayer};

pub fn parse_tcp<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<ByteCursor<'a>, ParseError> {
    let start = cursor.offset();
    let (src_port, src_span) = cursor.read_u16_be("TCP source port")?;
    let (dst_port, dst_span) = cursor.read_u16_be("TCP destination port")?;
    let (seq, seq_span) = cursor.read_u32_be("TCP sequence number")?;
    let (ack, ack_span) = cursor.read_u32_be("TCP acknowledgment number")?;
    let (data_off_flags, flags_span) = cursor.read_u16_be("TCP data offset/flags")?;
    let (window, win_span) = cursor.read_u16_be("TCP window size")?;
    let (checksum, csum_span) = cursor.read_u16_be("TCP checksum")?;
    let (urgent_ptr, urg_span) = cursor.read_u16_be("TCP urgent pointer")?;

    let data_offset_words = (data_off_flags >> 12) as usize;
    let header_len = data_offset_words * 4;
    if header_len < 20 {
        return Err(ParseError::Malformed(format!(
            "Invalid TCP data offset {data_offset_words} ({header_len} bytes < 20)"
        )));
    }

    let options_len = header_len - 20;
    let mut options_field = None;
    if options_len > 0 {
        let (opt_bytes, opt_span) = cursor.read_slice(options_len, "TCP options")?;
        options_field = Some(DecodedField::new(
            "Options",
            format!("{} bytes", opt_bytes.len()),
            Some(opt_span),
        ));
    }
    let end = cursor.offset();

    let flags_str = format_tcp_flags(data_off_flags & 0x01ff);
    let payload_len = cursor.remaining();

    meta.src_port = Some(src_port);
    meta.dst_port = Some(dst_port);
    meta.top_protocol = "TCP".to_string();
    meta.info = format!(
        "{src_port} -> {dst_port} [{flags_str}] Seq={seq} Ack={ack} Win={window} Len={payload_len}"
    );
    if payload_len > 0 {
        meta.payload_span = Some(cursor.remaining_span());
    }

    let mut fields = vec![
        DecodedField::new("Source Port", src_port.to_string(), Some(src_span)),
        DecodedField::new("Destination Port", dst_port.to_string(), Some(dst_span)),
        DecodedField::new("Sequence Number", seq.to_string(), Some(seq_span)),
        DecodedField::new("Acknowledgment Number", ack.to_string(), Some(ack_span)),
        DecodedField::new(
            "Header Length",
            format!("{header_len} bytes (Data Offset={data_offset_words})"),
            Some(FieldSpan::new(flags_span.start, flags_span.start + 1)),
        ),
        DecodedField::new(
            "Flags",
            format!("0x{:03x} [{flags_str}]", data_off_flags & 0x01ff),
            Some(flags_span),
        ),
        DecodedField::new("Window", window.to_string(), Some(win_span)),
        DecodedField::new("Checksum", format!("0x{checksum:04x}"), Some(csum_span)),
        DecodedField::new("Urgent Pointer", urgent_ptr.to_string(), Some(urg_span)),
    ];
    if let Some(opt) = options_field {
        fields.push(opt);
    }

    layers.push(ProtocolLayer {
        name: "Transmission Control Protocol".to_string(),
        short_name: "TCP".to_string(),
        summary: format!(
            "Src Port: {src_port}, Dst Port: {dst_port}, [{flags_str}], Len: {payload_len}"
        ),
        span: FieldSpan::new(start, end),
        fields,
    });

    Ok(cursor.bounded_tail(payload_len))
}

pub fn parse_udp<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> Result<ByteCursor<'a>, ParseError> {
    let start = cursor.offset();
    let (src_port, src_span) = cursor.read_u16_be("UDP source port")?;
    let (dst_port, dst_span) = cursor.read_u16_be("UDP destination port")?;
    let (udp_len, len_span) = cursor.read_u16_be("UDP length")?;
    let (checksum, csum_span) = cursor.read_u16_be("UDP checksum")?;
    let end = cursor.offset();

    if udp_len < 8 {
        return Err(ParseError::Malformed(format!(
            "Invalid UDP length {udp_len} (< 8)"
        )));
    }

    let declared_payload = (udp_len as usize) - 8;
    if declared_payload > cursor.remaining() {
        meta.warnings.push(format!(
            "UDP payload truncated: declared {declared_payload} bytes, captured {}",
            cursor.remaining()
        ));
    }

    let payload_cursor = cursor.bounded_tail(declared_payload);
    let actual_payload = payload_cursor.remaining();

    meta.src_port = Some(src_port);
    meta.dst_port = Some(dst_port);
    meta.top_protocol = "UDP".to_string();
    meta.info = format!("{src_port} -> {dst_port} Len={actual_payload}");
    if actual_payload > 0 {
        meta.payload_span = Some(payload_cursor.remaining_span());
    }

    layers.push(ProtocolLayer {
        name: "User Datagram Protocol".to_string(),
        short_name: "UDP".to_string(),
        summary: format!("Src Port: {src_port}, Dst Port: {dst_port}, Len: {actual_payload}"),
        span: FieldSpan::new(start, end),
        fields: vec![
            DecodedField::new("Source Port", src_port.to_string(), Some(src_span)),
            DecodedField::new("Destination Port", dst_port.to_string(), Some(dst_span)),
            DecodedField::new("Length", udp_len.to_string(), Some(len_span)),
            DecodedField::new("Checksum", format!("0x{checksum:04x}"), Some(csum_span)),
        ],
    });

    Ok(payload_cursor)
}

fn format_tcp_flags(flags: u16) -> String {
    let names = [
        (0x0100, "NS"),
        (0x0080, "CWR"),
        (0x0040, "ECE"),
        (0x0020, "URG"),
        (0x0010, "ACK"),
        (0x0008, "PSH"),
        (0x0004, "RST"),
        (0x0002, "SYN"),
        (0x0001, "FIN"),
    ];
    let active: Vec<&str> = names
        .into_iter()
        .filter_map(|(mask, label)| (flags & mask != 0).then_some(label))
        .collect();
    if active.is_empty() {
        "NONE".to_string()
    } else {
        active.join(",")
    }
}
