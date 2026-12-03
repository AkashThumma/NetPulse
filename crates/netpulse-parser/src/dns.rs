use crate::cursor::{ByteCursor, ParseError};
use crate::model::{
    DecodedField, DnsAnswer, DnsQuestion, DnsSummary, FieldSpan, ParsedMetadata, ProtocolLayer,
};
use std::net::{Ipv4Addr, Ipv6Addr};

pub fn parse_dns<'a>(
    cursor: &mut ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
    proto_label: &str,
) -> Result<(), ParseError> {
    let dns_base = cursor.offset();
    let dns_end = cursor.end();

    let (tx_id, id_span) = cursor.read_u16_be("DNS transaction ID")?;
    let (flags, flags_span) = cursor.read_u16_be("DNS flags")?;
    let (qd_count, qd_span) = cursor.read_u16_be("DNS question count")?;
    let (an_count, an_span) = cursor.read_u16_be("DNS answer count")?;
    let (ns_count, ns_span) = cursor.read_u16_be("DNS authority count")?;
    let (ar_count, ar_span) = cursor.read_u16_be("DNS additional count")?;

    let is_response = (flags & 0x8000) != 0;
    let rcode_val = flags & 0x000f;
    let rcode = rcode_name(rcode_val).to_string();

    let mut fields = vec![
        DecodedField::new("Transaction ID", format!("0x{tx_id:04x}"), Some(id_span)),
        DecodedField::new(
            "Flags",
            format!(
                "0x{flags:04x} ({}, RCODE={rcode})",
                if is_response { "Response" } else { "Query" }
            ),
            Some(flags_span),
        ),
        DecodedField::new("Questions", qd_count.to_string(), Some(qd_span)),
        DecodedField::new("Answer RRs", an_count.to_string(), Some(an_span)),
        DecodedField::new("Authority RRs", ns_count.to_string(), Some(ns_span)),
        DecodedField::new("Additional RRs", ar_count.to_string(), Some(ar_span)),
    ];

    let mut questions = Vec::new();
    let mut question_children = Vec::new();
    for i in 0..qd_count.min(32) {
        if cursor.is_empty() {
            meta.warnings.push("Truncated DNS question section".into());
            break;
        }
        let q_start = cursor.offset();
        let (qname, qname_span) = read_dns_name(cursor, dns_base, dns_end)?;
        let (qtype, qtype_span) = cursor.read_u16_be("DNS QTYPE")?;
        let (qclass, _) = cursor.read_u16_be("DNS QCLASS")?;
        let q_end = cursor.offset();

        let qtype_str = rr_type_name(qtype);
        let qclass_str = rr_class_name(qclass & 0x7fff);
        question_children.push(DecodedField::with_children(
            format!("Question {}", i + 1),
            format!("{qname}: type {qtype_str}, class {qclass_str}"),
            Some(FieldSpan::new(q_start, q_end)),
            vec![
                DecodedField::new("Name", qname.clone(), Some(qname_span)),
                DecodedField::new("Type", format!("{qtype_str} ({qtype})"), Some(qtype_span)),
            ],
        ));
        questions.push(DnsQuestion {
            name: qname,
            qtype: qtype_str,
            qclass: qclass_str,
        });
    }
    if !question_children.is_empty() {
        fields.push(DecodedField::with_children(
            "Queries",
            format!("{} record(s)", question_children.len()),
            None,
            question_children,
        ));
    }

    let mut answers = Vec::new();
    let mut answer_children = Vec::new();
    for i in 0..an_count.min(32) {
        if cursor.is_empty() {
            meta.warnings.push("Truncated DNS answer section".into());
            break;
        }
        let a_start = cursor.offset();
        let (rname, rname_span) = read_dns_name(cursor, dns_base, dns_end)?;
        let (rtype, _) = cursor.read_u16_be("DNS answer TYPE")?;
        let (_rclass, _) = cursor.read_u16_be("DNS answer CLASS")?;
        let (ttl, _) = cursor.read_u32_be("DNS answer TTL")?;
        let (rdlength, _) = cursor.read_u16_be("DNS answer RDLENGTH")?;
        let (rdata, rdata_span) = cursor.read_slice(rdlength as usize, "DNS answer RDATA")?;
        let a_end = cursor.offset();

        let rtype_str = rr_type_name(rtype);
        let parsed_rdata = decode_rdata(
            rtype,
            rdata,
            rdata_span.start,
            cursor.full_packet(),
            dns_base,
            dns_end,
        );

        answer_children.push(DecodedField::with_children(
            format!("Answer {}", i + 1),
            format!("{rname}: type {rtype_str}, TTL={ttl}, {parsed_rdata}"),
            Some(FieldSpan::new(a_start, a_end)),
            vec![
                DecodedField::new("Name", rname.clone(), Some(rname_span)),
                DecodedField::new("Data", parsed_rdata.clone(), Some(rdata_span)),
            ],
        ));
        answers.push(DnsAnswer {
            name: rname,
            rtype: rtype_str,
            ttl,
            data: parsed_rdata,
        });
    }
    if !answer_children.is_empty() {
        fields.push(DecodedField::with_children(
            "Answers",
            format!("{} record(s)", answer_children.len()),
            None,
            answer_children,
        ));
    }

    let info = build_dns_info(is_response, tx_id, &rcode, &questions, &answers);
    meta.top_protocol = proto_label.to_string();
    meta.info = info.clone();
    meta.dns = Some(DnsSummary {
        transaction_id: tx_id,
        is_response,
        rcode,
        questions,
        answers,
    });

    layers.push(ProtocolLayer {
        name: format!(
            "Domain Name System ({})",
            if is_response { "response" } else { "query" }
        ),
        short_name: proto_label.to_string(),
        summary: info,
        span: FieldSpan::new(dns_base, dns_end),
        fields,
    });
    Ok(())
}

fn build_dns_info(
    is_response: bool,
    tx_id: u16,
    rcode: &str,
    questions: &[DnsQuestion],
    answers: &[DnsAnswer],
) -> String {
    let q_desc = questions
        .first()
        .map(|q| format!("{} {}", q.qtype, q.name))
        .unwrap_or_else(|| "empty".to_string());
    if !is_response {
        format!("Standard query 0x{tx_id:04x} {q_desc}")
    } else if answers.is_empty() {
        format!("Standard query response 0x{tx_id:04x} {rcode} {q_desc}")
    } else {
        let vals: Vec<String> = answers
            .iter()
            .take(3)
            .map(|a| format!("{} {}", a.rtype, a.data))
            .collect();
        format!(
            "Standard query response 0x{tx_id:04x} {q_desc} -> {}",
            vals.join(", ")
        )
    }
}

/// Decodes a compressed RFC 1035 DNS domain name while protecting against pointer loops
/// and out-of-bounds references. Returns `(decoded_name, wire_span_at_current_cursor)`.
fn read_dns_name<'a>(
    cursor: &mut ByteCursor<'a>,
    dns_base: usize,
    dns_end: usize,
) -> Result<(String, FieldSpan), ParseError> {
    let full = cursor.full_packet();
    let span_start = cursor.offset();
    let mut pos = cursor.offset();
    let mut jumped = false;
    let mut wire_end = pos;
    let mut labels = Vec::new();
    let mut jumps = 0usize;

    loop {
        if pos >= dns_end || pos >= full.len() {
            return Err(ParseError::Truncated {
                context: "DNS domain name",
                needed: 1,
                available: 0,
                offset: pos,
            });
        }
        let len = full[pos];
        if len == 0 {
            if !jumped {
                wire_end = pos + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= dns_end || pos + 1 >= full.len() {
                return Err(ParseError::Truncated {
                    context: "DNS compression pointer",
                    needed: 2,
                    available: dns_end.saturating_sub(pos),
                    offset: pos,
                });
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (full[pos + 1] as usize);
            let target = dns_base + ptr;
            if target >= dns_end {
                return Err(ParseError::Malformed(format!(
                    "DNS compression pointer out of bounds: {ptr}"
                )));
            }
            if !jumped {
                wire_end = pos + 2;
                jumped = true;
            }
            jumps += 1;
            if jumps > 16 {
                return Err(ParseError::Malformed(
                    "DNS compression pointer loop detected".into(),
                ));
            }
            pos = target;
            continue;
        }
        if (len & 0xc0) != 0 {
            return Err(ParseError::Malformed(format!(
                "Invalid DNS label flag bits: 0x{len:02x}"
            )));
        }

        let label_len = len as usize;
        let label_start = pos + 1;
        let label_end = label_start + label_len;
        if label_end > dns_end || label_end > full.len() {
            return Err(ParseError::Truncated {
                context: "DNS label",
                needed: label_len,
                available: dns_end.saturating_sub(label_start),
                offset: label_start,
            });
        }
        let text = String::from_utf8_lossy(&full[label_start..label_end]).into_owned();
        labels.push(text);
        pos = label_end;
        if !jumped {
            wire_end = pos;
        }
    }

    let advance_by = wire_end.saturating_sub(span_start);
    let _ = cursor.skip(advance_by, "DNS name advance")?;
    let name = if labels.is_empty() {
        "<Root>".to_string()
    } else {
        labels.join(".")
    };
    Ok((name, FieldSpan::new(span_start, wire_end)))
}

fn decode_rdata(
    rtype: u16,
    rdata: &[u8],
    rdata_offset: usize,
    full: &[u8],
    dns_base: usize,
    dns_end: usize,
) -> String {
    match rtype {
        1 if rdata.len() == 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
        28 if rdata.len() == 16 => {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(rdata);
            Ipv6Addr::from(arr).to_string()
        }
        2 | 5 | 12 => {
            // NS, CNAME, PTR
            let mut tmp = ByteCursor::new(&full[..dns_end]);
            let _ = tmp.skip(rdata_offset, "seek rdata");
            read_dns_name(&mut tmp, dns_base, dns_end)
                .map(|(n, _)| n)
                .unwrap_or_else(|_| format!("{} bytes", rdata.len()))
        }
        16 => {
            // TXT
            let mut parts = Vec::new();
            let mut i = 0;
            while i < rdata.len() {
                let len = rdata[i] as usize;
                i += 1;
                let end = (i + len).min(rdata.len());
                parts.push(String::from_utf8_lossy(&rdata[i..end]).into_owned());
                i = end;
            }
            parts.join(" ")
        }
        _ => format!("{} bytes", rdata.len()),
    }
}

fn rr_type_name(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        other => return format!("TYPE{other}"),
    }
    .to_string()
}

fn rr_class_name(c: u16) -> String {
    match c {
        1 => "IN".to_string(),
        3 => "CH".to_string(),
        4 => "HS".to_string(),
        other => format!("CLASS{other}"),
    }
}

fn rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "NoError",
        1 => "FormErr",
        2 => "ServFail",
        3 => "NXDomain",
        4 => "NotImp",
        5 => "Refused",
        _ => "Other",
    }
}
