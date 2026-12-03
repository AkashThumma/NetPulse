use crate::cursor::ByteCursor;
use crate::model::{DecodedField, FieldSpan, HttpSummary, ParsedMetadata, ProtocolLayer};

const HTTP_METHODS: &[&str] = &[
    "GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ",
];
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
];

/// Inspect cleartext HTTP/1.x payloads safely. Does not trigger on binary or encrypted TLS data.
pub fn try_parse_http<'a>(
    cursor: &ByteCursor<'a>,
    layers: &mut Vec<ProtocolLayer>,
    meta: &mut ParsedMetadata,
) -> bool {
    let data = cursor.remaining_slice();
    if data.len() < 12 {
        return false;
    }

    let starts_as_req = HTTP_METHODS.iter().any(|m| data.starts_with(m.as_bytes()));
    let starts_as_resp = data.starts_with(b"HTTP/1.");
    if !starts_as_req && !starts_as_resp {
        return false;
    }

    let header_end = find_header_end(data).unwrap_or_else(|| data.len().min(2048));
    let header_slice = &data[..header_end];
    let Ok(header_text) = std::str::from_utf8(header_slice) else {
        return false;
    };

    let mut lines = header_text.split("\r\n");
    let Some(first_line) = lines.next().map(str::trim) else {
        return false;
    };
    if first_line.is_empty() || !first_line.contains("HTTP/1.") {
        return false;
    }

    let base_off = cursor.offset();
    let mut fields = vec![DecodedField::new(
        if starts_as_req {
            "Request Line"
        } else {
            "Status Line"
        },
        first_line,
        Some(FieldSpan::new(base_off, base_off + first_line.len())),
    )];

    let mut host = None;
    let mut running_offset = base_off + first_line.len() + 2;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let line_len = line.len();
        if let Some((name, val)) = line.split_once(':') {
            let name_trim = name.trim();
            let val_trim = val.trim();
            let lower = name_trim.to_ascii_lowercase();
            if lower == "host" {
                host = Some(val_trim.to_string());
            }
            let display_val = if SENSITIVE_HEADERS.contains(&lower.as_str()) {
                "[REDACTED]".to_string()
            } else {
                val_trim.to_string()
            };
            let span_end = (running_offset + line_len).min(cursor.end());
            fields.push(DecodedField::new(
                name_trim,
                display_val,
                Some(FieldSpan::new(running_offset.min(span_end), span_end)),
            ));
        }
        running_offset = running_offset.saturating_add(line_len + 2);
    }

    meta.top_protocol = "HTTP".to_string();
    meta.info = first_line.to_string();
    meta.http = Some(HttpSummary {
        is_request: starts_as_req,
        first_line: first_line.to_string(),
        host,
    });

    layers.push(ProtocolLayer {
        name: "Hypertext Transfer Protocol (cleartext)".to_string(),
        short_name: "HTTP".to_string(),
        summary: first_line.to_string(),
        span: cursor.remaining_span(),
        fields,
    });

    true
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    data.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}
