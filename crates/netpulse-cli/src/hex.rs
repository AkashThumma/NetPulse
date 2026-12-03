use netpulse_parser::FieldSpan;
use std::fmt::Write as _;

/// Render a Wireshark-style hexadecimal + ASCII dump with byte offsets.
/// If `highlight` is `Some(span)`, bytes within `[span.start, span.end)` are highlighted.
pub fn render_hex_ascii(data: &[u8], highlight: Option<FieldSpan>, use_color: bool) -> String {
    if data.is_empty() {
        return "  (0 bytes)\n".to_string();
    }

    let mut out = String::new();
    for (row_idx, chunk) in data.chunks(16).enumerate() {
        let base = row_idx * 16;
        let _ = write!(out, "{base:04x}  ");

        // Hex column (16 bytes split into two 8-byte groups)
        for col in 0..16 {
            if col == 8 {
                out.push(' ');
            }
            if let Some(&byte) = chunk.get(col) {
                let abs = base + col;
                let in_span = highlight.is_some_and(|s| abs >= s.start && abs < s.end);
                if in_span {
                    if use_color {
                        let _ = write!(out, "\x1b[43;30m{byte:02x}\x1b[0m ");
                    } else {
                        let _ = write!(out, "[{byte:02x}]");
                    }
                } else if use_color {
                    let _ = write!(out, "{byte:02x} ");
                } else {
                    let _ = write!(out, " {byte:02x} ");
                }
            } else if use_color {
                out.push_str("   ");
            } else {
                out.push_str("    ");
            }
        }

        out.push_str(" |");
        for (col, &byte) in chunk.iter().enumerate() {
            let abs = base + col;
            let in_span = highlight.is_some_and(|s| abs >= s.start && abs < s.end);
            let ch = if byte.is_ascii_graphic() || byte == b' ' {
                byte as char
            } else {
                '.'
            };
            if in_span && use_color {
                let _ = write!(out, "\x1b[43;30m{ch}\x1b[0m");
            } else {
                out.push(ch);
            }
        }
        out.push_str("|\n");
    }

    if let Some(span) = highlight {
        let _ = writeln!(
            out,
            "  Highlighted span: bytes [{}..{}) ({} bytes)",
            span.start,
            span.end,
            span.len()
        );
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_dump_highlights_requested_span() {
        let data = b"Hello, NetPulse!\x00\x01";
        let rendered = render_hex_ascii(data, Some(FieldSpan::new(7, 15)), false);
        assert!(rendered.contains("0000"));
        assert!(rendered.contains("0010"));
        assert!(rendered.contains("[4e]")); // 'N'
        assert!(rendered.contains("|Hello, NetPulse!|"));
        assert!(rendered.contains("bytes [7..15) (8 bytes)"));
    }
}
