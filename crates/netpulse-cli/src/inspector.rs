use crate::hex::render_hex_ascii;
use netpulse_capture::RawPacket;
use netpulse_parser::{DecodedField, DecodedPacket, FieldSpan};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::{self, Write};

pub fn format_relative_time(ts_ns: u64, base_ns: u64) -> String {
    let delta = ts_ns.saturating_sub(base_ns);
    let secs = delta / 1_000_000_000;
    let micros = (delta % 1_000_000_000) / 1_000;
    format!("{secs}.{micros:06}")
}

pub fn format_packet_row(pkt: &DecodedPacket, base_ns: u64) -> String {
    let rel = format_relative_time(pkt.timestamp_ns, base_ns);
    let src = pkt.metadata.display_source();
    let dst = pkt.metadata.display_destination();
    format!(
        "{:>5}  {:>11}  {:<24}  {:<24}  {:<8}  {:>5}  {}",
        pkt.index,
        rel,
        truncate_cell(&src, 24),
        truncate_cell(&dst, 24),
        truncate_cell(&pkt.metadata.top_protocol, 8),
        pkt.original_len,
        pkt.metadata.info
    )
}

pub fn print_packet_list_header() {
    println!(
        "{:>5}  {:>11}  {:<24}  {:<24}  {:<8}  {:>5}  Info",
        "No.", "Time(s)", "Source", "Destination", "Proto", "Len"
    );
    println!("{}", "-".repeat(108));
}

pub fn resolve_highlight_span(
    pkt: &DecodedPacket,
    layer_idx: Option<usize>,
    field_selector: Option<&str>,
) -> Option<FieldSpan> {
    if let Some(sel) = field_selector {
        let mut parts = sel.split('.');
        let l_idx: usize = parts.next()?.parse().ok()?;
        let layer = pkt.layers.get(l_idx)?;
        let f_idx: usize = match parts.next() {
            Some(v) => v.parse().ok()?,
            None => return Some(layer.span),
        };
        let mut current = layer.fields.get(f_idx)?;
        for sub in parts {
            let sub_idx: usize = sub.parse().ok()?;
            current = current.children.get(sub_idx)?;
        }
        return current.span;
    }
    layer_idx
        .and_then(|idx| pkt.layers.get(idx))
        .map(|l| l.span)
}

pub fn render_packet_details(
    pkt: &DecodedPacket,
    raw: &RawPacket,
    expanded_layers: &BTreeSet<usize>,
    highlight_layer: Option<usize>,
    field_selector: Option<&str>,
    use_color: bool,
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "=== Packet #{} | {} | Captured {} bytes (Wire {} bytes) ===",
        pkt.index, raw.link_type, pkt.captured_len, pkt.original_len
    );
    let _ = writeln!(
        out,
        "Summary: {} -> {} | {} | {}",
        pkt.metadata.display_source(),
        pkt.metadata.display_destination(),
        pkt.metadata.top_protocol,
        pkt.metadata.info
    );
    if pkt.metadata.is_encrypted {
        let _ = writeln!(
            out,
            "Security Note: Encrypted application payload detected (not decrypted; shown as opaque)."
        );
    }
    for warn in &pkt.metadata.warnings {
        let _ = writeln!(out, "Warning: {warn}");
    }

    let _ = writeln!(out, "\n--- Protocol Layers ---");
    for (idx, layer) in pkt.layers.iter().enumerate() {
        let is_expanded = expanded_layers.contains(&idx);
        let marker = if is_expanded { "[-]" } else { "[+]" };
        let _ = writeln!(
            out,
            "  {marker} [{idx}] {} ({}) [bytes {}..{}] — {}",
            layer.name, layer.short_name, layer.span.start, layer.span.end, layer.summary
        );
        if is_expanded {
            for (f_idx, field) in layer.fields.iter().enumerate() {
                write_field(&mut out, &format!("{idx}.{f_idx}"), field, 2);
            }
        }
    }

    let highlight = resolve_highlight_span(pkt, highlight_layer, field_selector);
    let _ = writeln!(out, "\n--- Packet Bytes (Hex / ASCII) ---");
    out.push_str(&render_hex_ascii(&raw.data, highlight, use_color));
    out
}

fn write_field(out: &mut String, path: &str, field: &DecodedField, indent: usize) {
    let pad = "  ".repeat(indent);
    let span_str = match field.span {
        Some(s) => format!(" [{}..{}]", s.start, s.end),
        None => String::new(),
    };
    let _ = writeln!(
        out,
        "{pad}[{path}] {}: {}{span_str}",
        field.name, field.value
    );
    for (c_idx, child) in field.children.iter().enumerate() {
        write_field(out, &format!("{path}.{c_idx}"), child, indent + 1);
    }
}

pub fn run_interactive_inspector(
    packets: &[(RawPacket, DecodedPacket)],
    use_color: bool,
) -> io::Result<()> {
    if packets.is_empty() {
        println!("No packets in capture file.");
        return Ok(());
    }

    let base_ns = packets[0].1.timestamp_ns;
    let mut current_idx = 0usize;
    let mut expanded: BTreeSet<usize> = (0..packets[0].1.layers.len()).collect();
    let mut selected_layer: Option<usize> = None;
    let mut selected_field: Option<String> = None;

    println!("\nNetPulse Interactive Packet Inspector");
    println!(
        "Commands: <pkt_num> | next | prev | layer <idx> | field <L.F[.C]> | toggle <idx> | list [start] [count] | filter <text> | clear | quit"
    );

    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut should_render = true;

    loop {
        let (raw, decoded) = &packets[current_idx];
        if should_render {
            println!(
                "\n{}",
                render_packet_details(
                    decoded,
                    raw,
                    &expanded,
                    selected_layer,
                    selected_field.as_deref(),
                    use_color
                )
            );
        }
        should_render = true;
        print!("inspector [pkt {}/{}]> ", current_idx + 1, packets.len());
        stdout.flush()?;

        let mut line = String::new();
        if stdin.read_line(&mut line)? == 0 {
            break;
        }
        let cmd = line.trim();
        if cmd.is_empty() {
            should_render = false;
            continue;
        }
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        match parts[0] {
            "q" | "quit" | "exit" => break,
            "next" | "n" => {
                if current_idx + 1 < packets.len() {
                    current_idx += 1;
                    expanded = (0..packets[current_idx].1.layers.len()).collect();
                    selected_layer = None;
                    selected_field = None;
                } else {
                    println!("Already at last packet.");
                }
            }
            "prev" | "p" => {
                if current_idx > 0 {
                    current_idx -= 1;
                    expanded = (0..packets[current_idx].1.layers.len()).collect();
                    selected_layer = None;
                    selected_field = None;
                } else {
                    println!("Already at first packet.");
                }
            }
            "layer" => {
                if let Some(Ok(l)) = parts.get(1).map(|s| s.parse::<usize>()) {
                    selected_layer = Some(l);
                    selected_field = None;
                    expanded.insert(l);
                } else {
                    println!("Usage: layer <index>");
                }
            }
            "field" => {
                if let Some(sel) = parts.get(1) {
                    if let Some(l) = sel.split('.').next().and_then(|s| s.parse::<usize>().ok()) {
                        expanded.insert(l);
                    }
                    selected_field = Some((*sel).to_string());
                    selected_layer = None;
                } else {
                    println!("Usage: field <layer.field[.child]>");
                }
            }
            "toggle" => {
                if let Some(Ok(l)) = parts.get(1).map(|s| s.parse::<usize>())
                    && !expanded.remove(&l)
                {
                    expanded.insert(l);
                }
            }
            "clear" => {
                selected_layer = None;
                selected_field = None;
            }
            "list" => {
                let start = parts
                    .get(1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(1)
                    .saturating_sub(1);
                let count = parts
                    .get(2)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(20);
                print_packet_list_header();
                for (_, dec) in packets.iter().skip(start).take(count) {
                    println!("{}", format_packet_row(dec, base_ns));
                }
            }
            "filter" => {
                let needle = parts[1..].join(" ").to_ascii_lowercase();
                print_packet_list_header();
                for (_, dec) in packets.iter().filter(|(_, d)| {
                    d.metadata
                        .top_protocol
                        .to_ascii_lowercase()
                        .contains(&needle)
                        || d.metadata.info.to_ascii_lowercase().contains(&needle)
                        || d.metadata
                            .display_source()
                            .to_ascii_lowercase()
                            .contains(&needle)
                        || d.metadata
                            .display_destination()
                            .to_ascii_lowercase()
                            .contains(&needle)
                }) {
                    println!("{}", format_packet_row(dec, base_ns));
                }
            }
            num => {
                if let Ok(one_based) = num.parse::<usize>() {
                    if one_based >= 1 && one_based <= packets.len() {
                        current_idx = one_based - 1;
                        expanded = (0..packets[current_idx].1.layers.len()).collect();
                        selected_layer = None;
                        selected_field = None;
                    } else {
                        println!("Packet number out of range (1..={}).", packets.len());
                    }
                } else {
                    println!("Unknown command '{cmd}'.");
                }
            }
        }
    }

    Ok(())
}

fn truncate_cell(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{cut}...")
    }
}
