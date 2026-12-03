use crate::PacketSummaryRow;
use std::fmt::Write as _;

/// Export packet summaries to RFC 4180 CSV format.
pub fn packets_to_csv(packets: &[PacketSummaryRow]) -> String {
    let mut out = String::from(
        "packet_no,timestamp_ns,src_ip,dst_ip,src_mac,dst_mac,src_port,dst_port,protocol,length,dns_query,is_encrypted,info\r\n",
    );
    for p in packets {
        let _ = writeln!(
            out,
            "{},{},{},{},{},{},{},{},{},{},{},{},{}\r",
            p.packet_no,
            p.timestamp_ns,
            csv_cell(&p.src_ip),
            csv_cell(&p.dst_ip),
            csv_cell(p.src_mac.as_deref().unwrap_or("")),
            csv_cell(p.dst_mac.as_deref().unwrap_or("")),
            p.src_port.map(|v| v.to_string()).unwrap_or_default(),
            p.dst_port.map(|v| v.to_string()).unwrap_or_default(),
            csv_cell(&p.protocol),
            p.length,
            csv_cell(p.dns_query.as_deref().unwrap_or("")),
            p.is_encrypted,
            csv_cell(&p.info)
        );
    }
    out
}

fn csv_cell(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
