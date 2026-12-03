use netpulse_capture::{LinkType, RawPacket, VisibilityScope};
use netpulse_engine::NetPulseEngine;
use netpulse_parser::parse_packet;
use std::time::Instant;

fn sample_tcp_tls_packet(index: u64, ts_ns: u64) -> RawPacket {
    let payload = [
        23u8, 0x03, 0x03, 0x00, 0x10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
    ];
    let total_ip_len = (20 + 20 + payload.len()) as u16;
    let mut data = vec![
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x08, 0x00, 0x45,
        0x00,
    ];
    data.extend_from_slice(&total_ip_len.to_be_bytes());
    data.extend_from_slice(&[
        0x10, 0x20, 0x40, 0x00, 64, 6, 0x00, 0x00, 104, 18, 39, 21, 192, 168, 1, 5,
    ]);
    data.extend_from_slice(&443u16.to_be_bytes());
    data.extend_from_slice(&((50000 + (index % 1000)) as u16).to_be_bytes());
    data.extend_from_slice(&100u32.to_be_bytes());
    data.extend_from_slice(&200u32.to_be_bytes());
    data.extend_from_slice(&0x5018u16.to_be_bytes());
    data.extend_from_slice(&64240u16.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes());
    data.extend_from_slice(&0u16.to_be_bytes());
    data.extend_from_slice(&payload);

    RawPacket {
        index,
        timestamp_ns: ts_ns,
        captured_len: data.len() as u32,
        original_len: data.len() as u32,
        link_type: LinkType::Ethernet,
        data,
    }
}

#[test]
fn measures_packet_parse_and_engine_throughput_under_increasing_loads() {
    for &load in &[1_000u64, 10_000, 50_000] {
        let mut engine = NetPulseEngine::default();
        let template = sample_tcp_tls_packet(1, 1_700_000_000_000_000_000);
        let start = Instant::now();

        for i in 1..=load {
            let mut raw = template.clone();
            raw.index = i;
            raw.timestamp_ns += (i / 500) * 1_000_000_000;
            let decoded = parse_packet(&raw);
            let _ = engine.process_packet(1, &decoded, VisibilityScope::HostAndBroadcastOnly);
        }

        let elapsed = start.elapsed();
        let pps = load as f64 / elapsed.as_secs_f64().max(1e-6);
        let snap = engine.analytics_snapshot();
        assert_eq!(snap.total_packets, load);
        assert!(snap.history.len() <= 300);
        println!("Load {load:>6} pkts -> {:?} ({:.0} pkt/s)", elapsed, pps);
    }
}
