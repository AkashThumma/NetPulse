use netpulse_parser::DecodedPacket;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertSeverity {
    Info,
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAlert {
    pub id: String,
    pub timestamp_ns: u64,
    pub severity: AlertSeverity,
    pub category: String,
    pub title: String,
    pub explanation: String,
    pub evidence: Vec<String>,
    pub source_ip: Option<String>,
    pub acknowledged: bool,
}

#[derive(Default)]
pub struct SecurityMonitor {
    alerts: VecDeque<SecurityAlert>,
    // Track SYN probes per (src_ip, dst_ip) in a 15-second sliding window.
    syn_windows: HashMap<(IpAddr, IpAddr), VecDeque<(u64, u16)>>,
    // Track repeated connection attempts per (src_ip, dst_ip, dst_port).
    retry_windows: HashMap<(IpAddr, IpAddr, u16), VecDeque<u64>>,
    // Track DNS query burst + NXDOMAIN counts per src_ip.
    dns_windows: HashMap<IpAddr, VecDeque<(u64, bool, usize)>>,
    cooldowns: HashMap<String, u64>,
    next_id: u64,
}

impl SecurityMonitor {
    pub fn evaluate_packet(
        &mut self,
        pkt: &DecodedPacket,
        baseline_bps: f64,
        latest_bps: u64,
        current_pps: u64,
    ) -> Option<SecurityAlert> {
        let ts = pkt.timestamp_ns;

        // 1. Multi-signal Traffic Spike: requires BOTH baseline > 0, latest > 4x baseline,
        //    absolute floor >= 5 MB/s, AND packet rate >= 400 pps.
        if baseline_bps > 10_000.0
            && (latest_bps as f64) > baseline_bps * 4.0
            && latest_bps >= 5_000_000
            && current_pps >= 400
            && self.can_emit("traffic_spike", ts, 30_000_000_000)
        {
            return Some(self.push_alert(
                ts,
                AlertSeverity::Low,
                "Traffic Spike",
                "Sustained burst above baseline throughput",
                "Observed throughput and packet rate both rose sharply above the rolling baseline. This can happen during large downloads/updates or unexpected bulk transfers.",
                vec![
                    format!("Current rate: {:.2} MB/s ({current_pps} pkt/s)", latest_bps as f64 / 1_000_000.0),
                    format!("Rolling baseline: {:.2} MB/s", baseline_bps / 1_000_000.0),
                ],
                pkt.metadata.src_ip.map(|ip| ip.to_string()),
            ));
        }

        // 2. TCP SYN / Scan / Repeated Connection Attempts
        if let (Some(sip), Some(dip), Some(dp)) = (
            pkt.metadata.src_ip,
            pkt.metadata.dst_ip,
            pkt.metadata.dst_port,
        ) && pkt.metadata.top_protocol == "TCP"
            && pkt.metadata.info.contains("[SYN]")
        {
            let window = 15_000_000_000u64;
            let syn_q = self.syn_windows.entry((sip, dip)).or_default();
            syn_q.push_back((ts, dp));
            while syn_q
                .front()
                .is_some_and(|(t, _)| ts.saturating_sub(*t) > window)
            {
                syn_q.pop_front();
            }

            let syn_count = syn_q.len();
            let distinct_ports: HashSet<u16> = syn_q.iter().map(|(_, p)| *p).collect();
            let dedup_key = format!("scan:{sip}:{dip}");
            if distinct_ports.len() >= 12
                && syn_count >= 12
                && self.can_emit(&dedup_key, ts, 30_000_000_000)
            {
                let mut sample_ports: Vec<u16> = distinct_ports.iter().copied().take(8).collect();
                sample_ports.sort_unstable();
                return Some(self.push_alert(
                    ts,
                    AlertSeverity::Medium,
                    "Port Scan Pattern",
                    format!("Multi-port TCP SYN probing from {sip} to {dip}"),
                    "One host sent unacknowledged TCP SYN probes across many distinct ports on the same target within 15 seconds. While port scanners behave this way, verify whether a service discovery tool was running.",
                    vec![
                        format!("Distinct destination ports probed: {}", distinct_ports.len()),
                        format!("SYN packets in 15s window: {syn_count}"),
                        format!("Sample ports: {sample_ports:?}"),
                    ],
                    Some(sip.to_string()),
                ));
            }

            let retry_q = self.retry_windows.entry((sip, dip, dp)).or_default();
            retry_q.push_back(ts);
            while retry_q
                .front()
                .is_some_and(|t| ts.saturating_sub(*t) > window)
            {
                retry_q.pop_front();
            }
            let retry_count = retry_q.len();
            let retry_key = format!("retry:{sip}:{dip}:{dp}");
            if retry_count >= 15 && self.can_emit(&retry_key, ts, 30_000_000_000) {
                return Some(self.push_alert(
                    ts,
                    AlertSeverity::Low,
                    "Repeated Connection Attempts",
                    format!("Repeated TCP SYN attempts from {sip} to {dip}:{dp}"),
                    "Multiple connection attempts targeted the same destination IP and port within 15 seconds. This often indicates a failing client retry loop, blocked port, or aggressive polling.",
                    vec![
                        format!("SYN attempts in 15s window: {retry_count}"),
                        format!("Target: {dip}:{dp}"),
                    ],
                    Some(sip.to_string()),
                ));
            }
        }

        // 3. Unusual DNS Activity (requires BOTH query volume AND secondary anomaly signal)
        if let Some(dns) = &pkt.metadata.dns {
            let client_ip = if dns.is_response {
                pkt.metadata.dst_ip
            } else {
                pkt.metadata.src_ip
            };
            if let Some(cip) = client_ip {
                let is_nxdomain = dns.is_response && dns.rcode == "NXDomain";
                let max_q_len = dns
                    .questions
                    .iter()
                    .map(|q| q.name.len())
                    .max()
                    .unwrap_or(0);
                let q = self.dns_windows.entry(cip).or_default();
                q.push_back((ts, is_nxdomain, max_q_len));
                while q
                    .front()
                    .is_some_and(|(t, _, _)| ts.saturating_sub(*t) > 10_000_000_000)
                {
                    q.pop_front();
                }

                let total = q.len();
                let nxd = q.iter().filter(|(_, is_n, _)| *is_n).count();
                let long_names = q.iter().filter(|(_, _, l)| *l > 60).count();
                let key = format!("dns:{cip}");
                if total >= 40
                    && (nxd >= 10 || long_names >= 8)
                    && self.can_emit(&key, ts, 30_000_000_000)
                {
                    return Some(self.push_alert(
                        ts,
                        AlertSeverity::Medium,
                        "Unusual DNS Activity",
                        format!("Elevated DNS burst with anomalies involving {cip}"),
                        "High DNS activity coincided with elevated NXDOMAIN failures or unusually long domain labels. Check whether a misconfigured app, telemetry client, or DGA/tunneling pattern is active.",
                        vec![
                            format!("DNS events in 10s window: {total}"),
                            format!("NXDOMAIN responses: {nxd}"),
                            format!("Long domain names (>60 chars): {long_names}"),
                        ],
                        Some(cip.to_string()),
                    ));
                }
            }
        }

        None
    }

    pub fn list_alerts(&self) -> Vec<SecurityAlert> {
        self.alerts.iter().cloned().collect()
    }

    pub fn load_persisted(&mut self, alerts: Vec<SecurityAlert>) {
        self.next_id = alerts.len() as u64;
        self.alerts = alerts.into_iter().collect();
    }

    pub fn acknowledge(&mut self, id: &str) -> bool {
        if let Some(a) = self.alerts.iter_mut().find(|a| a.id == id) {
            a.acknowledged = true;
            true
        } else {
            false
        }
    }

    fn can_emit(&mut self, key: &str, now_ns: u64, cooldown_ns: u64) -> bool {
        if let Some(last) = self.cooldowns.get(key)
            && now_ns.saturating_sub(*last) < cooldown_ns
        {
            return false;
        }
        self.cooldowns.insert(key.to_string(), now_ns);
        true
    }

    #[allow(clippy::too_many_arguments)]
    fn push_alert(
        &mut self,
        timestamp_ns: u64,
        severity: AlertSeverity,
        category: &str,
        title: impl Into<String>,
        explanation: &str,
        evidence: Vec<String>,
        source_ip: Option<String>,
    ) -> SecurityAlert {
        self.next_id += 1;
        let alert = SecurityAlert {
            id: format!("alert-{}", self.next_id),
            timestamp_ns,
            severity,
            category: category.to_string(),
            title: title.into(),
            explanation: explanation.to_string(),
            evidence,
            source_ip,
            acknowledged: false,
        };
        self.alerts.push_front(alert.clone());
        while self.alerts.len() > 500 {
            self.alerts.pop_back();
        }
        alert
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netpulse_capture::{LinkType, RawPacket};
    use netpulse_parser::parse_packet;

    fn make_syn_packet(idx: u64, ts_ns: u64, dst_port: u16) -> DecodedPacket {
        let mut pkt = vec![
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00, 192, 168, 1, 50,
            192, 168, 1, 1,
        ];
        pkt.extend_from_slice(&50000u16.to_be_bytes());
        pkt.extend_from_slice(&dst_port.to_be_bytes());
        pkt.extend_from_slice(&1u32.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&0x5002u16.to_be_bytes()); // SYN
        pkt.extend_from_slice(&64240u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());

        parse_packet(&RawPacket {
            index: idx,
            timestamp_ns: ts_ns,
            captured_len: pkt.len() as u32,
            original_len: pkt.len() as u32,
            link_type: LinkType::Ethernet,
            data: pkt,
        })
    }

    #[test]
    fn detects_multi_port_scan_only_after_threshold_with_evidence() {
        let mut monitor = SecurityMonitor::default();
        let mut fired = None;
        for port in 20..35u16 {
            let pkt = make_syn_packet(
                port as u64,
                1_700_000_000_000_000_000 + (port as u64) * 1000,
                port,
            );
            if let Some(alert) = monitor.evaluate_packet(&pkt, 0.0, 0, 0) {
                fired = Some(alert);
            }
        }
        let alert = fired.expect("port scan alert");
        assert_eq!(alert.category, "Port Scan Pattern");
        assert!(!alert.evidence.is_empty());
    }
}
