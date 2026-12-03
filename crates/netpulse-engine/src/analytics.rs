use netpulse_capture::VisibilityScope;
use netpulse_parser::DecodedPacket;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrafficRatePoint {
    pub timestamp_sec: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub packets: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolShare {
    pub protocol: String,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLogEntry {
    pub capture_id: i64,
    pub packet_no: u64,
    pub timestamp_ns: u64,
    pub device_ip: Option<String>,
    pub device_mac: Option<String>,
    pub domain: String,
    pub query_type: String,
    pub response_code: Option<String>,
    pub resolved_ips: Vec<String>,
    pub protocol: String,
    pub is_response: bool,
    pub attribution_reliable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsSnapshot {
    pub total_packets: u64,
    pub total_bytes: u64,
    pub total_rx_bytes: u64,
    pub total_tx_bytes: u64,
    pub current_rx_bps: u64,
    pub current_tx_bps: u64,
    pub current_pps: u64,
    pub active_connections: usize,
    pub protocols: Vec<ProtocolShare>,
    pub history: Vec<TrafficRatePoint>,
}

#[derive(Debug, Hash, PartialEq, Eq)]
struct FlowKey {
    a_ip: IpAddr,
    b_ip: IpAddr,
    a_port: u16,
    b_port: u16,
    proto: u8,
}

pub struct TrafficAnalytics {
    total_packets: u64,
    total_bytes: u64,
    total_rx_bytes: u64,
    total_tx_bytes: u64,
    protocol_stats: BTreeMap<String, (u64, u64)>,
    history: VecDeque<TrafficRatePoint>,
    max_history_secs: usize,
    connections: HashSet<FlowKey>,
    dns_logs: VecDeque<DnsLogEntry>,
    max_dns_logs: usize,
}

impl Default for TrafficAnalytics {
    fn default() -> Self {
        Self {
            total_packets: 0,
            total_bytes: 0,
            total_rx_bytes: 0,
            total_tx_bytes: 0,
            protocol_stats: BTreeMap::new(),
            history: VecDeque::with_capacity(300),
            max_history_secs: 300,
            connections: HashSet::new(),
            dns_logs: VecDeque::with_capacity(2000),
            max_dns_logs: 2000,
        }
    }
}

impl TrafficAnalytics {
    pub fn record_packet(
        &mut self,
        capture_id: i64,
        pkt: &DecodedPacket,
        local_ips: &HashSet<IpAddr>,
        scope: VisibilityScope,
        src_mac_resolved: Option<String>,
    ) -> Option<DnsLogEntry> {
        let len = pkt.original_len as u64;
        let ts_sec = pkt.timestamp_ns / 1_000_000_000;

        self.total_packets += 1;
        self.total_bytes += len;

        let is_tx = pkt
            .metadata
            .src_ip
            .is_some_and(|ip| local_ips.contains(&ip));
        let is_rx = pkt
            .metadata
            .dst_ip
            .is_some_and(|ip| local_ips.contains(&ip));

        let (rx_inc, tx_inc) = match (is_tx, is_rx) {
            (true, false) => (0, len),
            (false, true) => (len, 0),
            _ => (len / 2, len - (len / 2)),
        };
        self.total_rx_bytes += rx_inc;
        self.total_tx_bytes += tx_inc;

        let proto_entry = self
            .protocol_stats
            .entry(pkt.metadata.top_protocol.clone())
            .or_insert((0, 0));
        proto_entry.0 += 1;
        proto_entry.1 += len;

        if self
            .history
            .back()
            .is_some_and(|last| last.timestamp_sec == ts_sec)
        {
            if let Some(last) = self.history.back_mut() {
                last.rx_bytes += rx_inc;
                last.tx_bytes += tx_inc;
                last.packets += 1;
            }
        } else {
            self.history.push_back(TrafficRatePoint {
                timestamp_sec: ts_sec,
                rx_bytes: rx_inc,
                tx_bytes: tx_inc,
                packets: 1,
            });
            while self.history.len() > self.max_history_secs {
                self.history.pop_front();
            }
        }

        if let (Some(sip), Some(dip), Some(sp), Some(dp)) = (
            pkt.metadata.src_ip,
            pkt.metadata.dst_ip,
            pkt.metadata.src_port,
            pkt.metadata.dst_port,
        ) {
            let proto_num = match pkt.metadata.transport {
                Some(netpulse_parser::TransportProtocol::Tcp) => 6,
                Some(netpulse_parser::TransportProtocol::Udp) => 17,
                _ => 0,
            };
            let key = if (sip, sp) <= (dip, dp) {
                FlowKey {
                    a_ip: sip,
                    b_ip: dip,
                    a_port: sp,
                    b_port: dp,
                    proto: proto_num,
                }
            } else {
                FlowKey {
                    a_ip: dip,
                    b_ip: sip,
                    a_port: dp,
                    b_port: sp,
                    proto: proto_num,
                }
            };
            if self.connections.len() < 50_000 {
                self.connections.insert(key);
            }
        }

        if let Some(dns) = &pkt.metadata.dns
            && let Some(first_q) = dns.questions.first()
        {
            let client_ip = if dns.is_response {
                pkt.metadata.dst_ip
            } else {
                pkt.metadata.src_ip
            };
            let attribution_reliable = client_ip.is_some_and(|ip| {
                scope == VisibilityScope::NetworkWide
                    || local_ips.contains(&ip)
                    || pkt.metadata.top_protocol == "MDNS"
                    || pkt.metadata.top_protocol == "LLMNR"
            });

            let resolved_ips = dns
                .answers
                .iter()
                .filter(|a| a.rtype == "A" || a.rtype == "AAAA")
                .map(|a| a.data.clone())
                .collect();

            let entry = DnsLogEntry {
                capture_id,
                packet_no: pkt.index,
                timestamp_ns: pkt.timestamp_ns,
                device_ip: client_ip.map(|ip| ip.to_string()),
                device_mac: src_mac_resolved,
                domain: first_q.name.clone(),
                query_type: first_q.qtype.clone(),
                response_code: dns.is_response.then(|| dns.rcode.clone()),
                resolved_ips,
                protocol: pkt.metadata.top_protocol.clone(),
                is_response: dns.is_response,
                attribution_reliable,
            };
            self.dns_logs.push_front(entry.clone());
            while self.dns_logs.len() > self.max_dns_logs {
                self.dns_logs.pop_back();
            }
            return Some(entry);
        }

        None
    }

    pub fn snapshot(&self) -> AnalyticsSnapshot {
        let mut protocols: Vec<ProtocolShare> = self
            .protocol_stats
            .iter()
            .map(|(protocol, (packets, bytes))| ProtocolShare {
                protocol: protocol.clone(),
                packets: *packets,
                bytes: *bytes,
            })
            .collect();
        protocols.sort_by_key(|a| std::cmp::Reverse(a.bytes));

        let (current_rx_bps, current_tx_bps, current_pps) = self
            .history
            .back()
            .map(|b| (b.rx_bytes, b.tx_bytes, b.packets))
            .unwrap_or((0, 0, 0));

        AnalyticsSnapshot {
            total_packets: self.total_packets,
            total_bytes: self.total_bytes,
            total_rx_bytes: self.total_rx_bytes,
            total_tx_bytes: self.total_tx_bytes,
            current_rx_bps,
            current_tx_bps,
            current_pps,
            active_connections: self.connections.len(),
            protocols,
            history: self.history.iter().cloned().collect(),
        }
    }

    pub fn dns_logs(
        &self,
        domain_filter: Option<&str>,
        device_filter: Option<&str>,
    ) -> Vec<DnsLogEntry> {
        let dom_q = domain_filter.map(str::to_ascii_lowercase);
        let dev_q = device_filter.map(str::to_ascii_lowercase);
        self.dns_logs
            .iter()
            .filter(|e| {
                let dom_ok = dom_q
                    .as_ref()
                    .is_none_or(|q| e.domain.to_ascii_lowercase().contains(q));
                let dev_ok = dev_q.as_ref().is_none_or(|q| {
                    e.device_ip
                        .as_deref()
                        .is_some_and(|ip| ip.to_ascii_lowercase().contains(q))
                        || e.device_mac
                            .as_deref()
                            .is_some_and(|m| m.to_ascii_lowercase().contains(q))
                });
                dom_ok && dev_ok
            })
            .cloned()
            .collect()
    }

    pub fn recent_bucket_baseline(&self) -> (f64, u64) {
        if self.history.len() < 5 {
            return (0.0, 0);
        }
        let prev_len = self.history.len() - 1;
        let sum: u64 = self
            .history
            .iter()
            .take(prev_len)
            .map(|p| p.rx_bytes + p.tx_bytes)
            .sum();
        let latest = self
            .history
            .back()
            .map(|p| p.rx_bytes + p.tx_bytes)
            .unwrap_or(0);
        (sum as f64 / prev_len as f64, latest)
    }
}
