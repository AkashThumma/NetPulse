pub mod alerts;
pub mod analytics;
pub mod discovery;
pub mod export;
pub mod filter;
pub mod inventory;
pub mod oui;

use alerts::SecurityMonitor;
use analytics::{AnalyticsSnapshot, DnsLogEntry, TrafficAnalytics};
use discovery::DiscoveryReport;
use inventory::DeviceInventory;
use netpulse_capture::VisibilityScope;
use netpulse_parser::{DecodedPacket, format_mac};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::IpAddr;

pub use alerts::{AlertSeverity, SecurityAlert};
pub use analytics::{DnsLogEntry as DnsQueryRecord, ProtocolShare, TrafficRatePoint};
pub use discovery::{DiscoveredHost, LocalSubnetInfo, discover_local_subnets, run_lan_discovery};
pub use export::packets_to_csv;
pub use filter::{FilterExpr, parse_display_filter};
pub use inventory::DeviceRecord;
pub use oui::MacVendorDb;

/// Flat packet summary used by live tables, display filters, SQLite index, and CSV exports.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketSummaryRow {
    pub capture_id: i64,
    pub packet_no: u64,
    pub timestamp_ns: u64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_mac: Option<String>,
    pub dst_mac: Option<String>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: String,
    pub length: u32,
    pub info: String,
    pub dns_query: Option<String>,
    pub is_encrypted: bool,
}

impl PacketSummaryRow {
    pub fn from_decoded(capture_id: i64, pkt: &DecodedPacket) -> Self {
        let dns_query = pkt
            .metadata
            .dns
            .as_ref()
            .and_then(|d| d.questions.first())
            .map(|q| q.name.clone())
            .or_else(|| pkt.metadata.tls.as_ref().and_then(|t| t.sni.clone()));

        Self {
            capture_id,
            packet_no: pkt.index,
            timestamp_ns: pkt.timestamp_ns,
            src_ip: pkt.metadata.display_source(),
            dst_ip: pkt.metadata.display_destination(),
            src_mac: pkt.metadata.src_mac.map(format_mac),
            dst_mac: pkt.metadata.dst_mac.map(format_mac),
            src_port: pkt.metadata.src_port,
            dst_port: pkt.metadata.dst_port,
            protocol: pkt.metadata.top_protocol.clone(),
            length: pkt.original_len,
            info: pkt.metadata.info.clone(),
            dns_query,
            is_encrypted: pkt.metadata.is_encrypted,
        }
    }
}

pub struct ProcessOutcome {
    pub summary: PacketSummaryRow,
    pub dns_entry: Option<DnsLogEntry>,
    pub alert: Option<SecurityAlert>,
}

/// Top-level analysis engine combining inventory, analytics, DNS logs, and security alerts.
pub struct NetPulseEngine {
    pub vendor_db: MacVendorDb,
    pub inventory: DeviceInventory,
    pub analytics: TrafficAnalytics,
    pub security: SecurityMonitor,
}

impl Default for NetPulseEngine {
    fn default() -> Self {
        let vendor_db = MacVendorDb::default();
        let mut inventory = DeviceInventory::new(vendor_db.clone());
        inventory.set_subnets(discover_local_subnets());
        Self {
            vendor_db,
            inventory,
            analytics: TrafficAnalytics::default(),
            security: SecurityMonitor::default(),
        }
    }
}

impl NetPulseEngine {
    pub fn apply_discovery(&mut self, report: &DiscoveryReport, now_ns: u64) {
        self.inventory.seed_from_discovery(report, now_ns);
    }

    pub fn process_packet(
        &mut self,
        capture_id: i64,
        decoded: &DecodedPacket,
        scope: VisibilityScope,
    ) -> ProcessOutcome {
        self.inventory.observe_packet(decoded, scope);

        let local_ips: HashSet<IpAddr> = self.inventory.local_ips().iter().copied().collect();
        let client_mac = decoded.metadata.dns.as_ref().and_then(|d| {
            let ip = if d.is_response {
                decoded.metadata.dst_ip
            } else {
                decoded.metadata.src_ip
            }?;
            self.inventory.lookup_mac_for_ip(ip)
        });

        let dns_entry = self
            .analytics
            .record_packet(capture_id, decoded, &local_ips, scope, client_mac);
        let (baseline_bps, latest_bps) = self.analytics.recent_bucket_baseline();
        let current_pps = self.analytics.snapshot().current_pps;
        let alert = self
            .security
            .evaluate_packet(decoded, baseline_bps, latest_bps, current_pps);
        let summary = PacketSummaryRow::from_decoded(capture_id, decoded);

        ProcessOutcome {
            summary,
            dns_entry,
            alert,
        }
    }

    pub fn devices(&self) -> Vec<DeviceRecord> {
        self.inventory.list_devices()
    }

    pub fn analytics_snapshot(&self) -> AnalyticsSnapshot {
        self.analytics.snapshot()
    }
}
