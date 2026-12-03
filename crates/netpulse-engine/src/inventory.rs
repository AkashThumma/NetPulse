use crate::discovery::{DiscoveryReport, LocalSubnetInfo};
use crate::oui::MacVendorDb;
use netpulse_capture::VisibilityScope;
use netpulse_parser::{DecodedPacket, format_mac};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub id: String,
    pub mac: Option<String>,
    pub primary_ip: Option<String>,
    pub ips: Vec<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub is_randomized_mac: bool,
    pub is_gateway: bool,
    pub is_local_host: bool,
    pub is_online: bool,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub discovery_sources: Vec<String>,
    pub attribution_note: String,
}

#[derive(Debug, Default)]
pub struct DeviceInventory {
    devices: HashMap<String, DeviceRecord>,
    ip_to_key: HashMap<IpAddr, String>,
    mac_to_key: HashMap<[u8; 6], String>,
    subnets: Vec<LocalSubnetInfo>,
    gateway_ips: BTreeSet<IpAddr>,
    gateway_macs: BTreeSet<[u8; 6]>,
    local_ips: BTreeSet<IpAddr>,
    local_macs: BTreeSet<[u8; 6]>,
    vendor_db: MacVendorDb,
}

impl DeviceInventory {
    pub fn new(vendor_db: MacVendorDb) -> Self {
        Self {
            vendor_db,
            ..Default::default()
        }
    }

    pub fn set_subnets(&mut self, subnets: Vec<LocalSubnetInfo>) {
        self.gateway_ips.clear();
        self.local_ips.clear();
        self.local_macs.clear();
        for s in &subnets {
            self.local_ips.insert(IpAddr::V4(s.local_ip));
            if let Some(gw) = s.gateway_ip {
                self.gateway_ips.insert(IpAddr::V4(gw));
            }
            if let Some(mac) = s.local_mac {
                self.local_macs.insert(mac);
            }
        }
        self.subnets = subnets;
    }

    pub fn subnets(&self) -> &[LocalSubnetInfo] {
        &self.subnets
    }

    pub fn gateway_ips(&self) -> &BTreeSet<IpAddr> {
        &self.gateway_ips
    }

    pub fn local_ips(&self) -> &BTreeSet<IpAddr> {
        &self.local_ips
    }

    pub fn seed_from_discovery(&mut self, report: &DiscoveryReport, now_ns: u64) {
        self.set_subnets(report.subnets.clone());
        for host in &report.hosts {
            if host.is_gateway
                && let Some(mac) = host.mac
            {
                self.gateway_macs.insert(mac);
            }
            let key = self.upsert_identity(
                host.mac,
                Some(host.ip),
                host.hostname.clone(),
                now_ns,
                &host.discovery_method,
            );
            if let Some(dev) = self.devices.get_mut(&key) {
                dev.is_gateway |= host.is_gateway;
                dev.is_local_host |= host.is_local_host;
                dev.is_online = true;
                if dev.is_local_host {
                    dev.attribution_note =
                        "Local monitoring host (full Tx/Rx visibility)".to_string();
                } else if dev.is_gateway {
                    dev.attribution_note = "Default Wi-Fi / LAN gateway".to_string();
                }
            }
        }
    }

    pub fn upsert_existing_devices(&mut self, loaded: Vec<DeviceRecord>) {
        for dev in loaded {
            if let Some(mac_str) = &dev.mac
                && let Some(mac) = parse_mac_str(mac_str)
            {
                self.mac_to_key.insert(mac, dev.id.clone());
                if dev.is_gateway {
                    self.gateway_macs.insert(mac);
                }
            }
            for ip_s in &dev.ips {
                if let Ok(ip) = ip_s.parse::<IpAddr>() {
                    self.ip_to_key.insert(ip, dev.id.clone());
                }
            }
            self.devices.insert(dev.id.clone(), dev);
        }
    }

    pub fn observe_packet(&mut self, pkt: &DecodedPacket, scope: VisibilityScope) {
        let ts = pkt.timestamp_ns;
        let len = pkt.original_len as u64;
        let meta = &pkt.metadata;

        // 1. ARP explicitly binds sender MAC + sender IP and reveals target IP existence.
        if let Some(arp) = &meta.arp {
            if let (Some(smac), Some(sip)) = (arp.sender_mac, arp.sender_ip)
                && !is_unspecified_or_bcast_ip(sip)
            {
                let key = self.upsert_identity(Some(smac), Some(sip), None, ts, "ARP");
                self.credit_tx(&key, len, scope);
            }
            if let Some(tip) = arp.target_ip
                && !is_unspecified_or_bcast_ip(tip)
            {
                let tmac = arp.target_mac.filter(|m| *m != [0; 6] && *m != [0xff; 6]);
                self.upsert_identity(tmac, Some(tip), None, ts, "ARP Probe");
            }
            return;
        }

        // 2. DHCP extracts client MAC, IP, and client hostname!
        if let Some(dhcp) = &meta.dhcp {
            if let Some(cmac) = dhcp.client_mac {
                let cip = dhcp.client_ip.filter(|ip| !is_unspecified_or_bcast_ip(*ip));
                let key = self.upsert_identity(Some(cmac), cip, dhcp.hostname.clone(), ts, "DHCP");
                self.credit_tx(&key, len, scope);
            }
            return;
        }

        // 3. mDNS/LLMNR hostname hints for LAN devices.
        let mut mdns_hint: Option<String> = None;
        if let Some(dns) = &meta.dns
            && meta.top_protocol == "MDNS"
        {
            for ans in &dns.answers {
                if (ans.rtype == "A" || ans.rtype == "AAAA") && ans.name.ends_with(".local") {
                    mdns_hint = Some(ans.name.trim_end_matches(".local").to_string());
                    break;
                }
            }
        }

        // 4. L2/L3 attribution: ONLY associate (MAC, IP) when IP is local LAN/link-local
        //    and NOT when the gateway MAC is forwarding a remote public Internet IP!
        let src_mac = meta.src_mac.filter(|m| !is_multicast_mac(*m));
        let dst_mac = meta.dst_mac.filter(|m| !is_multicast_mac(*m));

        let src_is_local = meta.src_ip.is_some_and(|ip| self.is_lan_ip(ip));
        let dst_is_local = meta.dst_ip.is_some_and(|ip| self.is_lan_ip(ip));

        if let Some(sip) = meta.src_ip
            && src_is_local
        {
            let mac_for_src = src_mac
                .filter(|m| !self.gateway_macs.contains(m) || self.gateway_ips.contains(&sip));
            let key =
                self.upsert_identity(mac_for_src, Some(sip), mdns_hint.clone(), ts, "Traffic");
            self.credit_tx(&key, len, scope);
        } else if let Some(smac) = src_mac
            && !self.gateway_macs.contains(&smac)
        {
            let key = self.upsert_identity(Some(smac), None, None, ts, "L2 Frame");
            self.credit_tx(&key, len, scope);
        }

        if let Some(dip) = meta.dst_ip
            && dst_is_local
        {
            let mac_for_dst = dst_mac
                .filter(|m| !self.gateway_macs.contains(m) || self.gateway_ips.contains(&dip));
            let key = self.upsert_identity(mac_for_dst, Some(dip), None, ts, "Traffic");
            self.credit_rx(&key, len, scope);
        } else if let Some(dmac) = dst_mac
            && !self.gateway_macs.contains(&dmac)
        {
            let key = self.upsert_identity(Some(dmac), None, None, ts, "L2 Frame");
            self.credit_rx(&key, len, scope);
        }
    }

    pub fn refresh_online_status(&mut self, now_ns: u64, offline_after_secs: u64) {
        let threshold_ns = offline_after_secs.saturating_mul(1_000_000_000);
        for dev in self.devices.values_mut() {
            if dev.is_local_host {
                dev.is_online = true;
            } else {
                dev.is_online = now_ns.saturating_sub(dev.last_seen_ns) <= threshold_ns;
            }
        }
    }

    pub fn list_devices(&self) -> Vec<DeviceRecord> {
        let mut list: Vec<_> = self.devices.values().cloned().collect();
        list.sort_by(|a, b| {
            b.is_local_host
                .cmp(&a.is_local_host)
                .then(b.is_gateway.cmp(&a.is_gateway))
                .then(b.is_online.cmp(&a.is_online))
                .then(b.last_seen_ns.cmp(&a.last_seen_ns))
        });
        list
    }

    pub fn lookup_mac_for_ip(&self, ip: IpAddr) -> Option<String> {
        self.ip_to_key
            .get(&ip)
            .and_then(|k| self.devices.get(k))
            .and_then(|d| d.mac.clone())
    }

    pub fn is_lan_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_loopback()
                {
                    return false;
                }
                if self.subnets.iter().any(|s| s.contains_ipv4(v4)) {
                    return true;
                }
                v4.is_private() || v4.is_link_local()
            }
            IpAddr::V6(v6) => {
                !v6.is_unspecified()
                    && !v6.is_multicast()
                    && !v6.is_loopback()
                    && (v6.is_unicast_link_local() || (v6.segments()[0] & 0xfe00) == 0xfc00)
            }
        }
    }

    fn upsert_identity(
        &mut self,
        mac: Option<[u8; 6]>,
        ip: Option<IpAddr>,
        hostname: Option<String>,
        ts: u64,
        source_tag: &str,
    ) -> String {
        let mac = mac.filter(|m| *m != [0; 6] && !is_multicast_mac(*m));
        let existing_key = mac
            .and_then(|m| self.mac_to_key.get(&m).cloned())
            .or_else(|| ip.and_then(|addr| self.ip_to_key.get(&addr).cloned()));

        let key = existing_key.unwrap_or_else(|| {
            if let Some(m) = mac {
                format!("mac:{}", format_mac(m))
            } else if let Some(addr) = ip {
                format!("ip:{addr}")
            } else {
                "unknown".to_string()
            }
        });

        let is_gateway = ip.is_some_and(|addr| self.gateway_ips.contains(&addr))
            || mac.is_some_and(|m| self.gateway_macs.contains(&m));
        let is_local_host = ip.is_some_and(|addr| self.local_ips.contains(&addr))
            || mac.is_some_and(|m| self.local_macs.contains(&m));

        let entry = self.devices.entry(key.clone()).or_insert_with(|| {
            let (vendor, is_rand) = mac
                .map(|m| self.vendor_db.lookup(m))
                .unwrap_or((None, false));
            DeviceRecord {
                id: key.clone(),
                mac: mac.map(format_mac),
                primary_ip: ip.map(|i| i.to_string()),
                ips: ip.map(|i| vec![i.to_string()]).unwrap_or_default(),
                hostname: hostname.clone(),
                vendor,
                is_randomized_mac: is_rand,
                is_gateway,
                is_local_host,
                is_online: true,
                first_seen_ns: ts,
                last_seen_ns: ts,
                tx_bytes: 0,
                rx_bytes: 0,
                tx_packets: 0,
                rx_packets: 0,
                discovery_sources: vec![source_tag.to_string()],
                attribution_note: String::new(),
            }
        });

        entry.first_seen_ns = entry.first_seen_ns.min(ts);
        entry.last_seen_ns = entry.last_seen_ns.max(ts);
        entry.is_online = true;
        entry.is_gateway |= is_gateway;
        entry.is_local_host |= is_local_host;

        if entry.mac.is_none()
            && let Some(m) = mac
        {
            entry.mac = Some(format_mac(m));
            let (vendor, is_rand) = self.vendor_db.lookup(m);
            entry.vendor = vendor;
            entry.is_randomized_mac = is_rand;
        }
        if let Some(addr) = ip {
            let addr_s = addr.to_string();
            if !entry.ips.contains(&addr_s) {
                entry.ips.push(addr_s.clone());
            }
            if entry.primary_ip.is_none() || matches!(addr, IpAddr::V4(_)) {
                entry.primary_ip = Some(addr_s);
            }
            self.ip_to_key.insert(addr, key.clone());
        }
        if let Some(m) = mac {
            self.mac_to_key.insert(m, key.clone());
        }
        if let Some(h) = hostname
            && !h.is_empty()
            && entry.hostname.is_none()
        {
            entry.hostname = Some(h);
        }
        if !entry.discovery_sources.iter().any(|s| s == source_tag) {
            entry.discovery_sources.push(source_tag.to_string());
        }

        key
    }

    fn credit_tx(&mut self, key: &str, bytes: u64, scope: VisibilityScope) {
        if let Some(dev) = self.devices.get_mut(key) {
            dev.tx_bytes += bytes;
            dev.tx_packets += 1;
            dev.attribution_note = attribution_label(dev.is_local_host, dev.is_gateway, scope);
        }
    }

    fn credit_rx(&mut self, key: &str, bytes: u64, scope: VisibilityScope) {
        if let Some(dev) = self.devices.get_mut(key) {
            dev.rx_bytes += bytes;
            dev.rx_packets += 1;
            dev.attribution_note = attribution_label(dev.is_local_host, dev.is_gateway, scope);
        }
    }
}

fn attribution_label(is_local_host: bool, is_gateway: bool, scope: VisibilityScope) -> String {
    if is_local_host {
        "Local monitoring host (direct NIC visibility)".to_string()
    } else if scope == VisibilityScope::NetworkWide {
        if is_gateway {
            "Default gateway (network-wide source)".to_string()
        } else {
            "LAN device (network-wide capture attribution)".to_string()
        }
    } else if is_gateway {
        "Default gateway (seen via local NIC traffic & ARP)".to_string()
    } else {
        "LAN peer (broadcast/ARP/mDNS only; other-host unicast hidden in Laptop Local mode)"
            .to_string()
    }
}

fn is_multicast_mac(mac: [u8; 6]) -> bool {
    (mac[0] & 0x01) != 0
}

fn is_unspecified_or_bcast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_broadcast(),
        IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}
