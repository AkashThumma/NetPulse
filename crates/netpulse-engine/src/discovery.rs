use crate::oui::MacVendorDb;
use netpulse_parser::format_mac;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSubnetInfo {
    pub adapter_name: String,
    pub description: String,
    pub local_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway_ip: Option<Ipv4Addr>,
    pub local_mac: Option<[u8; 6]>,
}

impl LocalSubnetInfo {
    pub fn contains_ipv4(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.subnet_mask);
        (u32::from(self.local_ip) & mask) == (u32::from(ip) & mask)
    }

    pub fn network_cidr(&self) -> String {
        let net = Ipv4Addr::from(u32::from(self.local_ip) & u32::from(self.subnet_mask));
        format!("{net}/{}", self.prefix_len)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredHost {
    pub ip: IpAddr,
    pub mac: Option<[u8; 6]>,
    pub mac_str: Option<String>,
    pub hostname: Option<String>,
    pub vendor: Option<String>,
    pub is_randomized_mac: bool,
    pub is_gateway: bool,
    pub is_local_host: bool,
    pub discovery_method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub subnets: Vec<LocalSubnetInfo>,
    pub hosts: Vec<DiscoveredHost>,
    pub scanned_targets: usize,
    pub note: String,
}

/// Enumerate local IPv4 subnets, gateway IPs, and NIC MAC addresses from Windows IP Helper.
pub fn discover_local_subnets() -> Vec<LocalSubnetInfo> {
    #[cfg(windows)]
    {
        win::get_local_subnets()
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

/// Read the OS ARP neighbor cache and perform an authorized bounded ARP scan on active local subnets.
pub fn run_lan_discovery(vendor_db: &MacVendorDb, active_arp_probe: bool) -> DiscoveryReport {
    let subnets = discover_local_subnets();
    let mut by_ip: HashMap<Ipv4Addr, ([u8; 6], &'static str)> = HashMap::new();

    #[cfg(windows)]
    {
        for (ip, mac) in win::read_arp_cache() {
            by_ip.insert(ip, (mac, "OS ARP Cache"));
        }
    }

    let mut scanned_targets = 0usize;
    if active_arp_probe {
        #[cfg(windows)]
        {
            for subnet in &subnets {
                // Focus active ARP sweep on routed LAN subnets (has a default gateway, not 169.254.x.x).
                if subnet.local_ip.is_link_local() || subnet.gateway_ip.is_none() {
                    continue;
                }
                let candidates = enumerate_subnet_hosts(subnet, 254);
                scanned_targets += candidates.len();
                for (ip, mac) in win::parallel_send_arp(subnet.local_ip, candidates) {
                    by_ip.insert(ip, (mac, "Active ARP Probe"));
                }
            }
        }
    }

    // Also include the local host itself and gateways if known.
    let mut gateway_ips = HashSet::new();
    let mut local_ips = HashSet::new();
    for s in &subnets {
        local_ips.insert(s.local_ip);
        if let Some(gw) = s.gateway_ip {
            gateway_ips.insert(gw);
        }
        if let Some(mac) = s.local_mac {
            by_ip.entry(s.local_ip).or_insert((mac, "Local Interface"));
        }
    }

    let raw_entries: Vec<(Ipv4Addr, [u8; 6], &'static str)> = by_ip
        .into_iter()
        .filter(|(ip, _)| !ip.is_multicast() && !ip.is_broadcast())
        .map(|(ip, (mac, method))| (ip, mac, method))
        .collect();

    // Resolve hostnames concurrently when active discovery is requested so NetBIOS/PTR timeouts don't stack.
    let resolved_names: Vec<Option<String>> = if active_arp_probe {
        std::thread::scope(|scope| {
            let handles: Vec<_> = raw_entries
                .iter()
                .map(|(ip, _, _)| {
                    let ip_val = *ip;
                    let is_local = local_ips.contains(&ip_val);
                    scope.spawn(move || {
                        if is_local {
                            get_local_hostname()
                        } else {
                            resolve_ip_hostname(IpAddr::V4(ip_val))
                        }
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().ok().flatten())
                .collect()
        })
    } else {
        raw_entries
            .iter()
            .map(|(ip, _, _)| local_ips.contains(ip).then(get_local_hostname).flatten())
            .collect()
    };

    let mut hosts: Vec<DiscoveredHost> = Vec::with_capacity(raw_entries.len());
    for ((ip, mac, method), hostname) in raw_entries.into_iter().zip(resolved_names) {
        let is_gateway = gateway_ips.contains(&ip);
        let is_local_host = local_ips.contains(&ip);
        let (vendor, is_randomized_mac) = vendor_db.lookup(mac);

        hosts.push(DiscoveredHost {
            ip: IpAddr::V4(ip),
            mac: Some(mac),
            mac_str: Some(format_mac(mac)),
            hostname,
            vendor,
            is_randomized_mac,
            is_gateway,
            is_local_host,
            discovery_method: method.to_string(),
        });
    }

    hosts.sort_by_key(|h| h.ip.to_string());

    let note = if active_arp_probe {
        format!(
            "Discovered {} device(s) across {} active subnet(s) ({} hosts probed via L2 ARP).",
            hosts.len(),
            subnets.len(),
            scanned_targets
        )
    } else {
        format!(
            "Read {} device(s) from OS ARP neighbor cache across {} subnet(s).",
            hosts.len(),
            subnets.len()
        )
    };

    DiscoveryReport {
        subnets,
        hosts,
        scanned_targets,
        note,
    }
}

fn enumerate_subnet_hosts(subnet: &LocalSubnetInfo, max_hosts: usize) -> Vec<Ipv4Addr> {
    let ip_u32 = u32::from(subnet.local_ip);
    let mask_u32 = u32::from(subnet.subnet_mask);
    let net_u32 = ip_u32 & mask_u32;
    let bcast_u32 = net_u32 | !mask_u32;

    let mut targets = Vec::new();
    let start = net_u32.saturating_add(1);
    let end = bcast_u32.saturating_sub(1);
    for addr in start..=end {
        if addr == ip_u32 {
            continue;
        }
        targets.push(Ipv4Addr::from(addr));
        if targets.len() >= max_hosts {
            break;
        }
    }
    targets
}

pub fn get_local_hostname() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .filter(|s| !s.trim().is_empty())
}

pub fn resolve_ip_hostname(ip: IpAddr) -> Option<String> {
    #[cfg(windows)]
    {
        win::reverse_lookup(ip)
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
        None
    }
}

#[cfg(windows)]
mod win {
    use super::LocalSubnetInfo;
    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersInfo, GetIpNetTable, IP_ADAPTER_INFO, MIB_IPNETROW_LH, MIB_IPNETTABLE, SendARP,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, IN_ADDR, IN_ADDR_0, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN, WSADATA, WSAStartup,
        getnameinfo,
    };

    pub fn get_local_subnets() -> Vec<LocalSubnetInfo> {
        let mut out = Vec::new();
        let mut size: u32 = 0;
        let ret = unsafe { GetAdaptersInfo(std::ptr::null_mut(), &mut size) };
        if ret != ERROR_BUFFER_OVERFLOW || size == 0 {
            return out;
        }

        let mut buf = vec![0u8; size as usize];
        let head = buf.as_mut_ptr().cast::<IP_ADAPTER_INFO>();
        if unsafe { GetAdaptersInfo(head, &mut size) } != NO_ERROR {
            return out;
        }

        let mut curr = head;
        while !curr.is_null() {
            let adapter = unsafe { &*curr };
            let ip_str =
                unsafe { CStr::from_ptr(adapter.IpAddressList.IpAddress.String.as_ptr().cast()) }
                    .to_string_lossy()
                    .trim()
                    .to_string();
            let mask_str =
                unsafe { CStr::from_ptr(adapter.IpAddressList.IpMask.String.as_ptr().cast()) }
                    .to_string_lossy()
                    .trim()
                    .to_string();
            let gw_str =
                unsafe { CStr::from_ptr(adapter.GatewayList.IpAddress.String.as_ptr().cast()) }
                    .to_string_lossy()
                    .trim()
                    .to_string();

            if let (Ok(local_ip), Ok(subnet_mask)) =
                (ip_str.parse::<Ipv4Addr>(), mask_str.parse::<Ipv4Addr>())
                && !local_ip.is_unspecified()
                && !local_ip.is_loopback()
            {
                let adapter_name = unsafe { CStr::from_ptr(adapter.AdapterName.as_ptr().cast()) }
                    .to_string_lossy()
                    .to_string();
                let description = unsafe { CStr::from_ptr(adapter.Description.as_ptr().cast()) }
                    .to_string_lossy()
                    .to_string();
                let local_mac = if adapter.AddressLength == 6 {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&adapter.Address[..6]);
                    Some(m)
                } else {
                    None
                };
                let gateway_ip = gw_str
                    .parse::<Ipv4Addr>()
                    .ok()
                    .filter(|g| !g.is_unspecified());
                let prefix_len = u32::from(subnet_mask).count_ones() as u8;

                out.push(LocalSubnetInfo {
                    adapter_name,
                    description,
                    local_ip,
                    subnet_mask,
                    prefix_len,
                    gateway_ip,
                    local_mac,
                });
            }

            curr = adapter.Next;
        }
        out
    }

    pub fn read_arp_cache() -> Vec<(Ipv4Addr, [u8; 6])> {
        let mut results = Vec::new();
        let mut size: u32 = 0;
        let _ = unsafe { GetIpNetTable(std::ptr::null_mut(), &mut size, 0) };
        if size < std::mem::size_of::<u32>() as u32 {
            return results;
        }

        let mut buf = vec![0u8; size as usize];
        let table_ptr = buf.as_mut_ptr().cast::<MIB_IPNETTABLE>();
        if unsafe { GetIpNetTable(table_ptr, &mut size, 0) } != NO_ERROR {
            return results;
        }

        let num_entries = unsafe { (*table_ptr).dwNumEntries as usize };
        let first_row = unsafe { std::ptr::addr_of!((*table_ptr).table).cast::<MIB_IPNETROW_LH>() };
        let max_rows = (buf.len().saturating_sub(4)) / std::mem::size_of::<MIB_IPNETROW_LH>();
        let count = num_entries.min(max_rows);

        for i in 0..count {
            let row = unsafe { &*first_row.add(i) };
            let row_type = unsafe { row.Anonymous.dwType };
            // dwType: 3 = dynamic, 4 = static; ignore invalid(2) and all-zero MACs.
            if (row_type == 3 || row_type == 4) && row.dwPhysAddrLen == 6 {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&row.bPhysAddr[..6]);
                if mac != [0u8; 6] && mac != [0xff; 6] {
                    // dwAddr holds the 4 IPv4 octets in network byte order in memory.
                    let ip = Ipv4Addr::from(row.dwAddr.to_ne_bytes());
                    results.push((ip, mac));
                }
            }
        }
        results
    }

    pub fn parallel_send_arp(src_ip: Ipv4Addr, targets: Vec<Ipv4Addr>) -> Vec<(Ipv4Addr, [u8; 6])> {
        let src_nbo = u32::from_ne_bytes(src_ip.octets());
        let workers = 64usize.min(targets.len().max(1));
        let queue = Arc::new(Mutex::new(targets));
        let found = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let q = Arc::clone(&queue);
            let f = Arc::clone(&found);
            handles.push(thread::spawn(move || {
                loop {
                    let next_ip = {
                        let mut guard = q.lock().expect("arp queue lock");
                        guard.pop()
                    };
                    let Some(target_ip) = next_ip else {
                        break;
                    };
                    let dst_nbo = u32::from_ne_bytes(target_ip.octets());
                    let mut mac = [0u8; 6];
                    let mut mac_len: u32 = 6;
                    let rc =
                        unsafe { SendARP(dst_nbo, src_nbo, mac.as_mut_ptr().cast(), &mut mac_len) };
                    if rc == NO_ERROR && mac_len == 6 && mac != [0u8; 6] {
                        f.lock().expect("arp found lock").push((target_ip, mac));
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
        Arc::try_unwrap(found)
            .map(|m| m.into_inner().expect("arp found unwrap"))
            .unwrap_or_default()
    }

    pub fn reverse_lookup(ip: IpAddr) -> Option<String> {
        static WSA_INIT: std::sync::Once = std::sync::Once::new();
        WSA_INIT.call_once(|| {
            let mut wsa: WSADATA = unsafe { std::mem::zeroed() };
            unsafe {
                let _ = WSAStartup(0x0202, &mut wsa);
            }
        });

        let IpAddr::V4(v4) = ip else {
            return None;
        };
        let mut sa: SOCKADDR_IN = unsafe { std::mem::zeroed() };
        sa.sin_family = AF_INET;
        sa.sin_addr = IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(v4.octets()),
            },
        };

        let mut host = [0u8; 256];
        let rc = unsafe {
            getnameinfo(
                (&raw const sa).cast::<SOCKADDR>(),
                std::mem::size_of::<SOCKADDR_IN>() as i32,
                host.as_mut_ptr(),
                host.len() as u32,
                std::ptr::null_mut(),
                0,
                NI_NAMEREQD as i32,
            )
        };
        if rc == 0 {
            let s = unsafe { CStr::from_ptr(host.as_ptr().cast()) }
                .to_string_lossy()
                .trim()
                .to_string();
            if !s.is_empty() && s != ip.to_string() {
                return Some(s);
            }
        }
        None
    }
}
