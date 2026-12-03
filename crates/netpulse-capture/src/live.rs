use crate::source::CaptureSource;
use crate::types::{CaptureError, CaptureMode, CaptureStats, InterfaceInfo, LinkType, RawPacket};
use pcap::{Active, Capture, Device};

/// Configuration for opening a live Npcap capture handle.
#[derive(Debug, Clone)]
pub struct NpcapConfig {
    pub interface_selector: String,
    pub promiscuous: bool,
    /// Mark true ONLY when the selected NIC is physically connected to a switch SPAN/mirror port.
    pub is_mirror_port: bool,
    pub snaplen: i32,
    /// Read timeout in milliseconds so `next_packet` wakes regularly to check shutdown.
    pub read_timeout_ms: i32,
    pub buffer_size_bytes: i32,
    pub bpf_filter: Option<String>,
}

impl Default for NpcapConfig {
    fn default() -> Self {
        Self {
            interface_selector: String::new(),
            promiscuous: true,
            is_mirror_port: false,
            snaplen: 65_535,
            read_timeout_ms: 200,
            buffer_size_bytes: 8 * 1024 * 1024,
            bpf_filter: None,
        }
    }
}

/// Enumerate local capture interfaces visible to Npcap/libpcap.
pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, CaptureError> {
    ensure_npcap_dll_search_path();
    let devices = Device::list().map_err(map_pcap_error)?;
    Ok(devices
        .into_iter()
        .enumerate()
        .map(|(index, dev)| InterfaceInfo {
            index: index + 1,
            name: dev.name,
            description: dev.desc,
            addresses: dev
                .addresses
                .into_iter()
                .map(|a| a.addr.to_string())
                .collect(),
            is_loopback: dev.flags.is_loopback(),
            is_up: dev.flags.is_up(),
            is_running: dev.flags.is_running(),
        })
        .collect())
}

/// Match an interface by 1-based index, exact device name, or case-insensitive description substring.
pub fn resolve_interface(selector: &str) -> Result<Device, CaptureError> {
    ensure_npcap_dll_search_path();
    let devices = Device::list().map_err(map_pcap_error)?;
    if devices.is_empty() {
        return Err(CaptureError::NotFound(
            "No Npcap capture interfaces found".to_string(),
        ));
    }

    if let Ok(idx) = selector.parse::<usize>()
        && idx >= 1
        && idx <= devices.len()
    {
        return Ok(devices.into_iter().nth(idx - 1).expect("checked bounds"));
    }

    let needle = selector.to_ascii_lowercase();
    devices
        .into_iter()
        .find(|d| {
            d.name.eq_ignore_ascii_case(selector)
                || d.desc
                    .as_deref()
                    .is_some_and(|desc| desc.to_ascii_lowercase().contains(&needle))
        })
        .ok_or_else(|| {
            CaptureError::NotFound(format!(
                "No capture interface matched selector '{selector}'. Run `netpulse interfaces` to inspect available adapters."
            ))
        })
}

/// Live Npcap packet capture source.
pub struct NpcapLiveSource {
    capture: Capture<Active>,
    link_type: LinkType,
    mode: CaptureMode,
    stats: CaptureStats,
}

impl NpcapLiveSource {
    pub fn open(config: &NpcapConfig) -> Result<Self, CaptureError> {
        let device = resolve_interface(&config.interface_selector)?;
        let mode = if config.is_mirror_port {
            CaptureMode::MirrorPort {
                interface_name: device.name.clone(),
                description: device.desc.clone(),
            }
        } else {
            CaptureMode::LaptopLocal {
                interface_name: device.name.clone(),
                description: device.desc.clone(),
                promiscuous: config.promiscuous,
            }
        };

        let mut inactive = Capture::from_device(device)
            .map_err(map_pcap_error)?
            .promisc(config.promiscuous)
            .snaplen(config.snaplen)
            .timeout(config.read_timeout_ms)
            .buffer_size(config.buffer_size_bytes);

        // Ensure immediate delivery instead of waiting for kernel buffer fill when latency matters.
        inactive = inactive.immediate_mode(true);

        let mut active = inactive.open().map_err(map_pcap_error)?;
        if let Some(filter) = &config.bpf_filter
            && !filter.trim().is_empty()
        {
            active.filter(filter, true).map_err(|err| {
                CaptureError::Pcap(format!("Invalid BPF filter '{filter}': {err}"))
            })?;
        }

        let dlt = active.get_datalink().0 as u32;
        Ok(Self {
            capture: active,
            link_type: LinkType::from_dlt(dlt),
            mode,
            stats: CaptureStats::default(),
        })
    }

    fn refresh_driver_stats(&mut self) {
        if let Ok(drv) = self.capture.stats() {
            self.stats.packets_dropped_kernel = drv.dropped as u64;
            self.stats.packets_dropped_interface = drv.if_dropped as u64;
        }
    }
}

impl CaptureSource for NpcapLiveSource {
    fn mode(&self) -> &CaptureMode {
        &self.mode
    }

    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        match self.capture.next_packet() {
            Ok(pkt) => {
                let sec = pkt.header.ts.tv_sec.max(0) as u64;
                let usec = pkt.header.ts.tv_usec.max(0) as u64;
                let timestamp_ns = sec
                    .saturating_mul(1_000_000_000)
                    .saturating_add(usec.saturating_mul(1_000));
                let captured_len = pkt.header.caplen;
                let original_len = pkt.header.len;
                let data = pkt.data.to_vec();

                self.stats.packets_captured += 1;
                self.stats.bytes_captured += data.len() as u64;
                if self.stats.packets_captured.is_multiple_of(64) {
                    self.refresh_driver_stats();
                }

                Ok(Some(RawPacket {
                    index: self.stats.packets_captured,
                    timestamp_ns,
                    captured_len,
                    original_len,
                    link_type: self.link_type,
                    data,
                }))
            }
            Err(pcap::Error::TimeoutExpired) => {
                self.refresh_driver_stats();
                Ok(None)
            }
            Err(pcap::Error::NoMorePackets) => {
                self.refresh_driver_stats();
                Ok(None)
            }
            Err(err) => Err(map_pcap_error(err)),
        }
    }

    fn stats(&self) -> CaptureStats {
        self.stats
    }
}

fn map_pcap_error(err: pcap::Error) -> CaptureError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("permission")
        || lower.contains("access is denied")
        || lower.contains("not permitted")
    {
        CaptureError::PermissionDenied(format!(
            "{msg}. Try running in an Administrator terminal or check Npcap driver permissions."
        ))
    } else {
        CaptureError::Pcap(msg)
    }
}

/// On Windows, Npcap installs `wpcap.dll` and `Packet.dll` under `%SystemRoot%\System32\Npcap`
/// unless WinPcap compatibility mode was selected. Adding it to the DLL search path ensures
/// binaries work even without modifying system PATH.
#[cfg(windows)]
fn ensure_npcap_dll_search_path() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        unsafe extern "system" {
            fn SetDllDirectoryW(lp_path_name: *const u16) -> i32;
        }
        let dir = "C:\\Windows\\System32\\Npcap\0"
            .encode_utf16()
            .collect::<Vec<u16>>();
        unsafe {
            let _ = SetDllDirectoryW(dir.as_ptr());
        }
    });
}

#[cfg(not(windows))]
fn ensure_npcap_dll_search_path() {}
