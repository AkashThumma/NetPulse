use serde::{Deserialize, Serialize};
use std::fmt;
use std::io;

/// Maximum single packet size accepted from files or capture streams (256 KiB)
/// to guard against malformed length headers triggering huge allocations.
pub const MAX_PACKET_BYTES: usize = 262_144;

/// Data link encapsulation type matching standard PCAP/PCAPNG LinkType values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LinkType {
    /// BSD loopback / Npcap loopback encapsulation (DLT_NULL = 0).
    NullLoopback,
    /// IEEE 802.3 Ethernet II (DLT_EN10MB = 1).
    Ethernet,
    /// Raw IPv4/IPv6 packet without link-layer header (DLT_RAW = 101 or 12).
    RawIp,
    /// Linux cooked capture v1 (DLT_LINUX_SLL = 113).
    LinuxSll,
    /// Linux cooked capture v2 (DLT_LINUX_SLL2 = 276).
    LinuxSll2,
    /// Unsupported or custom link-layer type.
    Unknown(u32),
}

impl LinkType {
    /// Convert a numeric PCAP/PCAPNG Data Link Type (DLT) into `LinkType`.
    pub fn from_dlt(dlt: u32) -> Self {
        match dlt {
            0 => Self::NullLoopback,
            1 => Self::Ethernet,
            12 | 101 => Self::RawIp,
            113 => Self::LinuxSll,
            276 => Self::LinuxSll2,
            other => Self::Unknown(other),
        }
    }

    /// Convert `LinkType` back into the numeric PCAP DLT value.
    pub fn to_dlt(self) -> u32 {
        match self {
            Self::NullLoopback => 0,
            Self::Ethernet => 1,
            Self::RawIp => 101,
            Self::LinuxSll => 113,
            Self::LinuxSll2 => 276,
            Self::Unknown(other) => other,
        }
    }
}

impl fmt::Display for LinkType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullLoopback => write!(f, "Null/Loopback"),
            Self::Ethernet => write!(f, "Ethernet II"),
            Self::RawIp => write!(f, "Raw IP"),
            Self::LinuxSll => write!(f, "Linux SLL"),
            Self::LinuxSll2 => write!(f, "Linux SLL2"),
            Self::Unknown(code) => write!(f, "Unknown (DLT {code})"),
        }
    }
}

/// Format of an offline packet capture file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureFileFormat {
    Pcap,
    PcapNg,
}

/// Honest scope of traffic visibility provided by a capture source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VisibilityScope {
    /// Captures this host's traffic plus LAN broadcast/multicast frames only.
    HostAndBroadcastOnly,
    /// Offline trace; actual coverage depends on where the trace was recorded.
    DependsOnFileSource,
    /// Upstream mirror/router stream exposing traffic across the LAN/gateway.
    NetworkWide,
}

impl fmt::Display for VisibilityScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostAndBroadcastOnly => {
                write!(f, "Host-local unicast + LAN broadcast/multicast only")
            }
            Self::DependsOnFileSource => write!(f, "Offline file (scope depends on recorder)"),
            Self::NetworkWide => write!(f, "Network-wide capture source"),
        }
    }
}

/// Identifies which capture source mode is active.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureMode {
    LaptopLocal {
        interface_name: String,
        description: Option<String>,
        promiscuous: bool,
    },
    MirrorPort {
        interface_name: String,
        description: Option<String>,
    },
    OfflineFile {
        path: String,
        format: CaptureFileFormat,
    },
    RouterStream {
        source_kind: String,
        endpoint: String,
    },
}

impl CaptureMode {
    pub fn visibility_scope(&self) -> VisibilityScope {
        match self {
            Self::LaptopLocal { .. } => VisibilityScope::HostAndBroadcastOnly,
            Self::OfflineFile { .. } => VisibilityScope::DependsOnFileSource,
            Self::MirrorPort { .. } | Self::RouterStream { .. } => VisibilityScope::NetworkWide,
        }
    }

    pub fn label(&self) -> String {
        match self {
            Self::LaptopLocal {
                interface_name,
                description,
                ..
            } => {
                let name = description.as_deref().unwrap_or(interface_name);
                format!("Laptop Local (Npcap: {name})")
            }
            Self::MirrorPort {
                interface_name,
                description,
            } => {
                let name = description.as_deref().unwrap_or(interface_name);
                format!("Mirror/SPAN Port (Npcap: {name})")
            }
            Self::OfflineFile { path, format } => {
                let fmt_str = match format {
                    CaptureFileFormat::Pcap => "PCAP",
                    CaptureFileFormat::PcapNg => "PCAPNG",
                };
                format!("Offline {fmt_str} ({path})")
            }
            Self::RouterStream {
                source_kind,
                endpoint,
            } => format!("Router Stream ({source_kind} @ {endpoint})"),
        }
    }
}

/// Raw captured packet frame passed from `CaptureSource` into the processing engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawPacket {
    /// 1-based packet sequence number within the current capture session.
    pub index: u64,
    /// Capture timestamp in nanoseconds since the Unix epoch.
    pub timestamp_ns: u64,
    /// Number of bytes actually captured and stored in `data`.
    pub captured_len: u32,
    /// Original on-wire length reported by the NIC or capture file.
    pub original_len: u32,
    /// Link-layer encapsulation format for `data`.
    pub link_type: LinkType,
    /// Captured packet bytes.
    pub data: Vec<u8>,
}

/// Runtime capture and backpressure counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStats {
    pub packets_captured: u64,
    pub bytes_captured: u64,
    /// Packets intentionally dropped because the bounded pipeline queue was full.
    pub packets_dropped_queue: u64,
    /// Packets dropped by the Npcap kernel buffer (`ps_drop`), when available.
    pub packets_dropped_kernel: u64,
    /// Packets dropped by the network interface (`ps_ifdrop`), when available.
    pub packets_dropped_interface: u64,
}

/// Available network capture interface metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceInfo {
    pub index: usize,
    pub name: String,
    pub description: Option<String>,
    pub addresses: Vec<String>,
    pub is_loopback: bool,
    pub is_up: bool,
    pub is_running: bool,
}

/// Errors returned by capture sources and pipeline components.
#[derive(Debug)]
pub enum CaptureError {
    Io(io::Error),
    Pcap(String),
    InvalidFormat(String),
    PermissionDenied(String),
    NotFound(String),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Pcap(msg) => write!(f, "Capture driver error: {msg}"),
            Self::InvalidFormat(msg) => write!(f, "Invalid capture format: {msg}"),
            Self::PermissionDenied(msg) => write!(f, "Permission denied: {msg}"),
            Self::NotFound(msg) => write!(f, "Not found: {msg}"),
        }
    }
}

impl std::error::Error for CaptureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for CaptureError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::NotFound => Self::NotFound(err.to_string()),
            io::ErrorKind::PermissionDenied => Self::PermissionDenied(err.to_string()),
            _ => Self::Io(err),
        }
    }
}
