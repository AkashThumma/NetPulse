use crate::source::CaptureSource;
use crate::types::{
    CaptureError, CaptureMode, CaptureStats, LinkType, MAX_PACKET_BYTES, RawPacket,
};
use serde::{Deserialize, Serialize};
use std::io::{BufReader, Read};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Result of inspecting whether an authorized local gateway exposes packet streaming.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterCapabilityStatus {
    pub gateway_ip: String,
    pub ssh_open: bool,
    pub telnet_open: bool,
    pub snmp_port_open: bool,
    pub http_admin_open: bool,
    pub https_admin_open: bool,
    pub supports_live_ssh_tcpdump: bool,
    pub summary: String,
    pub recommended_paths: Vec<String>,
}

/// Probe standard management/streaming ports on an authorized gateway IP with short timeouts.
pub fn probe_router_capabilities(gateway_ip: &str) -> RouterCapabilityStatus {
    let check = |port: u16| -> bool {
        let addr_str = format!("{gateway_ip}:{port}");
        let Ok(mut addrs) = addr_str.to_socket_addrs() else {
            return false;
        };
        let Some(addr) = addrs.next() else {
            return false;
        };
        TcpStream::connect_timeout(&addr, Duration::from_millis(450)).is_ok()
    };

    let ssh_open = check(22);
    let telnet_open = check(23);
    let http_admin_open = check(80);
    let https_admin_open = check(443);
    // Note: UDP port 161 reachability cannot be verified reliably via TCP connect.
    let snmp_port_open = false;

    let mut recommended_paths = Vec::new();
    let summary = if ssh_open {
        recommended_paths.push(
            "Use Router SSH tcpdump stream (`ssh <user>@<router> tcpdump -i br-lan -U -w -`)"
                .to_string(),
        );
        "Gateway exposes SSH (port 22). If tcpdump is installed on the router, NetPulse can stream live network-wide captures.".to_string()
    } else {
        recommended_paths.push(
            "Check your router's HTTPS admin panel for built-in Packet Capture / Diagnostic Export (`.pcap`) or Port Mirroring.".to_string(),
        );
        recommended_paths.push(
            "For continuous wire-speed network-wide capture, place a managed switch with SPAN/Port Mirroring between the router and an AP, wired to your Ethernet NIC (`MirrorPort` mode).".to_string(),
        );
        recommended_paths.push(
            "Or stream TZSP from a secondary OpenWrt/MikroTik AP/gateway to NetPulse UDP port 37008.".to_string(),
        );
        format!(
            "Gateway {gateway_ip} has SSH/Telnet closed (typical for ISP fiber CPE/ONT routers). NetPulse can discover LAN devices via ARP/broadcasts and monitor laptop traffic directly, while network-wide packet capture requires a mirror port or capture-capable AP/router."
        )
    };

    RouterCapabilityStatus {
        gateway_ip: gateway_ip.to_string(),
        ssh_open,
        telnet_open,
        snmp_port_open,
        http_admin_open,
        https_admin_open,
        supports_live_ssh_tcpdump: ssh_open,
        summary,
        recommended_paths,
    }
}

/// Configuration for streaming live `tcpdump` PCAP output over SSH from an authorized router.
#[derive(Debug, Clone)]
pub struct RouterSshConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub remote_interface: String,
    pub bpf_filter: Option<String>,
}

/// Streams real PCAP packets from an authorized router via `ssh ... tcpdump -U -w -`.
pub struct RouterSshCaptureSource {
    child: Child,
    reader: BufReader<ChildStdout>,
    little_endian: bool,
    nanoseconds: bool,
    link_type: LinkType,
    mode: CaptureMode,
    stats: CaptureStats,
}

impl RouterSshCaptureSource {
    pub fn connect(config: &RouterSshConfig) -> Result<Self, CaptureError> {
        let target = format!("{}@{}", config.username, config.host);
        let filter_part = config
            .bpf_filter
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|f| format!(" '{f}'"))
            .unwrap_or_default();
        let remote_cmd = format!(
            "tcpdump -i {} -U -s 0 -w -{filter_part}",
            config.remote_interface
        );

        let mut child = Command::new("ssh")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("ConnectTimeout=6")
            .arg("-p")
            .arg(config.port.to_string())
            .arg(&target)
            .arg(&remote_cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| {
                CaptureError::Pcap(format!("Failed to launch OpenSSH client (`ssh`): {err}"))
            })?;

        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| CaptureError::Pcap("Missing stdout pipe from SSH process".into()))?;
        let mut reader = BufReader::new(stdout);

        let mut hdr = [0u8; 24];
        reader.read_exact(&mut hdr).map_err(|err| {
            let _ = child.kill();
            CaptureError::Pcap(format!(
                "Failed reading PCAP global header from SSH tcpdump stream: {err}. Verify SSH key auth and that tcpdump is installed on {target}."
            ))
        })?;

        let magic: [u8; 4] = hdr[0..4].try_into().expect("4 bytes");
        let (little_endian, nanoseconds) = match magic {
            [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
            _ => {
                let _ = child.kill();
                return Err(CaptureError::InvalidFormat(format!(
                    "Unexpected PCAP stream magic from router: {:02x?}",
                    magic
                )));
            }
        };

        let dlt = if little_endian {
            u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]])
        } else {
            u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]])
        };

        Ok(Self {
            child,
            reader,
            little_endian,
            nanoseconds,
            link_type: LinkType::from_dlt(dlt),
            mode: CaptureMode::RouterStream {
                source_kind: "SSH tcpdump".to_string(),
                endpoint: format!("{target}:{}", config.remote_interface),
            },
            stats: CaptureStats::default(),
        })
    }
}

impl CaptureSource for RouterSshCaptureSource {
    fn mode(&self) -> &CaptureMode {
        &self.mode
    }

    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn stops_on_none(&self) -> bool {
        true
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let mut rec = [0u8; 16];
        let mut read_so_far = 0usize;
        while read_so_far < 16 {
            let n = self.reader.read(&mut rec[read_so_far..])?;
            if n == 0 {
                if read_so_far == 0 {
                    return Ok(None);
                }
                return Err(CaptureError::InvalidFormat(
                    "SSH tcpdump stream ended mid-header".into(),
                ));
            }
            read_so_far += n;
        }

        let u32_at = |slice: &[u8]| -> u32 {
            let arr: [u8; 4] = slice.try_into().expect("4 bytes");
            if self.little_endian {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }
        };

        let ts_sec = u32_at(&rec[0..4]) as u64;
        let ts_sub = u32_at(&rec[4..8]) as u64;
        let incl_len = u32_at(&rec[8..12]);
        let orig_len = u32_at(&rec[12..16]);

        if (incl_len as usize) > MAX_PACKET_BYTES {
            return Err(CaptureError::InvalidFormat(format!(
                "SSH stream packet length {incl_len} exceeds limit"
            )));
        }

        let mut data = vec![0u8; incl_len as usize];
        self.reader.read_exact(&mut data)?;

        let sub_ns = if self.nanoseconds {
            ts_sub
        } else {
            ts_sub.saturating_mul(1_000)
        };
        let timestamp_ns = ts_sec.saturating_mul(1_000_000_000).saturating_add(sub_ns);
        self.stats.packets_captured += 1;
        self.stats.bytes_captured += data.len() as u64;

        Ok(Some(RawPacket {
            index: self.stats.packets_captured,
            timestamp_ns,
            captured_len: incl_len,
            original_len: orig_len,
            link_type: self.link_type,
            data,
        }))
    }

    fn stats(&self) -> CaptureStats {
        self.stats
    }
}

impl Drop for RouterSshCaptureSource {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Receives live TZSP (TaZmen Sniffer Protocol, UDP port 37008) mirrored packet streams
/// from MikroTik RouterOS or compatible network devices.
pub struct TzspCaptureSource {
    socket: UdpSocket,
    buf: Vec<u8>,
    link_type: LinkType,
    mode: CaptureMode,
    stats: CaptureStats,
}

impl TzspCaptureSource {
    pub fn bind(bind_addr: &str) -> Result<Self, CaptureError> {
        let socket = UdpSocket::bind(bind_addr)?;
        socket.set_read_timeout(Some(Duration::from_millis(200)))?;
        let local = socket.local_addr()?.to_string();
        Ok(Self {
            socket,
            buf: vec![0u8; 65_536],
            link_type: LinkType::Ethernet,
            mode: CaptureMode::RouterStream {
                source_kind: "TZSP UDP Mirror".to_string(),
                endpoint: local,
            },
            stats: CaptureStats::default(),
        })
    }
}

impl CaptureSource for TzspCaptureSource {
    fn mode(&self) -> &CaptureMode {
        &self.mode
    }

    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let n = match self.socket.recv(&mut self.buf) {
            Ok(n) => n,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock
                    || err.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Ok(None);
            }
            Err(err) => return Err(CaptureError::Io(err)),
        };

        let Some((encap_link_type, payload)) = parse_tzsp_frame(&self.buf[..n]) else {
            return Ok(None);
        };

        let timestamp_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let len = payload.len() as u32;
        self.stats.packets_captured += 1;
        self.stats.bytes_captured += payload.len() as u64;

        Ok(Some(RawPacket {
            index: self.stats.packets_captured,
            timestamp_ns,
            captured_len: len,
            original_len: len,
            link_type: encap_link_type,
            data: payload.to_vec(),
        }))
    }

    fn stats(&self) -> CaptureStats {
        self.stats
    }
}

/// Parse TZSP header: version(1), type(1), encapsulated_proto(2 BE), tagged fields ending at 0x01.
pub fn parse_tzsp_frame(frame: &[u8]) -> Option<(LinkType, &[u8])> {
    if frame.len() < 5 || frame[0] != 1 {
        return None;
    }
    let pkt_type = frame[1];
    // 0 = packet received, 1 = packet transmitted
    if pkt_type > 1 {
        return None;
    }
    let encap_proto = u16::from_be_bytes([frame[2], frame[3]]);
    let link_type = match encap_proto {
        1 => LinkType::Ethernet,
        18 => LinkType::RawIp,
        other => LinkType::Unknown(other as u32),
    };

    let mut pos = 4usize;
    while pos < frame.len() {
        let tag = frame[pos];
        pos += 1;
        match tag {
            0x00 => continue, // Padding
            0x01 => {
                // End of tags
                return (pos <= frame.len()).then_some((link_type, &frame[pos..]));
            }
            _ => {
                if pos >= frame.len() {
                    return None;
                }
                let tag_len = frame[pos] as usize;
                pos += 1;
                if pos + tag_len > frame.len() {
                    return None;
                }
                pos += tag_len;
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_tzsp_ethernet_packet() {
        let tzsp = vec![
            0x01, // version 1
            0x00, // received packet
            0x00, 0x01, // Ethernet
            0x0a, 0x01, 0x00, // sample tag len=1
            0x01, // End tag
            0xaa, 0xbb, 0xcc, 0xdd, // encapsulated bytes
        ];
        let (lt, payload) = parse_tzsp_frame(&tzsp).expect("valid tzsp");
        assert_eq!(lt, LinkType::Ethernet);
        assert_eq!(payload, &[0xaa, 0xbb, 0xcc, 0xdd]);
    }
}
