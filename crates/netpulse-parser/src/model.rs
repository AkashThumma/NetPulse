use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::IpAddr;

/// Half-open byte range `[start, end)` relative to the start of `RawPacket::data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldSpan {
    pub start: usize,
    pub end: usize,
}

impl FieldSpan {
    pub fn new(start: usize, end: usize) -> Self {
        Self {
            start,
            end: end.max(start),
        }
    }

    pub fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub fn is_empty(self) -> bool {
        self.end <= self.start
    }

    pub fn slice(self, raw: &[u8]) -> Option<&[u8]> {
        if self.end <= raw.len() && self.start <= self.end {
            Some(&raw[self.start..self.end])
        } else {
            None
        }
    }
}

/// Individual decoded header/protocol field with optional nested subfields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedField {
    pub name: String,
    pub value: String,
    pub span: Option<FieldSpan>,
    pub children: Vec<DecodedField>,
}

impl DecodedField {
    pub fn new(name: impl Into<String>, value: impl Into<String>, span: Option<FieldSpan>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            span,
            children: Vec::new(),
        }
    }

    pub fn with_children(
        name: impl Into<String>,
        value: impl Into<String>,
        span: Option<FieldSpan>,
        children: Vec<DecodedField>,
    ) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            span,
            children,
        }
    }
}

/// One decoded protocol layer in the packet inspection tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolLayer {
    pub name: String,
    pub short_name: String,
    pub summary: String,
    pub span: FieldSpan,
    pub fields: Vec<DecodedField>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Other(u8),
}

impl fmt::Display for TransportProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => write!(f, "TCP"),
            Self::Udp => write!(f, "UDP"),
            Self::Icmp => write!(f, "ICMP"),
            Self::Icmpv6 => write!(f, "ICMPv6"),
            Self::Other(p) => write!(f, "IPProto({p})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArpSummary {
    pub operation: String,
    pub sender_mac: Option<[u8; 6]>,
    pub sender_ip: Option<IpAddr>,
    pub target_mac: Option<[u8; 6]>,
    pub target_ip: Option<IpAddr>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: String,
    pub qclass: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsAnswer {
    pub name: String,
    pub rtype: String,
    pub ttl: u32,
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSummary {
    pub transaction_id: u16,
    pub is_response: bool,
    pub rcode: String,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSummary {
    pub record_version: String,
    pub negotiated_or_offered_version: Option<String>,
    pub handshake_type: Option<String>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub cipher_suites: Vec<String>,
    pub has_encrypted_application_data: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpSummary {
    pub is_request: bool,
    pub first_line: String,
    pub host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpSummary {
    pub message_type: String,
    pub client_mac: Option<[u8; 6]>,
    pub client_ip: Option<IpAddr>,
    pub hostname: Option<String>,
}

/// Structured metadata extracted from a packet for list views, analytics, and filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedMetadata {
    pub src_mac: Option<[u8; 6]>,
    pub dst_mac: Option<[u8; 6]>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub transport: Option<TransportProtocol>,
    pub top_protocol: String,
    pub info: String,
    pub arp: Option<ArpSummary>,
    pub dns: Option<DnsSummary>,
    pub tls: Option<TlsSummary>,
    pub http: Option<HttpSummary>,
    pub dhcp: Option<DhcpSummary>,
    pub payload_span: Option<FieldSpan>,
    pub is_encrypted: bool,
    pub warnings: Vec<String>,
}

impl Default for ParsedMetadata {
    fn default() -> Self {
        Self {
            src_mac: None,
            dst_mac: None,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: None,
            transport: None,
            top_protocol: "RAW".to_string(),
            info: String::new(),
            arp: None,
            dns: None,
            tls: None,
            http: None,
            dhcp: None,
            payload_span: None,
            is_encrypted: false,
            warnings: Vec::new(),
        }
    }
}

impl ParsedMetadata {
    pub fn display_source(&self) -> String {
        if let Some(ip) = self.src_ip {
            ip.to_string()
        } else if let Some(mac) = self.src_mac {
            format_mac(mac)
        } else {
            "-".to_string()
        }
    }

    pub fn display_destination(&self) -> String {
        if let Some(ip) = self.dst_ip {
            ip.to_string()
        } else if let Some(mac) = self.dst_mac {
            format_mac(mac)
        } else {
            "-".to_string()
        }
    }
}

/// Complete decoded representation of a captured packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedPacket {
    pub index: u64,
    pub timestamp_ns: u64,
    pub captured_len: u32,
    pub original_len: u32,
    pub raw_len: usize,
    pub layers: Vec<ProtocolLayer>,
    pub metadata: ParsedMetadata,
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}
