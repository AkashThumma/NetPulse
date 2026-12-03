export interface CaptureStats {
  packets_captured: number;
  bytes_captured: number;
  packets_dropped_queue: number;
  packets_dropped_kernel: number;
  packets_dropped_interface: number;
}

export interface InterfaceInfo {
  index: number;
  name: string;
  description: string | null;
  addresses: string[];
  is_loopback: boolean;
  is_up: boolean;
  is_running: boolean;
}

export interface CaptureStatusDto {
  running: boolean;
  capture_id: number | null;
  mode_label: string;
  visibility_scope: string;
  interface_name: string | null;
  stats: CaptureStats;
  doh_dot_note: string;
}

export interface DeviceRecord {
  id: string;
  mac: string | null;
  primary_ip: string | null;
  ips: string[];
  hostname: string | null;
  vendor: string | null;
  is_randomized_mac: boolean;
  is_gateway: boolean;
  is_local_host: boolean;
  is_online: boolean;
  first_seen_ns: number;
  last_seen_ns: number;
  tx_bytes: number;
  rx_bytes: number;
  tx_packets: number;
  rx_packets: number;
  discovery_sources: string[];
  attribution_note: string;
}

export interface PacketSummaryRow {
  capture_id: number;
  packet_no: number;
  timestamp_ns: number;
  src_ip: string;
  dst_ip: string;
  src_mac: string | null;
  dst_mac: string | null;
  src_port: number | null;
  dst_port: number | null;
  protocol: string;
  length: number;
  info: string;
  dns_query: string | null;
  is_encrypted: boolean;
}

export interface FieldSpan {
  start: number;
  end: number;
}

export interface DecodedField {
  name: string;
  value: string;
  span: FieldSpan | null;
  children: DecodedField[];
}

export interface ProtocolLayer {
  name: string;
  short_name: string;
  summary: string;
  span: FieldSpan;
  fields: DecodedField[];
}

export interface DecodedPacket {
  index: number;
  timestamp_ns: number;
  captured_len: number;
  original_len: number;
  raw_len: number;
  layers: ProtocolLayer[];
  metadata: {
    src_ip: string | null;
    dst_ip: string | null;
    src_port: number | null;
    dst_port: number | null;
    top_protocol: string;
    info: string;
    is_encrypted: boolean;
    warnings: string[];
  };
}

export interface PacketDetailResponse {
  decoded: DecodedPacket;
  raw_bytes: number[];
}

export interface DnsLogEntry {
  capture_id: number;
  packet_no: number;
  timestamp_ns: number;
  device_ip: string | null;
  device_mac: string | null;
  domain: string;
  query_type: string;
  response_code: string | null;
  resolved_ips: string[];
  protocol: string;
  is_response: boolean;
  attribution_reliable: boolean;
}

export interface ProtocolShare {
  protocol: string;
  packets: number;
  bytes: number;
}

export interface TrafficRatePoint {
  timestamp_sec: number;
  rx_bytes: number;
  tx_bytes: number;
  packets: number;
}

export interface AnalyticsSnapshot {
  total_packets: number;
  total_bytes: number;
  total_rx_bytes: number;
  total_tx_bytes: number;
  current_rx_bps: number;
  current_tx_bps: number;
  current_pps: number;
  active_connections: number;
  protocols: ProtocolShare[];
  history: TrafficRatePoint[];
}

export type AlertSeverity = "Info" | "Low" | "Medium" | "High";

export interface SecurityAlert {
  id: string;
  timestamp_ns: number;
  severity: AlertSeverity;
  category: string;
  title: string;
  explanation: string;
  evidence: string[];
  source_ip: string | null;
  acknowledged: boolean;
}

export interface CaptureRecord {
  id: number;
  mode_label: string;
  visibility_scope: string;
  interface_name: string;
  pcap_path: string | null;
  started_at_ns: number;
  ended_at_ns: number | null;
  packet_count: number;
  byte_count: number;
  dropped_queue: number;
  dropped_kernel: number;
  status: string;
  file_size_bytes: number;
}

export interface AppSettings {
  retain_packet_bytes_to_pcap: boolean;
  max_retained_captures: number;
  max_storage_mb: number;
  ring_buffer_packets: number;
  offline_device_timeout_secs: number;
  manuf_file_path: string | null;
}

export interface RouterCapabilityStatus {
  gateway_ip: string;
  ssh_open: boolean;
  telnet_open: boolean;
  snmp_port_open: boolean;
  http_admin_open: boolean;
  https_admin_open: boolean;
  supports_live_ssh_tcpdump: boolean;
  summary: string;
  recommended_paths: string[];
}

export type StartCapturePayload =
  | {
      kind: "laptop_local";
      interface: string;
      promiscuous: boolean;
      bpf_filter?: string;
    }
  | {
      kind: "mirror_port";
      interface: string;
      bpf_filter?: string;
    }
  | {
      kind: "router_ssh";
      host: string;
      port: number;
      username: string;
      remote_interface: string;
      bpf_filter?: string;
    }
  | {
      kind: "tzsp";
      bind_addr: string;
    };

export type ServerEvent =
  | { type: "packet_batch"; packets: PacketSummaryRow[] }
  | { type: "stats_tick"; analytics: AnalyticsSnapshot; capture: CaptureStatusDto }
  | { type: "devices_updated"; devices: DeviceRecord[] }
  | { type: "dns_batch"; entries: DnsLogEntry[] }
  | { type: "alert_triggered"; alert: SecurityAlert }
  | { type: "capture_state"; status: CaptureStatusDto };

export type PageId =
  | "overview"
  | "devices"
  | "live"
  | "inspector"
  | "domains"
  | "analytics"
  | "alerts"
  | "history"
  | "settings";
