import type {
  AnalyticsSnapshot,
  AppSettings,
  CaptureRecord,
  CaptureStatusDto,
  DeviceRecord,
  DnsLogEntry,
  InterfaceInfo,
  PacketDetailResponse,
  PacketSummaryRow,
  RouterCapabilityStatus,
  SecurityAlert,
  StartCapturePayload,
} from "./types";

async function request<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) msg = body.error;
    } catch {
      // ignore non-JSON body
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

export const api = {
  getStatus: () => request<CaptureStatusDto>("/api/status"),
  getInterfaces: () => request<InterfaceInfo[]>("/api/interfaces"),
  probeRouter: (gateway?: string) =>
    request<RouterCapabilityStatus>(
      gateway ? `/api/router/probe?gateway=${encodeURIComponent(gateway)}` : "/api/router/probe",
    ),
  startCapture: (payload: StartCapturePayload) =>
    request<CaptureStatusDto>("/api/capture/start", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  stopCapture: () =>
    request<CaptureStatusDto>("/api/capture/stop", { method: "POST" }),
  importCapture: (path: string) =>
    request<{ capture_id: number }>("/api/capture/import", {
      method: "POST",
      body: JSON.stringify({ path }),
    }),
  getPackets: (params: { captureId?: number; filter?: string; limit?: number; offset?: number }) => {
    const q = new URLSearchParams();
    if (params.captureId != null) q.set("capture_id", String(params.captureId));
    if (params.filter) q.set("filter", params.filter);
    if (params.limit != null) q.set("limit", String(params.limit));
    if (params.offset != null) q.set("offset", String(params.offset));
    return request<PacketSummaryRow[]>(`/api/packets?${q.toString()}`);
  },
  getPacketDetail: (captureId: number, packetNo: number) =>
    request<PacketDetailResponse>(`/api/packets/${captureId}/${packetNo}`),
  getDevices: () => request<DeviceRecord[]>("/api/devices"),
  discoverDevices: (activeArp = true) =>
    request<{ note: string }>("/api/devices/discover", {
      method: "POST",
      body: JSON.stringify({ active_arp: activeArp }),
    }),
  getDns: (params: { domain?: string; device?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params.domain) q.set("domain", params.domain);
    if (params.device) q.set("device", params.device);
    if (params.limit != null) q.set("limit", String(params.limit));
    return request<DnsLogEntry[]>(`/api/dns?${q.toString()}`);
  },
  getAnalytics: () => request<AnalyticsSnapshot>("/api/analytics"),
  getAlerts: () => request<SecurityAlert[]>("/api/alerts"),
  ackAlert: (id: string) =>
    request<{ acknowledged: boolean }>(`/api/alerts/${encodeURIComponent(id)}/ack`, {
      method: "POST",
    }),
  getCaptures: () => request<CaptureRecord[]>("/api/captures"),
  deleteCapture: (id: number) =>
    request<{ deleted: boolean }>(`/api/captures/${id}`, { method: "DELETE" }),
  getSettings: () => request<AppSettings>("/api/settings"),
  saveSettings: (settings: AppSettings) =>
    request<AppSettings>("/api/settings", {
      method: "PUT",
      body: JSON.stringify(settings),
    }),
  exportPcapUrl: (id: number) => `/api/captures/${id}/export/pcap`,
  exportCsvUrl: (id: number, filter?: string) =>
    filter
      ? `/api/captures/${id}/export/csv?filter=${encodeURIComponent(filter)}`
      : `/api/captures/${id}/export/csv`,
};
