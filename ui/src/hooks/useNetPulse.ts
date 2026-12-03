import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "../api";
import type {
  AnalyticsSnapshot,
  AppSettings,
  CaptureRecord,
  CaptureStatusDto,
  DeviceRecord,
  DnsLogEntry,
  InterfaceInfo,
  PacketSummaryRow,
  SecurityAlert,
  ServerEvent,
  StartCapturePayload,
} from "../types";

const EMPTY_ANALYTICS: AnalyticsSnapshot = {
  total_packets: 0,
  total_bytes: 0,
  total_rx_bytes: 0,
  total_tx_bytes: 0,
  current_rx_bps: 0,
  current_tx_bps: 0,
  current_pps: 0,
  active_connections: 0,
  protocols: [],
  history: [],
};

const EMPTY_STATUS: CaptureStatusDto = {
  running: false,
  capture_id: null,
  mode_label: "Idle (connecting...)",
  visibility_scope: "Connecting to backend",
  interface_name: null,
  stats: {
    packets_captured: 0,
    bytes_captured: 0,
    packets_dropped_queue: 0,
    packets_dropped_kernel: 0,
    packets_dropped_interface: 0,
  },
  doh_dot_note:
    "Plain UDP/TCP port 53 DNS, mDNS (5353), and LLMNR (5355) queries are visible when traffic crosses the capture point. DNS over HTTPS (DoH) and DNS over TLS (DoT) encrypt DNS inside TLS tunnels and cannot be observed by ordinary DNS monitoring.",
};

export function useNetPulse() {
  const [wsConnected, setWsConnected] = useState(false);
  const [backendError, setBackendError] = useState<string | null>(null);
  const [status, setStatus] = useState<CaptureStatusDto>(EMPTY_STATUS);
  const [interfaces, setInterfaces] = useState<InterfaceInfo[]>([]);
  const [devices, setDevices] = useState<DeviceRecord[]>([]);
  const [packets, setPackets] = useState<PacketSummaryRow[]>([]);
  const [dnsLogs, setDnsLogs] = useState<DnsLogEntry[]>([]);
  const [analytics, setAnalytics] = useState<AnalyticsSnapshot>(EMPTY_ANALYTICS);
  const [alerts, setAlerts] = useState<SecurityAlert[]>([]);
  const [captures, setCaptures] = useState<CaptureRecord[]>([]);
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [livePaused, setLivePaused] = useState(false);
  const pausedRef = useRef(false);
  pausedRef.current = livePaused;

  const refreshAll = useCallback(async () => {
    try {
      const [st, ifaces, devs, pkts, dns, ana, al, caps, sets] = await Promise.all([
        api.getStatus(),
        api.getInterfaces(),
        api.getDevices(),
        api.getPackets({ limit: 400 }),
        api.getDns({ limit: 300 }),
        api.getAnalytics(),
        api.getAlerts(),
        api.getCaptures(),
        api.getSettings(),
      ]);
      setStatus(st);
      setInterfaces(ifaces);
      setDevices(devs);
      setPackets(pkts);
      setDnsLogs(dns);
      setAnalytics(ana);
      setAlerts(al);
      setCaptures(caps);
      setSettings(sets);
      setBackendError(null);
    } catch (err) {
      setBackendError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    let closed = false;
    let timer: number | undefined;
    let ws: WebSocket | null = null;

    const connect = () => {
      if (closed) return;
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const url = `${proto}//${window.location.host}/ws/live`;
      ws = new WebSocket(url);

      ws.onopen = () => {
        setWsConnected(true);
        setBackendError(null);
      };

      ws.onmessage = (ev) => {
        try {
          const event = JSON.parse(String(ev.data)) as ServerEvent;
          switch (event.type) {
            case "capture_state":
              setStatus(event.status);
              void api.getCaptures().then(setCaptures).catch(() => {});
              break;
            case "stats_tick":
              setAnalytics(event.analytics);
              setStatus(event.capture);
              break;
            case "devices_updated":
              setDevices(event.devices);
              break;
            case "packet_batch":
              if (!pausedRef.current && event.packets.length > 0) {
                setPackets((prev) => {
                  const incoming = [...event.packets].reverse();
                  return [...incoming, ...prev].slice(0, 2000);
                });
              }
              break;
            case "dns_batch":
              if (event.entries.length > 0) {
                setDnsLogs((prev) => [...event.entries, ...prev].slice(0, 1000));
              }
              break;
            case "alert_triggered":
              setAlerts((prev) => [event.alert, ...prev.filter((a) => a.id !== event.alert.id)].slice(0, 500));
              break;
          }
        } catch {
          // ignore malformed event
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (!closed) {
          timer = window.setTimeout(connect, 2000);
        }
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      closed = true;
      if (timer != null) window.clearTimeout(timer);
      ws?.close();
    };
  }, []);

  const startCapture = useCallback(async (payload: StartCapturePayload) => {
    const next = await api.startCapture(payload);
    setStatus(next);
    const caps = await api.getCaptures();
    setCaptures(caps);
    return next;
  }, []);

  const stopCapture = useCallback(async () => {
    const next = await api.stopCapture();
    setStatus(next);
    const [caps, devs] = await Promise.all([api.getCaptures(), api.getDevices()]);
    setCaptures(caps);
    setDevices(devs);
    return next;
  }, []);

  const discoverDevices = useCallback(async (activeArp = true) => {
    const res = await api.discoverDevices(activeArp);
    const devs = await api.getDevices();
    setDevices(devs);
    return res;
  }, []);

  const importCapture = useCallback(
    async (path: string) => {
      const res = await api.importCapture(path);
      await refreshAll();
      return res.capture_id;
    },
    [refreshAll],
  );

  const deleteCapture = useCallback(async (id: number) => {
    await api.deleteCapture(id);
    setCaptures((prev) => prev.filter((c) => c.id !== id));
  }, []);

  const acknowledgeAlert = useCallback(async (id: string) => {
    await api.ackAlert(id);
    setAlerts((prev) => prev.map((a) => (a.id === id ? { ...a, acknowledged: true } : a)));
  }, []);

  const updateSettings = useCallback(async (next: AppSettings) => {
    const saved = await api.saveSettings(next);
    setSettings(saved);
    return saved;
  }, []);

  return {
    wsConnected,
    backendError,
    status,
    interfaces,
    devices,
    packets,
    dnsLogs,
    analytics,
    alerts,
    captures,
    settings,
    livePaused,
    setLivePaused,
    refreshAll,
    startCapture,
    stopCapture,
    discoverDevices,
    importCapture,
    deleteCapture,
    acknowledgeAlert,
    updateSettings,
  };
}
