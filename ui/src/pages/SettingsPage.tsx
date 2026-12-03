import { useEffect, useState } from "react";
import { Radio, Save } from "lucide-react";
import { api } from "../api";
import type { AppSettings, RouterCapabilityStatus } from "../types";

interface Props {
  settings: AppSettings | null;
  onSaveSettings: (next: AppSettings) => Promise<AppSettings>;
}

export function SettingsPage({ settings, onSaveSettings }: Props) {
  const [form, setForm] = useState<AppSettings>(
    settings ?? {
      retain_packet_bytes_to_pcap: false,
      max_retained_captures: 25,
      max_storage_mb: 512,
      ring_buffer_packets: 5000,
      offline_device_timeout_secs: 120,
      manuf_file_path: null,
    },
  );
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [gatewayIp, setGatewayIp] = useState("192.168.1.1");
  const [routerReport, setRouterReport] = useState<RouterCapabilityStatus | null>(null);
  const [probing, setProbing] = useState(false);

  useEffect(() => {
    if (settings) setForm(settings);
  }, [settings]);

  const handleSave = async () => {
    setSaving(true);
    setMsg(null);
    try {
      await onSaveSettings(form);
      setMsg("Settings saved.");
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  };

  const handleProbe = async () => {
    setProbing(true);
    try {
      const report = await api.probeRouter(gatewayIp.trim() || undefined);
      setRouterReport(report);
    } catch (e) {
      setMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setProbing(false);
    }
  };

  return (
    <div className="space-y-4 max-w-4xl">
      <div className="rounded-lg border border-np-border bg-np-surface p-4 space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold">Capture, Retention & Privacy Defaults</h2>
            <p className="text-xs text-np-muted mt-0.5">
              Packet byte persistence to disk is disabled by default; in-memory ring buffer still
              powers live Packet Inspector safely.
            </p>
          </div>
          <button
            onClick={() => void handleSave()}
            disabled={saving}
            className="inline-flex items-center gap-1.5 rounded bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
          >
            <Save className="w-3.5 h-3.5" />
            Save Settings
          </button>
        </div>

        {msg && (
          <div className="rounded border border-sky-800 bg-sky-950/40 px-3 py-2 text-xs text-sky-200">
            {msg}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <label className="flex items-start gap-2.5 md:col-span-2 cursor-pointer rounded border border-np-border bg-np-bg p-3">
            <input
              type="checkbox"
              checked={form.retain_packet_bytes_to_pcap}
              onChange={(e) =>
                setForm({ ...form, retain_packet_bytes_to_pcap: e.target.checked })
              }
              className="mt-0.5"
            />
            <div>
              <div className="font-medium text-np-text">
                Save raw packet bytes to rolling `.pcap` files on disk
              </div>
              <div className="text-np-muted mt-0.5">
                Required for exporting historical `.pcap` files and inspecting packets after a
                server restart. Never decrypts TLS traffic.
              </div>
            </div>
          </label>

          <div>
            <label className="block text-np-muted mb-1">Max Retained Captures</label>
            <input
              type="number"
              min={1}
              value={form.max_retained_captures}
              onChange={(e) =>
                setForm({ ...form, max_retained_captures: Number(e.target.value) || 1 })
              }
              className="w-full rounded border border-np-border bg-np-bg px-3 py-1.5 mono"
            />
          </div>

          <div>
            <label className="block text-np-muted mb-1">Max PCAP Storage Limit (MB)</label>
            <input
              type="number"
              min={16}
              value={form.max_storage_mb}
              onChange={(e) => setForm({ ...form, max_storage_mb: Number(e.target.value) || 64 })}
              className="w-full rounded border border-np-border bg-np-bg px-3 py-1.5 mono"
            />
          </div>

          <div>
            <label className="block text-np-muted mb-1">In-Memory Inspector Ring Buffer</label>
            <input
              type="number"
              min={200}
              value={form.ring_buffer_packets}
              onChange={(e) =>
                setForm({ ...form, ring_buffer_packets: Number(e.target.value) || 1000 })
              }
              className="w-full rounded border border-np-border bg-np-bg px-3 py-1.5 mono"
            />
          </div>

          <div>
            <label className="block text-np-muted mb-1">Device Offline Timeout (seconds)</label>
            <input
              type="number"
              min={15}
              value={form.offline_device_timeout_secs}
              onChange={(e) =>
                setForm({
                  ...form,
                  offline_device_timeout_secs: Number(e.target.value) || 120,
                })
              }
              className="w-full rounded border border-np-border bg-np-bg px-3 py-1.5 mono"
            />
          </div>

          <div className="md:col-span-2">
            <label className="block text-np-muted mb-1">
              Optional External OUI / Wireshark `manuf` File Path
            </label>
            <input
              value={form.manuf_file_path ?? ""}
              onChange={(e) =>
                setForm({ ...form, manuf_file_path: e.target.value.trim() || null })
              }
              placeholder="Optional path to IEEE oui.txt or Wireshark manuf file"
              className="w-full rounded border border-np-border bg-np-bg px-3 py-1.5 mono"
            />
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-np-border bg-np-surface p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold">Router Network-Wide Capture Diagnostics</h2>
            <p className="text-xs text-np-muted">
              Check whether your authorized Wi-Fi router exposes SSH/tcpdump or admin interfaces.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <input
              value={gatewayIp}
              onChange={(e) => setGatewayIp(e.target.value)}
              className="w-36 rounded border border-np-border bg-np-bg px-2.5 py-1.5 text-xs mono"
            />
            <button
              onClick={() => void handleProbe()}
              disabled={probing}
              className="inline-flex items-center gap-1.5 rounded border border-np-border bg-np-elevated hover:bg-slate-800 px-3 py-1.5 text-xs font-medium"
            >
              <Radio className="w-3.5 h-3.5 text-sky-400" />
              {probing ? "Probing..." : "Probe Gateway"}
            </button>
          </div>
        </div>

        {routerReport && (
          <div className="rounded border border-np-border bg-np-bg p-3 space-y-2 text-xs">
            <div className="flex flex-wrap gap-4 mono">
              <span>SSH (22): {String(routerReport.ssh_open)}</span>
              <span>Telnet (23): {String(routerReport.telnet_open)}</span>
              <span>HTTP (80): {String(routerReport.http_admin_open)}</span>
              <span>HTTPS (443): {String(routerReport.https_admin_open)}</span>
            </div>
            <p className="text-slate-200">{routerReport.summary}</p>
            <ul className="list-disc list-inside text-np-muted space-y-1">
              {routerReport.recommended_paths.map((r, idx) => (
                <li key={idx}>{r}</li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </div>
  );
}
