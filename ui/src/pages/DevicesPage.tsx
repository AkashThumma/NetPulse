import { useMemo, useState } from "react";
import { RefreshCw, Search } from "lucide-react";
import type { CaptureStatusDto, DeviceRecord } from "../types";
import { formatBytes, formatDateTimeNs } from "../utils/format";

interface Props {
  devices: DeviceRecord[];
  status: CaptureStatusDto;
  onDiscover: (activeArp: boolean) => Promise<{ note: string }>;
}

export function DevicesPage({ devices, status, onDiscover }: Props) {
  const [query, setQuery] = useState("");
  const [onlineOnly, setOnlineOnly] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scanNote, setScanNote] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return devices.filter((d) => {
      if (onlineOnly && !d.is_online) return false;
      if (!q) return true;
      return (
        (d.primary_ip ?? "").toLowerCase().includes(q) ||
        (d.mac ?? "").toLowerCase().includes(q) ||
        (d.hostname ?? "").toLowerCase().includes(q) ||
        (d.vendor ?? "").toLowerCase().includes(q)
      );
    });
  }, [devices, query, onlineOnly]);

  const handleScan = async (active: boolean) => {
    setScanning(true);
    setScanNote(null);
    try {
      const res = await onDiscover(active);
      setScanNote(res.note);
    } catch (e) {
      setScanNote(e instanceof Error ? e.message : String(e));
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-np-border bg-np-surface p-4">
        <div>
          <h2 className="text-sm font-semibold">Connected Devices Inventory</h2>
          <p className="text-xs text-np-muted">
            Active mode: <span className="text-slate-200">{status.mode_label}</span> —{" "}
            {status.visibility_scope}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => void handleScan(false)}
            disabled={scanning}
            className="rounded border border-np-border bg-np-elevated hover:bg-slate-800 px-3 py-1.5 text-xs font-medium disabled:opacity-50"
          >
            Read ARP Cache
          </button>
          <button
            onClick={() => void handleScan(true)}
            disabled={scanning}
            className="inline-flex items-center gap-1.5 rounded bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? "animate-spin" : ""}`} />
            {scanning ? "Scanning Subnet..." : "Active ARP Discovery"}
          </button>
        </div>
      </div>

      {scanNote && (
        <div className="rounded border border-sky-800/70 bg-sky-950/40 px-3 py-2 text-xs text-sky-200">
          {scanNote}
        </div>
      )}

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-np-muted absolute left-3 top-2.5" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by IP, MAC, hostname, or vendor..."
            className="w-full rounded border border-np-border bg-np-surface pl-8 pr-3 py-1.5 text-xs"
          />
        </div>
        <label className="inline-flex items-center gap-2 text-xs text-np-muted cursor-pointer">
          <input
            type="checkbox"
            checked={onlineOnly}
            onChange={(e) => setOnlineOnly(e.target.checked)}
          />
          Online only
        </label>
      </div>

      <div className="rounded-lg border border-np-border bg-np-surface overflow-x-auto">
        <table className="w-full text-xs">
          <thead className="bg-np-elevated text-np-muted border-b border-np-border">
            <tr>
              <th className="px-3 py-2 text-left font-medium">Status</th>
              <th className="px-3 py-2 text-left font-medium">IP Address(es)</th>
              <th className="px-3 py-2 text-left font-medium">MAC Address</th>
              <th className="px-3 py-2 text-left font-medium">Hostname</th>
              <th className="px-3 py-2 text-left font-medium">Vendor</th>
              <th className="px-3 py-2 text-right font-medium">Tx / Rx</th>
              <th className="px-3 py-2 text-left font-medium">Last Seen</th>
              <th className="px-3 py-2 text-left font-medium">Attribution & Sources</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-np-border/70">
            {filtered.map((d) => (
              <tr key={d.id} className="hover:bg-np-elevated/50">
                <td className="px-3 py-2 whitespace-nowrap">
                  <span
                    className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[11px] border ${
                      d.is_online
                        ? "bg-emerald-950/70 text-emerald-300 border-emerald-800/70"
                        : "bg-slate-900 text-slate-400 border-slate-700"
                    }`}
                  >
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        d.is_online ? "bg-emerald-400" : "bg-slate-500"
                      }`}
                    />
                    {d.is_online ? "Online" : "Offline"}
                  </span>
                </td>
                <td className="px-3 py-2 mono">
                  <div>{d.primary_ip || "-"}</div>
                  {d.ips.length > 1 && (
                    <div className="text-[11px] text-np-muted">{d.ips.slice(1).join(", ")}</div>
                  )}
                </td>
                <td className="px-3 py-2 mono text-slate-300">{d.mac || "-"}</td>
                <td className="px-3 py-2">
                  <span className="font-medium">{d.hostname || "-"}</span>
                  {d.is_local_host && (
                    <span className="ml-1.5 px-1.5 py-0.5 text-[10px] rounded bg-sky-950 text-sky-300 border border-sky-800/70">
                      This PC
                    </span>
                  )}
                  {d.is_gateway && (
                    <span className="ml-1.5 px-1.5 py-0.5 text-[10px] rounded bg-violet-950 text-violet-300 border border-violet-800/70">
                      Gateway
                    </span>
                  )}
                </td>
                <td className="px-3 py-2">
                  <span>{d.vendor || "Unknown"}</span>
                  {d.is_randomized_mac && (
                    <span className="ml-1.5 px-1.5 py-0.5 text-[10px] rounded bg-amber-950/80 text-amber-300 border border-amber-800/60">
                      Randomized
                    </span>
                  )}
                </td>
                <td className="px-3 py-2 text-right mono whitespace-nowrap">
                  {formatBytes(d.tx_bytes)} / {formatBytes(d.rx_bytes)}
                </td>
                <td className="px-3 py-2 whitespace-nowrap text-np-muted">
                  {formatDateTimeNs(d.last_seen_ns)}
                </td>
                <td className="px-3 py-2 text-[11px] text-np-muted max-w-xs">
                  <div>{d.attribution_note || d.discovery_sources.join(", ")}</div>
                  <div className="text-[10px] text-slate-500">{d.discovery_sources.join(" • ")}</div>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={8} className="px-3 py-8 text-center text-np-muted">
                  No devices match the current filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
