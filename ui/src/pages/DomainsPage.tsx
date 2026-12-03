import { useMemo, useState } from "react";
import { Info, Search } from "lucide-react";
import type { CaptureStatusDto, DnsLogEntry } from "../types";
import { formatTimestampNs } from "../utils/format";

interface Props {
  dnsLogs: DnsLogEntry[];
  status: CaptureStatusDto;
  onInspectPacket: (captureId: number, packetNo: number) => void;
}

export function DomainsPage({ dnsLogs, status, onInspectPacket }: Props) {
  const [domainQuery, setDomainQuery] = useState("");
  const [deviceQuery, setDeviceQuery] = useState("");
  const [timeWindow, setTimeWindow] = useState<"all" | "5m" | "1h">("all");

  const filtered = useMemo(() => {
    const dom = domainQuery.trim().toLowerCase();
    const dev = deviceQuery.trim().toLowerCase();
    const nowNs = Date.now() * 1_000_000;
    const cutoffNs =
      timeWindow === "5m"
        ? nowNs - 5 * 60 * 1_000_000_000
        : timeWindow === "1h"
          ? nowNs - 3600 * 1_000_000_000
          : 0;

    return dnsLogs.filter((d) => {
      if (cutoffNs > 0 && d.timestamp_ns < cutoffNs) return false;
      if (dom && !d.domain.toLowerCase().includes(dom)) return false;
      if (dev) {
        const ipMatch = (d.device_ip ?? "").toLowerCase().includes(dev);
        const macMatch = (d.device_mac ?? "").toLowerCase().includes(dev);
        if (!ipMatch && !macMatch) return false;
      }
      return true;
    });
  }, [dnsLogs, domainQuery, deviceQuery, timeWindow]);

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-sky-900/70 bg-sky-950/30 p-3 flex items-start gap-2.5 text-xs text-sky-200">
        <Info className="w-4 h-4 shrink-0 mt-0.5 text-sky-400" />
        <div>
          <span className="font-semibold">DNS Visibility Note:</span> {status.doh_dot_note}
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-3.5 h-3.5 text-np-muted absolute left-3 top-2.5" />
          <input
            value={domainQuery}
            onChange={(e) => setDomainQuery(e.target.value)}
            placeholder="Search domain (e.g. google, cloudflare, .local)..."
            className="w-full rounded border border-np-border bg-np-surface pl-8 pr-3 py-1.5 text-xs mono"
          />
        </div>
        <input
          value={deviceQuery}
          onChange={(e) => setDeviceQuery(e.target.value)}
          placeholder="Filter by device IP or MAC..."
          className="w-60 rounded border border-np-border bg-np-surface px-3 py-1.5 text-xs mono"
        />
        <select
          value={timeWindow}
          onChange={(e) => setTimeWindow(e.target.value as "all" | "5m" | "1h")}
          className="rounded border border-np-border bg-np-surface px-2.5 py-1.5 text-xs"
        >
          <option value="all">All captured time</option>
          <option value="5m">Last 5 minutes</option>
          <option value="1h">Last 1 hour</option>
        </select>
      </div>

      <div className="rounded-lg border border-np-border bg-np-surface overflow-x-auto">
        <table className="w-full text-xs">
          <thead className="bg-np-elevated text-np-muted border-b border-np-border">
            <tr>
              <th className="px-3 py-2 text-left font-medium">Time</th>
              <th className="px-3 py-2 text-left font-medium">Proto</th>
              <th className="px-3 py-2 text-left font-medium">Device</th>
              <th className="px-3 py-2 text-left font-medium">Domain</th>
              <th className="px-3 py-2 text-left font-medium">Type</th>
              <th className="px-3 py-2 text-left font-medium">RCODE / Answers</th>
              <th className="px-3 py-2 text-left font-medium">Attribution</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-np-border/60 mono">
            {filtered.map((entry, idx) => (
              <tr
                key={`${entry.capture_id}-${entry.packet_no}-${idx}`}
                onClick={() => onInspectPacket(entry.capture_id, entry.packet_no)}
                className="hover:bg-sky-950/35 cursor-pointer"
              >
                <td className="px-3 py-1.5 text-np-muted whitespace-nowrap">
                  {formatTimestampNs(entry.timestamp_ns)}
                </td>
                <td className="px-3 py-1.5">{entry.protocol}</td>
                <td className="px-3 py-1.5">
                  <div>{entry.device_ip || "-"}</div>
                  {entry.device_mac && (
                    <div className="text-[10px] text-np-muted">{entry.device_mac}</div>
                  )}
                </td>
                <td className="px-3 py-1.5 text-sky-200">{entry.domain}</td>
                <td className="px-3 py-1.5">
                  {entry.query_type} ({entry.is_response ? "Resp" : "Query"})
                </td>
                <td className="px-3 py-1.5 text-slate-300">
                  {entry.response_code ? `${entry.response_code}` : "-"}
                  {entry.resolved_ips.length > 0 && ` -> ${entry.resolved_ips.join(", ")}`}
                </td>
                <td className="px-3 py-1.5 font-sans">
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] border ${
                      entry.attribution_reliable
                        ? "bg-emerald-950/70 text-emerald-300 border-emerald-800/70"
                        : "bg-amber-950/70 text-amber-300 border-amber-800/70"
                    }`}
                  >
                    {entry.attribution_reliable ? "Reliable" : "Unverified"}
                  </span>
                </td>
              </tr>
            ))}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={7} className="px-3 py-10 text-center font-sans text-np-muted">
                  No observable DNS, mDNS, or LLMNR queries recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
