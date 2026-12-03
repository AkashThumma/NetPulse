import { useState } from "react";
import { Pause, Play, Search } from "lucide-react";
import { api } from "../api";
import type { CaptureStatusDto, PacketSummaryRow } from "../types";
import { formatTimestampNs, protocolBadgeClass } from "../utils/format";

interface Props {
  packets: PacketSummaryRow[];
  status: CaptureStatusDto;
  paused: boolean;
  onTogglePaused: () => void;
  onInspectPacket: (captureId: number, packetNo: number) => void;
}

export function LiveMonitorPage({
  packets,
  status,
  paused,
  onTogglePaused,
  onInspectPacket,
}: Props) {
  const [filterInput, setFilterInput] = useState("");
  const [serverFiltered, setServerFiltered] = useState<PacketSummaryRow[] | null>(null);
  const [filterError, setFilterError] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);

  const applyFilter = async () => {
    const trimmed = filterInput.trim();
    if (!trimmed) {
      setServerFiltered(null);
      setFilterError(null);
      return;
    }
    setApplying(true);
    setFilterError(null);
    try {
      const rows = await api.getPackets({ filter: trimmed, limit: 500 });
      setServerFiltered(rows);
    } catch (e) {
      setFilterError(e instanceof Error ? e.message : String(e));
    } finally {
      setApplying(false);
    }
  };

  const rows = serverFiltered ?? packets;

  return (
    <div className="flex flex-col h-[calc(100vh-8.5rem)] space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-np-border bg-np-surface p-3">
        <div className="flex items-center gap-2 flex-1 min-w-[280px]">
          <div className="relative flex-1">
            <Search className="w-3.5 h-3.5 text-np-muted absolute left-3 top-2.5" />
            <input
              value={filterInput}
              onChange={(e) => setFilterInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void applyFilter();
              }}
              placeholder='Display filter: e.g. dns or tls, ip == 192.168.1.5 and port == 443, len > 200'
              className="w-full rounded border border-np-border bg-np-bg pl-8 pr-3 py-1.5 text-xs mono"
            />
          </div>
          <button
            onClick={() => void applyFilter()}
            disabled={applying}
            className="rounded bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
          >
            Apply
          </button>
          {serverFiltered && (
            <button
              onClick={() => {
                setFilterInput("");
                setServerFiltered(null);
                setFilterError(null);
              }}
              className="rounded border border-np-border bg-np-elevated px-2.5 py-1.5 text-xs"
            >
              Clear
            </button>
          )}
        </div>

        <div className="flex items-center gap-3 text-xs">
          <span className="text-np-muted mono">
            Showing {rows.length} packets {status.running ? "• Live" : "• Idle"}
          </span>
          <button
            onClick={onTogglePaused}
            className="inline-flex items-center gap-1.5 rounded border border-np-border bg-np-elevated hover:bg-slate-800 px-2.5 py-1.5 text-xs font-medium"
          >
            {paused ? <Play className="w-3.5 h-3.5 text-emerald-400" /> : <Pause className="w-3.5 h-3.5 text-amber-400" />}
            {paused ? "Resume Stream" : "Pause Stream"}
          </button>
        </div>
      </div>

      {filterError && (
        <div className="rounded border border-rose-800 bg-rose-950/60 px-3 py-1.5 text-xs text-rose-200 mono">
          Filter syntax error: {filterError}
        </div>
      )}

      <div className="flex-1 rounded-lg border border-np-border bg-np-surface overflow-auto">
        <table className="w-full text-xs border-collapse">
          <thead className="sticky top-0 bg-np-elevated text-np-muted border-b border-np-border z-10">
            <tr>
              <th className="px-2.5 py-2 text-left font-medium w-16">No.</th>
              <th className="px-2.5 py-2 text-left font-medium w-28">Time</th>
              <th className="px-2.5 py-2 text-left font-medium">Source</th>
              <th className="px-2.5 py-2 text-left font-medium">Destination</th>
              <th className="px-2.5 py-2 text-left font-medium w-24">Protocol</th>
              <th className="px-2.5 py-2 text-right font-medium w-16">Len</th>
              <th className="px-2.5 py-2 text-left font-medium">Info</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-np-border/50 mono">
            {rows.map((p) => (
              <tr
                key={`${p.capture_id}-${p.packet_no}`}
                onClick={() => onInspectPacket(p.capture_id, p.packet_no)}
                className="hover:bg-sky-950/35 cursor-pointer"
              >
                <td className="px-2.5 py-1 text-np-muted">{p.packet_no}</td>
                <td className="px-2.5 py-1 text-np-muted">{formatTimestampNs(p.timestamp_ns)}</td>
                <td className="px-2.5 py-1">{p.src_ip}</td>
                <td className="px-2.5 py-1">{p.dst_ip}</td>
                <td className="px-2.5 py-1">
                  <span
                    className={`inline-block px-1.5 py-0.5 rounded border text-[10px] ${protocolBadgeClass(
                      p.protocol,
                    )}`}
                  >
                    {p.protocol}
                  </span>
                </td>
                <td className="px-2.5 py-1 text-right">{p.length}</td>
                <td className="px-2.5 py-1 font-sans text-slate-200 truncate max-w-xl">
                  {p.info}
                </td>
              </tr>
            ))}
            {rows.length === 0 && (
              <tr>
                <td colSpan={7} className="px-3 py-12 text-center font-sans text-np-muted">
                  No packets captured or matched yet. Start a capture from Overview or import a PCAP.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
