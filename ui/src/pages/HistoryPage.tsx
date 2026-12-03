import { useState } from "react";
import { Download, Eye, Trash2 } from "lucide-react";
import { api } from "../api";
import type { CaptureRecord } from "../types";
import { formatBytes, formatDateTimeNs } from "../utils/format";

interface Props {
  captures: CaptureRecord[];
  onInspectCapture: (captureId: number) => void;
  onDeleteCapture: (id: number) => Promise<void>;
}

export function HistoryPage({ captures, onInspectCapture, onDeleteCapture }: Props) {
  const [err, setErr] = useState<string | null>(null);

  const handleDelete = async (id: number) => {
    setErr(null);
    try {
      await onDeleteCapture(id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-np-border bg-np-surface p-4">
        <h2 className="text-sm font-semibold">Capture History & Exports</h2>
        <p className="text-xs text-np-muted mt-1">
          Export packet summaries as CSV, download saved PCAP captures (when byte retention is
          enabled), or delete stored captures.
        </p>
      </div>

      {err && (
        <div className="rounded border border-rose-800 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
          {err}
        </div>
      )}

      <div className="rounded-lg border border-np-border bg-np-surface overflow-x-auto">
        <table className="w-full text-xs">
          <thead className="bg-np-elevated text-np-muted border-b border-np-border">
            <tr>
              <th className="px-3 py-2 text-left font-medium">ID</th>
              <th className="px-3 py-2 text-left font-medium">Mode / Source</th>
              <th className="px-3 py-2 text-left font-medium">Started</th>
              <th className="px-3 py-2 text-right font-medium">Packets</th>
              <th className="px-3 py-2 text-right font-medium">Bytes</th>
              <th className="px-3 py-2 text-right font-medium">Drops (Q/K)</th>
              <th className="px-3 py-2 text-left font-medium">Status</th>
              <th className="px-3 py-2 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-np-border/70">
            {captures.map((c) => (
              <tr key={c.id} className="hover:bg-np-elevated/40">
                <td className="px-3 py-2 mono">#{c.id}</td>
                <td className="px-3 py-2">
                  <div className="font-medium">{c.mode_label}</div>
                  <div className="text-[11px] text-np-muted">{c.visibility_scope}</div>
                </td>
                <td className="px-3 py-2 text-np-muted whitespace-nowrap">
                  {formatDateTimeNs(c.started_at_ns)}
                </td>
                <td className="px-3 py-2 text-right mono">{c.packet_count.toLocaleString()}</td>
                <td className="px-3 py-2 text-right mono">{formatBytes(c.byte_count)}</td>
                <td className="px-3 py-2 text-right mono text-np-muted">
                  {c.dropped_queue} / {c.dropped_kernel}
                </td>
                <td className="px-3 py-2">
                  <span className="px-2 py-0.5 rounded bg-slate-800 border border-np-border text-[11px]">
                    {c.status}
                  </span>
                </td>
                <td className="px-3 py-2 text-right whitespace-nowrap space-x-1.5">
                  <button
                    onClick={() => onInspectCapture(c.id)}
                    className="inline-flex items-center gap-1 rounded border border-np-border bg-np-elevated hover:bg-slate-800 px-2 py-1 text-[11px]"
                  >
                    <Eye className="w-3 h-3" /> Inspect
                  </button>
                  <a
                    href={api.exportCsvUrl(c.id)}
                    className="inline-flex items-center gap-1 rounded border border-np-border bg-np-elevated hover:bg-slate-800 px-2 py-1 text-[11px]"
                  >
                    <Download className="w-3 h-3" /> CSV
                  </a>
                  {c.pcap_path && (
                    <a
                      href={api.exportPcapUrl(c.id)}
                      className="inline-flex items-center gap-1 rounded border border-np-border bg-np-elevated hover:bg-slate-800 px-2 py-1 text-[11px]"
                    >
                      <Download className="w-3 h-3" /> PCAP
                    </a>
                  )}
                  <button
                    onClick={() => void handleDelete(c.id)}
                    className="inline-flex items-center gap-1 rounded border border-rose-900/70 bg-rose-950/50 hover:bg-rose-900/60 px-2 py-1 text-[11px] text-rose-200"
                  >
                    <Trash2 className="w-3 h-3" /> Delete
                  </button>
                </td>
              </tr>
            ))}
            {captures.length === 0 && (
              <tr>
                <td colSpan={8} className="px-3 py-10 text-center text-np-muted">
                  No captures stored yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
