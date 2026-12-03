import { useEffect, useState } from "react";
import { ChevronDown, ChevronRight, Lock, Search } from "lucide-react";
import { api } from "../api";
import type {
  CaptureRecord,
  DecodedField,
  FieldSpan,
  PacketDetailResponse,
  PacketSummaryRow,
} from "../types";
import { formatTimestampNs, protocolBadgeClass } from "../utils/format";

interface Props {
  captures: CaptureRecord[];
  selectedTarget: { captureId: number; packetNo: number } | null;
  onSelectTarget: (captureId: number, packetNo: number) => void;
  livePackets: PacketSummaryRow[];
}

export function PacketInspectorPage({
  captures,
  selectedTarget,
  onSelectTarget,
  livePackets,
}: Props) {
  const [captureFilterId, setCaptureFilterId] = useState<number | undefined>(
    selectedTarget?.captureId ?? captures[0]?.id,
  );
  const [displayFilter, setDisplayFilter] = useState("");
  const [filterErr, setFilterErr] = useState<string | null>(null);
  const [rows, setRows] = useState<PacketSummaryRow[]>([]);
  const [detail, setDetail] = useState<PacketDetailResponse | null>(null);
  const [detailErr, setDetailErr] = useState<string | null>(null);
  const [expandedLayers, setExpandedLayers] = useState<Record<number, boolean>>({
    0: true,
    1: true,
    2: true,
    3: true,
  });
  const [selectedSpan, setSelectedSpan] = useState<FieldSpan | null>(null);

  useEffect(() => {
    if (selectedTarget) {
      setCaptureFilterId(selectedTarget.captureId);
    }
  }, [selectedTarget]);

  const loadList = async (capId?: number, filterText?: string) => {
    setFilterErr(null);
    try {
      const data = await api.getPackets({
        captureId: capId,
        filter: filterText?.trim() || undefined,
        limit: 300,
      });
      setRows(data);
    } catch (e) {
      setFilterErr(e instanceof Error ? e.message : String(e));
    }
  };

  useEffect(() => {
    void loadList(captureFilterId, displayFilter);
  }, [captureFilterId]);

  useEffect(() => {
    if (!selectedTarget) return;
    setDetailErr(null);
    setSelectedSpan(null);
    api
      .getPacketDetail(selectedTarget.captureId, selectedTarget.packetNo)
      .then((res) => {
        setDetail(res);
        const initExpanded: Record<number, boolean> = {};
        res.decoded.layers.forEach((_, idx) => {
          initExpanded[idx] = true;
        });
        setExpandedLayers(initExpanded);
      })
      .catch((e) => {
        setDetail(null);
        setDetailErr(e instanceof Error ? e.message : String(e));
      });
  }, [selectedTarget]);

  const displayedRows = rows.length > 0 ? rows : livePackets.slice(0, 200);

  return (
    <div className="flex flex-col h-[calc(100vh-8.5rem)] gap-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-np-border bg-np-surface p-2.5 text-xs">
        <select
          value={captureFilterId ?? ""}
          onChange={(e) => setCaptureFilterId(e.target.value ? Number(e.target.value) : undefined)}
          className="rounded border border-np-border bg-np-bg px-2.5 py-1.5 text-xs"
        >
          <option value="">All Captures</option>
          {captures.map((c) => (
            <option key={c.id} value={c.id}>
              #{c.id} — {c.mode_label} ({c.packet_count} pkts)
            </option>
          ))}
        </select>
        <div className="relative flex-1 min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-np-muted absolute left-3 top-2" />
          <input
            value={displayFilter}
            onChange={(e) => setDisplayFilter(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") void loadList(captureFilterId, displayFilter);
            }}
            placeholder="Filter packets (e.g. tls, dns, port == 443, ip == 192.168.1.5)"
            className="w-full rounded border border-np-border bg-np-bg pl-8 pr-3 py-1.5 mono text-xs"
          />
        </div>
        <button
          onClick={() => void loadList(captureFilterId, displayFilter)}
          className="rounded bg-sky-600 hover:bg-sky-500 px-3 py-1.5 font-semibold text-white"
        >
          Filter
        </button>
      </div>

      {filterErr && (
        <div className="rounded border border-rose-800 bg-rose-950/60 px-3 py-1.5 text-xs text-rose-200 mono">
          {filterErr}
        </div>
      )}

      {/* Pane A: Packet List */}
      <div className="h-[38%] min-h-[160px] rounded-lg border border-np-border bg-np-surface overflow-auto">
        <table className="w-full text-xs border-collapse">
          <thead className="sticky top-0 bg-np-elevated text-np-muted border-b border-np-border z-10">
            <tr>
              <th className="px-2.5 py-1.5 text-left font-medium w-14">No.</th>
              <th className="px-2.5 py-1.5 text-left font-medium w-28">Time</th>
              <th className="px-2.5 py-1.5 text-left font-medium">Source</th>
              <th className="px-2.5 py-1.5 text-left font-medium">Destination</th>
              <th className="px-2.5 py-1.5 text-left font-medium w-24">Protocol</th>
              <th className="px-2.5 py-1.5 text-right font-medium w-16">Len</th>
              <th className="px-2.5 py-1.5 text-left font-medium">Info</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-np-border/40 mono">
            {displayedRows.map((p) => {
              const active =
                selectedTarget?.captureId === p.capture_id &&
                selectedTarget?.packetNo === p.packet_no;
              return (
                <tr
                  key={`${p.capture_id}-${p.packet_no}`}
                  onClick={() => onSelectTarget(p.capture_id, p.packet_no)}
                  className={`cursor-pointer ${
                    active ? "bg-sky-900/45" : "hover:bg-np-elevated/60"
                  }`}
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
                  <td className="px-2.5 py-1 font-sans text-slate-200 truncate max-w-lg">
                    {p.info}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {/* Bottom Split: Pane B (Details) + Pane C (Hex / ASCII Bytes) */}
      <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-2 gap-3">
        {/* Pane B: Packet Details */}
        <div className="rounded-lg border border-np-border bg-np-surface flex flex-col min-h-0">
          <div className="px-3 py-2 border-b border-np-border bg-np-elevated flex items-center justify-between text-xs">
            <span className="font-semibold">
              Packet Details {detail ? `#${detail.decoded.index}` : ""}
            </span>
            {detail?.decoded.metadata.is_encrypted && (
              <span className="inline-flex items-center gap-1 text-emerald-300 text-[11px]">
                <Lock className="w-3 h-3" /> Encrypted payload (opaque)
              </span>
            )}
          </div>
          <div className="p-3 overflow-auto flex-1 text-xs space-y-2">
            {detailErr && <div className="text-rose-300">{detailErr}</div>}
            {!detail && !detailErr && (
              <div className="text-np-muted py-8 text-center">
                Select a packet above to inspect its decoded protocol layers and byte spans.
              </div>
            )}
            {detail?.decoded.metadata.warnings.map((w, idx) => (
              <div
                key={idx}
                className="rounded border border-amber-800/70 bg-amber-950/40 px-2.5 py-1 text-amber-200"
              >
                Warning: {w}
              </div>
            ))}
            {detail?.decoded.layers.map((layer, lIdx) => {
              const isOpen = !!expandedLayers[lIdx];
              const isSelected =
                selectedSpan?.start === layer.span.start && selectedSpan?.end === layer.span.end;
              return (
                <div key={lIdx} className="border border-np-border/70 rounded bg-np-bg/50">
                  <div
                    onClick={() => setSelectedSpan(layer.span)}
                    className={`flex items-center gap-1.5 px-2.5 py-1.5 cursor-pointer ${
                      isSelected ? "bg-sky-900/50 text-sky-200" : "hover:bg-np-elevated"
                    }`}
                  >
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setExpandedLayers((prev) => ({ ...prev, [lIdx]: !isOpen }));
                      }}
                      className="text-np-muted hover:text-np-text"
                    >
                      {isOpen ? (
                        <ChevronDown className="w-3.5 h-3.5" />
                      ) : (
                        <ChevronRight className="w-3.5 h-3.5" />
                      )}
                    </button>
                    <span className="font-semibold">{layer.name}</span>
                    <span className="text-np-muted truncate">— {layer.summary}</span>
                    <span className="ml-auto text-[10px] mono text-np-muted">
                      [{layer.span.start}..{layer.span.end}]
                    </span>
                  </div>
                  {isOpen && (
                    <div className="px-3 pb-2 pt-1 space-y-0.5 border-t border-np-border/50">
                      {layer.fields.map((f, fIdx) => (
                        <FieldRow
                          key={fIdx}
                          field={f}
                          depth={0}
                          selectedSpan={selectedSpan}
                          onSelectSpan={setSelectedSpan}
                        />
                      ))}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Pane C: Packet Bytes (Hex + ASCII) */}
        <div className="rounded-lg border border-np-border bg-np-surface flex flex-col min-h-0">
          <div className="px-3 py-2 border-b border-np-border bg-np-elevated flex items-center justify-between text-xs">
            <span className="font-semibold">Packet Bytes (Hex & ASCII)</span>
            {selectedSpan ? (
              <span className="mono text-[11px] text-amber-300">
                Highlighted: [{selectedSpan.start}..{selectedSpan.end}) ({selectedSpan.end - selectedSpan.start} B)
              </span>
            ) : (
              <span className="text-[11px] text-np-muted">Click a layer or field to highlight bytes</span>
            )}
          </div>
          <div className="p-3 overflow-auto flex-1 mono text-[12px] leading-5">
            {detail ? (
              <HexAsciiGrid bytes={detail.raw_bytes} highlight={selectedSpan} />
            ) : (
              <div className="font-sans text-xs text-np-muted py-8 text-center">
                No packet bytes loaded.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

function FieldRow({
  field,
  depth,
  selectedSpan,
  onSelectSpan,
}: {
  field: DecodedField;
  depth: number;
  selectedSpan: FieldSpan | null;
  onSelectSpan: (span: FieldSpan | null) => void;
}) {
  const isSelected =
    field.span != null &&
    selectedSpan?.start === field.span.start &&
    selectedSpan?.end === field.span.end;

  return (
    <div style={{ paddingLeft: `${depth * 14}px` }}>
      <div
        onClick={() => field.span && onSelectSpan(field.span)}
        className={`flex items-baseline justify-between gap-2 px-1.5 py-0.5 rounded ${
          field.span ? "cursor-pointer" : ""
        } ${isSelected ? "bg-amber-500/25 text-amber-200" : "hover:bg-np-elevated/80"}`}
      >
        <div>
          <span className="text-np-muted">{field.name}: </span>
          <span className="text-slate-100 mono">{field.value}</span>
        </div>
        {field.span && (
          <span className="text-[10px] text-slate-500 mono shrink-0">
            [{field.span.start}..{field.span.end}]
          </span>
        )}
      </div>
      {field.children.map((child, idx) => (
        <FieldRow
          key={idx}
          field={child}
          depth={depth + 1}
          selectedSpan={selectedSpan}
          onSelectSpan={onSelectSpan}
        />
      ))}
    </div>
  );
}

function HexAsciiGrid({ bytes, highlight }: { bytes: number[]; highlight: FieldSpan | null }) {
  const rows: number[][] = [];
  for (let i = 0; i < bytes.length; i += 16) {
    rows.push(bytes.slice(i, i + 16));
  }

  return (
    <div className="space-y-0.5 whitespace-pre">
      {rows.map((chunk, rowIdx) => {
        const base = rowIdx * 16;
        return (
          <div key={base} className="flex items-center gap-3">
            <span className="text-slate-500 select-none w-11">
              {base.toString(16).padStart(4, "0")}
            </span>
            <div className="flex">
              {Array.from({ length: 16 }).map((_, col) => {
                const byte = chunk[col];
                const abs = base + col;
                const active =
                  byte != null &&
                  highlight != null &&
                  abs >= highlight.start &&
                  abs < highlight.end;
                return (
                  <span
                    key={col}
                    className={`${col === 8 ? "ml-2" : ""} w-6 text-center rounded-sm ${
                      active ? "bg-amber-400 text-slate-950 font-semibold" : "text-slate-200"
                    }`}
                  >
                    {byte != null ? byte.toString(16).padStart(2, "0") : "  "}
                  </span>
                );
              })}
            </div>
            <span className="text-slate-400 border-l border-np-border pl-2">
              {chunk.map((b, col) => {
                const abs = base + col;
                const active =
                  highlight != null && abs >= highlight.start && abs < highlight.end;
                const ch = b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : ".";
                return (
                  <span
                    key={col}
                    className={active ? "bg-amber-400 text-slate-950 font-semibold" : ""}
                  >
                    {ch}
                  </span>
                );
              })}
            </span>
          </div>
        );
      })}
    </div>
  );
}
