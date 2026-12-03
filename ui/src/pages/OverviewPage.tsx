import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { CaptureControls } from "../components/CaptureControls";
import type {
  AnalyticsSnapshot,
  CaptureStatusDto,
  DeviceRecord,
  InterfaceInfo,
  SecurityAlert,
  StartCapturePayload,
} from "../types";
import { formatBytes, formatRate } from "../utils/format";

interface Props {
  status: CaptureStatusDto;
  interfaces: InterfaceInfo[];
  analytics: AnalyticsSnapshot;
  devices: DeviceRecord[];
  alerts: SecurityAlert[];
  onStartCapture: (payload: StartCapturePayload) => Promise<unknown>;
  onStopCapture: () => Promise<unknown>;
  onImportCapture: (path: string) => Promise<number>;
  onInspectCapture: (captureId: number) => void;
}

export function OverviewPage({
  status,
  interfaces,
  analytics,
  devices,
  alerts,
  onStartCapture,
  onStopCapture,
  onImportCapture,
  onInspectCapture,
}: Props) {
  const onlineCount = devices.filter((d) => d.is_online).length;
  const unackAlerts = alerts.filter((a) => !a.acknowledged).length;
  const chartData = analytics.history.slice(-60).map((pt) => ({
    time: new Date(pt.timestamp_sec * 1000).toLocaleTimeString([], {
      hour12: false,
      minute: "2-digit",
      second: "2-digit",
    }),
    rxKb: Number((pt.rx_bytes / 1024).toFixed(2)),
    txKb: Number((pt.tx_bytes / 1024).toFixed(2)),
  }));

  return (
    <div className="space-y-4">
      <CaptureControls
        status={status}
        interfaces={interfaces}
        onStart={onStartCapture}
        onStop={onStopCapture}
        onImport={onImportCapture}
        onInspectCapture={onInspectCapture}
      />

      <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
        <KpiCard label="Download Rate" value={formatRate(analytics.current_rx_bps)} accent="text-sky-300" />
        <KpiCard label="Upload Rate" value={formatRate(analytics.current_tx_bps)} accent="text-emerald-300" />
        <KpiCard label="Packets / sec" value={`${analytics.current_pps} pkt/s`} />
        <KpiCard
          label="Total Traffic"
          value={formatBytes(analytics.total_bytes)}
          sub={`${analytics.total_packets.toLocaleString()} pkts`}
        />
        <KpiCard
          label="Online Devices"
          value={`${onlineCount} / ${devices.length}`}
          sub={`${analytics.active_connections} flows`}
        />
        <KpiCard
          label="Security Alerts"
          value={String(unackAlerts)}
          sub={`Queue drops: ${status.stats.packets_dropped_queue}`}
          accent={unackAlerts > 0 ? "text-amber-300" : undefined}
        />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
        <div className="xl:col-span-2 rounded-lg border border-np-border bg-np-surface p-4">
          <div className="flex items-center justify-between mb-3">
            <div>
              <h3 className="text-sm font-semibold">Live Throughput (KB/s)</h3>
              <p className="text-xs text-np-muted">1-second rolling Rx / Tx rate buckets</p>
            </div>
            <div className="flex items-center gap-4 text-xs text-np-muted">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-sky-400" /> Rx (Down)
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-emerald-400" /> Tx (Up)
              </span>
            </div>
          </div>
          <div className="h-64">
            {chartData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-xs text-np-muted border border-dashed border-np-border rounded">
                Start a live capture or import a PCAP file to observe real traffic rates.
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={chartData}>
                  <CartesianGrid stroke="#1e2938" strokeDasharray="3 3" />
                  <XAxis dataKey="time" stroke="#64748b" fontSize={11} />
                  <YAxis stroke="#64748b" fontSize={11} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#0f151d",
                      borderColor: "#232e3c",
                      fontSize: "12px",
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="rxKb"
                    name="Rx KB/s"
                    stroke="#38bdf8"
                    fill="#38bdf8"
                    fillOpacity={0.18}
                    isAnimationActive={false}
                  />
                  <Area
                    type="monotone"
                    dataKey="txKb"
                    name="Tx KB/s"
                    stroke="#34d399"
                    fill="#34d399"
                    fillOpacity={0.15}
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="rounded-lg border border-np-border bg-np-surface p-4 flex flex-col">
          <h3 className="text-sm font-semibold mb-1">Top Protocols</h3>
          <p className="text-xs text-np-muted mb-3">Observed bytes by decoded protocol</p>
          <div className="space-y-2 flex-1 overflow-auto">
            {analytics.protocols.slice(0, 8).map((p) => {
              const pct =
                analytics.total_bytes > 0
                  ? Math.round((p.bytes / analytics.total_bytes) * 100)
                  : 0;
              return (
                <div key={p.protocol} className="text-xs space-y-1">
                  <div className="flex justify-between">
                    <span className="font-medium mono">{p.protocol}</span>
                    <span className="text-np-muted mono">
                      {formatBytes(p.bytes)} ({pct}%)
                    </span>
                  </div>
                  <div className="h-1.5 rounded bg-np-bg overflow-hidden">
                    <div className="h-full bg-sky-500" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              );
            })}
            {analytics.protocols.length === 0 && (
              <div className="text-xs text-np-muted py-8 text-center">No protocol traffic yet.</div>
            )}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="rounded-lg border border-np-border bg-np-surface p-4">
          <h3 className="text-sm font-semibold mb-2">Discovered LAN Devices</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-np-muted border-b border-np-border">
                <tr>
                  <th className="py-1.5 text-left font-medium">IP</th>
                  <th className="py-1.5 text-left font-medium">Hostname / Vendor</th>
                  <th className="py-1.5 text-right font-medium">Tx / Rx</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-np-border/60">
                {devices.slice(0, 6).map((d) => (
                  <tr key={d.id}>
                    <td className="py-1.5 mono">{d.primary_ip || "-"}</td>
                    <td className="py-1.5">
                      <div className="text-np-text">{d.hostname || d.vendor || "Unknown"}</div>
                      <div className="text-[11px] text-np-muted mono">{d.mac || "-"}</div>
                    </td>
                    <td className="py-1.5 text-right mono text-np-muted">
                      {formatBytes(d.tx_bytes)} / {formatBytes(d.rx_bytes)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-np-border bg-np-surface p-4">
          <h3 className="text-sm font-semibold mb-2">Recent Security Intelligence</h3>
          {alerts.length === 0 ? (
            <p className="text-xs text-np-muted py-6 text-center">
              No anomalous multi-signal events flagged.
            </p>
          ) : (
            <div className="space-y-2">
              {alerts.slice(0, 4).map((a) => (
                <div
                  key={a.id}
                  className="rounded border border-np-border bg-np-bg/60 p-2.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-amber-300">{a.title}</span>
                    <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px]">
                      {a.severity}
                    </span>
                  </div>
                  <p className="text-np-muted mt-1">{a.explanation}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function KpiCard({
  label,
  value,
  sub,
  accent,
}: {
  label: string;
  value: string;
  sub?: string;
  accent?: string;
}) {
  return (
    <div className="rounded-lg border border-np-border bg-np-surface p-3">
      <div className="text-[11px] uppercase tracking-wider text-np-muted">{label}</div>
      <div className={`text-lg font-semibold mono mt-1 ${accent ?? "text-np-text"}`}>{value}</div>
      {sub && <div className="text-[11px] text-np-muted mt-0.5 mono">{sub}</div>}
    </div>
  );
}
