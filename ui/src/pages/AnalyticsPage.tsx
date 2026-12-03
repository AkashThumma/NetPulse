import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { AnalyticsSnapshot, DeviceRecord } from "../types";
import { formatBytes, formatRate } from "../utils/format";

interface Props {
  analytics: AnalyticsSnapshot;
  devices: DeviceRecord[];
}

export function AnalyticsPage({ analytics, devices }: Props) {
  const historyData = analytics.history.map((pt) => ({
    time: new Date(pt.timestamp_sec * 1000).toLocaleTimeString([], {
      hour12: false,
      minute: "2-digit",
      second: "2-digit",
    }),
    rxKb: Number((pt.rx_bytes / 1024).toFixed(2)),
    txKb: Number((pt.tx_bytes / 1024).toFixed(2)),
    packets: pt.packets,
  }));

  const protoData = analytics.protocols.slice(0, 10).map((p) => ({
    protocol: p.protocol,
    kb: Number((p.bytes / 1024).toFixed(2)),
    packets: p.packets,
  }));

  const deviceTraffic = [...devices]
    .sort((a, b) => b.tx_bytes + b.rx_bytes - (a.tx_bytes + a.rx_bytes))
    .slice(0, 12);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3">
        <StatBox label="Current Rx" value={formatRate(analytics.current_rx_bps)} />
        <StatBox label="Current Tx" value={formatRate(analytics.current_tx_bps)} />
        <StatBox label="Total Rx" value={formatBytes(analytics.total_rx_bytes)} />
        <StatBox label="Total Tx" value={formatBytes(analytics.total_tx_bytes)} />
        <StatBox label="Tracked Flows" value={analytics.active_connections.toLocaleString()} />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="rounded-lg border border-np-border bg-np-surface p-4">
          <h3 className="text-sm font-semibold mb-1">Traffic History (KB/s)</h3>
          <p className="text-xs text-np-muted mb-3">Rolling 5-minute packet stream history</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={historyData}>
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
                <Line
                  type="monotone"
                  dataKey="rxKb"
                  name="Rx KB/s"
                  stroke="#38bdf8"
                  dot={false}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="txKb"
                  name="Tx KB/s"
                  stroke="#34d399"
                  dot={false}
                  isAnimationActive={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg border border-np-border bg-np-surface p-4">
          <h3 className="text-sm font-semibold mb-1">Protocol Distribution (KB)</h3>
          <p className="text-xs text-np-muted mb-3">Byte volume per dissected protocol</p>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={protoData}>
                <CartesianGrid stroke="#1e2938" strokeDasharray="3 3" />
                <XAxis dataKey="protocol" stroke="#64748b" fontSize={11} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0f151d",
                    borderColor: "#232e3c",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="kb" name="KB" fill="#38bdf8" isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="rounded-lg border border-np-border bg-np-surface p-4">
        <h3 className="text-sm font-semibold mb-2">Per-Device Traffic Attribution</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="text-np-muted border-b border-np-border">
              <tr>
                <th className="py-2 text-left font-medium">IP / Host</th>
                <th className="py-2 text-left font-medium">MAC</th>
                <th className="py-2 text-right font-medium">Tx Bytes</th>
                <th className="py-2 text-right font-medium">Rx Bytes</th>
                <th className="py-2 text-right font-medium">Packets</th>
                <th className="py-2 text-left font-medium pl-4">Attribution Scope</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-np-border/60">
              {deviceTraffic.map((d) => (
                <tr key={d.id}>
                  <td className="py-1.5 mono">
                    {d.primary_ip || "-"}{" "}
                    {d.hostname && <span className="font-sans text-np-muted">({d.hostname})</span>}
                  </td>
                  <td className="py-1.5 mono text-np-muted">{d.mac || "-"}</td>
                  <td className="py-1.5 text-right mono text-emerald-300">
                    {formatBytes(d.tx_bytes)}
                  </td>
                  <td className="py-1.5 text-right mono text-sky-300">
                    {formatBytes(d.rx_bytes)}
                  </td>
                  <td className="py-1.5 text-right mono">
                    {(d.tx_packets + d.rx_packets).toLocaleString()}
                  </td>
                  <td className="py-1.5 pl-4 text-[11px] text-np-muted">{d.attribution_note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function StatBox({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border border-np-border bg-np-surface p-3">
      <div className="text-[11px] uppercase tracking-wider text-np-muted">{label}</div>
      <div className="text-lg font-semibold mono mt-1">{value}</div>
    </div>
  );
}
