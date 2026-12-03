import { useState } from "react";
import {
  Activity,
  BarChart3,
  Cpu,
  Globe,
  History,
  LayoutDashboard,
  Microscope,
  Radio,
  Settings,
  ShieldAlert,
} from "lucide-react";
import { useNetPulse } from "./hooks/useNetPulse";
import { AlertsPage } from "./pages/AlertsPage";
import { AnalyticsPage } from "./pages/AnalyticsPage";
import { DevicesPage } from "./pages/DevicesPage";
import { DomainsPage } from "./pages/DomainsPage";
import { HistoryPage } from "./pages/HistoryPage";
import { LiveMonitorPage } from "./pages/LiveMonitorPage";
import { OverviewPage } from "./pages/OverviewPage";
import { PacketInspectorPage } from "./pages/PacketInspectorPage";
import { SettingsPage } from "./pages/SettingsPage";
import type { PageId } from "./types";

const NAV_ITEMS: { id: PageId; label: string; icon: typeof LayoutDashboard }[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "devices", label: "Connected Devices", icon: Cpu },
  { id: "live", label: "Live Packets", icon: Activity },
  { id: "inspector", label: "Packet Inspector", icon: Microscope },
  { id: "domains", label: "Domain Activity", icon: Globe },
  { id: "analytics", label: "Traffic Analytics", icon: BarChart3 },
  { id: "alerts", label: "Security Alerts", icon: ShieldAlert },
  { id: "history", label: "Capture History", icon: History },
  { id: "settings", label: "Settings", icon: Settings },
];

export default function App() {
  const [page, setPage] = useState<PageId>("overview");
  const [inspectTarget, setInspectTarget] = useState<{
    captureId: number;
    packetNo: number;
  } | null>(null);

  const np = useNetPulse();
  const unackCount = np.alerts.filter((a) => !a.acknowledged).length;

  const handleInspectPacket = (captureId: number, packetNo: number) => {
    setInspectTarget({ captureId, packetNo });
    setPage("inspector");
  };

  const handleInspectCapture = (captureId: number) => {
    setInspectTarget({ captureId, packetNo: 1 });
    setPage("inspector");
  };

  return (
    <div className="min-h-screen flex bg-np-bg text-np-text">
      {/* Left Navigation Sidebar */}
      <aside className="w-60 shrink-0 border-r border-np-border bg-np-surface flex flex-col">
        <div className="px-4 py-3.5 border-b border-np-border flex items-center gap-2.5">
          <Radio className="w-5 h-5 text-sky-400" />
          <div>
            <div className="text-sm font-bold tracking-wide">NETPULSE</div>
            <div className="text-[10px] text-np-muted uppercase tracking-wider">
              Packet & LAN Intelligence
            </div>
          </div>
        </div>

        <nav className="flex-1 p-2 space-y-0.5 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = page === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setPage(item.id)}
                className={`w-full flex items-center justify-between px-3 py-2 rounded text-xs font-medium transition-colors ${
                  active
                    ? "bg-sky-950/70 text-sky-300 border border-sky-800/60"
                    : "text-np-muted hover:text-np-text hover:bg-np-elevated"
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4" />
                  {item.label}
                </span>
                {item.id === "alerts" && unackCount > 0 && (
                  <span className="px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800/60 text-[10px] mono">
                    {unackCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="p-3 border-t border-np-border text-[11px] space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="text-np-muted">WebSocket</span>
            <span className={np.wsConnected ? "text-emerald-400" : "text-rose-400"}>
              {np.wsConnected ? "Connected" : "Reconnecting"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-np-muted">Capture</span>
            <span className={np.status.running ? "text-emerald-400" : "text-slate-400"}>
              {np.status.running ? "Active" : "Idle"}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-12 border-b border-np-border bg-np-surface px-5 flex items-center justify-between text-xs shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <span className="font-semibold text-np-text truncate">{np.status.mode_label}</span>
            <span className="hidden md:inline-block px-2 py-0.5 rounded bg-np-bg border border-np-border text-np-muted truncate max-w-md">
              {np.status.visibility_scope}
            </span>
          </div>
          <div className="flex items-center gap-4 mono text-np-muted shrink-0">
            <span>Pkts: {np.status.stats.packets_captured.toLocaleString()}</span>
            <span>Drops(Q/K): {np.status.stats.packets_dropped_queue}/{np.status.stats.packets_dropped_kernel}</span>
          </div>
        </header>

        {np.backendError && (
          <div className="mx-5 mt-3 rounded border border-rose-800 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
            Backend unreachable ({np.backendError}). Start the Rust API server via{" "}
            <code className="mono">cargo run -p netpulse-cli -- serve</code>.
          </div>
        )}

        <main className="flex-1 p-5 overflow-auto">
          {page === "overview" && (
            <OverviewPage
              status={np.status}
              interfaces={np.interfaces}
              analytics={np.analytics}
              devices={np.devices}
              alerts={np.alerts}
              onStartCapture={np.startCapture}
              onStopCapture={np.stopCapture}
              onImportCapture={np.importCapture}
              onInspectCapture={handleInspectCapture}
            />
          )}
          {page === "devices" && (
            <DevicesPage
              devices={np.devices}
              status={np.status}
              onDiscover={np.discoverDevices}
            />
          )}
          {page === "live" && (
            <LiveMonitorPage
              packets={np.packets}
              status={np.status}
              paused={np.livePaused}
              onTogglePaused={() => np.setLivePaused((p) => !p)}
              onInspectPacket={handleInspectPacket}
            />
          )}
          {page === "inspector" && (
            <PacketInspectorPage
              captures={np.captures}
              selectedTarget={inspectTarget}
              onSelectTarget={handleInspectPacket}
              livePackets={np.packets}
            />
          )}
          {page === "domains" && (
            <DomainsPage
              dnsLogs={np.dnsLogs}
              status={np.status}
              onInspectPacket={handleInspectPacket}
            />
          )}
          {page === "analytics" && (
            <AnalyticsPage analytics={np.analytics} devices={np.devices} />
          )}
          {page === "alerts" && (
            <AlertsPage alerts={np.alerts} onAcknowledge={np.acknowledgeAlert} />
          )}
          {page === "history" && (
            <HistoryPage
              captures={np.captures}
              onInspectCapture={handleInspectCapture}
              onDeleteCapture={np.deleteCapture}
            />
          )}
          {page === "settings" && (
            <SettingsPage settings={np.settings} onSaveSettings={np.updateSettings} />
          )}
        </main>
      </div>
    </div>
  );
}
