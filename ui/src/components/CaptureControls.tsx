import { useState } from "react";
import { Play, Square, Upload } from "lucide-react";
import type { CaptureStatusDto, InterfaceInfo, StartCapturePayload } from "../types";

interface Props {
  status: CaptureStatusDto;
  interfaces: InterfaceInfo[];
  onStart: (payload: StartCapturePayload) => Promise<unknown>;
  onStop: () => Promise<unknown>;
  onImport: (path: string) => Promise<number>;
  onInspectCapture: (captureId: number) => void;
}

export function CaptureControls({
  status,
  interfaces,
  onStart,
  onStop,
  onImport,
  onInspectCapture,
}: Props) {
  const defaultIface =
    interfaces.find((i) => i.description?.toLowerCase().includes("wi-fi"))?.name ??
    interfaces[0]?.name ??
    "Wi-Fi";

  const [sourceKind, setSourceKind] = useState<StartCapturePayload["kind"]>("laptop_local");
  const [iface, setIface] = useState<string>("");
  const [promiscuous, setPromiscuous] = useState(true);
  const [bpfFilter, setBpfFilter] = useState("");
  const [sshHost, setSshHost] = useState("192.168.1.1");
  const [sshPort, setSshPort] = useState(22);
  const [sshUser, setSshUser] = useState("root");
  const [sshIface, setSshIface] = useState("br-lan");
  const [tzspBind, setTzspBind] = useState("0.0.0.0:37008");
  const [importPath, setImportPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const selectedIface = iface || defaultIface;

  const handleStart = async () => {
    setBusy(true);
    setErr(null);
    try {
      let payload: StartCapturePayload;
      if (sourceKind === "laptop_local") {
        payload = {
          kind: "laptop_local",
          interface: selectedIface,
          promiscuous,
          bpf_filter: bpfFilter.trim() || undefined,
        };
      } else if (sourceKind === "mirror_port") {
        payload = {
          kind: "mirror_port",
          interface: selectedIface,
          bpf_filter: bpfFilter.trim() || undefined,
        };
      } else if (sourceKind === "router_ssh") {
        payload = {
          kind: "router_ssh",
          host: sshHost,
          port: sshPort,
          username: sshUser,
          remote_interface: sshIface,
          bpf_filter: bpfFilter.trim() || undefined,
        };
      } else {
        payload = {
          kind: "tzsp",
          bind_addr: tzspBind,
        };
      }
      await onStart(payload);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setErr(null);
    try {
      await onStop();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const handleImport = async () => {
    if (!importPath.trim()) return;
    setBusy(true);
    setErr(null);
    try {
      const id = await onImport(importPath.trim());
      setImportPath("");
      onInspectCapture(id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="rounded-lg border border-np-border bg-np-surface p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-np-text">Capture Source Control</h2>
          <p className="text-xs text-np-muted">
            Visibility scope:{" "}
            <span className="text-slate-200 font-medium">{status.visibility_scope}</span>
          </p>
        </div>
        <div className="flex items-center gap-2">
          {status.running ? (
            <button
              onClick={handleStop}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded bg-rose-600 hover:bg-rose-500 disabled:opacity-50 px-3 py-1.5 text-xs font-semibold text-white"
            >
              <Square className="w-3.5 h-3.5" />
              Stop Capture
            </button>
          ) : (
            <button
              onClick={handleStart}
              disabled={busy}
              className="inline-flex items-center gap-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-3 py-1.5 text-xs font-semibold text-white"
            >
              <Play className="w-3.5 h-3.5" />
              Start Live Capture
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
        <div>
          <label className="block text-np-muted mb-1">Capture Mode</label>
          <select
            value={sourceKind}
            disabled={status.running}
            onChange={(e) => setSourceKind(e.target.value as StartCapturePayload["kind"])}
            className="w-full rounded border border-np-border bg-np-bg px-2.5 py-1.5 text-np-text"
          >
            <option value="laptop_local">Laptop Local (Npcap)</option>
            <option value="mirror_port">Switch Mirror / SPAN Port (Npcap)</option>
            <option value="router_ssh">Router Stream (SSH tcpdump)</option>
            <option value="tzsp">Router Stream (TZSP UDP 37008)</option>
          </select>
        </div>

        {(sourceKind === "laptop_local" || sourceKind === "mirror_port") && (
          <div className="md:col-span-2">
            <label className="block text-np-muted mb-1">Network Interface</label>
            <select
              value={selectedIface}
              disabled={status.running}
              onChange={(e) => setIface(e.target.value)}
              className="w-full rounded border border-np-border bg-np-bg px-2.5 py-1.5 text-np-text mono"
            >
              {interfaces.map((i) => (
                <option key={i.name} value={i.name}>
                  #{i.index} — {i.description || i.name} ({i.addresses.join(", ") || "no IP"})
                </option>
              ))}
            </select>
          </div>
        )}

        {sourceKind === "router_ssh" && (
          <>
            <div>
              <label className="block text-np-muted mb-1">Router SSH (user@host:port)</label>
              <div className="flex gap-1">
                <input
                  value={sshUser}
                  onChange={(e) => setSshUser(e.target.value)}
                  className="w-20 rounded border border-np-border bg-np-bg px-2 py-1.5 mono"
                  placeholder="root"
                />
                <input
                  value={sshHost}
                  onChange={(e) => setSshHost(e.target.value)}
                  className="flex-1 rounded border border-np-border bg-np-bg px-2 py-1.5 mono"
                  placeholder="192.168.1.1"
                />
                <input
                  type="number"
                  value={sshPort}
                  onChange={(e) => setSshPort(Number(e.target.value) || 22)}
                  className="w-16 rounded border border-np-border bg-np-bg px-2 py-1.5 mono"
                />
              </div>
            </div>
            <div>
              <label className="block text-np-muted mb-1">Remote Router Interface</label>
              <input
                value={sshIface}
                onChange={(e) => setSshIface(e.target.value)}
                className="w-full rounded border border-np-border bg-np-bg px-2.5 py-1.5 mono"
                placeholder="br-lan"
              />
            </div>
          </>
        )}

        {sourceKind === "tzsp" && (
          <div className="md:col-span-2">
            <label className="block text-np-muted mb-1">TZSP UDP Bind Address</label>
            <input
              value={tzspBind}
              disabled={status.running}
              onChange={(e) => setTzspBind(e.target.value)}
              className="w-full rounded border border-np-border bg-np-bg px-2.5 py-1.5 mono"
            />
          </div>
        )}

        <div>
          <label className="block text-np-muted mb-1">Capture BPF Filter (optional)</label>
          <input
            value={bpfFilter}
            disabled={status.running || sourceKind === "tzsp"}
            onChange={(e) => setBpfFilter(e.target.value)}
            placeholder="e.g. udp port 53 or tcp port 443"
            className="w-full rounded border border-np-border bg-np-bg px-2.5 py-1.5 mono"
          />
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-np-border/70 text-xs">
        <div className="flex items-center gap-4">
          {sourceKind === "laptop_local" && (
            <label className="inline-flex items-center gap-2 text-np-muted cursor-pointer">
              <input
                type="checkbox"
                checked={promiscuous}
                disabled={status.running}
                onChange={(e) => setPromiscuous(e.target.checked)}
                className="rounded border-np-border bg-np-bg"
              />
              Promiscuous mode
            </label>
          )}
          {sourceKind === "mirror_port" && (
            <span className="text-sky-300">
              Only select Mirror/SPAN mode when this NIC is physically wired to a switch mirror port.
            </span>
          )}
        </div>

        <div className="flex items-center gap-2 flex-1 max-w-md justify-end">
          <input
            value={importPath}
            onChange={(e) => setImportPath(e.target.value)}
            placeholder="Import offline PCAP/PCAPNG path (e.g. C:\captures\sample.pcap)"
            className="flex-1 rounded border border-np-border bg-np-bg px-2.5 py-1 mono text-xs"
          />
          <button
            onClick={handleImport}
            disabled={busy || !importPath.trim()}
            className="inline-flex items-center gap-1 rounded border border-np-border bg-np-elevated hover:bg-slate-800 disabled:opacity-50 px-2.5 py-1 text-xs font-medium"
          >
            <Upload className="w-3.5 h-3.5" />
            Import
          </button>
        </div>
      </div>

      {err && (
        <div className="rounded border border-rose-800/80 bg-rose-950/60 px-3 py-2 text-xs text-rose-200">
          {err}
        </div>
      )}
    </div>
  );
}
