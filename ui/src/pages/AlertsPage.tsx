import { CheckCircle2, ShieldAlert } from "lucide-react";
import type { SecurityAlert } from "../types";
import { formatDateTimeNs } from "../utils/format";

interface Props {
  alerts: SecurityAlert[];
  onAcknowledge: (id: string) => Promise<void>;
}

export function AlertsPage({ alerts, onAcknowledge }: Props) {
  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-np-border bg-np-surface p-4">
        <h2 className="text-sm font-semibold">Network Security Intelligence</h2>
        <p className="text-xs text-np-muted mt-1">
          Alerts require multiple corroborating traffic indicators (such as multi-port SYN sweeps,
          baseline-relative burst thresholds, or anomalous DNS rates combined with NXDOMAIN/long-label
          signals) and present supporting evidence rather than declaring traffic malicious from one
          heuristic.
        </p>
      </div>

      {alerts.length === 0 ? (
        <div className="rounded-lg border border-np-border bg-np-surface p-10 text-center text-xs text-np-muted">
          No security alerts recorded.
        </div>
      ) : (
        <div className="space-y-3">
          {alerts.map((a) => (
            <div
              key={a.id}
              className={`rounded-lg border p-4 space-y-2 ${
                a.acknowledged
                  ? "border-np-border bg-np-surface/50 opacity-75"
                  : "border-amber-800/70 bg-np-surface"
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 text-amber-400" />
                  <span className="text-sm font-semibold">{a.title}</span>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-[11px] border border-np-border">
                    {a.category}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-amber-950/70 text-amber-300 text-[11px] border border-amber-800/70">
                    {a.severity}
                  </span>
                </div>
                <div className="flex items-center gap-3 text-xs">
                  <span className="text-np-muted">{formatDateTimeNs(a.timestamp_ns)}</span>
                  {a.acknowledged ? (
                    <span className="inline-flex items-center gap-1 text-emerald-400">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Acknowledged
                    </span>
                  ) : (
                    <button
                      onClick={() => void onAcknowledge(a.id)}
                      className="rounded border border-np-border bg-np-elevated hover:bg-slate-800 px-2.5 py-1 text-xs"
                    >
                      Acknowledge
                    </button>
                  )}
                </div>
              </div>

              <p className="text-xs text-slate-300">{a.explanation}</p>

              <div className="rounded border border-np-border bg-np-bg p-2.5 text-xs">
                <div className="text-[11px] font-semibold text-np-muted mb-1">
                  Supporting Evidence {a.source_ip ? `(Source: ${a.source_ip})` : ""}
                </div>
                <ul className="list-disc list-inside space-y-0.5 mono text-[11px] text-slate-300">
                  {a.evidence.map((ev, i) => (
                    <li key={i}>{ev}</li>
                  ))}
                </ul>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
