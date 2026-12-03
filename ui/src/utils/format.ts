export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let idx = 0;
  let val = bytes;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val < 10 && idx > 0 ? val.toFixed(1) : Math.round(val)} ${units[idx]}`;
}

export function formatRate(bytesPerSec: number): string {
  return `${formatBytes(bytesPerSec)}/s`;
}

export function formatTimestampNs(ns: number): string {
  if (!ns) return "-";
  const d = new Date(Math.floor(ns / 1_000_000));
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const ss = String(d.getSeconds()).padStart(2, "0");
  const ms = String(d.getMilliseconds()).padStart(3, "0");
  return `${hh}:${mm}:${ss}.${ms}`;
}

export function formatDateTimeNs(ns: number): string {
  if (!ns) return "-";
  return new Date(Math.floor(ns / 1_000_000)).toLocaleString();
}

export function protocolBadgeClass(proto: string): string {
  const p = proto.toUpperCase();
  if (p.includes("TLS") || p === "QUIC") {
    return "bg-emerald-950/80 text-emerald-300 border-emerald-800/70";
  }
  if (p === "DNS" || p === "MDNS" || p === "LLMNR") {
    return "bg-sky-950/80 text-sky-300 border-sky-800/70";
  }
  if (p === "HTTP") {
    return "bg-amber-950/80 text-amber-300 border-amber-800/70";
  }
  if (p === "ARP" || p === "DHCP") {
    return "bg-violet-950/80 text-violet-300 border-violet-800/70";
  }
  if (p === "ICMP" || p === "ICMPV6") {
    return "bg-rose-950/80 text-rose-300 border-rose-800/70";
  }
  if (p === "TCP") {
    return "bg-cyan-950/70 text-cyan-300 border-cyan-800/60";
  }
  return "bg-slate-800/80 text-slate-300 border-slate-700";
}
