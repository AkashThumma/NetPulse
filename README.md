# NetPulse

**NetPulse** is a Windows 11 desktop-oriented network intelligence and packet analysis platform built with Rust, Npcap, Axum, WebSockets, SQLite, and React + TypeScript.

---

## Architecture

```text
Network Capture Sources (Npcap Local NIC / Mirror NIC / Offline PCAP & PCAPNG / Router SSH tcpdump / TZSP)
        |
        v
Capture Abstraction Layer (crates/netpulse-capture) -- bounded sync_channel + backpressure drop counters
        |
        v
Protocol Parsers (crates/netpulse-parser) -- bounds-checked dissectors with exact byte FieldSpans
        |
        v
Analytics, Inventory & Security Engine (crates/netpulse-engine) -- ARP/OUI discovery, display filters, multi-signal alerts
        |
        v
Storage Layer (crates/netpulse-storage) -- StorageBackend trait + SQLite (WAL) with PostgreSQL-ready boundary
        |
        v
Axum API + WebSockets (crates/netpulse-server) -- bound to 127.0.0.1:8787 by default
        |
        v
React + TypeScript + Tailwind + Recharts UI (ui/)
```

### Workspace Layout

- `crates/netpulse-capture`: `CaptureSource` trait, bounded `CapturePipeline`, `NpcapLiveSource`, classic `.pcap` reader/writer, `.pcapng` reader (SHB/IDB/EPB/SPB), `RouterSshCaptureSource`, `TzspCaptureSource`, and `probe_router_capabilities`.
- `crates/netpulse-parser`: Safe slice-based dissectors for Ethernet II (802.1Q VLAN), Null/Loopback, Raw IP, Linux SLL/SLL2, ARP, IPv4, IPv6, ICMPv4, ICMPv6, TCP, UDP, DHCP, DNS/mDNS/LLMNR (with pointer-loop protection), cleartext HTTP (redacting sensitive headers), and TLS records / ClientHello SNI / ServerHello / explicit opaque Application Data labeling.
- `crates/netpulse-engine`: Windows IP Helper + parallel `SendARP` LAN discovery, MAC OUI + randomized MAC detection, device attribution, rolling Rx/Tx throughput analytics, recursive-descent display filter parser, multi-signal security intelligence, and CSV export.
- `crates/netpulse-storage`: `StorageBackend` trait and `SqliteStore` (`rusqlite` bundled) with retention pruning and safe default (`retain_packet_bytes_to_pcap: false`).
- `crates/netpulse-server`: Axum HTTP API + `/ws/live` WebSocket broadcaster bound to `127.0.0.1:8787`.
- `crates/netpulse-cli`: CLI tools (`interfaces`, `capture`, `inspect`, `discover`, `probe-router`, `serve`).
- `ui/`: React + TypeScript + Vite + Tailwind CSS + Recharts desktop web application.

---

## Windows 11 Prerequisites

- Rust (`rust-toolchain.toml` pins `1.99.1` on `x86_64-pc-windows-msvc` to avoid the `rustc 1.100` `vertdll.dll` linker issue `rust-lang/rust#165915` with `pcap`'s transitive `windows-sys 0.36`).
- Visual Studio 2022 C++ Build Tools + Windows SDK.
- Npcap runtime installed + **Npcap SDK** extracted to `C:\npcap-sdk` (or set `NPCAP_SDK=<path>` in your environment).
- Node.js 20+ and npm (for `ui/`).

---

## Authorized Use & Privacy Notice

NetPulse is built strictly for **authorized network diagnostics, learning, and monitoring on networks you own or administer**.
Never commit local `.pcap`/`.pcapng` traces, `data/` SQLite files, or router credentials/labels to GitHub (`.gitignore` excludes `data/`, `*.pcap`, `*.pcapng`, and `*.db*` by default).

---

## Running NetPulse

### 1. CLI Tools
```powershell
# List Npcap interfaces
cargo run -p netpulse-cli -- interfaces

# Discover devices on the authorized local subnet
cargo run -p netpulse-cli -- discover

# Check router capabilities
cargo run -p netpulse-cli -- probe-router 192.168.1.1

# Live Npcap capture to .pcap
cargo run -p netpulse-cli -- capture --iface "Wi-Fi" --count 25 --out capture.pcap

# Interactive Wireshark-style terminal inspector
cargo run -p netpulse-cli -- inspect capture.pcap --interactive
```

### 2. Full Desktop Web Application
Start the Rust backend (bound strictly to `127.0.0.1:8787`):
```powershell
cargo run -p netpulse-cli -- serve --port 8787
```

In a second terminal, start the React frontend:
```powershell
cd ui
npm run dev
```
Open `http://127.0.0.1:5173`.

---

## Capture Scope & Security Notes

- **Laptop-local Wi-Fi capture vs. network-wide capture:** Normal Wi-Fi captures on your laptop NIC see your own host's traffic plus LAN broadcasts/multicasts (ARP, mDNS, DHCP), **not** other devices' unicast Wi-Fi traffic. NetPulse displays the active mode and visibility scope at all times.
- **Router / Mirror capture:** Full network-wide visibility requires an authorized upstream source such as SSH `tcpdump` on an OpenWrt/Linux router, TZSP UDP streaming (`37008`), or a wired Ethernet NIC on a managed switch SPAN/mirror port (`MirrorPort` mode). Locked ISP fiber ONTs (e.g., stock Airtel Zyxel CPEs without SSH/SNMP) only support LAN discovery + laptop-local capture unless a mirror switch or secondary capture AP is used.
- **Encryption & DNS privacy:** TLS application data is never decrypted or guessed (labeled opaque), cleartext HTTP redacts `Authorization`/`Cookie`/`Set-Cookie`/`X-Api-Key` headers, and DoH/DoT queries are noted as hidden from passive port-53 DNS monitoring.
- **Local-only API:** `netpulse-server` refuses non-loopback binds by default (`127.0.0.1:8787`).

---

## Running Tests & Benchmarks

```powershell
cargo test --offline
cargo test --release -p netpulse-engine --test load_benchmark -- --nocapture
cargo clippy --offline --all-targets -- -D warnings
cd ui && npm run build
```
