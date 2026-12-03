mod hex;
mod inspector;

use clap::{Parser, Subcommand};
use inspector::{
    format_packet_row, print_packet_list_header, render_packet_details, run_interactive_inspector,
};
use netpulse_capture::{
    CapturePipeline, CaptureSource, NpcapConfig, NpcapLiveSource, PcapFileWriter, PipelineConfig,
    RawPacket, list_interfaces, open_capture_file, probe_router_capabilities,
};
use netpulse_engine::{MacVendorDb, run_lan_discovery};
use netpulse_parser::{DecodedPacket, parse_packet};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "netpulse",
    version,
    about = "NetPulse — Real-time network capture & packet analysis engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// List available Npcap network interfaces.
    Interfaces,

    /// Capture live packets using Npcap.
    Capture {
        /// Interface index, device name, or description substring (e.g., "Wi-Fi").
        #[arg(short, long)]
        iface: String,

        /// Stop after capturing N packets.
        #[arg(short, long)]
        count: Option<u64>,

        /// Stop after N seconds.
        #[arg(short, long)]
        duration: Option<u64>,

        /// Optional BPF filter expression (e.g., "tcp port 443 or udp port 53").
        #[arg(short, long)]
        bpf: Option<String>,

        /// Save captured packets to a classic `.pcap` file.
        #[arg(short, long)]
        out: Option<PathBuf>,

        /// Disable promiscuous mode on the interface.
        #[arg(long)]
        no_promisc: bool,
    },

    /// Inspect an offline `.pcap` or `.pcapng` capture file.
    Inspect {
        /// Path to `.pcap` or `.pcapng` file.
        file: PathBuf,

        /// Packet number (1-based) to display in Detail + Hex/ASCII view.
        #[arg(short, long, default_value_t = 1)]
        packet: usize,

        /// Highlight a specific protocol layer index (0-based) in the hex viewer.
        #[arg(short, long)]
        layer: Option<usize>,

        /// Highlight a specific field path (e.g., "2.0" or "3.4.0") in the hex viewer.
        #[arg(short, long)]
        field: Option<String>,

        /// Maximum packets to show in the summary list table.
        #[arg(long, default_value_t = 40)]
        list_limit: usize,

        /// Launch interactive terminal packet inspector.
        #[arg(short, long)]
        interactive: bool,

        /// Output decoded packets as JSON instead of terminal tables.
        #[arg(long)]
        json: bool,

        /// Disable ANSI highlight colors in hex viewer.
        #[arg(long)]
        no_color: bool,
    },

    /// Discover authorized LAN devices via OS ARP cache and optional local ARP probe.
    Discover {
        /// Skip active ARP sweep and read OS ARP neighbor cache only.
        #[arg(long)]
        passive: bool,
    },

    /// Probe an authorized gateway IP for supported capture/admin ports.
    ProbeRouter {
        #[arg(default_value = "192.168.1.1")]
        gateway: String,
    },

    /// Start the NetPulse Axum REST API and WebSocket backend server.
    Serve {
        /// Port to bind on 127.0.0.1.
        #[arg(short, long, default_value_t = 8787)]
        port: u16,

        /// Directory for SQLite database and optional PCAP captures.
        #[arg(short, long, default_value = "data")]
        data_dir: PathBuf,
    },
}

fn main() {
    let cli = Cli::parse();
    if let Err(err) = run(cli) {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error>> {
    match cli.command {
        Commands::Interfaces => cmd_interfaces(),
        Commands::Capture {
            iface,
            count,
            duration,
            bpf,
            out,
            no_promisc,
        } => cmd_capture(iface, count, duration, bpf, out, !no_promisc),
        Commands::Inspect {
            file,
            packet,
            layer,
            field,
            list_limit,
            interactive,
            json,
            no_color,
        } => cmd_inspect(
            file,
            packet,
            layer,
            field,
            list_limit,
            interactive,
            json,
            !no_color,
        ),
        Commands::Discover { passive } => cmd_discover(!passive),
        Commands::ProbeRouter { gateway } => cmd_probe_router(&gateway),
        Commands::Serve { port, data_dir } => cmd_serve(port, data_dir),
    }
}

fn cmd_interfaces() -> Result<(), Box<dyn std::error::Error>> {
    let ifaces = list_interfaces()?;
    if ifaces.is_empty() {
        println!("No capture interfaces reported by Npcap.");
        return Ok(());
    }
    println!(
        "{:>3}  {:<14}  {:<36}  Addresses",
        "#", "State", "Description / Name"
    );
    println!("{}", "-".repeat(96));
    for iface in ifaces {
        let mut flags = Vec::new();
        if iface.is_up {
            flags.push("UP");
        }
        if iface.is_running {
            flags.push("RUN");
        }
        if iface.is_loopback {
            flags.push("LOOP");
        }
        let state = if flags.is_empty() {
            "DOWN".to_string()
        } else {
            flags.join(",")
        };
        let label = iface.description.as_deref().unwrap_or(&iface.name);
        println!(
            "{:>3}  {:<14}  {:<36}  {}",
            iface.index,
            state,
            label,
            iface.addresses.join(", ")
        );
        println!("     Device: {}", iface.name);
    }
    Ok(())
}

fn cmd_capture(
    iface: String,
    count: Option<u64>,
    duration_secs: Option<u64>,
    bpf: Option<String>,
    out_path: Option<PathBuf>,
    promiscuous: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = NpcapConfig {
        interface_selector: iface,
        promiscuous,
        bpf_filter: bpf,
        ..Default::default()
    };
    let live = NpcapLiveSource::open(&config)?;
    let link_type = live.link_type();
    let mode = live.mode().clone();

    let mut writer = match &out_path {
        Some(path) => Some(PcapFileWriter::create(
            path,
            link_type,
            config.snaplen as u32,
        )?),
        None => None,
    };

    println!("Active Mode : {}", mode.label());
    println!("Visibility  : {}", mode.visibility_scope());
    println!("Link Type   : {link_type}");
    if let Some(p) = &out_path {
        println!("Output File : {}", p.display());
    }
    println!("Press Ctrl+C to stop capture.\n");

    let stop_flag = Arc::new(AtomicBool::new(false));
    let ctrlc_flag = Arc::clone(&stop_flag);
    ctrlc::set_handler(move || {
        ctrlc_flag.store(true, Ordering::Release);
    })?;

    let pipeline = CapturePipeline::spawn(
        Box::new(live),
        PipelineConfig {
            queue_capacity: 4096,
            max_packets: count,
        },
        Some(Arc::clone(&stop_flag)),
    )?;

    print_packet_list_header();
    let start = Instant::now();
    let deadline = duration_secs.map(|s| start + Duration::from_secs(s));
    let mut base_ts: Option<u64> = None;
    let mut stop_sent = false;

    loop {
        if !stop_sent
            && let Some(end) = deadline
            && Instant::now() >= end
        {
            pipeline.control().request_stop();
            stop_sent = true;
        }

        match pipeline.receiver().recv_timeout(Duration::from_millis(100)) {
            Ok(raw) => {
                if let Some(w) = writer.as_mut() {
                    w.write_packet(&raw)?;
                }
                let decoded = parse_packet(&raw);
                let base = *base_ts.get_or_insert(decoded.timestamp_ns);
                println!("{}", format_packet_row(&decoded, base));
            }
            Err(RecvTimeoutError::Timeout) => {
                if stop_flag.load(Ordering::Acquire) {
                    // Keep draining any remaining buffered packets via try_recv below,
                    // or wait for Disconnected once worker exits.
                    continue;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    if let Some(mut w) = writer {
        w.flush()?;
    }

    let stats = pipeline.shutdown()?;
    println!("\n--- Capture Summary ---");
    println!("Packets captured   : {}", stats.packets_captured);
    println!("Bytes captured     : {}", stats.bytes_captured);
    println!("Dropped (queue)    : {}", stats.packets_dropped_queue);
    println!("Dropped (kernel)   : {}", stats.packets_dropped_kernel);
    println!("Dropped (NIC)      : {}", stats.packets_dropped_interface);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn cmd_inspect(
    file: PathBuf,
    packet_num: usize,
    layer: Option<usize>,
    field: Option<String>,
    list_limit: usize,
    interactive: bool,
    json_out: bool,
    use_color: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut source = open_capture_file(&file)?;
    println!("Active Mode : {}", source.mode().label());
    println!("Visibility  : {}", source.mode().visibility_scope());

    let mut pairs: Vec<(RawPacket, DecodedPacket)> = Vec::new();
    while let Some(raw) = source.next_packet()? {
        let decoded = parse_packet(&raw);
        pairs.push((raw, decoded));
    }

    if json_out {
        let decoded_only: Vec<&DecodedPacket> = pairs.iter().map(|(_, d)| d).collect();
        println!("{}", serde_json::to_string_pretty(&decoded_only)?);
        return Ok(());
    }

    if pairs.is_empty() {
        println!("Capture file contains 0 packets.");
        return Ok(());
    }

    if interactive {
        run_interactive_inspector(&pairs, use_color)?;
        return Ok(());
    }

    let base_ns = pairs[0].1.timestamp_ns;
    println!(
        "\n--- Packet List (showing up to {list_limit} of {}) ---",
        pairs.len()
    );
    print_packet_list_header();
    for (_, dec) in pairs.iter().take(list_limit) {
        println!("{}", format_packet_row(dec, base_ns));
    }

    let target_idx = packet_num.saturating_sub(1).min(pairs.len() - 1);
    let (raw, dec) = &pairs[target_idx];
    let expanded: BTreeSet<usize> = (0..dec.layers.len()).collect();
    println!(
        "\n{}",
        render_packet_details(dec, raw, &expanded, layer, field.as_deref(), use_color)
    );

    Ok(())
}

fn cmd_discover(active_arp: bool) -> Result<(), Box<dyn std::error::Error>> {
    let db = MacVendorDb::default();
    let report = run_lan_discovery(&db, active_arp);
    println!("{}", report.note);
    for sub in &report.subnets {
        println!(
            "Subnet: {} ({}) | Local IP: {} | Gateway: {}",
            sub.network_cidr(),
            sub.description,
            sub.local_ip,
            sub.gateway_ip
                .map(|g| g.to_string())
                .unwrap_or_else(|| "-".into())
        );
    }
    println!(
        "\n{:<16}  {:<18}  {:<28}  {:<24}  Role / Method",
        "IP Address", "MAC Address", "Vendor", "Hostname"
    );
    println!("{}", "-".repeat(108));
    for h in &report.hosts {
        let role = if h.is_local_host {
            format!("Local Host ({})", h.discovery_method)
        } else if h.is_gateway {
            format!("Gateway ({})", h.discovery_method)
        } else {
            h.discovery_method.clone()
        };
        println!(
            "{:<16}  {:<18}  {:<28}  {:<24}  {}",
            h.ip,
            h.mac_str.as_deref().unwrap_or("-"),
            h.vendor.as_deref().unwrap_or("Unknown"),
            h.hostname.as_deref().unwrap_or("-"),
            role
        );
    }
    Ok(())
}

fn cmd_probe_router(gateway: &str) -> Result<(), Box<dyn std::error::Error>> {
    let status = probe_router_capabilities(gateway);
    println!("Gateway IP          : {}", status.gateway_ip);
    println!("SSH (22)            : {}", status.ssh_open);
    println!("Telnet (23)         : {}", status.telnet_open);
    println!("HTTP Admin (80)     : {}", status.http_admin_open);
    println!("HTTPS Admin (443)   : {}", status.https_admin_open);
    println!("Live SSH tcpdump    : {}", status.supports_live_ssh_tcpdump);
    println!("\nSummary: {}", status.summary);
    println!("Recommended network-wide capture options:");
    for p in status.recommended_paths {
        println!("  - {p}");
    }
    Ok(())
}

fn cmd_serve(port: u16, data_dir: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    rt.block_on(netpulse_server::run_server(addr, data_dir, false))
}
