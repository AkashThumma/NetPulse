use netpulse_capture::{
    CaptureControl, CaptureMode, CapturePipeline, CaptureSource, CaptureStats, NpcapConfig,
    NpcapLiveSource, PcapFileWriter, PipelineConfig, RawPacket, RouterSshCaptureSource,
    RouterSshConfig, TzspCaptureSource, open_capture_file, read_packet_by_index,
};
use netpulse_engine::analytics::{AnalyticsSnapshot, DnsLogEntry};
use netpulse_engine::discovery::{DiscoveryReport, run_lan_discovery};
use netpulse_engine::{
    DeviceRecord, NetPulseEngine, PacketSummaryRow, SecurityAlert, packets_to_csv,
    parse_display_filter,
};
use netpulse_parser::{DecodedPacket, parse_packet};
use netpulse_storage::{NewCaptureRecord, SqliteStore, StorageBackend};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, RwLock, broadcast, mpsc};
use tokio::task::JoinHandle;

pub const DOH_DOT_EDUCATION_NOTE: &str = "Plain UDP/TCP port 53 DNS, mDNS (5353), and LLMNR (5355) queries are visible when traffic crosses the capture point. DNS over HTTPS (DoH, port 443) and DNS over TLS (DoT, port 853) encrypt DNS inside TLS tunnels and cannot be read by passive DNS inspection.";

#[derive(Debug, Clone)]
pub struct RingPacketEntry {
    pub capture_id: i64,
    pub summary: PacketSummaryRow,
    pub raw: RawPacket,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureStatusDto {
    pub running: bool,
    pub capture_id: Option<i64>,
    pub mode_label: String,
    pub visibility_scope: String,
    pub interface_name: Option<String>,
    pub stats: CaptureStats,
    pub doh_dot_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerEvent {
    PacketBatch {
        packets: Vec<PacketSummaryRow>,
    },
    StatsTick {
        analytics: AnalyticsSnapshot,
        capture: CaptureStatusDto,
    },
    DevicesUpdated {
        devices: Vec<DeviceRecord>,
    },
    DnsBatch {
        entries: Vec<DnsLogEntry>,
    },
    AlertTriggered {
        alert: SecurityAlert,
    },
    CaptureState {
        status: CaptureStatusDto,
    },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StartCaptureRequest {
    LaptopLocal {
        interface: String,
        #[serde(default = "default_true")]
        promiscuous: bool,
        bpf_filter: Option<String>,
    },
    MirrorPort {
        interface: String,
        bpf_filter: Option<String>,
    },
    RouterSsh {
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        username: String,
        remote_interface: String,
        bpf_filter: Option<String>,
    },
    Tzsp {
        #[serde(default = "default_tzsp_bind")]
        bind_addr: String,
    },
}

fn default_true() -> bool {
    true
}
fn default_ssh_port() -> u16 {
    22
}
fn default_tzsp_bind() -> String {
    "0.0.0.0:37008".to_string()
}

pub struct ActiveSession {
    pub capture_id: i64,
    pub mode: CaptureMode,
    pub interface_name: String,
    pub control: CaptureControl,
    pub pcap_path: Option<PathBuf>,
    pub processor_task: Option<JoinHandle<()>>,
}

pub struct AppState {
    pub store: SqliteStore,
    pub data_dir: PathBuf,
    pub engine: Arc<RwLock<NetPulseEngine>>,
    pub ring_buffer: Arc<RwLock<VecDeque<RingPacketEntry>>>,
    pub active_capture: Arc<Mutex<Option<ActiveSession>>>,
    pub events_tx: broadcast::Sender<ServerEvent>,
}

impl AppState {
    pub fn new(store: SqliteStore, data_dir: PathBuf) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(data_dir.join("captures"))
            .map_err(|e| format!("Failed creating captures directory: {e}"))?;

        let mut engine = NetPulseEngine::default();
        if let Ok(settings) = store.get_settings()
            && let Some(manuf_path) = &settings.manuf_file_path
        {
            let _ = engine.vendor_db.load_manuf_file(Path::new(manuf_path));
        }
        if let Ok(devices) = store.list_devices() {
            engine.inventory.upsert_existing_devices(devices);
        }
        if let Ok(alerts) = store.list_alerts(200) {
            engine.security.load_persisted(alerts);
        }

        // Seed passive OS ARP cache right at startup without slowing boot.
        let initial_report = run_lan_discovery(&engine.vendor_db, false);
        engine.apply_discovery(&initial_report, now_ns());
        let _ = store.upsert_devices(&engine.devices());

        let (events_tx, _) = broadcast::channel(256);
        Ok(Arc::new(Self {
            store,
            data_dir,
            engine: Arc::new(RwLock::new(engine)),
            ring_buffer: Arc::new(RwLock::new(VecDeque::with_capacity(5000))),
            active_capture: Arc::new(Mutex::new(None)),
            events_tx,
        }))
    }

    pub async fn status(&self) -> CaptureStatusDto {
        let guard = self.active_capture.lock().await;
        if let Some(sess) = guard.as_ref() {
            CaptureStatusDto {
                running: !sess.control.is_stopping(),
                capture_id: Some(sess.capture_id),
                mode_label: sess.mode.label(),
                visibility_scope: sess.mode.visibility_scope().to_string(),
                interface_name: Some(sess.interface_name.clone()),
                stats: sess.control.stats_snapshot(),
                doh_dot_note: DOH_DOT_EDUCATION_NOTE.to_string(),
            }
        } else {
            CaptureStatusDto {
                running: false,
                capture_id: None,
                mode_label: "Idle (no active capture)".to_string(),
                visibility_scope: "No live capture running".to_string(),
                interface_name: None,
                stats: CaptureStats::default(),
                doh_dot_note: DOH_DOT_EDUCATION_NOTE.to_string(),
            }
        }
    }

    pub async fn start_capture(
        self: &Arc<Self>,
        req: StartCaptureRequest,
    ) -> Result<CaptureStatusDto, String> {
        {
            let guard = self.active_capture.lock().await;
            if guard.as_ref().is_some_and(|s| !s.control.is_stopping()) {
                return Err(
                    "A capture session is already running. Stop it before starting another.".into(),
                );
            }
        }

        let settings = tokio::task::spawn_blocking({
            let store = self.store.clone();
            move || store.get_settings()
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

        // Open the capture source on a blocking thread so driver/SSH init never stalls Tokio.
        let (source, iface_label): (Box<dyn CaptureSource + Send>, String) =
            tokio::task::spawn_blocking(move || match req {
                StartCaptureRequest::LaptopLocal {
                    interface,
                    promiscuous,
                    bpf_filter,
                } => {
                    let src = NpcapLiveSource::open(&NpcapConfig {
                        interface_selector: interface.clone(),
                        promiscuous,
                        is_mirror_port: false,
                        bpf_filter,
                        ..Default::default()
                    })?;
                    let boxed: Box<dyn CaptureSource + Send> = Box::new(src);
                    Ok::<_, netpulse_capture::CaptureError>((boxed, interface))
                }
                StartCaptureRequest::MirrorPort {
                    interface,
                    bpf_filter,
                } => {
                    let src = NpcapLiveSource::open(&NpcapConfig {
                        interface_selector: interface.clone(),
                        promiscuous: true,
                        is_mirror_port: true,
                        bpf_filter,
                        ..Default::default()
                    })?;
                    let boxed: Box<dyn CaptureSource + Send> = Box::new(src);
                    Ok((boxed, interface))
                }
                StartCaptureRequest::RouterSsh {
                    host,
                    port,
                    username,
                    remote_interface,
                    bpf_filter,
                } => {
                    let label = format!("{username}@{host}:{remote_interface}");
                    let src = RouterSshCaptureSource::connect(&RouterSshConfig {
                        host,
                        port,
                        username,
                        remote_interface,
                        bpf_filter,
                    })?;
                    let boxed: Box<dyn CaptureSource + Send> = Box::new(src);
                    Ok((boxed, label))
                }
                StartCaptureRequest::Tzsp { bind_addr } => {
                    let label = format!("TZSP {bind_addr}");
                    let src = TzspCaptureSource::bind(&bind_addr)?;
                    let boxed: Box<dyn CaptureSource + Send> = Box::new(src);
                    Ok((boxed, label))
                }
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;

        let mode = source.mode().clone();
        let link_type = source.link_type();
        let scope = mode.visibility_scope();
        let started_ns = now_ns();

        let pcap_path = if settings.retain_packet_bytes_to_pcap {
            Some(
                self.data_dir
                    .join("captures")
                    .join(format!("capture_{started_ns}.pcap")),
            )
        } else {
            None
        };

        let capture_id = tokio::task::spawn_blocking({
            let store = self.store.clone();
            let rec = NewCaptureRecord {
                mode_label: mode.label(),
                visibility_scope: scope.to_string(),
                interface_name: iface_label.clone(),
                pcap_path: pcap_path.as_ref().map(|p| p.display().to_string()),
                started_at_ns: started_ns,
            };
            move || store.create_capture(&rec)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

        let writer = if let Some(path) = &pcap_path {
            Some(
                PcapFileWriter::create(path, link_type, 65_535)
                    .map_err(|e| format!("Failed creating PCAP output: {e}"))?,
            )
        } else {
            None
        };

        let pipeline = CapturePipeline::spawn(source, PipelineConfig::default(), None)
            .map_err(|e| format!("Failed spawning capture pipeline: {e}"))?;
        let control = pipeline.control();

        // Bridge synchronous bounded capture channel -> async tokio channel on a dedicated thread
        // so Tokio worker threads never block on sync_channel::recv().
        let (async_tx, mut async_rx) = mpsc::channel::<RawPacket>(1024);
        std::thread::Builder::new()
            .name("netpulse-bridge".into())
            .spawn(move || {
                while let Ok(pkt) = pipeline.receiver().recv() {
                    if async_tx.blocking_send(pkt).is_err() {
                        break;
                    }
                }
                let _ = pipeline.shutdown();
            })
            .map_err(|e| format!("Failed spawning capture bridge thread: {e}"))?;

        let state = Arc::clone(self);
        let control_for_task = control.clone();
        let mode_for_task = mode.clone();
        let iface_for_task = iface_label.clone();

        let processor_task = tokio::spawn(async move {
            let mut pcap_writer = writer;
            let mut packet_batch: Vec<PacketSummaryRow> = Vec::with_capacity(64);
            let mut dns_batch: Vec<DnsLogEntry> = Vec::with_capacity(16);
            let mut ws_packets: Vec<PacketSummaryRow> = Vec::with_capacity(32);
            let mut tick = tokio::time::interval(Duration::from_millis(250));
            let mut tick_count: u64 = 0;

            loop {
                tokio::select! {
                    maybe_raw = async_rx.recv() => {
                        let Some(raw) = maybe_raw else {
                            break;
                        };

                        if let Some(w) = pcap_writer.as_mut() {
                            let _ = w.write_packet(&raw);
                        }

                        // Parse off-thread or inline quickly (single-packet slice parsing takes microseconds);
                        // keep lock durations ultra-short.
                        let decoded = parse_packet(&raw);
                        let outcome = {
                            let mut eng = state.engine.write().await;
                            eng.process_packet(capture_id, &decoded, scope)
                        };

                        {
                            let mut ring = state.ring_buffer.write().await;
                            ring.push_back(RingPacketEntry {
                                capture_id,
                                summary: outcome.summary.clone(),
                                raw,
                            });
                            let cap = settings.ring_buffer_packets.max(200);
                            while ring.len() > cap {
                                ring.pop_front();
                            }
                        }

                        packet_batch.push(outcome.summary.clone());
                        ws_packets.push(outcome.summary);
                        if let Some(dns) = outcome.dns_entry {
                            dns_batch.push(dns);
                        }
                        if let Some(alert) = outcome.alert {
                            let store = state.store.clone();
                            let alert_clone = alert.clone();
                            let _ = tokio::task::spawn_blocking(move || store.insert_alert(&alert_clone)).await;
                            let _ = state.events_tx.send(ServerEvent::AlertTriggered { alert });
                        }

                        if packet_batch.len() >= 100 {
                            flush_batches(&state, &mut packet_batch, &mut dns_batch).await;
                        }
                    }
                    _ = tick.tick() => {
                        tick_count += 1;
                        if !ws_packets.is_empty() {
                            let batch = std::mem::take(&mut ws_packets);
                            let _ = state.events_tx.send(ServerEvent::PacketBatch { packets: batch });
                        }
                        if !packet_batch.is_empty() || !dns_batch.is_empty() {
                            flush_batches(&state, &mut packet_batch, &mut dns_batch).await;
                        }
                        if let Some(w) = pcap_writer.as_mut() {
                            let _ = w.flush();
                        }

                        let (analytics, devices) = {
                            let mut eng = state.engine.write().await;
                            if tick_count.is_multiple_of(8) {
                                eng.inventory.refresh_online_status(
                                    now_ns(),
                                    settings.offline_device_timeout_secs,
                                );
                            }
                            (
                                eng.analytics_snapshot(),
                                tick_count.is_multiple_of(8).then(|| eng.devices()),
                            )
                        };

                        let cap_status = CaptureStatusDto {
                            running: !control_for_task.is_stopping(),
                            capture_id: Some(capture_id),
                            mode_label: mode_for_task.label(),
                            visibility_scope: scope.to_string(),
                            interface_name: Some(iface_for_task.clone()),
                            stats: control_for_task.stats_snapshot(),
                            doh_dot_note: DOH_DOT_EDUCATION_NOTE.to_string(),
                        };
                        let _ = state.events_tx.send(ServerEvent::StatsTick {
                            analytics,
                            capture: cap_status,
                        });

                        if let Some(devs) = devices {
                            let store = state.store.clone();
                            let devs_clone = devs.clone();
                            let _ = tokio::task::spawn_blocking(move || store.upsert_devices(&devs_clone)).await;
                            let _ = state.events_tx.send(ServerEvent::DevicesUpdated { devices: devs });
                        }
                    }
                }
            }

            if !ws_packets.is_empty() {
                let _ = state.events_tx.send(ServerEvent::PacketBatch {
                    packets: std::mem::take(&mut ws_packets),
                });
            }
            flush_batches(&state, &mut packet_batch, &mut dns_batch).await;
            if let Some(mut w) = pcap_writer {
                let _ = w.flush();
            }

            let final_stats = control_for_task.stats_snapshot();
            let devices = state.engine.read().await.devices();
            let store = state.store.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = store.upsert_devices(&devices);
                let _ = store.finalize_capture(capture_id, final_stats, now_ns(), "completed");
                if let Ok(pruned) =
                    store.enforce_retention(settings.max_retained_captures, settings.max_storage_mb)
                {
                    for p in pruned {
                        let _ = std::fs::remove_file(p);
                    }
                }
            })
            .await;

            let ended_status = CaptureStatusDto {
                running: false,
                capture_id: Some(capture_id),
                mode_label: mode_for_task.label(),
                visibility_scope: scope.to_string(),
                interface_name: Some(iface_for_task),
                stats: final_stats,
                doh_dot_note: DOH_DOT_EDUCATION_NOTE.to_string(),
            };
            let _ = state.events_tx.send(ServerEvent::CaptureState {
                status: ended_status,
            });
        });

        let session = ActiveSession {
            capture_id,
            mode: mode.clone(),
            interface_name: iface_label.clone(),
            control: control.clone(),
            pcap_path,
            processor_task: Some(processor_task),
        };
        *self.active_capture.lock().await = Some(session);

        let status = CaptureStatusDto {
            running: true,
            capture_id: Some(capture_id),
            mode_label: mode.label(),
            visibility_scope: scope.to_string(),
            interface_name: Some(iface_label),
            stats: control.stats_snapshot(),
            doh_dot_note: DOH_DOT_EDUCATION_NOTE.to_string(),
        };
        let _ = self.events_tx.send(ServerEvent::CaptureState {
            status: status.clone(),
        });
        Ok(status)
    }

    pub async fn stop_capture(&self) -> Result<CaptureStatusDto, String> {
        let mut maybe_task = None;
        let mut snapshot = None;
        {
            let mut guard = self.active_capture.lock().await;
            if let Some(sess) = guard.as_mut() {
                sess.control.request_stop();
                maybe_task = sess.processor_task.take();
                snapshot = Some((
                    sess.capture_id,
                    sess.mode.clone(),
                    sess.interface_name.clone(),
                    sess.control.clone(),
                ));
            }
        }
        if let Some(task) = maybe_task {
            let _ = task.await;
        }
        *self.active_capture.lock().await = None;

        if let Some((capture_id, mode, interface_name, control)) = snapshot {
            Ok(CaptureStatusDto {
                running: false,
                capture_id: Some(capture_id),
                mode_label: mode.label(),
                visibility_scope: mode.visibility_scope().to_string(),
                interface_name: Some(interface_name),
                stats: control.stats_snapshot(),
                doh_dot_note: DOH_DOT_EDUCATION_NOTE.to_string(),
            })
        } else {
            Ok(self.status().await)
        }
    }

    pub async fn import_capture_file(&self, file_path: &Path) -> Result<i64, String> {
        let path_owned = file_path.to_path_buf();
        let parsed_data = tokio::task::spawn_blocking(move || {
            let mut src = open_capture_file(&path_owned).map_err(|e| e.to_string())?;
            let mode = src.mode().clone();
            let mut items = Vec::new();
            while let Some(raw) = src.next_packet().map_err(|e| e.to_string())? {
                let decoded = parse_packet(&raw);
                items.push((raw, decoded));
            }
            Ok::<_, String>((mode, src.stats(), items))
        })
        .await
        .map_err(|e| e.to_string())??;

        let (mode, stats, items) = parsed_data;
        let scope = mode.visibility_scope();
        let started_ns = items
            .first()
            .map(|(r, _)| r.timestamp_ns)
            .unwrap_or_else(now_ns);
        let ended_ns = items
            .last()
            .map(|(r, _)| r.timestamp_ns)
            .unwrap_or(started_ns);

        let capture_id = tokio::task::spawn_blocking({
            let store = self.store.clone();
            let rec = NewCaptureRecord {
                mode_label: mode.label(),
                visibility_scope: scope.to_string(),
                interface_name: file_path.display().to_string(),
                pcap_path: Some(file_path.display().to_string()),
                started_at_ns: started_ns,
            };
            move || -> Result<i64, String> {
                let id = store.create_capture(&rec).map_err(|e| e.to_string())?;
                store
                    .finalize_capture(id, stats, ended_ns, "imported")
                    .map_err(|e| e.to_string())?;
                Ok(id)
            }
        })
        .await
        .map_err(|e| e.to_string())??;

        let mut summaries = Vec::with_capacity(items.len());
        let mut dns_entries = Vec::new();
        {
            let mut eng = self.engine.write().await;
            let mut ring = self.ring_buffer.write().await;
            for (raw, decoded) in items {
                let outcome = eng.process_packet(capture_id, &decoded, scope);
                if let Some(d) = outcome.dns_entry {
                    dns_entries.push(d);
                }
                if let Some(alert) = outcome.alert {
                    let _ = self.store.insert_alert(&alert);
                }
                summaries.push(outcome.summary.clone());
                ring.push_back(RingPacketEntry {
                    capture_id,
                    summary: outcome.summary,
                    raw,
                });
                while ring.len() > 5000 {
                    ring.pop_front();
                }
            }
        }

        let devices = self.engine.read().await.devices();
        let store = self.store.clone();
        tokio::task::spawn_blocking(move || {
            let _ = store.insert_packets_batch(&summaries);
            let _ = store.insert_dns_batch(&dns_entries);
            let _ = store.upsert_devices(&devices);
        })
        .await
        .map_err(|e| e.to_string())?;

        Ok(capture_id)
    }

    pub async fn get_packet_detail(
        &self,
        capture_id: i64,
        packet_no: u64,
    ) -> Result<Option<(DecodedPacket, Vec<u8>)>, String> {
        {
            let ring = self.ring_buffer.read().await;
            if let Some(found) = ring
                .iter()
                .rev()
                .find(|e| e.capture_id == capture_id && e.summary.packet_no == packet_no)
            {
                let decoded = parse_packet(&found.raw);
                return Ok(Some((decoded, found.raw.data.clone())));
            }
        }

        let capture = tokio::task::spawn_blocking({
            let store = self.store.clone();
            move || store.get_capture(capture_id)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

        let Some(cap) = capture else {
            return Ok(None);
        };
        let Some(pcap_path) = cap.pcap_path else {
            return Ok(None);
        };

        let raw = tokio::task::spawn_blocking(move || {
            read_packet_by_index(Path::new(&pcap_path), packet_no)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

        Ok(raw.map(|r| {
            let decoded = parse_packet(&r);
            (decoded, r.data)
        }))
    }

    pub async fn query_packets_filtered(
        &self,
        capture_id: Option<i64>,
        filter_str: Option<&str>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<PacketSummaryRow>, String> {
        let compiled = match filter_str {
            Some(s) => parse_display_filter(s)?,
            None => None,
        };

        let fetch_limit = if compiled.is_some() {
            (limit + offset).clamp(1000, 5000)
        } else {
            limit
        };
        let fetch_offset = if compiled.is_some() { 0 } else { offset };

        // Read from ring buffer first if querying latest packets without capture_id or active capture,
        // or query SQLite directly.
        let rows = tokio::task::spawn_blocking({
            let store = self.store.clone();
            move || store.query_packets(capture_id, fetch_limit, fetch_offset)
        })
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;

        if let Some(expr) = compiled {
            Ok(rows
                .into_iter()
                .filter(|r| expr.matches(r))
                .skip(offset)
                .take(limit)
                .collect())
        } else {
            Ok(rows)
        }
    }

    pub async fn run_discovery(&self, active_arp: bool) -> Result<DiscoveryReport, String> {
        let vendor_db = self.engine.read().await.vendor_db.clone();
        let report = tokio::task::spawn_blocking(move || run_lan_discovery(&vendor_db, active_arp))
            .await
            .map_err(|e| e.to_string())?;

        let devices = {
            let mut eng = self.engine.write().await;
            eng.apply_discovery(&report, now_ns());
            eng.devices()
        };

        let store = self.store.clone();
        let devs_clone = devices.clone();
        let _ = tokio::task::spawn_blocking(move || store.upsert_devices(&devs_clone)).await;
        let _ = self.events_tx.send(ServerEvent::DevicesUpdated { devices });

        Ok(report)
    }

    pub async fn export_capture_csv(
        &self,
        capture_id: i64,
        filter_str: Option<&str>,
    ) -> Result<String, String> {
        let rows = self
            .query_packets_filtered(Some(capture_id), filter_str, 50_000, 0)
            .await?;
        Ok(packets_to_csv(&rows))
    }
}

async fn flush_batches(
    state: &Arc<AppState>,
    packet_batch: &mut Vec<PacketSummaryRow>,
    dns_batch: &mut Vec<DnsLogEntry>,
) {
    let packets = std::mem::take(packet_batch);
    let dns = std::mem::take(dns_batch);
    if !dns.is_empty() {
        let _ = state.events_tx.send(ServerEvent::DnsBatch {
            entries: dns.clone(),
        });
    }
    let store = state.store.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = store.insert_packets_batch(&packets);
        let _ = store.insert_dns_batch(&dns);
    })
    .await;
}

pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}
