use netpulse_capture::CaptureStats;
use netpulse_engine::analytics::DnsLogEntry;
use netpulse_engine::{AlertSeverity, DeviceRecord, PacketSummaryRow, SecurityAlert};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[derive(Debug)]
pub enum StorageError {
    Sql(rusqlite::Error),
    Serde(serde_json::Error),
    Io(std::io::Error),
    Poisoned(String),
}

impl fmt::Display for StorageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sql(e) => write!(f, "Database error: {e}"),
            Self::Serde(e) => write!(f, "Serialization error: {e}"),
            Self::Io(e) => write!(f, "Storage I/O error: {e}"),
            Self::Poisoned(msg) => write!(f, "Lock error: {msg}"),
        }
    }
}

impl std::error::Error for StorageError {}

impl From<rusqlite::Error> for StorageError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sql(e)
    }
}

impl From<serde_json::Error> for StorageError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serde(e)
    }
}

impl From<std::io::Error> for StorageError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    /// Save full captured packet bytes into rolling `.pcap` files for Packet Inspector / PCAP export.
    /// Disabled by default for conservative payload retention unless enabled by the user.
    pub retain_packet_bytes_to_pcap: bool,
    pub max_retained_captures: usize,
    pub max_storage_mb: u64,
    pub ring_buffer_packets: usize,
    pub offline_device_timeout_secs: u64,
    pub manuf_file_path: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            retain_packet_bytes_to_pcap: false,
            max_retained_captures: 25,
            max_storage_mb: 512,
            ring_buffer_packets: 5000,
            offline_device_timeout_secs: 120,
            manuf_file_path: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewCaptureRecord {
    pub mode_label: String,
    pub visibility_scope: String,
    pub interface_name: String,
    pub pcap_path: Option<String>,
    pub started_at_ns: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureRecord {
    pub id: i64,
    pub mode_label: String,
    pub visibility_scope: String,
    pub interface_name: String,
    pub pcap_path: Option<String>,
    pub started_at_ns: u64,
    pub ended_at_ns: Option<u64>,
    pub packet_count: u64,
    pub byte_count: u64,
    pub dropped_queue: u64,
    pub dropped_kernel: u64,
    pub status: String,
    pub file_size_bytes: u64,
}

/// Abstract storage trait allowing SQLite initially and PostgreSQL later without
/// changing capture, analytics, or Axum API layers.
pub trait StorageBackend: Send + Sync {
    fn create_capture(&self, req: &NewCaptureRecord) -> Result<i64, StorageError>;
    fn finalize_capture(
        &self,
        id: i64,
        stats: CaptureStats,
        ended_at_ns: u64,
        status: &str,
    ) -> Result<(), StorageError>;
    fn list_captures(&self) -> Result<Vec<CaptureRecord>, StorageError>;
    fn get_capture(&self, id: i64) -> Result<Option<CaptureRecord>, StorageError>;
    fn delete_capture(&self, id: i64) -> Result<Option<String>, StorageError>;
    fn insert_packets_batch(&self, packets: &[PacketSummaryRow]) -> Result<(), StorageError>;
    fn query_packets(
        &self,
        capture_id: Option<i64>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<PacketSummaryRow>, StorageError>;
    fn upsert_devices(&self, devices: &[DeviceRecord]) -> Result<(), StorageError>;
    fn list_devices(&self) -> Result<Vec<DeviceRecord>, StorageError>;
    fn insert_dns_batch(&self, entries: &[DnsLogEntry]) -> Result<(), StorageError>;
    fn query_dns(
        &self,
        domain: Option<&str>,
        device: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DnsLogEntry>, StorageError>;
    fn insert_alert(&self, alert: &SecurityAlert) -> Result<(), StorageError>;
    fn list_alerts(&self, limit: usize) -> Result<Vec<SecurityAlert>, StorageError>;
    fn acknowledge_alert(&self, id: &str) -> Result<bool, StorageError>;
    fn get_settings(&self) -> Result<AppSettings, StorageError>;
    fn save_settings(&self, settings: &AppSettings) -> Result<(), StorageError>;
    fn enforce_retention(
        &self,
        max_captures: usize,
        max_storage_mb: u64,
    ) -> Result<Vec<String>, StorageError>;
}

/// SQLite-backed persistence implementation (`rusqlite` bundled).
#[derive(Clone)]
pub struct SqliteStore {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteStore {
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StorageError> {
        self.conn
            .lock()
            .map_err(|_| StorageError::Poisoned("SQLite connection mutex poisoned".into()))
    }

    fn init_schema(&self) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS captures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mode_label TEXT NOT NULL,
                visibility_scope TEXT NOT NULL,
                interface_name TEXT NOT NULL,
                pcap_path TEXT,
                started_at_ns INTEGER NOT NULL,
                ended_at_ns INTEGER,
                packet_count INTEGER NOT NULL DEFAULT 0,
                byte_count INTEGER NOT NULL DEFAULT 0,
                dropped_queue INTEGER NOT NULL DEFAULT 0,
                dropped_kernel INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS packet_index (
                capture_id INTEGER NOT NULL,
                packet_no INTEGER NOT NULL,
                timestamp_ns INTEGER NOT NULL,
                src_ip TEXT NOT NULL,
                dst_ip TEXT NOT NULL,
                src_mac TEXT,
                dst_mac TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                protocol TEXT NOT NULL,
                length INTEGER NOT NULL,
                info TEXT NOT NULL,
                dns_query TEXT,
                is_encrypted INTEGER NOT NULL,
                PRIMARY KEY (capture_id, packet_no),
                FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_packet_capture_ts ON packet_index(capture_id, timestamp_ns);

            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                mac TEXT,
                primary_ip TEXT,
                ips_json TEXT NOT NULL,
                hostname TEXT,
                vendor TEXT,
                is_randomized_mac INTEGER NOT NULL,
                is_gateway INTEGER NOT NULL,
                is_local_host INTEGER NOT NULL,
                is_online INTEGER NOT NULL,
                first_seen_ns INTEGER NOT NULL,
                last_seen_ns INTEGER NOT NULL,
                tx_bytes INTEGER NOT NULL,
                rx_bytes INTEGER NOT NULL,
                tx_packets INTEGER NOT NULL,
                rx_packets INTEGER NOT NULL,
                discovery_sources_json TEXT NOT NULL,
                attribution_note TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dns_queries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                capture_id INTEGER NOT NULL,
                packet_no INTEGER NOT NULL,
                timestamp_ns INTEGER NOT NULL,
                device_ip TEXT,
                device_mac TEXT,
                domain TEXT NOT NULL,
                query_type TEXT NOT NULL,
                response_code TEXT,
                resolved_ips_json TEXT NOT NULL,
                protocol TEXT NOT NULL,
                is_response INTEGER NOT NULL,
                attribution_reliable INTEGER NOT NULL,
                FOREIGN KEY (capture_id) REFERENCES captures(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_queries(domain);

            CREATE TABLE IF NOT EXISTS alerts (
                id TEXT PRIMARY KEY,
                timestamp_ns INTEGER NOT NULL,
                severity TEXT NOT NULL,
                category TEXT NOT NULL,
                title TEXT NOT NULL,
                explanation TEXT NOT NULL,
                evidence_json TEXT NOT NULL,
                source_ip TEXT,
                acknowledged INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            ",
        )?;
        Ok(())
    }
}

impl StorageBackend for SqliteStore {
    fn create_capture(&self, req: &NewCaptureRecord) -> Result<i64, StorageError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO captures (mode_label, visibility_scope, interface_name, pcap_path, started_at_ns, status)
             VALUES (?1, ?2, ?3, ?4, ?5, 'running')",
            params![
                req.mode_label,
                req.visibility_scope,
                req.interface_name,
                req.pcap_path,
                req.started_at_ns as i64,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    fn finalize_capture(
        &self,
        id: i64,
        stats: CaptureStats,
        ended_at_ns: u64,
        status: &str,
    ) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE captures
             SET ended_at_ns = ?1,
                 packet_count = ?2,
                 byte_count = ?3,
                 dropped_queue = ?4,
                 dropped_kernel = ?5,
                 status = ?6
             WHERE id = ?7",
            params![
                ended_at_ns as i64,
                stats.packets_captured as i64,
                stats.bytes_captured as i64,
                stats.packets_dropped_queue as i64,
                stats.packets_dropped_kernel as i64,
                status,
                id
            ],
        )?;
        Ok(())
    }

    fn list_captures(&self) -> Result<Vec<CaptureRecord>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, mode_label, visibility_scope, interface_name, pcap_path,
                    started_at_ns, ended_at_ns, packet_count, byte_count,
                    dropped_queue, dropped_kernel, status
             FROM captures
             ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], map_capture_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn get_capture(&self, id: i64) -> Result<Option<CaptureRecord>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, mode_label, visibility_scope, interface_name, pcap_path,
                    started_at_ns, ended_at_ns, packet_count, byte_count,
                    dropped_queue, dropped_kernel, status
             FROM captures
             WHERE id = ?1",
        )?;
        let rec = stmt.query_row(params![id], map_capture_row).optional()?;
        Ok(rec)
    }

    fn delete_capture(&self, id: i64) -> Result<Option<String>, StorageError> {
        let conn = self.lock_conn()?;
        let path: Option<String> = conn
            .query_row(
                "SELECT pcap_path FROM captures WHERE id = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();
        conn.execute("DELETE FROM captures WHERE id = ?1", params![id])?;
        Ok(path)
    }

    fn insert_packets_batch(&self, packets: &[PacketSummaryRow]) -> Result<(), StorageError> {
        if packets.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO packet_index
                 (capture_id, packet_no, timestamp_ns, src_ip, dst_ip, src_mac, dst_mac,
                  src_port, dst_port, protocol, length, info, dns_query, is_encrypted)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            )?;
            for p in packets {
                stmt.execute(params![
                    p.capture_id,
                    p.packet_no as i64,
                    p.timestamp_ns as i64,
                    p.src_ip,
                    p.dst_ip,
                    p.src_mac,
                    p.dst_mac,
                    p.src_port.map(i64::from),
                    p.dst_port.map(i64::from),
                    p.protocol,
                    p.length as i64,
                    p.info,
                    p.dns_query,
                    i64::from(p.is_encrypted),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn query_packets(
        &self,
        capture_id: Option<i64>,
        limit: usize,
        offset: usize,
    ) -> Result<Vec<PacketSummaryRow>, StorageError> {
        let conn = self.lock_conn()?;
        let mut out = Vec::new();
        if let Some(cid) = capture_id {
            let mut stmt = conn.prepare(
                "SELECT capture_id, packet_no, timestamp_ns, src_ip, dst_ip, src_mac, dst_mac,
                        src_port, dst_port, protocol, length, info, dns_query, is_encrypted
                 FROM packet_index
                 WHERE capture_id = ?1
                 ORDER BY packet_no DESC
                 LIMIT ?2 OFFSET ?3",
            )?;
            let rows = stmt.query_map(params![cid, limit as i64, offset as i64], map_packet_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT capture_id, packet_no, timestamp_ns, src_ip, dst_ip, src_mac, dst_mac,
                        src_port, dst_port, protocol, length, info, dns_query, is_encrypted
                 FROM packet_index
                 ORDER BY timestamp_ns DESC
                 LIMIT ?1 OFFSET ?2",
            )?;
            let rows = stmt.query_map(params![limit as i64, offset as i64], map_packet_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    fn upsert_devices(&self, devices: &[DeviceRecord]) -> Result<(), StorageError> {
        if devices.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO devices
                 (id, mac, primary_ip, ips_json, hostname, vendor, is_randomized_mac,
                  is_gateway, is_local_host, is_online, first_seen_ns, last_seen_ns,
                  tx_bytes, rx_bytes, tx_packets, rx_packets, discovery_sources_json, attribution_note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            )?;
            for d in devices {
                stmt.execute(params![
                    d.id,
                    d.mac,
                    d.primary_ip,
                    serde_json::to_string(&d.ips)?,
                    d.hostname,
                    d.vendor,
                    i64::from(d.is_randomized_mac),
                    i64::from(d.is_gateway),
                    i64::from(d.is_local_host),
                    i64::from(d.is_online),
                    d.first_seen_ns as i64,
                    d.last_seen_ns as i64,
                    d.tx_bytes as i64,
                    d.rx_bytes as i64,
                    d.tx_packets as i64,
                    d.rx_packets as i64,
                    serde_json::to_string(&d.discovery_sources)?,
                    d.attribution_note,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn list_devices(&self) -> Result<Vec<DeviceRecord>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, mac, primary_ip, ips_json, hostname, vendor, is_randomized_mac,
                    is_gateway, is_local_host, is_online, first_seen_ns, last_seen_ns,
                    tx_bytes, rx_bytes, tx_packets, rx_packets, discovery_sources_json, attribution_note
             FROM devices
             ORDER BY is_local_host DESC, is_gateway DESC, last_seen_ns DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let ips_json: String = row.get(3)?;
            let sources_json: String = row.get(16)?;
            Ok(DeviceRecord {
                id: row.get(0)?,
                mac: row.get(1)?,
                primary_ip: row.get(2)?,
                ips: serde_json::from_str(&ips_json).unwrap_or_default(),
                hostname: row.get(4)?,
                vendor: row.get(5)?,
                is_randomized_mac: row.get::<_, i64>(6)? != 0,
                is_gateway: row.get::<_, i64>(7)? != 0,
                is_local_host: row.get::<_, i64>(8)? != 0,
                is_online: row.get::<_, i64>(9)? != 0,
                first_seen_ns: row.get::<_, i64>(10)?.max(0) as u64,
                last_seen_ns: row.get::<_, i64>(11)?.max(0) as u64,
                tx_bytes: row.get::<_, i64>(12)?.max(0) as u64,
                rx_bytes: row.get::<_, i64>(13)?.max(0) as u64,
                tx_packets: row.get::<_, i64>(14)?.max(0) as u64,
                rx_packets: row.get::<_, i64>(15)?.max(0) as u64,
                discovery_sources: serde_json::from_str(&sources_json).unwrap_or_default(),
                attribution_note: row.get(17)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn insert_dns_batch(&self, entries: &[DnsLogEntry]) -> Result<(), StorageError> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO dns_queries
                 (capture_id, packet_no, timestamp_ns, device_ip, device_mac, domain,
                  query_type, response_code, resolved_ips_json, protocol, is_response, attribution_reliable)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            )?;
            for e in entries {
                stmt.execute(params![
                    e.capture_id,
                    e.packet_no as i64,
                    e.timestamp_ns as i64,
                    e.device_ip,
                    e.device_mac,
                    e.domain,
                    e.query_type,
                    e.response_code,
                    serde_json::to_string(&e.resolved_ips)?,
                    e.protocol,
                    i64::from(e.is_response),
                    i64::from(e.attribution_reliable),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn query_dns(
        &self,
        domain: Option<&str>,
        device: Option<&str>,
        limit: usize,
    ) -> Result<Vec<DnsLogEntry>, StorageError> {
        let conn = self.lock_conn()?;
        let dom_pat = format!("%{}%", domain.unwrap_or(""));
        let dev_pat = format!("%{}%", device.unwrap_or(""));
        let mut stmt = conn.prepare(
            "SELECT capture_id, packet_no, timestamp_ns, device_ip, device_mac, domain,
                    query_type, response_code, resolved_ips_json, protocol, is_response, attribution_reliable
             FROM dns_queries
             WHERE domain LIKE ?1
               AND (COALESCE(device_ip, '') LIKE ?2 OR COALESCE(device_mac, '') LIKE ?2)
             ORDER BY id DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![dom_pat, dev_pat, limit as i64], |row| {
            let ips_json: String = row.get(8)?;
            Ok(DnsLogEntry {
                capture_id: row.get(0)?,
                packet_no: row.get::<_, i64>(1)?.max(0) as u64,
                timestamp_ns: row.get::<_, i64>(2)?.max(0) as u64,
                device_ip: row.get(3)?,
                device_mac: row.get(4)?,
                domain: row.get(5)?,
                query_type: row.get(6)?,
                response_code: row.get(7)?,
                resolved_ips: serde_json::from_str(&ips_json).unwrap_or_default(),
                protocol: row.get(9)?,
                is_response: row.get::<_, i64>(10)? != 0,
                attribution_reliable: row.get::<_, i64>(11)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn insert_alert(&self, alert: &SecurityAlert) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO alerts
             (id, timestamp_ns, severity, category, title, explanation, evidence_json, source_ip, acknowledged)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                alert.id,
                alert.timestamp_ns as i64,
                serde_json::to_string(&alert.severity)?,
                alert.category,
                alert.title,
                alert.explanation,
                serde_json::to_string(&alert.evidence)?,
                alert.source_ip,
                i64::from(alert.acknowledged),
            ],
        )?;
        Ok(())
    }

    fn list_alerts(&self, limit: usize) -> Result<Vec<SecurityAlert>, StorageError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_ns, severity, category, title, explanation, evidence_json, source_ip, acknowledged
             FROM alerts
             ORDER BY timestamp_ns DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let sev_str: String = row.get(2)?;
            let ev_json: String = row.get(6)?;
            Ok(SecurityAlert {
                id: row.get(0)?,
                timestamp_ns: row.get::<_, i64>(1)?.max(0) as u64,
                severity: serde_json::from_str(&sev_str).unwrap_or(AlertSeverity::Low),
                category: row.get(3)?,
                title: row.get(4)?,
                explanation: row.get(5)?,
                evidence: serde_json::from_str(&ev_json).unwrap_or_default(),
                source_ip: row.get(7)?,
                acknowledged: row.get::<_, i64>(8)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    fn acknowledge_alert(&self, id: &str) -> Result<bool, StorageError> {
        let conn = self.lock_conn()?;
        let updated = conn.execute(
            "UPDATE alerts SET acknowledged = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(updated > 0)
    }

    fn get_settings(&self) -> Result<AppSettings, StorageError> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row(
                "SELECT value_json FROM settings WHERE key = 'app_settings'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => Ok(serde_json::from_str(&s)?),
            None => Ok(AppSettings::default()),
        }
    }

    fn save_settings(&self, settings: &AppSettings) -> Result<(), StorageError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT OR REPLACE INTO settings (key, value_json) VALUES ('app_settings', ?1)",
            params![serde_json::to_string(settings)?],
        )?;
        Ok(())
    }

    fn enforce_retention(
        &self,
        max_captures: usize,
        max_storage_mb: u64,
    ) -> Result<Vec<String>, StorageError> {
        let captures = self.list_captures()?;
        let completed: Vec<CaptureRecord> = captures
            .into_iter()
            .filter(|c| c.status != "running")
            .collect();

        let mut deleted_paths = Vec::new();
        let max_bytes = max_storage_mb.saturating_mul(1024 * 1024);
        let mut total_file_bytes: u64 = completed.iter().map(|c| c.file_size_bytes).sum();

        // `completed` is ordered newest-first; prune oldest items from the tail.
        for (idx, cap) in completed.iter().enumerate().rev() {
            let over_count = idx >= max_captures;
            let over_bytes = total_file_bytes > max_bytes;
            if !over_count && !over_bytes {
                break;
            }
            if let Some(path) = self.delete_capture(cap.id)? {
                deleted_paths.push(path);
            }
            total_file_bytes = total_file_bytes.saturating_sub(cap.file_size_bytes);
        }

        Ok(deleted_paths)
    }
}

fn map_capture_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CaptureRecord> {
    let pcap_path: Option<String> = row.get(4)?;
    let file_size_bytes = pcap_path
        .as_deref()
        .and_then(|p| std::fs::metadata(p).ok())
        .map(|m| m.len())
        .unwrap_or(0);

    Ok(CaptureRecord {
        id: row.get(0)?,
        mode_label: row.get(1)?,
        visibility_scope: row.get(2)?,
        interface_name: row.get(3)?,
        pcap_path,
        started_at_ns: row.get::<_, i64>(5)?.max(0) as u64,
        ended_at_ns: row.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as u64),
        packet_count: row.get::<_, i64>(7)?.max(0) as u64,
        byte_count: row.get::<_, i64>(8)?.max(0) as u64,
        dropped_queue: row.get::<_, i64>(9)?.max(0) as u64,
        dropped_kernel: row.get::<_, i64>(10)?.max(0) as u64,
        status: row.get(11)?,
        file_size_bytes,
    })
}

fn map_packet_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PacketSummaryRow> {
    Ok(PacketSummaryRow {
        capture_id: row.get(0)?,
        packet_no: row.get::<_, i64>(1)?.max(0) as u64,
        timestamp_ns: row.get::<_, i64>(2)?.max(0) as u64,
        src_ip: row.get(3)?,
        dst_ip: row.get(4)?,
        src_mac: row.get(5)?,
        dst_mac: row.get(6)?,
        src_port: row.get::<_, Option<i64>>(7)?.map(|v| v as u16),
        dst_port: row.get::<_, Option<i64>>(8)?.map(|v| v as u16),
        protocol: row.get(9)?,
        length: row.get::<_, i64>(10)?.max(0) as u32,
        info: row.get(11)?,
        dns_query: row.get(12)?,
        is_encrypted: row.get::<_, i64>(13)? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_store_captures_packets_devices_and_retention() {
        let store = SqliteStore::open_in_memory().unwrap();
        let id1 = store
            .create_capture(&NewCaptureRecord {
                mode_label: "Laptop Local".into(),
                visibility_scope: "HostAndBroadcastOnly".into(),
                interface_name: "Wi-Fi".into(),
                pcap_path: Some("cap1.pcap".into()),
                started_at_ns: 1000,
            })
            .unwrap();
        store
            .finalize_capture(
                id1,
                CaptureStats {
                    packets_captured: 1,
                    bytes_captured: 64,
                    ..Default::default()
                },
                2000,
                "completed",
            )
            .unwrap();

        let id2 = store
            .create_capture(&NewCaptureRecord {
                mode_label: "Laptop Local".into(),
                visibility_scope: "HostAndBroadcastOnly".into(),
                interface_name: "Wi-Fi".into(),
                pcap_path: Some("cap2.pcap".into()),
                started_at_ns: 3000,
            })
            .unwrap();
        store
            .finalize_capture(id2, CaptureStats::default(), 4000, "completed")
            .unwrap();

        store
            .insert_packets_batch(&[PacketSummaryRow {
                capture_id: id2,
                packet_no: 1,
                timestamp_ns: 3500,
                src_ip: "192.168.1.5".into(),
                dst_ip: "1.1.1.1".into(),
                src_mac: None,
                dst_mac: None,
                src_port: Some(50000),
                dst_port: Some(443),
                protocol: "TLS".into(),
                length: 120,
                info: "Client Hello".into(),
                dns_query: None,
                is_encrypted: false,
            }])
            .unwrap();
        assert_eq!(store.query_packets(Some(id2), 10, 0).unwrap().len(), 1);

        let pruned = store.enforce_retention(1, 500).unwrap();
        assert_eq!(pruned, vec!["cap1.pcap".to_string()]);
        assert_eq!(store.list_captures().unwrap().len(), 1);
    }
}
