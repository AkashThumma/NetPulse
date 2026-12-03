use crate::source::CaptureSource;
use crate::types::{
    CaptureError, CaptureFileFormat, CaptureMode, CaptureStats, LinkType, MAX_PACKET_BYTES,
    RawPacket,
};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

const PCAP_MAGIC_LE_USEC: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const PCAP_MAGIC_BE_USEC: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
const PCAP_MAGIC_LE_NSEC: [u8; 4] = [0x4d, 0x3c, 0xb2, 0xa1];
const PCAP_MAGIC_BE_NSEC: [u8; 4] = [0xa1, 0xb2, 0x3c, 0x4d];
const PCAPNG_SHB_TYPE: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }
}

/// Detect whether `path` is classic PCAP or PCAPNG from magic bytes and open it.
pub fn open_capture_file(path: &Path) -> Result<Box<dyn CaptureSource + Send>, CaptureError> {
    let mut file = File::open(path)?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            CaptureError::InvalidFormat("Capture file is empty or shorter than 4 bytes".into())
        } else {
            CaptureError::Io(err)
        }
    })?;

    if magic == PCAPNG_SHB_TYPE {
        drop(file);
        Ok(Box::new(PcapNgFileSource::open(path)?))
    } else if magic == PCAP_MAGIC_LE_USEC
        || magic == PCAP_MAGIC_BE_USEC
        || magic == PCAP_MAGIC_LE_NSEC
        || magic == PCAP_MAGIC_BE_NSEC
    {
        drop(file);
        Ok(Box::new(PcapFileSource::open(path)?))
    } else {
        Err(CaptureError::InvalidFormat(format!(
            "Unrecognized capture file magic bytes: {:02x?}",
            magic
        )))
    }
}

/// Read a single packet by 1-based sequence index from a saved `.pcap` or `.pcapng` file.
pub fn read_packet_by_index(
    path: &Path,
    target_index: u64,
) -> Result<Option<RawPacket>, CaptureError> {
    if target_index == 0 {
        return Ok(None);
    }
    let mut source = open_capture_file(path)?;
    while let Some(pkt) = source.next_packet()? {
        if pkt.index == target_index {
            return Ok(Some(pkt));
        }
    }
    Ok(None)
}

/// Classic `.pcap` offline reader supporting microsecond/nanosecond & LE/BE formats.
pub struct PcapFileSource {
    reader: BufReader<File>,
    endian: Endian,
    nanoseconds: bool,
    link_type: LinkType,
    mode: CaptureMode,
    stats: CaptureStats,
}

impl PcapFileSource {
    pub fn open(path: &Path) -> Result<Self, CaptureError> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);
        let mut global_hdr = [0u8; 24];
        reader.read_exact(&mut global_hdr).map_err(|err| {
            CaptureError::InvalidFormat(format!("Truncated PCAP global header: {err}"))
        })?;

        let magic: [u8; 4] = global_hdr[0..4].try_into().expect("4 bytes");
        let (endian, nanoseconds) = match magic {
            PCAP_MAGIC_LE_USEC => (Endian::Little, false),
            PCAP_MAGIC_BE_USEC => (Endian::Big, false),
            PCAP_MAGIC_LE_NSEC => (Endian::Little, true),
            PCAP_MAGIC_BE_NSEC => (Endian::Big, true),
            _ => {
                return Err(CaptureError::InvalidFormat(format!(
                    "Invalid PCAP magic: {:02x?}",
                    magic
                )));
            }
        };

        let major = endian.u16([global_hdr[4], global_hdr[5]]);
        let minor = endian.u16([global_hdr[6], global_hdr[7]]);
        if major != 2 || minor != 4 {
            return Err(CaptureError::InvalidFormat(format!(
                "Unsupported PCAP version {major}.{minor} (expected 2.4)"
            )));
        }

        let dlt = endian.u32([
            global_hdr[20],
            global_hdr[21],
            global_hdr[22],
            global_hdr[23],
        ]);
        let link_type = LinkType::from_dlt(dlt);

        Ok(Self {
            reader,
            endian,
            nanoseconds,
            link_type,
            mode: CaptureMode::OfflineFile {
                path: path.display().to_string(),
                format: CaptureFileFormat::Pcap,
            },
            stats: CaptureStats::default(),
        })
    }
}

impl CaptureSource for PcapFileSource {
    fn mode(&self) -> &CaptureMode {
        &self.mode
    }

    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn stops_on_none(&self) -> bool {
        true
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        let mut rec_hdr = [0u8; 16];
        if !read_exact_or_eof(&mut self.reader, &mut rec_hdr)? {
            return Ok(None);
        }

        let ts_sec = self.endian.u32(rec_hdr[0..4].try_into().expect("4 bytes")) as u64;
        let ts_subsec = self.endian.u32(rec_hdr[4..8].try_into().expect("4 bytes")) as u64;
        let incl_len = self.endian.u32(rec_hdr[8..12].try_into().expect("4 bytes"));
        let orig_len = self
            .endian
            .u32(rec_hdr[12..16].try_into().expect("4 bytes"));

        if (incl_len as usize) > MAX_PACKET_BYTES {
            return Err(CaptureError::InvalidFormat(format!(
                "PCAP packet length {incl_len} exceeds safety limit {MAX_PACKET_BYTES}"
            )));
        }

        let mut data = vec![0u8; incl_len as usize];
        self.reader.read_exact(&mut data).map_err(|err| {
            CaptureError::InvalidFormat(format!("Truncated PCAP packet payload: {err}"))
        })?;

        let sub_ns = if self.nanoseconds {
            ts_subsec
        } else {
            ts_subsec.saturating_mul(1_000)
        };
        let timestamp_ns = ts_sec.saturating_mul(1_000_000_000).saturating_add(sub_ns);

        self.stats.packets_captured += 1;
        self.stats.bytes_captured += data.len() as u64;

        Ok(Some(RawPacket {
            index: self.stats.packets_captured,
            timestamp_ns,
            captured_len: incl_len,
            original_len: orig_len,
            link_type: self.link_type,
            data,
        }))
    }

    fn stats(&self) -> CaptureStats {
        self.stats
    }
}

/// Classic `.pcap` writer (little-endian microsecond format) for exporting captures.
pub struct PcapFileWriter {
    writer: BufWriter<File>,
    packets_written: u64,
}

impl PcapFileWriter {
    pub fn create(path: &Path, link_type: LinkType, snaplen: u32) -> Result<Self, CaptureError> {
        let file = File::create(path)?;
        let mut writer = BufWriter::new(file);

        // 24-byte global header (LE microseconds, version 2.4).
        writer.write_all(&PCAP_MAGIC_LE_USEC)?;
        writer.write_all(&2u16.to_le_bytes())?;
        writer.write_all(&4u16.to_le_bytes())?;
        writer.write_all(&0i32.to_le_bytes())?; // thiszone
        writer.write_all(&0u32.to_le_bytes())?; // sigfigs
        writer.write_all(&snaplen.to_le_bytes())?;
        writer.write_all(&link_type.to_dlt().to_le_bytes())?;

        Ok(Self {
            writer,
            packets_written: 0,
        })
    }

    pub fn write_packet(&mut self, packet: &RawPacket) -> Result<(), CaptureError> {
        let ts_sec = (packet.timestamp_ns / 1_000_000_000) as u32;
        let ts_usec = ((packet.timestamp_ns % 1_000_000_000) / 1_000) as u32;
        let incl_len = u32::try_from(packet.data.len()).map_err(|_| {
            CaptureError::InvalidFormat("Packet exceeds u32 length limit".to_string())
        })?;
        let orig_len = packet.original_len.max(incl_len);

        self.writer.write_all(&ts_sec.to_le_bytes())?;
        self.writer.write_all(&ts_usec.to_le_bytes())?;
        self.writer.write_all(&incl_len.to_le_bytes())?;
        self.writer.write_all(&orig_len.to_le_bytes())?;
        self.writer.write_all(&packet.data)?;
        self.packets_written += 1;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<(), CaptureError> {
        self.writer.flush()?;
        Ok(())
    }

    pub fn packets_written(&self) -> u64 {
        self.packets_written
    }
}

#[derive(Debug, Clone, Copy)]
struct NgInterface {
    link_type: LinkType,
    ts_unit_ns_num: u128,
    ts_unit_ns_den: u128,
}

impl Default for NgInterface {
    fn default() -> Self {
        // PCAPNG default timestamp resolution is 10^-6 s (1000 ns per tick).
        Self {
            link_type: LinkType::Ethernet,
            ts_unit_ns_num: 1_000,
            ts_unit_ns_den: 1,
        }
    }
}

/// PCAPNG (`.pcapng`) reader supporting Section Header, Interface Description,
/// Enhanced Packet, and Simple Packet blocks.
pub struct PcapNgFileSource {
    reader: BufReader<File>,
    endian: Endian,
    interfaces: Vec<NgInterface>,
    mode: CaptureMode,
    stats: CaptureStats,
}

impl PcapNgFileSource {
    pub fn open(path: &Path) -> Result<Self, CaptureError> {
        let file = File::open(path)?;
        let reader = BufReader::new(file);
        let mut source = Self {
            reader,
            endian: Endian::Little,
            interfaces: Vec::new(),
            mode: CaptureMode::OfflineFile {
                path: path.display().to_string(),
                format: CaptureFileFormat::PcapNg,
            },
            stats: CaptureStats::default(),
        };

        // First block MUST be a Section Header Block.
        let Some((block_type, body)) = source.read_next_block()? else {
            return Err(CaptureError::InvalidFormat(
                "Empty PCAPNG file (missing Section Header Block)".into(),
            ));
        };
        if block_type != 0x0A0D_0D0A {
            return Err(CaptureError::InvalidFormat(format!(
                "Expected PCAPNG Section Header Block, found 0x{block_type:08x}"
            )));
        }
        source.parse_shb(&body)?;

        Ok(source)
    }

    fn read_next_block(&mut self) -> Result<Option<(u32, Vec<u8>)>, CaptureError> {
        let mut prefix = [0u8; 8];
        if !read_exact_or_eof(&mut self.reader, &mut prefix)? {
            return Ok(None);
        }

        let block_type_raw: [u8; 4] = prefix[0..4].try_into().expect("4 bytes");
        let len_raw: [u8; 4] = prefix[4..8].try_into().expect("4 bytes");

        // SHB block type is palindromic (0x0A0D0D0A), so detect endianness inside SHB if needed.
        if block_type_raw == PCAPNG_SHB_TYPE {
            let len_le = u32::from_le_bytes(len_raw);
            let len_be = u32::from_be_bytes(len_raw);
            // Peek first 4 bytes of SHB body (Byte-Order Magic: 0x1A2B3C4D).
            let mut magic = [0u8; 4];
            self.reader.read_exact(&mut magic).map_err(|err| {
                CaptureError::InvalidFormat(format!("Truncated PCAPNG SHB magic: {err}"))
            })?;

            let endian = if magic == [0x4d, 0x3c, 0x2b, 0x1a] {
                Endian::Little
            } else if magic == [0x1a, 0x2b, 0x3c, 0x4d] {
                Endian::Big
            } else {
                return Err(CaptureError::InvalidFormat(format!(
                    "Invalid PCAPNG Section Header byte-order magic: {:02x?}",
                    magic
                )));
            };
            self.endian = endian;
            let total_len = match endian {
                Endian::Little => len_le,
                Endian::Big => len_be,
            };
            validate_block_len(total_len)?;

            let remaining = (total_len as usize) - 12; // 8 header + 4 already read
            let mut rest = vec![0u8; remaining];
            self.reader.read_exact(&mut rest).map_err(|err| {
                CaptureError::InvalidFormat(format!("Truncated PCAPNG SHB body: {err}"))
            })?;
            let trailing_len = endian.u32(rest[rest.len() - 4..].try_into().expect("4 bytes"));
            if trailing_len != total_len {
                return Err(CaptureError::InvalidFormat(
                    "PCAPNG SHB trailing block length mismatch".into(),
                ));
            }
            let mut body = Vec::with_capacity(rest.len());
            body.extend_from_slice(&magic);
            body.extend_from_slice(&rest[..rest.len() - 4]);
            return Ok(Some((0x0A0D_0D0A, body)));
        }

        let block_type = self.endian.u32(block_type_raw);
        let total_len = self.endian.u32(len_raw);
        validate_block_len(total_len)?;

        let body_and_trailer_len = (total_len as usize) - 8;
        let mut buf = vec![0u8; body_and_trailer_len];
        self.reader.read_exact(&mut buf).map_err(|err| {
            CaptureError::InvalidFormat(format!("Truncated PCAPNG block 0x{block_type:08x}: {err}"))
        })?;
        let trailing_len = self
            .endian
            .u32(buf[buf.len() - 4..].try_into().expect("4 bytes"));
        if trailing_len != total_len {
            return Err(CaptureError::InvalidFormat(format!(
                "PCAPNG block 0x{block_type:08x} trailing length mismatch ({trailing_len} != {total_len})"
            )));
        }
        buf.truncate(buf.len() - 4);
        Ok(Some((block_type, buf)))
    }

    fn parse_shb(&mut self, body: &[u8]) -> Result<(), CaptureError> {
        if body.len() < 16 {
            return Err(CaptureError::InvalidFormat(
                "PCAPNG SHB body shorter than 16 bytes".into(),
            ));
        }
        // New section resets interface list per PCAPNG specification.
        self.interfaces.clear();
        Ok(())
    }

    fn parse_idb(&mut self, body: &[u8]) -> Result<(), CaptureError> {
        if body.len() < 8 {
            return Err(CaptureError::InvalidFormat(
                "PCAPNG Interface Description Block shorter than 8 bytes".into(),
            ));
        }
        let dlt = self.endian.u16([body[0], body[1]]) as u32;
        let mut iface = NgInterface {
            link_type: LinkType::from_dlt(dlt),
            ..Default::default()
        };

        // Parse optional IDB options starting at offset 8 to find if_tsresol (code 9).
        let mut pos = 8usize;
        while pos + 4 <= body.len() {
            let opt_code = self.endian.u16([body[pos], body[pos + 1]]);
            let opt_len = self.endian.u16([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if opt_code == 0 {
                break; // opt_endofopt
            }
            let padded_len = (opt_len + 3) & !3;
            if pos + padded_len > body.len() {
                break;
            }
            if opt_code == 9 && opt_len >= 1 {
                let tsresol = body[pos];
                let power = (tsresol & 0x7f) as u32;
                if tsresol & 0x80 == 0 {
                    // 10^-power seconds
                    if power <= 9 {
                        iface.ts_unit_ns_num = 10u128.pow(9 - power);
                        iface.ts_unit_ns_den = 1;
                    } else {
                        iface.ts_unit_ns_num = 1;
                        iface.ts_unit_ns_den = 10u128.pow((power - 9).min(18));
                    }
                } else {
                    // 2^-power seconds
                    iface.ts_unit_ns_num = 1_000_000_000;
                    iface.ts_unit_ns_den = 1u128.checked_shl(power.min(63)).unwrap_or(u128::MAX);
                }
            }
            pos += padded_len;
        }

        self.interfaces.push(iface);
        Ok(())
    }

    fn parse_epb(&mut self, body: &[u8]) -> Result<RawPacket, CaptureError> {
        if body.len() < 20 {
            return Err(CaptureError::InvalidFormat(
                "PCAPNG Enhanced Packet Block shorter than 20 bytes".into(),
            ));
        }
        let iface_id = self.endian.u32(body[0..4].try_into().expect("4 bytes")) as usize;
        let ts_high = self.endian.u32(body[4..8].try_into().expect("4 bytes")) as u64;
        let ts_low = self.endian.u32(body[8..12].try_into().expect("4 bytes")) as u64;
        let cap_len = self.endian.u32(body[12..16].try_into().expect("4 bytes"));
        let orig_len = self.endian.u32(body[16..20].try_into().expect("4 bytes"));

        if (cap_len as usize) > MAX_PACKET_BYTES {
            return Err(CaptureError::InvalidFormat(format!(
                "PCAPNG EPB length {cap_len} exceeds safety limit {MAX_PACKET_BYTES}"
            )));
        }
        if 20 + (cap_len as usize) > body.len() {
            return Err(CaptureError::InvalidFormat(
                "PCAPNG EPB captured length exceeds block body".into(),
            ));
        }

        let iface = self.interfaces.get(iface_id).copied().unwrap_or_default();
        let raw_ticks = ((ts_high as u128) << 32) | (ts_low as u128);
        let timestamp_ns = ((raw_ticks.saturating_mul(iface.ts_unit_ns_num)) / iface.ts_unit_ns_den)
            .min(u64::MAX as u128) as u64;

        let data = body[20..20 + (cap_len as usize)].to_vec();
        self.stats.packets_captured += 1;
        self.stats.bytes_captured += data.len() as u64;

        Ok(RawPacket {
            index: self.stats.packets_captured,
            timestamp_ns,
            captured_len: cap_len,
            original_len: orig_len,
            link_type: iface.link_type,
            data,
        })
    }

    fn parse_spb(&mut self, body: &[u8]) -> Result<RawPacket, CaptureError> {
        if body.len() < 4 {
            return Err(CaptureError::InvalidFormat(
                "PCAPNG Simple Packet Block shorter than 4 bytes".into(),
            ));
        }
        let orig_len = self.endian.u32(body[0..4].try_into().expect("4 bytes"));
        let available = body.len() - 4;
        let cap_len = (orig_len as usize).min(available);
        if cap_len > MAX_PACKET_BYTES {
            return Err(CaptureError::InvalidFormat(format!(
                "PCAPNG SPB length {cap_len} exceeds safety limit {MAX_PACKET_BYTES}"
            )));
        }
        let iface = self.interfaces.first().copied().unwrap_or_default();
        let data = body[4..4 + cap_len].to_vec();
        self.stats.packets_captured += 1;
        self.stats.bytes_captured += data.len() as u64;

        Ok(RawPacket {
            index: self.stats.packets_captured,
            timestamp_ns: 0,
            captured_len: cap_len as u32,
            original_len: orig_len,
            link_type: iface.link_type,
            data,
        })
    }
}

impl CaptureSource for PcapNgFileSource {
    fn mode(&self) -> &CaptureMode {
        &self.mode
    }

    fn link_type(&self) -> LinkType {
        self.interfaces
            .first()
            .map(|i| i.link_type)
            .unwrap_or(LinkType::Ethernet)
    }

    fn stops_on_none(&self) -> bool {
        true
    }

    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
        while let Some((block_type, body)) = self.read_next_block()? {
            match block_type {
                0x0A0D_0D0A => self.parse_shb(&body)?,
                0x0000_0001 => self.parse_idb(&body)?,
                0x0000_0006 => return self.parse_epb(&body).map(Some),
                0x0000_0003 => return self.parse_spb(&body).map(Some),
                _ => continue, // Skip NRB, ISB, custom blocks safely.
            }
        }
        Ok(None)
    }

    fn stats(&self) -> CaptureStats {
        self.stats
    }
}

fn validate_block_len(total_len: u32) -> Result<(), CaptureError> {
    if total_len < 12
        || !total_len.is_multiple_of(4)
        || (total_len as usize) > MAX_PACKET_BYTES + 256
    {
        return Err(CaptureError::InvalidFormat(format!(
            "Invalid PCAPNG block length: {total_len}"
        )));
    }
    Ok(())
}

/// Reads exactly `buf.len()` bytes. Returns `Ok(false)` on clean EOF at byte 0,
/// or an error on partial EOF.
fn read_exact_or_eof(reader: &mut impl Read, buf: &mut [u8]) -> Result<bool, CaptureError> {
    let mut read_total = 0usize;
    while read_total < buf.len() {
        let n = reader.read(&mut buf[read_total..])?;
        if n == 0 {
            if read_total == 0 {
                return Ok(false);
            }
            return Err(CaptureError::InvalidFormat(
                "Unexpected EOF mid-record in capture file".into(),
            ));
        }
        read_total += n;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        std::env::temp_dir().join(format!("netpulse_{name}_{nanos}.tmp"))
    }

    #[test]
    fn pcap_writer_and_reader_round_trip() {
        let path = temp_path("roundtrip.pcap");
        let pkt = RawPacket {
            index: 1,
            timestamp_ns: 1_700_000_123_456_789_000,
            captured_len: 4,
            original_len: 64,
            link_type: LinkType::Ethernet,
            data: vec![0xde, 0xad, 0xbe, 0xef],
        };

        let mut writer = PcapFileWriter::create(&path, LinkType::Ethernet, 65535).unwrap();
        writer.write_packet(&pkt).unwrap();
        writer.flush().unwrap();

        let mut reader = open_capture_file(&path).unwrap();
        assert_eq!(reader.link_type(), LinkType::Ethernet);
        let read_pkt = reader.next_packet().unwrap().unwrap();
        assert_eq!(read_pkt.data, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(read_pkt.original_len, 64);
        // Microsecond precision truncates sub-microsecond nanoseconds.
        assert_eq!(read_pkt.timestamp_ns, 1_700_000_123_456_789_000);
        assert!(reader.next_packet().unwrap().is_none());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn pcapng_shb_idb_epb_parses_cleanly() {
        let path = temp_path("sample.pcapng");
        let mut raw = Vec::new();

        // SHB (total_len = 28)
        raw.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
        raw.extend_from_slice(&28u32.to_le_bytes());
        raw.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&(-1i64).to_le_bytes());
        raw.extend_from_slice(&28u32.to_le_bytes());

        // IDB with LinkType=1 (Ethernet) and default tsresol (total_len = 20)
        raw.extend_from_slice(&0x0000_0001u32.to_le_bytes());
        raw.extend_from_slice(&20u32.to_le_bytes());
        raw.extend_from_slice(&1u16.to_le_bytes());
        raw.extend_from_slice(&0u16.to_le_bytes());
        raw.extend_from_slice(&65535u32.to_le_bytes());
        raw.extend_from_slice(&20u32.to_le_bytes());

        // EPB with 4-byte payload (total_len = 12 + 20 + 4 = 36)
        raw.extend_from_slice(&0x0000_0006u32.to_le_bytes());
        raw.extend_from_slice(&36u32.to_le_bytes());
        raw.extend_from_slice(&0u32.to_le_bytes()); // iface 0
        raw.extend_from_slice(&0u32.to_le_bytes()); // ts_high
        raw.extend_from_slice(&1_000_000u32.to_le_bytes()); // ts_low (1s in usec)
        raw.extend_from_slice(&4u32.to_le_bytes());
        raw.extend_from_slice(&4u32.to_le_bytes());
        raw.extend_from_slice(&[1, 2, 3, 4]);
        raw.extend_from_slice(&36u32.to_le_bytes());

        std::fs::write(&path, raw).unwrap();
        let mut src = open_capture_file(&path).unwrap();
        let pkt = src.next_packet().unwrap().unwrap();
        assert_eq!(pkt.data, vec![1, 2, 3, 4]);
        assert_eq!(pkt.timestamp_ns, 1_000_000_000);
        assert!(src.next_packet().unwrap().is_none());

        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn corrupt_oversized_packet_header_is_rejected() {
        let path = temp_path("bad.pcap");
        let mut bad = Vec::new();
        bad.extend_from_slice(&PCAP_MAGIC_LE_USEC);
        bad.extend_from_slice(&2u16.to_le_bytes());
        bad.extend_from_slice(&4u16.to_le_bytes());
        bad.extend_from_slice(&[0u8; 8]);
        bad.extend_from_slice(&65535u32.to_le_bytes());
        bad.extend_from_slice(&1u32.to_le_bytes());
        // Record with incl_len = 50_000_000
        bad.extend_from_slice(&0u32.to_le_bytes());
        bad.extend_from_slice(&0u32.to_le_bytes());
        bad.extend_from_slice(&50_000_000u32.to_le_bytes());
        bad.extend_from_slice(&50_000_000u32.to_le_bytes());
        std::fs::write(&path, bad).unwrap();

        let mut src = open_capture_file(&path).unwrap();
        assert!(matches!(
            src.next_packet(),
            Err(CaptureError::InvalidFormat(_))
        ));
        let _ = std::fs::remove_file(path);
    }
}
