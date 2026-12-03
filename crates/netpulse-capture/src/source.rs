use crate::types::{CaptureError, CaptureMode, CaptureStats, LinkType, RawPacket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TrySendError};
use std::thread::{self, JoinHandle};

/// Unified abstraction over live Npcap interfaces, offline PCAP/PCAPNG files,
/// and future authorized router capture streams.
pub trait CaptureSource {
    /// Active mode describing capture visibility and origin.
    fn mode(&self) -> &CaptureMode;

    /// Primary link-layer encapsulation type produced by this source.
    fn link_type(&self) -> LinkType;

    /// Read the next packet. Returns `Ok(None)` on EOF or poll timeout.
    fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError>;

    /// Whether `Ok(None)` from `next_packet` indicates permanent EOF (files, piped streams)
    /// rather than a transient read timeout (live NIC / UDP socket).
    fn stops_on_none(&self) -> bool {
        false
    }

    /// Snapshot of source counters (including Npcap kernel drops when live).
    fn stats(&self) -> CaptureStats;
}

/// Configuration for the bounded capture thread pipeline.
#[derive(Debug, Clone, Copy)]
pub struct PipelineConfig {
    /// Maximum packets buffered between the capture thread and consumer.
    pub queue_capacity: usize,
    /// Optional limit on number of packets to emit before stopping.
    pub max_packets: Option<u64>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            queue_capacity: 4096,
            max_packets: None,
        }
    }
}

/// Shared control handle for monitoring and gracefully stopping a running capture pipeline.
#[derive(Debug, Clone)]
pub struct CaptureControl {
    stop_flag: Arc<AtomicBool>,
    packets_captured: Arc<AtomicU64>,
    bytes_captured: Arc<AtomicU64>,
    packets_dropped_queue: Arc<AtomicU64>,
    packets_dropped_kernel: Arc<AtomicU64>,
    packets_dropped_interface: Arc<AtomicU64>,
}

impl CaptureControl {
    /// Request the capture thread to stop cleanly.
    pub fn request_stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
    }

    /// Whether a stop has been requested or the source finished.
    pub fn is_stopping(&self) -> bool {
        self.stop_flag.load(Ordering::Acquire)
    }

    /// Snapshot live statistics without blocking the capture thread.
    pub fn stats_snapshot(&self) -> CaptureStats {
        CaptureStats {
            packets_captured: self.packets_captured.load(Ordering::Relaxed),
            bytes_captured: self.bytes_captured.load(Ordering::Relaxed),
            packets_dropped_queue: self.packets_dropped_queue.load(Ordering::Relaxed),
            packets_dropped_kernel: self.packets_dropped_kernel.load(Ordering::Relaxed),
            packets_dropped_interface: self.packets_dropped_interface.load(Ordering::Relaxed),
        }
    }
}

/// Handle owning the capture background thread and bounded packet receiver.
pub struct CapturePipeline {
    mode: CaptureMode,
    control: CaptureControl,
    receiver: Receiver<RawPacket>,
    worker: Option<JoinHandle<Result<CaptureStats, CaptureError>>>,
}

impl CapturePipeline {
    /// Launch `source` on a dedicated OS thread feeding a bounded `sync_channel`.
    ///
    /// If the consumer falls behind and the bounded queue fills up, packets are dropped
    /// using `try_send` and counted in `packets_dropped_queue` instead of growing memory.
    pub fn spawn(
        mut source: Box<dyn CaptureSource + Send>,
        config: PipelineConfig,
        external_stop: Option<Arc<AtomicBool>>,
    ) -> Result<Self, CaptureError> {
        let mode = source.mode().clone();
        let capacity = config.queue_capacity.max(1);
        let (sender, receiver) = mpsc::sync_channel::<RawPacket>(capacity);

        let stop_flag = external_stop.unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let packets_captured = Arc::new(AtomicU64::new(0));
        let bytes_captured = Arc::new(AtomicU64::new(0));
        let packets_dropped_queue = Arc::new(AtomicU64::new(0));
        let packets_dropped_kernel = Arc::new(AtomicU64::new(0));
        let packets_dropped_interface = Arc::new(AtomicU64::new(0));

        let control = CaptureControl {
            stop_flag: Arc::clone(&stop_flag),
            packets_captured: Arc::clone(&packets_captured),
            bytes_captured: Arc::clone(&bytes_captured),
            packets_dropped_queue: Arc::clone(&packets_dropped_queue),
            packets_dropped_kernel: Arc::clone(&packets_dropped_kernel),
            packets_dropped_interface: Arc::clone(&packets_dropped_interface),
        };

        let thread_control = control.clone();
        let worker = thread::Builder::new()
            .name("netpulse-capture".to_string())
            .spawn(move || {
                let mut emitted = 0u64;
                let result = loop {
                    if thread_control.stop_flag.load(Ordering::Acquire) {
                        break Ok(());
                    }
                    if let Some(limit) = config.max_packets
                        && emitted >= limit
                    {
                        break Ok(());
                    }

                    match source.next_packet() {
                        Ok(Some(packet)) => {
                            let byte_len = packet.data.len() as u64;
                            thread_control
                                .packets_captured
                                .fetch_add(1, Ordering::Relaxed);
                            thread_control
                                .bytes_captured
                                .fetch_add(byte_len, Ordering::Relaxed);

                            match sender.try_send(packet) {
                                Ok(()) => {
                                    emitted += 1;
                                }
                                Err(TrySendError::Full(_)) => {
                                    thread_control
                                        .packets_dropped_queue
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                Err(TrySendError::Disconnected(_)) => {
                                    break Ok(());
                                }
                            }

                            let src_stats = source.stats();
                            thread_control
                                .packets_dropped_kernel
                                .store(src_stats.packets_dropped_kernel, Ordering::Relaxed);
                            thread_control
                                .packets_dropped_interface
                                .store(src_stats.packets_dropped_interface, Ordering::Relaxed);
                        }
                        Ok(None) => {
                            if thread_control.stop_flag.load(Ordering::Acquire) {
                                break Ok(());
                            }
                            // EOF for finite streams (files, SSH pipes), or poll timeout for live capture.
                            if source.stops_on_none() {
                                break Ok(());
                            }
                        }
                        Err(err) => break Err(err),
                    }
                };

                let mut final_stats = source.stats();
                final_stats.packets_captured =
                    thread_control.packets_captured.load(Ordering::Relaxed);
                final_stats.bytes_captured = thread_control.bytes_captured.load(Ordering::Relaxed);
                final_stats.packets_dropped_queue =
                    thread_control.packets_dropped_queue.load(Ordering::Relaxed);
                thread_control.stop_flag.store(true, Ordering::Release);

                result.map(|()| final_stats)
            })?;

        Ok(Self {
            mode,
            control,
            receiver,
            worker: Some(worker),
        })
    }

    pub fn mode(&self) -> &CaptureMode {
        &self.mode
    }

    pub fn control(&self) -> CaptureControl {
        self.control.clone()
    }

    pub fn receiver(&self) -> &Receiver<RawPacket> {
        &self.receiver
    }

    /// Signal stop and wait for the background capture thread to exit cleanly.
    pub fn shutdown(mut self) -> Result<CaptureStats, CaptureError> {
        self.control.request_stop();
        if let Some(worker) = self.worker.take() {
            match worker.join() {
                Ok(res) => res,
                Err(_) => Err(CaptureError::Pcap(
                    "Capture worker thread panicked".to_string(),
                )),
            }
        } else {
            Ok(self.control.stats_snapshot())
        }
    }
}

impl Drop for CapturePipeline {
    fn drop(&mut self) {
        self.control.request_stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummySource {
        mode: CaptureMode,
        total: u64,
        sent: u64,
    }

    impl CaptureSource for DummySource {
        fn mode(&self) -> &CaptureMode {
            &self.mode
        }

        fn link_type(&self) -> LinkType {
            LinkType::Ethernet
        }

        fn stops_on_none(&self) -> bool {
            true
        }

        fn next_packet(&mut self) -> Result<Option<RawPacket>, CaptureError> {
            if self.sent >= self.total {
                return Ok(None);
            }
            self.sent += 1;
            Ok(Some(RawPacket {
                index: self.sent,
                timestamp_ns: 1_700_000_000_000_000_000 + self.sent,
                captured_len: 14,
                original_len: 14,
                link_type: LinkType::Ethernet,
                data: vec![0u8; 14],
            }))
        }

        fn stats(&self) -> CaptureStats {
            CaptureStats {
                packets_captured: self.sent,
                bytes_captured: self.sent * 14,
                ..Default::default()
            }
        }
    }

    #[test]
    fn bounded_pipeline_tracks_queue_drops_when_full() {
        let source = Box::new(DummySource {
            mode: CaptureMode::OfflineFile {
                path: "test.pcap".into(),
                format: crate::types::CaptureFileFormat::Pcap,
            },
            total: 25,
            sent: 0,
        });

        let pipeline = CapturePipeline::spawn(
            source,
            PipelineConfig {
                queue_capacity: 4,
                max_packets: None,
            },
            None,
        )
        .expect("spawn pipeline");

        // Wait until worker finishes pushing all 25 into capacity-4 channel without draining.
        while !pipeline.control().is_stopping() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }

        let stats = pipeline.control().stats_snapshot();
        assert_eq!(stats.packets_captured, 25);
        assert_eq!(stats.packets_dropped_queue, 21);

        let drained: Vec<_> = pipeline.receiver().try_iter().collect();
        assert_eq!(drained.len(), 4);

        let final_stats = pipeline.shutdown().expect("clean shutdown");
        assert_eq!(final_stats.packets_dropped_queue, 21);
    }
}
