// SPDX-License-Identifier: MIT OR Apache-2.0
//! Standard libpcap `.pcap` writer for IEEE 802.15.4 frames with trailing FCS
//! (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`).

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_FILE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Standard libpcap microsecond-resolution little-endian magic number.
pub const PCAP_MAGIC_USEC: u32 = 0xa1b2_c3d4;
/// libpcap major version (`2`).
pub const PCAP_VERSION_MAJOR: u16 = 2;
/// libpcap minor version (`4`).
pub const PCAP_VERSION_MINOR: u16 = 4;
/// Default snapshot length (bytes).
pub const PCAP_DEFAULT_SNAPLEN: u32 = 65_535;
/// `DLT_IEEE802_15_4_WITHFCS` / `LINKTYPE_IEEE802_15_4_WITHFCS` (`195`).
pub const LINKTYPE_IEEE802_15_4_WITHFCS: u32 = 195;

/// In-memory libpcap `.pcap` writer recording every on-air 802.15.4 PSDU with
/// microsecond timestamps (`ts_sec`, `ts_usec`).
#[derive(Clone, Debug)]
pub struct PcapWriter {
    buf: Vec<u8>,
    packet_count: usize,
}

impl Default for PcapWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl PcapWriter {
    /// Creates a new [`PcapWriter`] initialized with the 24-byte libpcap global header
    /// (`magic = 0xa1b2c3d4`, version `2.4`, `network = 195`).
    pub fn new() -> Self {
        Self::with_capacity(4096)
    }

    /// Creates a new [`PcapWriter`] initialized with the 24-byte libpcap global header
    /// and a pre-allocated byte buffer of at least `cap.max(24)` bytes.
    pub fn with_capacity(cap: usize) -> Self {
        let mut buf = Vec::with_capacity(cap.max(24));
        // Global Header (24 bytes, little-endian):
        // magic_number(4) | version_major(2) | version_minor(2) | thiszone(4) |
        // sigfigs(4) | snaplen(4) | network(4)
        buf.extend_from_slice(&PCAP_MAGIC_USEC.to_le_bytes());
        buf.extend_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
        buf.extend_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
        buf.extend_from_slice(&0i32.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&PCAP_DEFAULT_SNAPLEN.to_le_bytes());
        buf.extend_from_slice(&LINKTYPE_IEEE802_15_4_WITHFCS.to_le_bytes());

        Self {
            buf,
            packet_count: 0,
        }
    }

    /// Appends an IEEE 802.15.4 frame (including its trailing 2-byte FCS) at `timestamp_us`.
    ///
    /// Enforces `PCAP_DEFAULT_SNAPLEN` clamping (`incl_len = orig_len.min(PCAP_DEFAULT_SNAPLEN)`).
    pub fn record_frame(&mut self, timestamp_us: u64, frame_with_fcs: &[u8]) {
        let ts_sec = (timestamp_us / 1_000_000) as u32;
        let ts_usec = (timestamp_us % 1_000_000) as u32;
        let orig_len = u32::try_from(frame_with_fcs.len()).unwrap_or(u32::MAX);
        let incl_len = orig_len.min(PCAP_DEFAULT_SNAPLEN);

        // Packet Record Header (16 bytes, little-endian):
        // ts_sec(4) | ts_usec(4) | incl_len(4) | orig_len(4)
        self.buf.extend_from_slice(&ts_sec.to_le_bytes());
        self.buf.extend_from_slice(&ts_usec.to_le_bytes());
        self.buf.extend_from_slice(&incl_len.to_le_bytes());
        self.buf.extend_from_slice(&orig_len.to_le_bytes());
        self.buf
            .extend_from_slice(&frame_with_fcs[..incl_len as usize]);
        self.packet_count += 1;
    }

    /// Returns the number of captured packets.
    #[inline]
    pub fn packet_count(&self) -> usize {
        self.packet_count
    }

    /// Returns the raw `.pcap` byte stream.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Atomically writes the complete `.pcap` file to `path` via a sibling temporary file
    /// (`sync_all` + `fs::rename`), creating parent directories if needed and cleaning up on error.
    pub fn write_to_file(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file_name = path.file_name().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "pcap path has no file name")
        })?;
        let seq = TMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut tmp_name = file_name.to_os_string();
        tmp_name.push(format!(".tmp.{}.{}", std::process::id(), seq));
        let tmp_path = path.with_file_name(tmp_name);

        let write_result = (|| -> io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&self.buf)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        write_result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pcap_global_header_and_packet_record_layout() {
        let mut writer = PcapWriter::new();
        let sample_ack = [0x02u8, 0x00, 0x55, 0xAA, 0xBB];
        writer.record_frame(1_234_567, &sample_ack);

        let raw = writer.as_bytes();
        assert_eq!(writer.packet_count(), 1);
        assert_eq!(raw.len(), 24 + 16 + sample_ack.len());

        // Verify global header
        assert_eq!(
            u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            0xa1b2_c3d4
        );
        assert_eq!(u16::from_le_bytes(raw[4..6].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(raw[6..8].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(raw[20..24].try_into().unwrap()), 195);

        // Verify packet record header
        assert_eq!(u32::from_le_bytes(raw[24..28].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(raw[28..32].try_into().unwrap()), 234_567);
        assert_eq!(u32::from_le_bytes(raw[32..36].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(raw[36..40].try_into().unwrap()), 5);
        assert_eq!(&raw[40..45], &sample_ack);
    }
}
