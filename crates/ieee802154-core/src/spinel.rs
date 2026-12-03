//! OpenThread Spinel Multi-IID protocol & HDLC-Lite framing (`#![no_std]`).
//!
//! Supports:
//! - Multi-IID Spinel header (`Thread = 0`, `Zigbee = 1`, `Control = 2`, `Reserved = 3`)
//! - Packed unsigned 21-bit integer (`uint21`) codec
//! - Standard Spinel commands & properties plus [`SpinelCmd::SoftResetIid`]
//! - RFC 1662 / OpenThread HDLC-Lite encoder and streaming [`HdlcDecoder`]

use crate::crc::{
    crc16_ccitt_update_slice, hdlc_fcs, hdlc_fcs_update, HDLC_FCS_GOOD, HDLC_FCS_INIT,
};

/// Maximum value representable in Spinel packed `uint21` (`2^21 - 1`).
pub const MAX_UINT21: u32 = 0x001F_FFFF;

/// HDLC-Lite frame delimiter flag (`0x7E`).
pub const HDLC_FLAG: u8 = 0x7E;
/// HDLC-Lite escape octet (`0x7D`).
pub const HDLC_ESCAPE: u8 = 0x7D;
/// XON control byte escaped by OpenThread HDLC-Lite (`0x11`).
pub const HDLC_XON: u8 = 0x11;
/// XOFF control byte escaped by OpenThread HDLC-Lite (`0x13`).
pub const HDLC_XOFF: u8 = 0x13;
/// Vendor-specific control byte escaped by OpenThread HDLC-Lite (`0xF8`).
pub const HDLC_VENDOR: u8 = 0xF8;
/// XOR mask applied to escaped octets (`0x20`).
pub const HDLC_ESCAPE_XOR: u8 = 0x20;

/// Spinel header flag bits (`10xx_xxxx`).
pub const SPINEL_HEADER_FLAG: u8 = 0x80;

/// Errors returned by Spinel or HDLC-Lite encoding/decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpinelError {
    /// Input truncated before expected field completed.
    TooShort,
    /// Output buffer too small.
    BufferTooSmall,
    /// Invalid Spinel header flag bits (top 2 bits must be `0b10`).
    InvalidHeader,
    /// Value exceeds 21-bit packed integer range (`> 0x1F_FFFF`) or malformed varint.
    InvalidUint21,
    /// Unrecognized Spinel command ID.
    UnknownCmd(u32),
    /// Unrecognized Spinel property ID.
    UnknownProp(u32),
    /// HDLC frame exceeded decoder capacity.
    FrameTooLong,
    /// HDLC-Lite PPP FCS-16 verification failed.
    InvalidFcs,
    /// Truncated or invalid HDLC escape sequence.
    InvalidEscape,
}

/// Multi-IID Spinel Interface Identifier (2 bits in header bits 4..6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Iid {
    Thread = 0,
    Zigbee = 1,
    Control = 2,
    Reserved = 3,
}

impl Iid {
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::Thread,
            1 => Self::Zigbee,
            2 => Self::Control,
            _ => Self::Reserved,
        }
    }
}

/// Decoded 1-byte Spinel header (`FLG=0b10 | IID(2b) | TID(4b)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpinelHeader {
    pub iid: Iid,
    pub tid: u8,
}

impl SpinelHeader {
    pub const fn new(iid: Iid, tid: u8) -> Self {
        Self {
            iid,
            tid: tid & 0x0F,
        }
    }

    pub const fn to_byte(self) -> u8 {
        SPINEL_HEADER_FLAG | ((self.iid as u8) << 4) | (self.tid & 0x0F)
    }

    pub const fn from_byte(b: u8) -> Result<Self, SpinelError> {
        if (b & 0xC0) != SPINEL_HEADER_FLAG {
            return Err(SpinelError::InvalidHeader);
        }
        Ok(Self {
            iid: Iid::from_u8((b >> 4) & 0x03),
            tid: b & 0x0F,
        })
    }
}

/// Spinel Command IDs (OpenThread `spinel.h` + Open-MultiPAN vendor extension).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SpinelCmd {
    Reset = 1,
    PropValueGet = 2,
    PropValueSet = 3,
    PropValueInsert = 4,
    PropValueRemove = 5,
    PropValueIs = 6,
    /// Vendor command (`0x3C00` range) to soft-reset a single IID without resetting the other stack.
    SoftResetIid = 0x3C00,
}

impl SpinelCmd {
    pub const fn from_u32(v: u32) -> Result<Self, SpinelError> {
        match v {
            1 => Ok(Self::Reset),
            2 => Ok(Self::PropValueGet),
            3 => Ok(Self::PropValueSet),
            4 => Ok(Self::PropValueInsert),
            5 => Ok(Self::PropValueRemove),
            6 => Ok(Self::PropValueIs),
            0x3C00 => Ok(Self::SoftResetIid),
            _ => Err(SpinelError::UnknownCmd(v)),
        }
    }

    /// Whether this command is followed by a Spinel property ID.
    pub const fn has_prop(self) -> bool {
        matches!(
            self,
            Self::PropValueGet
                | Self::PropValueSet
                | Self::PropValueInsert
                | Self::PropValueRemove
                | Self::PropValueIs
        )
    }
}

/// Spinel Property IDs (matching OpenThread `spinel.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SpinelProp {
    LastStatus = 0,
    ProtocolVersion = 1,
    Caps = 5,
    PhyChan = 33,
    PhyTxPower = 37,
    Mac154Laddr = 52,
    Mac154Saddr = 53,
    Mac154PanId = 54,
    MacSrcMatchEnabled = 57,
    MacSrcMatchShortEntries = 58,
    MacSrcMatchExtEntries = 59,
    StreamRaw = 113,
    /// `SPINEL_PROP_THREAD_CHILD_COUNT_MAX` (`0x1508`).
    MaxChildren = 0x1508,
    /// Vendor property (`0x3C10`): configure MAC security key
    /// (`[key_index: u8, key: [u8; 16], initial_fc: u32 LE]`, 21 bytes; empty clears key).
    MacSecurityKey = 0x3C10,
    /// Vendor property (`0x3C11`): configure Thread CSL
    /// (`[csl_period: u16 LE, csl_phase_ref_us: u64 LE]`, 10 bytes).
    MacCslConfig = 0x3C11,
    /// Vendor property (`0x3C12`): reserve a Thread CSL window
    /// (`[start_us: u64 LE, end_us: u64 LE]`, 16 bytes; empty clears windows).
    MacCslWindowReserve = 0x3C12,
    /// Vendor property (`0x3C13`): scheduled TX
    /// (`[tx_time_us: u64 LE, priority: u8 (0=Normal, 1=High), psdu_with_fcs..]`).
    StreamRawScheduled = 0x3C13,
}

impl SpinelProp {
    pub const fn from_u32(v: u32) -> Result<Self, SpinelError> {
        match v {
            0 => Ok(Self::LastStatus),
            1 => Ok(Self::ProtocolVersion),
            5 => Ok(Self::Caps),
            33 => Ok(Self::PhyChan),
            37 => Ok(Self::PhyTxPower),
            52 => Ok(Self::Mac154Laddr),
            53 => Ok(Self::Mac154Saddr),
            54 => Ok(Self::Mac154PanId),
            57 => Ok(Self::MacSrcMatchEnabled),
            58 => Ok(Self::MacSrcMatchShortEntries),
            59 => Ok(Self::MacSrcMatchExtEntries),
            113 => Ok(Self::StreamRaw),
            0x1508 => Ok(Self::MaxChildren),
            0x3C10 => Ok(Self::MacSecurityKey),
            0x3C11 => Ok(Self::MacCslConfig),
            0x3C12 => Ok(Self::MacCslWindowReserve),
            0x3C13 => Ok(Self::StreamRawScheduled),
            _ => Err(SpinelError::UnknownProp(v)),
        }
    }
}

/// Encode a Spinel packed unsigned integer (`uint21`, 1..3 bytes) into `out`.
pub fn encode_uint21(val: u32, out: &mut [u8]) -> Result<usize, SpinelError> {
    if val > MAX_UINT21 {
        return Err(SpinelError::InvalidUint21);
    }
    if val < 0x80 {
        if out.is_empty() {
            return Err(SpinelError::BufferTooSmall);
        }
        out[0] = val as u8;
        Ok(1)
    } else if val < 0x4000 {
        if out.len() < 2 {
            return Err(SpinelError::BufferTooSmall);
        }
        out[0] = ((val & 0x7F) as u8) | 0x80;
        out[1] = (val >> 7) as u8;
        Ok(2)
    } else {
        if out.len() < 3 {
            return Err(SpinelError::BufferTooSmall);
        }
        out[0] = ((val & 0x7F) as u8) | 0x80;
        out[1] = (((val >> 7) & 0x7F) as u8) | 0x80;
        out[2] = (val >> 14) as u8;
        Ok(3)
    }
}

/// Decode a Spinel packed unsigned integer (`uint21`, 1..3 bytes) from `data`.
///
/// Returns `(value, bytes_consumed)`.
pub fn decode_uint21(data: &[u8]) -> Result<(u32, usize), SpinelError> {
    let mut val: u32 = 0;
    for i in 0..3 {
        if i >= data.len() {
            return Err(SpinelError::TooShort);
        }
        let b = data[i];
        val |= ((b & 0x7F) as u32) << (7 * i);
        if (b & 0x80) == 0 {
            return Ok((val, i + 1));
        }
    }
    Err(SpinelError::InvalidUint21)
}

/// Decoded Spinel frame (header + command + optional property + payload).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpinelFrame<'a> {
    pub header: SpinelHeader,
    pub cmd: SpinelCmd,
    pub prop: Option<SpinelProp>,
    pub payload: &'a [u8],
}

/// Encode a [`SpinelFrame`] into raw Spinel bytes (before HDLC-Lite framing).
pub fn encode_spinel_frame(frame: &SpinelFrame<'_>, out: &mut [u8]) -> Result<usize, SpinelError> {
    if out.is_empty() {
        return Err(SpinelError::BufferTooSmall);
    }
    let mut pos = 0;
    out[pos] = frame.header.to_byte();
    pos += 1;

    pos += encode_uint21(frame.cmd as u32, &mut out[pos..])?;

    if let Some(prop) = frame.prop {
        pos += encode_uint21(prop as u32, &mut out[pos..])?;
    }

    if out.len() < pos + frame.payload.len() {
        return Err(SpinelError::BufferTooSmall);
    }
    out[pos..pos + frame.payload.len()].copy_from_slice(frame.payload);
    pos += frame.payload.len();
    Ok(pos)
}

/// Decode a raw Spinel frame (after HDLC-Lite deframing & FCS check).
pub fn decode_spinel_frame(data: &[u8]) -> Result<SpinelFrame<'_>, SpinelError> {
    if data.is_empty() {
        return Err(SpinelError::TooShort);
    }
    let header = SpinelHeader::from_byte(data[0])?;
    let mut pos = 1;

    let (cmd_raw, n) = decode_uint21(&data[pos..])?;
    pos += n;
    let cmd = SpinelCmd::from_u32(cmd_raw)?;

    let prop = if cmd.has_prop() {
        let (prop_raw, m) = decode_uint21(&data[pos..])?;
        pos += m;
        Some(SpinelProp::from_u32(prop_raw)?)
    } else {
        None
    };

    Ok(SpinelFrame {
        header,
        cmd,
        prop,
        payload: &data[pos..],
    })
}

/// Returns `true` if `b` must be escaped in OpenThread HDLC-Lite framing.
#[inline]
pub const fn needs_escape(b: u8) -> bool {
    (b.wrapping_sub(HDLC_ESCAPE) < 2) | ((b & 0xFD) == HDLC_XON) | (b == HDLC_VENDOR)
}

#[inline]
fn write_escaped(b: u8, out: &mut [u8], pos: &mut usize) -> Result<(), SpinelError> {
    if needs_escape(b) {
        if out.len() < *pos + 2 {
            return Err(SpinelError::BufferTooSmall);
        }
        out[*pos] = HDLC_ESCAPE;
        out[*pos + 1] = b ^ HDLC_ESCAPE_XOR;
        *pos += 2;
    } else {
        if out.len() < *pos + 1 {
            return Err(SpinelError::BufferTooSmall);
        }
        out[*pos] = b;
        *pos += 1;
    }
    Ok(())
}

/// Encode `payload` as an HDLC-Lite frame (`0x7E | escaped(payload) | escaped(FCS-16 LE) | 0x7E`).
pub fn encode_hdlc(payload: &[u8], out: &mut [u8]) -> Result<usize, SpinelError> {
    if out.len() < 4 {
        return Err(SpinelError::BufferTooSmall);
    }
    let fcs = hdlc_fcs(payload);

    let mut pos = 0;
    out[pos] = HDLC_FLAG;
    pos += 1;

    let mut i = 0;
    let len = payload.len();
    while i < len {
        let run_start = i;
        while i < len && !needs_escape(payload[i]) {
            i += 1;
        }
        let run_len = i - run_start;
        if run_len > 0 {
            if out.len() < pos + run_len {
                return Err(SpinelError::BufferTooSmall);
            }
            out[pos..pos + run_len].copy_from_slice(&payload[run_start..i]);
            pos += run_len;
        }
        if i < len {
            if out.len() < pos + 2 {
                return Err(SpinelError::BufferTooSmall);
            }
            out[pos] = HDLC_ESCAPE;
            out[pos + 1] = payload[i] ^ HDLC_ESCAPE_XOR;
            pos += 2;
            i += 1;
        }
    }

    let fcs_bytes = fcs.to_le_bytes();
    write_escaped(fcs_bytes[0], out, &mut pos)?;
    write_escaped(fcs_bytes[1], out, &mut pos)?;

    if out.len() < pos + 1 {
        return Err(SpinelError::BufferTooSmall);
    }
    out[pos] = HDLC_FLAG;
    pos += 1;
    Ok(pos)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecoderState {
    Idle,
    InFrame,
    Escape,
    Overflow,
}

/// Streaming HDLC-Lite frame decoder with fixed-size `no_std` buffer `N`.
pub struct HdlcDecoder<const N: usize> {
    buf: [u8; N],
    len: usize,
    fcs: u16,
    state: DecoderState,
}

impl<const N: usize> HdlcDecoder<N> {
    /// Create a new idle HDLC-Lite decoder.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
            fcs: HDLC_FCS_INIT,
            state: DecoderState::Idle,
        }
    }

    /// Reset the decoder to idle state.
    pub fn reset(&mut self) {
        self.len = 0;
        self.fcs = HDLC_FCS_INIT;
        self.state = DecoderState::Idle;
    }

    /// Feed a single byte into the streaming HDLC-Lite state machine.
    ///
    /// Returns:
    /// - `None` if more bytes are needed.
    /// - `Some(Ok(payload))` when a complete, FCS-verified frame payload (excluding the
    ///   2-byte FCS) is ready. The returned slice borrows the internal buffer until the
    ///   next `push_byte` call.
    /// - `Some(Err(err))` when a malformed or corrupted frame terminates.
    pub fn push_byte(&mut self, b: u8) -> Option<Result<&[u8], SpinelError>> {
        if b == HDLC_FLAG {
            let result = match self.state {
                DecoderState::Idle => None,
                DecoderState::Overflow => Some(Err(SpinelError::FrameTooLong)),
                DecoderState::Escape => Some(Err(SpinelError::InvalidEscape)),
                DecoderState::InFrame => {
                    if self.len == 0 {
                        // Back-to-back flag bytes (empty delimiter)
                        None
                    } else if self.len < 2 {
                        Some(Err(SpinelError::TooShort))
                    } else if self.fcs != HDLC_FCS_GOOD {
                        Some(Err(SpinelError::InvalidFcs))
                    } else {
                        let payload_len = self.len - 2;
                        Some(Ok(&self.buf[..payload_len]))
                    }
                }
            };
            // Prepare for next frame (a flag can act as opening flag of the next frame)
            self.len = 0;
            self.fcs = HDLC_FCS_INIT;
            self.state = DecoderState::InFrame;
            return result;
        }

        match self.state {
            DecoderState::Idle => {
                // Wait for opening flag; also accept implicit start if framing already active
                if b == HDLC_ESCAPE {
                    self.state = DecoderState::Escape;
                } else {
                    self.state = DecoderState::InFrame;
                    self.push_data_byte(b);
                }
                None
            }
            DecoderState::Overflow => None,
            DecoderState::Escape => {
                let unescaped = b ^ HDLC_ESCAPE_XOR;
                self.state = DecoderState::InFrame;
                self.push_data_byte(unescaped);
                None
            }
            DecoderState::InFrame => {
                if b == HDLC_ESCAPE {
                    self.state = DecoderState::Escape;
                } else {
                    self.push_data_byte(b);
                }
                None
            }
        }
    }

    /// Feed a slice of bytes into the streaming HDLC-Lite decoder using bulk unescaped-run
    /// copies and slice-by-4 FCS updates.
    ///
    /// Returns `(bytes_consumed, result)`:
    /// - Stops as soon as a complete frame or frame error is produced, returning
    ///   `(consumed, Some(res))` so the caller can process the frame and continue with
    ///   `&data[consumed..]`.
    /// - Returns `(data.len(), None)` when all bytes were consumed without completing a frame.
    pub fn push_slice(&mut self, data: &[u8]) -> (usize, Option<Result<&[u8], SpinelError>>) {
        let mut i = 0;
        let len = data.len();

        while i < len {
            let b = data[i];
            if b == HDLC_FLAG {
                if self.state == DecoderState::Idle
                    || (self.state == DecoderState::InFrame && self.len == 0)
                {
                    self.len = 0;
                    self.fcs = HDLC_FCS_INIT;
                    self.state = DecoderState::InFrame;
                    i += 1;
                    continue;
                }
                return (i + 1, self.push_byte(HDLC_FLAG));
            }

            match self.state {
                DecoderState::Overflow => {
                    while i < len && data[i] != HDLC_FLAG {
                        i += 1;
                    }
                }
                DecoderState::Escape => {
                    let unescaped = b ^ HDLC_ESCAPE_XOR;
                    self.state = DecoderState::InFrame;
                    self.push_data_byte(unescaped);
                    i += 1;
                }
                DecoderState::Idle => {
                    if b == HDLC_ESCAPE {
                        self.state = DecoderState::Escape;
                        i += 1;
                    } else {
                        self.state = DecoderState::InFrame;
                    }
                }
                DecoderState::InFrame => {
                    if b == HDLC_ESCAPE {
                        self.state = DecoderState::Escape;
                        i += 1;
                    } else {
                        let run_start = i;
                        while i < len && data[i] != HDLC_FLAG && data[i] != HDLC_ESCAPE {
                            i += 1;
                        }
                        let run = &data[run_start..i];
                        if self.len + run.len() <= N {
                            self.buf[self.len..self.len + run.len()].copy_from_slice(run);
                            self.fcs = crc16_ccitt_update_slice(self.fcs, run);
                            self.len += run.len();
                        } else {
                            self.state = DecoderState::Overflow;
                        }
                    }
                }
            }
        }

        (len, None)
    }

    #[inline]
    fn push_data_byte(&mut self, b: u8) {
        if self.len < N {
            self.buf[self.len] = b;
            self.len += 1;
            self.fcs = hdlc_fcs_update(self.fcs, b);
        } else {
            self.state = DecoderState::Overflow;
        }
    }
}

impl<const N: usize> Default for HdlcDecoder<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uint21_boundary_values() {
        let cases: &[(u32, usize)] = &[
            (0, 1),
            (1, 1),
            (0x7F, 1),
            (0x80, 2),
            (0x3C00, 2),
            (0x3FFF, 2),
            (0x4000, 3),
            (MAX_UINT21, 3),
        ];
        for &(val, expected_len) in cases {
            let mut buf = [0u8; 4];
            let n = encode_uint21(val, &mut buf).unwrap();
            assert_eq!(n, expected_len);
            let (decoded, m) = decode_uint21(&buf[..n]).unwrap();
            assert_eq!(decoded, val);
            assert_eq!(m, n);
        }
        let mut buf = [0u8; 4];
        assert_eq!(
            encode_uint21(MAX_UINT21 + 1, &mut buf),
            Err(SpinelError::InvalidUint21)
        );
    }

    #[test]
    fn spinel_multi_iid_frame_roundtrip() {
        let frames = [
            SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 3),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::PhyChan),
                payload: &[15],
            },
            SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 7),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::Mac154PanId),
                payload: &[0x34, 0x12],
            },
            SpinelFrame {
                header: SpinelHeader::new(Iid::Control, 1),
                cmd: SpinelCmd::SoftResetIid,
                prop: None,
                payload: &[Iid::Zigbee as u8],
            },
            SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 15),
                cmd: SpinelCmd::PropValueGet,
                prop: Some(SpinelProp::MaxChildren),
                payload: &[],
            },
        ];

        for frame in &frames {
            let mut raw = [0u8; 64];
            let len = encode_spinel_frame(frame, &mut raw).unwrap();
            let decoded = decode_spinel_frame(&raw[..len]).unwrap();
            assert_eq!(decoded, *frame);
        }
    }

    #[test]
    fn hdlc_lite_streaming_with_special_bytes_and_back_to_back_frames() {
        // Payload deliberately includes all 5 escaped bytes: 0x7E, 0x7D, 0x11, 0x13, 0xF8
        let p1 = [0x81, 0x06, 0x71, 0x7E, 0x7D, 0x11, 0x13, 0xF8, 0x00, 0xFF];
        let p2 = [0x92, 0x03, 0x21, 0x0F];

        let mut wire = [0u8; 128];
        let n1 = encode_hdlc(&p1, &mut wire).unwrap();
        let n2 = encode_hdlc(&p2, &mut wire[n1..]).unwrap();

        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut count = 0;

        for &b in &wire[..n1 + n2] {
            if let Some(res) = dec.push_byte(b) {
                let payload = res.unwrap();
                if count == 0 {
                    assert_eq!(payload, &p1);
                } else if count == 1 {
                    assert_eq!(payload, &p2);
                }
                count += 1;
            }
        }
        assert_eq!(count, 2);
    }

    #[test]
    fn hdlc_lite_rejects_corrupted_fcs_and_recovers() {
        let p1 = [0x81, 0x02, 0x01];
        let p2 = [0x91, 0x02, 0x21];
        let mut wire1 = [0u8; 32];
        let n1 = encode_hdlc(&p1, &mut wire1).unwrap();
        // Flip a bit in the payload inside the HDLC frame
        wire1[2] ^= 0x04;

        let mut wire2 = [0u8; 32];
        let n2 = encode_hdlc(&p2, &mut wire2).unwrap();

        let mut dec: HdlcDecoder<32> = HdlcDecoder::new();
        let mut saw_err = false;
        let mut saw_p2 = false;

        for &b in wire1[..n1].iter().chain(&wire2[..n2]) {
            if let Some(res) = dec.push_byte(b) {
                match res {
                    Err(SpinelError::InvalidFcs) => saw_err = true,
                    Ok(pl) if pl == &p2 => saw_p2 = true,
                    other => panic!("unexpected result: {:?}", other),
                }
            }
        }
        assert!(saw_err);
        assert!(saw_p2);
    }

    #[test]
    fn hdlc_decoder_idle_handles_leading_escape_byte() {
        // Payload starts with 0x7D (which is encoded as [0x7D, 0x5D] on wire).
        let payload = [HDLC_ESCAPE, 0x01, 0x02, HDLC_XON];
        let mut wire = [0u8; 32];
        let n = encode_hdlc(&payload, &mut wire).unwrap();

        // Feed starting right after the opening 0x7E flag so the decoder is in Idle
        // and the very first byte it sees is 0x7D (HDLC_ESCAPE).
        assert_eq!(wire[0], HDLC_FLAG);
        assert_eq!(wire[1], HDLC_ESCAPE);

        let mut dec: HdlcDecoder<32> = HdlcDecoder::new();
        let mut decoded = [0u8; 32];
        let mut decoded_len = None;
        for &b in &wire[1..n] {
            if let Some(res) = dec.push_byte(b) {
                let slice = res.unwrap();
                decoded[..slice.len()].copy_from_slice(slice);
                decoded_len = Some(slice.len());
            }
        }
        assert_eq!(decoded_len, Some(payload.len()));
        assert_eq!(&decoded[..payload.len()], payload.as_slice());
    }

    #[test]
    fn spinel_vendor_properties_roundtrip() {
        let props = [
            SpinelProp::MacSecurityKey,
            SpinelProp::MacCslConfig,
            SpinelProp::MacCslWindowReserve,
            SpinelProp::StreamRawScheduled,
        ];
        for prop in props {
            let frame = SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 5),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(prop),
                payload: &[0xAA, 0xBB, 0xCC],
            };
            let mut raw = [0u8; 32];
            let len = encode_spinel_frame(&frame, &mut raw).unwrap();
            let decoded = decode_spinel_frame(&raw[..len]).unwrap();
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn hdlc_decoder_push_slice_matches_push_byte_and_handles_edge_cases() {
        // Verify branchless needs_escape matches exact 5-byte set across all 0..=255.
        for b in 0u8..=255 {
            let expected = matches!(
                b,
                HDLC_FLAG | HDLC_ESCAPE | HDLC_XON | HDLC_XOFF | HDLC_VENDOR
            );
            assert_eq!(needs_escape(b), expected);
        }

        let p1 = [
            0x81, 0x06, 0x71, 0x01, 0x02, 0x03, 0x04, 0x05, 0x7E, 0x7D, 0x11, 0x13, 0xF8, 0xAA,
            0xBB, 0xCC, 0xDD, 0xEE,
        ];
        let p2 = [0x92, 0x03, 0x21, 0x0F, 0x10, 0x20, 0x30, 0x40];

        let mut wire = [0u8; 128];
        let n1 = encode_hdlc(&p1, &mut wire).unwrap();
        let n2 = encode_hdlc(&p2, &mut wire[n1..]).unwrap();
        let total = n1 + n2;

        // Feed whole buffer at once via push_slice
        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let (c1, r1) = dec.push_slice(&wire[..total]);
        assert_eq!(r1.unwrap().unwrap(), &p1);
        let (c2, r2) = dec.push_slice(&wire[c1..total]);
        assert_eq!(r2.unwrap().unwrap(), &p2);
        assert_eq!(c1 + c2, total);

        // Feed in small 3-byte chunks (splitting across escape and flag boundaries)
        dec.reset();
        let mut frames_decoded = 0;
        for chunk in wire[..total].chunks(3) {
            let mut rem = chunk;
            while !rem.is_empty() {
                let (used, res) = dec.push_slice(rem);
                assert!(used > 0);
                if let Some(frame) = res {
                    let pl = frame.unwrap();
                    if frames_decoded == 0 {
                        assert_eq!(pl, &p1);
                    } else {
                        assert_eq!(pl, &p2);
                    }
                    frames_decoded += 1;
                }
                rem = &rem[used..];
            }
        }
        assert_eq!(frames_decoded, 2);

        // Overflow then recovery on subsequent valid frame
        let mut small_dec: HdlcDecoder<12> = HdlcDecoder::new();
        let (used1, res1) = small_dec.push_slice(&wire[..total]);
        assert_eq!(res1, Some(Err(SpinelError::FrameTooLong)));
        let (used2, res2) = small_dec.push_slice(&wire[used1..total]);
        assert_eq!(res2.unwrap().unwrap(), &p2);
        assert_eq!(used1 + used2, total);
    }
}
