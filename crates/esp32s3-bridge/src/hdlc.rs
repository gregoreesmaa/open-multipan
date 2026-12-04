//! Self-contained streaming HDLC-Lite codec (RFC 1662 / Spinel HDLC-Lite).
//!
//! Frame format:
//! `[0x7E] <escaped payload> <escaped FCS16-LE> [0x7E]`
//!
//! - Flag byte: `0x7E`
//! - Escape byte: `0x7D`, escaped byte XORed with `0x20`
//! - PPP FCS-16 (CRC-16/X-25, poly `0x8408` reflected, init `0xFFFF`, check `0xF0B8`)

/// HDLC frame delimiter flag byte.
pub const HDLC_FLAG: u8 = 0x7E;
/// HDLC escape prefix byte.
pub const HDLC_ESCAPE: u8 = 0x7D;
/// HDLC escape XOR mask.
pub const HDLC_ESCAPE_XOR: u8 = 0x20;
/// Initial PPP FCS-16 register value.
pub const HDLC_FCS_INIT: u16 = 0xFFFF;
/// Expected PPP FCS-16 residue over payload + transmitted FCS bytes.
pub const HDLC_FCS_GOOD: u16 = 0xF0B8;

/// XON software flow-control byte (escaped for Spinel HDLC-Lite compatibility).
const HDLC_XON: u8 = 0x11;
/// XOFF software flow-control byte (escaped for Spinel HDLC-Lite compatibility).
const HDLC_XOFF: u8 = 0x13;
/// Special vendor byte escaped in OpenThread Spinel HDLC-Lite.
const HDLC_SPECIAL: u8 = 0xF8;

/// Errors returned by [`HdlcEncoder::encode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdlcEncodeError {
    /// Destination buffer does not have enough space for the encoded HDLC frame.
    BufferTooSmall,
}

impl core::fmt::Display for HdlcEncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("output buffer too small for HDLC frame"),
        }
    }
}

impl core::error::Error for HdlcEncodeError {}

/// Errors reported by [`HdlcDecoder::feed_byte`] when a corrupted frame terminates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdlcDecodeError {
    /// Received frame failed the PPP FCS-16 check (`fcs != 0xF0B8`).
    CrcMismatch,
    /// Received non-empty frame was shorter than the 2-byte FCS trailer.
    FrameTooShort,
    /// Received frame exceeded `MAX_FRAME` bytes.
    FrameOverflow,
    /// Escape sequence was aborted by an immediate flag byte (`0x7D 0x7E`).
    Aborted,
}

impl core::fmt::Display for HdlcDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CrcMismatch => f.write_str("HDLC-Lite FCS-16 mismatch"),
            Self::FrameTooShort => f.write_str("HDLC frame shorter than 2-byte FCS"),
            Self::FrameOverflow => f.write_str("HDLC frame exceeds decoder capacity"),
            Self::Aborted => f.write_str("HDLC escape sequence aborted by flag byte"),
        }
    }
}

impl core::error::Error for HdlcDecodeError {}

/// Compile-time slice-by-4 lookup tables for reflected PPP FCS-16 (poly `0x8408`, 2 KB ROM).
const FCS16_SLICE4: [[u16; 256]; 4] = {
    let mut tables = [[0u16; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let mut v = i as u16;
        let mut bit = 0;
        while bit < 8 {
            let mask = (v & 1).wrapping_neg();
            v = (v >> 1) ^ (0x8408 & mask);
            bit += 1;
        }
        tables[0][i] = v;
        i += 1;
    }

    let mut s = 1usize;
    while s < 4 {
        let mut idx = 0usize;
        while idx < 256 {
            let prev = tables[s - 1][idx];
            tables[s][idx] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            idx += 1;
        }
        s += 1;
    }

    tables
};

/// 256-entry byte lookup table for reflected PPP FCS-16 (poly `0x8408`).
#[cfg(test)]
const FCS16_LUT: [u16; 256] = FCS16_SLICE4[0];

/// Updates a running PPP FCS-16 (CRC-16/X-25, reflected polynomial `0x8408`) with one byte.
#[inline]
pub const fn fcs16_update(fcs: u16, byte: u8) -> u16 {
    (fcs >> 8) ^ FCS16_SLICE4[0][((fcs as u8) ^ byte) as usize]
}

/// Updates a running PPP FCS-16 over a byte slice using slice-by-4 lookup tables.
#[inline]
const fn fcs16_update_slice(mut fcs: u16, data: &[u8]) -> u16 {
    let mut i = 0usize;
    let len = data.len();
    while i + 4 <= len {
        let d0 = (fcs as u8) ^ data[i];
        let d1 = ((fcs >> 8) as u8) ^ data[i + 1];
        let d2 = data[i + 2];
        let d3 = data[i + 3];
        fcs = FCS16_SLICE4[3][d0 as usize]
            ^ FCS16_SLICE4[2][d1 as usize]
            ^ FCS16_SLICE4[1][d2 as usize]
            ^ FCS16_SLICE4[0][d3 as usize];
        i += 4;
    }
    while i < len {
        fcs = fcs16_update(fcs, data[i]);
        i += 1;
    }
    fcs
}

/// Computes the PPP FCS-16 over a byte slice.
#[inline]
pub fn fcs16_slice(data: &[u8]) -> u16 {
    fcs16_update_slice(HDLC_FCS_INIT, data)
}

/// Returns `true` if `fcs` matches the good PPP FCS-16 residue (`0xF0B8`).
#[inline]
pub const fn fcs16_good(fcs: u16) -> bool {
    fcs == HDLC_FCS_GOOD
}

/// 256-bit lookup table marking bytes that must be HDLC-escaped.
const NEEDS_ESCAPE_BITS: [u64; 4] = {
    let mut bits = [0u64; 4];
    const ESCAPED: [u8; 5] = [HDLC_FLAG, HDLC_ESCAPE, HDLC_XON, HDLC_XOFF, HDLC_SPECIAL];
    let mut i = 0usize;
    while i < ESCAPED.len() {
        let b = ESCAPED[i] as usize;
        bits[b >> 6] |= 1u64 << (b & 63);
        i += 1;
    }
    bits
};

#[inline]
const fn needs_escape(byte: u8) -> bool {
    ((NEEDS_ESCAPE_BITS[(byte >> 6) as usize] >> (byte & 63)) & 1) != 0
}

/// SWAR check: returns `true` if any of the 8 bytes in `word` must be HDLC-escaped.
#[inline]
const fn has_escaped_byte_u64(word: u64) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const M_FLAG: u64 = LO * (HDLC_FLAG as u64);
    const M_ESC: u64 = LO * (HDLC_ESCAPE as u64);
    const M_XON: u64 = LO * (HDLC_XON as u64);
    const M_XOFF: u64 = LO * (HDLC_XOFF as u64);
    const M_SPEC: u64 = LO * (HDLC_SPECIAL as u64);

    let x0 = word ^ M_FLAG;
    let x1 = word ^ M_ESC;
    let x2 = word ^ M_XON;
    let x3 = word ^ M_XOFF;
    let x4 = word ^ M_SPEC;
    let hits = (x0.wrapping_sub(LO) & !x0)
        | (x1.wrapping_sub(LO) & !x1)
        | (x2.wrapping_sub(LO) & !x2)
        | (x3.wrapping_sub(LO) & !x3)
        | (x4.wrapping_sub(LO) & !x4);
    (hits & HI) != 0
}

/// SWAR scan: returns the index of the first `HDLC_FLAG` (`0x7E`) or `HDLC_ESCAPE` (`0x7D`)
/// byte in `src`, or `src.len()` if none is present.
#[inline]
fn find_flag_or_escape(src: &[u8]) -> usize {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const M_ESC: u64 = LO * (HDLC_ESCAPE as u64);
    const M_FLAG: u64 = LO * (HDLC_FLAG as u64);

    let mut i = 0usize;
    let (chunks, rem) = src.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        let x_esc = word ^ M_ESC;
        let x_flag = word ^ M_FLAG;
        let hits = ((x_esc.wrapping_sub(LO) & !x_esc) | (x_flag.wrapping_sub(LO) & !x_flag)) & HI;
        if hits != 0 {
            return i + ((hits.trailing_zeros() as usize) >> 3);
        }
        i += 8;
    }
    for &b in rem {
        if b.wrapping_sub(HDLC_ESCAPE) <= 1 {
            return i;
        }
        i += 1;
    }
    src.len()
}

/// Stateless HDLC-Lite frame encoder.
pub struct HdlcEncoder;

impl HdlcEncoder {
    /// Encodes `payload` into `out` as a complete HDLC-Lite frame with leading and trailing
    /// `0x7E` flags and escaped PPP FCS-16 trailer.
    ///
    /// Returns the number of bytes written to `out`.
    #[inline]
    pub fn encode(payload: &[u8], out: &mut [u8]) -> Result<usize, HdlcEncodeError> {
        Self::encode_slices(payload, &[], out)
    }

    /// Encodes two contiguous payload slices (`first` followed by `second`) into `out` as a
    /// single HDLC-Lite frame in one pass (avoiding intermediate copies for wrapped ring buffers).
    ///
    /// Returns the number of bytes written to `out`.
    #[inline]
    pub fn encode_slices(
        first: &[u8],
        second: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HdlcEncodeError> {
        let worst_case = first
            .len()
            .checked_add(second.len())
            .and_then(|n| n.checked_mul(2))
            .and_then(|n| n.checked_add(6));

        if let Some(max_len) = worst_case {
            if out.len() >= max_len {
                let mut fcs = fcs16_update_slice(HDLC_FCS_INIT, first);
                if !second.is_empty() {
                    fcs = fcs16_update_slice(fcs, second);
                }
                let fcs_tx = !fcs;

                // SAFETY: `out.len() >= max_len = 2 * (first.len() + second.len()) + 6`.
                // Leading flag (1B) + escaped `first` (<= 2*first.len()) + escaped `second`
                // (<= 2*second.len()) + escaped 2B FCS (<= 4B) + trailing flag (1B) <= `max_len`.
                // Therefore every write through `dst` stays strictly within `out`.
                unsafe {
                    let base = out.as_mut_ptr();
                    let mut dst = base;
                    dst.write(HDLC_FLAG);
                    dst = dst.add(1);

                    dst = Self::escape_slice_unchecked(first, dst);
                    if !second.is_empty() {
                        dst = Self::escape_slice_unchecked(second, dst);
                    }

                    dst = Self::push_escaped_unchecked(dst, (fcs_tx & 0xFF) as u8);
                    dst = Self::push_escaped_unchecked(dst, (fcs_tx >> 8) as u8);
                    dst.write(HDLC_FLAG);
                    dst = dst.add(1);

                    return Ok(dst.offset_from(base) as usize);
                }
            }
        }

        Self::encode_slices_checked(first, second, out)
    }

    #[cold]
    fn encode_slices_checked(
        first: &[u8],
        second: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HdlcEncodeError> {
        let mut pos = 0usize;
        Self::push_raw(out, &mut pos, HDLC_FLAG)?;

        let mut fcs = HDLC_FCS_INIT;
        for &b in first {
            fcs = fcs16_update(fcs, b);
            Self::push_escaped(out, &mut pos, b)?;
        }
        for &b in second {
            fcs = fcs16_update(fcs, b);
            Self::push_escaped(out, &mut pos, b)?;
        }

        let fcs_tx = !fcs;
        Self::push_escaped(out, &mut pos, (fcs_tx & 0xFF) as u8)?;
        Self::push_escaped(out, &mut pos, (fcs_tx >> 8) as u8)?;
        Self::push_raw(out, &mut pos, HDLC_FLAG)?;

        Ok(pos)
    }

    /// Writes `byte` (or its 2-byte escape sequence) to `dst` and returns the updated pointer.
    ///
    /// # Safety
    ///
    /// `dst` must be valid for writes of at least 2 bytes.
    #[inline]
    unsafe fn push_escaped_unchecked(dst: *mut u8, byte: u8) -> *mut u8 {
        // SAFETY: Caller guarantees `dst` has at least 2 writable bytes remaining.
        unsafe {
            if needs_escape(byte) {
                dst.write(HDLC_ESCAPE);
                dst.add(1).write(byte ^ HDLC_ESCAPE_XOR);
                dst.add(2)
            } else {
                dst.write(byte);
                dst.add(1)
            }
        }
    }

    /// HDLC-escapes `src` directly into `dst` using an 8-byte SWAR fast path for unescaped runs.
    ///
    /// # Safety
    ///
    /// `dst` must be valid for writes of at least `2 * src.len()` bytes.
    #[inline]
    unsafe fn escape_slice_unchecked(src: &[u8], mut dst: *mut u8) -> *mut u8 {
        let mut i = 0usize;
        let len = src.len();
        // SAFETY: Caller guarantees `dst` has at least `2 * len` writable bytes.
        // Each 8-byte step writes 8 bytes (unescaped) or <= 16 bytes (escaped), preserving
        // the remaining capacity invariant `2 * (len - i)` at every step.
        unsafe {
            while i + 8 <= len {
                let word = core::ptr::read_unaligned(src.as_ptr().add(i).cast::<u64>());
                if !has_escaped_byte_u64(word) {
                    core::ptr::write_unaligned(dst.cast::<u64>(), word);
                    dst = dst.add(8);
                } else {
                    for &b in &src[i..i + 8] {
                        dst = Self::push_escaped_unchecked(dst, b);
                    }
                }
                i += 8;
            }
            while i < len {
                dst = Self::push_escaped_unchecked(dst, *src.get_unchecked(i));
                i += 1;
            }
        }
        dst
    }

    #[inline]
    fn push_raw(out: &mut [u8], pos: &mut usize, byte: u8) -> Result<(), HdlcEncodeError> {
        if *pos >= out.len() {
            return Err(HdlcEncodeError::BufferTooSmall);
        }
        out[*pos] = byte;
        *pos += 1;
        Ok(())
    }

    #[inline]
    fn push_escaped(out: &mut [u8], pos: &mut usize, byte: u8) -> Result<(), HdlcEncodeError> {
        if needs_escape(byte) {
            Self::push_raw(out, pos, HDLC_ESCAPE)?;
            Self::push_raw(out, pos, byte ^ HDLC_ESCAPE_XOR)
        } else {
            Self::push_raw(out, pos, byte)
        }
    }
}

/// Streaming byte-at-a-time HDLC-Lite decoder with fixed internal scratch buffer.
///
/// `MAX_FRAME` is the maximum unescaped payload length (excluding the 2-byte FCS).
pub struct HdlcDecoder<const MAX_FRAME: usize> {
    buf: [u8; MAX_FRAME],
    /// Total unescaped bytes seen in the current frame (payload + 2-byte FCS).
    /// Bytes at indices `< MAX_FRAME` are stored in `buf`; indices `MAX_FRAME..MAX_FRAME + 2`
    /// account for trailing FCS bytes when the payload fills `buf` completely.
    len: usize,
    fcs: u16,
    escaped: bool,
    overflowed: bool,
}

impl<const MAX_FRAME: usize> HdlcDecoder<MAX_FRAME> {
    /// Creates a new idle HDLC decoder.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; MAX_FRAME],
            len: 0,
            fcs: HDLC_FCS_INIT,
            escaped: false,
            overflowed: false,
        }
    }

    /// Initializes an [`HdlcDecoder`] in place at `dst` without constructing
    /// `[u8; MAX_FRAME]` on the stack.
    ///
    /// # Safety
    ///
    /// - `dst` must be valid for writes and properly aligned for `HdlcDecoder<MAX_FRAME>`.
    /// - `dst` must point to uninitialized or already-dropped memory.
    pub unsafe fn init_in_place(dst: *mut Self) {
        // SAFETY: Caller guarantees `dst` is valid for writes, properly aligned, and points to
        // uninitialized or already-dropped memory. Every field is initialized in place.
        unsafe {
            core::ptr::write_bytes(
                core::ptr::addr_of_mut!((*dst).buf).cast::<u8>(),
                0,
                MAX_FRAME,
            );
            core::ptr::addr_of_mut!((*dst).len).write(0);
            core::ptr::addr_of_mut!((*dst).fcs).write(HDLC_FCS_INIT);
            core::ptr::addr_of_mut!((*dst).escaped).write(false);
            core::ptr::addr_of_mut!((*dst).overflowed).write(false);
        }
    }

    /// Resets decoder state, discarding any partially received frame.
    pub fn reset(&mut self) {
        self.len = 0;
        self.fcs = HDLC_FCS_INIT;
        self.escaped = false;
        self.overflowed = false;
    }

    /// Feeds one raw byte from the wire.
    ///
    /// - Returns `Ok(Some(slice))` when a valid frame completes; `slice` borrows the
    ///   decoder's internal buffer until the next `feed_byte` / `reset` call.
    /// - Returns `Ok(None)` when more bytes are needed (or on idle/repeated `0x7E` flags).
    /// - Returns `Err(HdlcDecodeError)` when a corrupted or overflowed frame terminates;
    ///   the decoder automatically resynchronizes for the next frame.
    #[inline]
    pub fn feed_byte(&mut self, byte: u8) -> Result<Option<&[u8]>, HdlcDecodeError> {
        self.feed_byte_mut(byte).map(|opt| opt.map(|s| &*s))
    }

    /// Feeds one raw byte from the wire, returning a mutable slice to the decoded payload
    /// when a valid frame completes so callers can modify header bytes in-place without copying.
    pub fn feed_byte_mut(&mut self, byte: u8) -> Result<Option<&mut [u8]>, HdlcDecodeError> {
        if byte == HDLC_FLAG {
            let was_escaped = self.escaped;
            let was_overflowed = self.overflowed;
            let total_len = self.len;
            let fcs = self.fcs;

            // Always reset frame state immediately so the next byte starts a fresh frame.
            self.len = 0;
            self.fcs = HDLC_FCS_INIT;
            self.escaped = false;
            self.overflowed = false;

            if was_escaped {
                return Err(HdlcDecodeError::Aborted);
            }
            if was_overflowed {
                return Err(HdlcDecodeError::FrameOverflow);
            }
            if total_len == 0 {
                // Consecutive or leading flag byte: stay synced.
                return Ok(None);
            }
            if total_len < 2 {
                return Err(HdlcDecodeError::FrameTooShort);
            }
            if !fcs16_good(fcs) {
                return Err(HdlcDecodeError::CrcMismatch);
            }
            return Ok(Some(&mut self.buf[..total_len - 2]));
        }

        if self.overflowed {
            // Drain bytes until the closing 0x7E flag.
            return Ok(None);
        }

        let decoded = if self.escaped {
            self.escaped = false;
            byte ^ HDLC_ESCAPE_XOR
        } else if byte == HDLC_ESCAPE {
            self.escaped = true;
            return Ok(None);
        } else {
            byte
        };

        self.fcs = fcs16_update(self.fcs, decoded);

        if self.len < MAX_FRAME {
            self.buf[self.len] = decoded;
            self.len += 1;
        } else if self.len < MAX_FRAME.saturating_add(2) {
            self.len += 1;
        } else {
            self.overflowed = true;
        }

        Ok(None)
    }

    /// Feeds a slice of raw bytes from the wire, invoking `on_frame` for each
    /// completed valid frame or framing/CRC error.
    #[inline]
    pub fn feed_slice<F>(&mut self, bytes: &[u8], mut on_frame: F)
    where
        F: FnMut(Result<&[u8], HdlcDecodeError>),
    {
        self.feed_slice_mut(bytes, |res| on_frame(res.map(|s| &*s)));
    }

    /// Feeds a slice of raw bytes from the wire, invoking `on_frame` for each
    /// completed valid frame (as a mutable slice into the decoder's buffer) or
    /// framing/CRC error.
    pub fn feed_slice_mut<F>(&mut self, bytes: &[u8], mut on_frame: F)
    where
        F: FnMut(Result<&mut [u8], HdlcDecodeError>),
    {
        let mut len = self.len;
        let mut fcs = self.fcs;
        let mut escaped = self.escaped;
        let mut overflowed = self.overflowed;
        let mut i = 0usize;
        let n = bytes.len();

        while i < n {
            if overflowed {
                while i < n && bytes[i] != HDLC_FLAG {
                    i += 1;
                }
                if i < n {
                    i += 1;
                    len = 0;
                    fcs = HDLC_FCS_INIT;
                    escaped = false;
                    overflowed = false;
                    on_frame(Err(HdlcDecodeError::FrameOverflow));
                }
                continue;
            }

            if escaped {
                let b = bytes[i];
                i += 1;
                if b == HDLC_FLAG {
                    len = 0;
                    fcs = HDLC_FCS_INIT;
                    escaped = false;
                    overflowed = false;
                    on_frame(Err(HdlcDecodeError::Aborted));
                    continue;
                }
                escaped = false;
                let decoded = b ^ HDLC_ESCAPE_XOR;
                fcs = fcs16_update(fcs, decoded);
                if len < MAX_FRAME {
                    self.buf[len] = decoded;
                    len += 1;
                } else if len < MAX_FRAME.saturating_add(2) {
                    len += 1;
                } else {
                    overflowed = true;
                }
                continue;
            }

            if len < MAX_FRAME {
                let run_max = (MAX_FRAME - len).min(n - i);
                let src = &bytes[i..i + run_max];
                let consumed = find_flag_or_escape(src);
                if consumed > 0 {
                    let run = &src[..consumed];
                    self.buf[len..len + consumed].copy_from_slice(run);
                    fcs = fcs16_update_slice(fcs, run);
                    i += consumed;
                    len += consumed;
                }
                if i >= n {
                    break;
                }
            }

            let b = bytes[i];
            i += 1;
            if b == HDLC_FLAG {
                let total_len = len;
                let frame_fcs = fcs;
                len = 0;
                fcs = HDLC_FCS_INIT;
                escaped = false;
                overflowed = false;

                if total_len == 0 {
                    // Consecutive or leading flag byte: stay synced.
                } else if total_len < 2 {
                    on_frame(Err(HdlcDecodeError::FrameTooShort));
                } else if !fcs16_good(frame_fcs) {
                    on_frame(Err(HdlcDecodeError::CrcMismatch));
                } else {
                    on_frame(Ok(&mut self.buf[..total_len - 2]));
                }
            } else if b == HDLC_ESCAPE {
                escaped = true;
            } else {
                fcs = fcs16_update(fcs, b);
                if len < MAX_FRAME.saturating_add(2) {
                    len += 1;
                } else {
                    overflowed = true;
                }
            }
        }

        self.len = len;
        self.fcs = fcs;
        self.escaped = escaped;
        self.overflowed = overflowed;
    }
}

impl<const MAX_FRAME: usize> Default for HdlcDecoder<MAX_FRAME> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip_with_special_bytes() {
        let payload = [0x81, 0x7E, 0x7D, 0x11, 0x13, 0xF8, 0x00, 0xFF];
        let mut wire = [0u8; 64];
        let n = HdlcEncoder::encode(&payload, &mut wire).unwrap();

        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut got = None;
        for &b in &wire[..n] {
            if let Some(frame) = dec.feed_byte(b).unwrap() {
                got = Some(frame.to_vec());
            }
        }
        assert_eq!(got.as_deref(), Some(payload.as_slice()));
    }

    #[test]
    fn recovers_after_crc_corruption_and_abort() {
        let good1 = [0x80, 0x02, 0xAA, 0xBB];
        let good2 = [0x90, 0x03, 0xCC, 0xDD];
        let mut wire1 = [0u8; 32];
        let mut wire2 = [0u8; 32];
        let n1 = HdlcEncoder::encode(&good1, &mut wire1).unwrap();
        let n2 = HdlcEncoder::encode(&good2, &mut wire2).unwrap();

        // Corrupt a payload byte in wire1.
        wire1[2] ^= 0x01;

        let mut dec: HdlcDecoder<32> = HdlcDecoder::new();
        let mut crc_errs = 0usize;
        let mut aborts = 0usize;
        let mut frames = Vec::new();

        // Feed corrupted frame, then an abort sequence (0x7D 0x7E), then valid frame.
        let mut stream = Vec::new();
        stream.extend_from_slice(&wire1[..n1]);
        stream.extend_from_slice(&[0x7E, 0x80, 0x7D, 0x7E]);
        stream.extend_from_slice(&wire2[..n2]);

        for b in stream {
            match dec.feed_byte(b) {
                Ok(Some(f)) => frames.push(f.to_vec()),
                Ok(None) => {}
                Err(HdlcDecodeError::CrcMismatch) => crc_errs += 1,
                Err(HdlcDecodeError::Aborted) => aborts += 1,
                Err(other) => panic!("unexpected error: {other:?}"),
            }
        }

        assert_eq!(crc_errs, 1);
        assert_eq!(aborts, 1);
        assert_eq!(frames, vec![good2.to_vec()]);
    }

    #[test]
    fn recovers_after_frame_overflow() {
        let mut dec: HdlcDecoder<4> = HdlcDecoder::new();
        let big = [1, 2, 3, 4, 5, 6];
        let small = [0x80, 0x01];
        let mut w_big = [0u8; 32];
        let mut w_small = [0u8; 32];
        let nb = HdlcEncoder::encode(&big, &mut w_big).unwrap();
        let ns = HdlcEncoder::encode(&small, &mut w_small).unwrap();

        let mut overflow = false;
        let mut recovered = None;
        for &b in w_big[..nb].iter().chain(&w_small[..ns]) {
            match dec.feed_byte(b) {
                Err(HdlcDecodeError::FrameOverflow) => overflow = true,
                Ok(Some(f)) => recovered = Some(f.to_vec()),
                Ok(None) => {}
                Err(e) => panic!("unexpected error: {e:?}"),
            }
        }
        assert!(overflow);
        assert_eq!(recovered.as_deref(), Some(small.as_slice()));
    }

    #[test]
    fn fcs16_nibble_lut_matches_bitwise_reference() {
        fn bitwise_ref(mut fcs: u16, byte: u8) -> u16 {
            fcs ^= byte as u16;
            for _ in 0..8 {
                if (fcs & 1) != 0 {
                    fcs = (fcs >> 1) ^ 0x8408;
                } else {
                    fcs >>= 1;
                }
            }
            fcs
        }

        for init in [0x0000u16, 0xFFFF, 0x1234, 0xF0B8, 0x8408] {
            for b in 0..=255u8 {
                assert_eq!(fcs16_update(init, b), bitwise_ref(init, b));
            }
        }
    }

    #[test]
    fn encode_slices_and_exact_max_frame_decode_mut() {
        let payload = [0x81, 0x7E, 0x7D, 0xF8];
        let mut wire_single = [0u8; 32];
        let mut wire_split = [0u8; 32];
        let n1 = HdlcEncoder::encode(&payload, &mut wire_single).unwrap();
        let n2 = HdlcEncoder::encode_slices(&payload[..2], &payload[2..], &mut wire_split).unwrap();
        assert_eq!(n1, n2);
        assert_eq!(&wire_single[..n1], &wire_split[..n2]);

        // Exact MAX_FRAME = 4 must succeed (payload fills buf, 2 FCS bytes tracked in len).
        let mut dec: HdlcDecoder<4> = HdlcDecoder::new();
        let mut got = None;
        for &b in &wire_split[..n2] {
            if let Some(frame) = dec.feed_byte_mut(b).unwrap() {
                frame[0] ^= 0x10;
                got = Some(frame.to_vec());
            }
        }
        assert_eq!(got.as_deref(), Some([0x91, 0x7E, 0x7D, 0xF8].as_slice()));

        // MAX_FRAME + 1 (5-byte payload) must overflow.
        let five = [1, 2, 3, 4, 5];
        let n5 = HdlcEncoder::encode(&five, &mut wire_single).unwrap();
        let mut overflowed = false;
        for &b in &wire_single[..n5] {
            if matches!(dec.feed_byte(b), Err(HdlcDecodeError::FrameOverflow)) {
                overflowed = true;
            }
        }
        assert!(overflowed);
    }

    #[test]
    fn fcs16_lut_exhaustive_parity() {
        fn bitwise_ref(mut fcs: u16, byte: u8) -> u16 {
            fcs ^= byte as u16;
            for _ in 0..8 {
                if (fcs & 1) != 0 {
                    fcs = (fcs >> 1) ^ 0x8408;
                } else {
                    fcs >>= 1;
                }
            }
            fcs
        }

        // Verify all 256 LUT entries directly against bitwise reference.
        for b in 0..=255u8 {
            assert_eq!(FCS16_LUT[b as usize], bitwise_ref(0, b));
        }

        // Verify fcs16_update across diverse initial states and all 256 input bytes.
        for init in [
            0x0000u16, 0xFFFF, 0x1234, 0x5A5A, 0xF0B8, 0x8408, 0x00FF, 0xFF00,
        ] {
            for b in 0..=255u8 {
                assert_eq!(fcs16_update(init, b), bitwise_ref(init, b));
            }
        }
    }

    #[test]
    fn needs_escape_bitmask_matches_spec_for_all_bytes() {
        for b in 0..=255u8 {
            let expected = matches!(
                b,
                HDLC_FLAG | HDLC_ESCAPE | HDLC_XON | HDLC_XOFF | HDLC_SPECIAL
            );
            assert_eq!(needs_escape(b), expected, "mismatch for byte {b:#04x}");
        }
    }

    #[test]
    fn encode_slices_fast_path_vs_tight_buffer_fallback_parity() {
        let payloads: &[(&[u8], &[u8])] = &[
            (&[], &[]),
            (&[0x01, 0x02, 0x03], &[]),
            (&[0x7E, 0x7D, 0x11], &[0x13, 0xF8, 0x00, 0xFF]),
            (&[0xAA; 17], &[0x7E, 0x55, 0x7D, 0x11, 0x13, 0xF8]),
        ];

        for &(first, second) in payloads {
            let worst_case = 2 * (first.len() + second.len()) + 6;

            // Fast path: buffer >= worst_case.
            let mut fast_buf = vec![0u8; worst_case + 16];
            let fast_len = HdlcEncoder::encode_slices(first, second, &mut fast_buf).unwrap();

            // Tight-buffer fallback: exact encoded length (strictly < worst_case whenever any byte is unescaped,
            // and also test worst_case - 1 when fast_len < worst_case).
            let mut tight_buf = vec![0u8; fast_len];
            let tight_len = HdlcEncoder::encode_slices(first, second, &mut tight_buf).unwrap();
            assert_eq!(fast_len, tight_len);
            assert_eq!(&fast_buf[..fast_len], &tight_buf[..tight_len]);

            // 1 byte smaller than exact encoded length must fail with BufferTooSmall.
            let mut too_small = vec![0u8; fast_len - 1];
            assert_eq!(
                HdlcEncoder::encode_slices(first, second, &mut too_small),
                Err(HdlcEncodeError::BufferTooSmall)
            );
        }
    }

    #[test]
    fn feed_slice_mut_multi_frame_overflow_abort_escape_and_chunked_parity() {
        let f1 = [0x81, 0x7E, 0x7D, 0x11]; // exact MAX_FRAME = 4 with escapes
        let f_over = [1u8, 2, 3, 4, 5, 6]; // overflows MAX_FRAME = 4
        let f2 = [0x90, 0x13, 0xF8]; // 3-byte valid frame with escapes
        let mut w1 = [0u8; 32];
        let mut w_over = [0u8; 32];
        let mut w2 = [0u8; 32];
        let n1 = HdlcEncoder::encode(&f1, &mut w1).unwrap();
        let n_over = HdlcEncoder::encode(&f_over, &mut w_over).unwrap();
        let n2 = HdlcEncoder::encode(&f2, &mut w2).unwrap();

        // Build a composite stream with:
        // - valid frame f1 (exact MAX_FRAME)
        // - consecutive flags
        // - short frame (1 byte)
        // - overflow frame (with extra trailing bytes before closing flag)
        // - abort sequence (0x7D 0x7E)
        // - corrupted CRC frame
        // - valid frame f2
        let mut bad_crc = w2[..n2].to_vec();
        bad_crc[2] ^= 0x01;

        let mut stream = Vec::new();
        stream.extend_from_slice(&w1[..n1]);
        stream.extend_from_slice(&[0x7E, 0x7E]);
        stream.extend_from_slice(&[0x7E, 0x42, 0x7E]); // FrameTooShort
        stream.extend_from_slice(&w_over[..n_over]); // FrameOverflow
        stream.extend_from_slice(&[0x7E, 0x80, 0x7D, 0x7E]); // Aborted
        stream.extend_from_slice(&bad_crc); // CrcMismatch
        stream.extend_from_slice(&w2[..n2]); // valid f2

        // Reference via byte-by-byte feed_byte_mut.
        let mut ref_dec: HdlcDecoder<4> = HdlcDecoder::new();
        let mut ref_events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
        for &b in &stream {
            match ref_dec.feed_byte_mut(b) {
                Ok(Some(frame)) => {
                    frame[0] ^= 0x01;
                    ref_events.push(Ok(frame.to_vec()));
                }
                Ok(None) => {}
                Err(e) => ref_events.push(Err(e)),
            }
        }

        // Single-shot feed_slice_mut must match byte-by-byte reference exactly.
        let mut slice_dec: HdlcDecoder<4> = HdlcDecoder::new();
        let mut slice_events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
        slice_dec.feed_slice_mut(&stream, |res| match res {
            Ok(frame) => {
                frame[0] ^= 0x01;
                slice_events.push(Ok(frame.to_vec()));
            }
            Err(e) => slice_events.push(Err(e)),
        });
        assert_eq!(slice_events, ref_events);

        // Verify expected event sequence explicitly.
        assert_eq!(
            slice_events,
            vec![
                Ok(vec![0x80, 0x7E, 0x7D, 0x11]),
                Err(HdlcDecodeError::FrameTooShort),
                Err(HdlcDecodeError::FrameOverflow),
                Err(HdlcDecodeError::Aborted),
                Err(HdlcDecodeError::CrcMismatch),
                Ok(vec![0x91, 0x13, 0xF8]),
            ]
        );

        // Verify arbitrary chunk boundaries (1, 2, 3, 5, 7 bytes) match reference too.
        for chunk_size in [1usize, 2, 3, 5, 7] {
            let mut dec: HdlcDecoder<4> = HdlcDecoder::new();
            let mut events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
            for chunk in stream.chunks(chunk_size) {
                dec.feed_slice_mut(chunk, |res| match res {
                    Ok(frame) => {
                        frame[0] ^= 0x01;
                        events.push(Ok(frame.to_vec()));
                    }
                    Err(e) => events.push(Err(e)),
                });
            }
            assert_eq!(events, ref_events, "chunk_size={chunk_size} mismatch");
        }
    }

    #[test]
    fn fcs16_slice4_matches_bytewise_for_all_lengths_and_inits() {
        let mut buf = [0u8; 65];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(53).wrapping_add(0x1D);
        }
        for init in [0x0000u16, HDLC_FCS_INIT, 0x1234, 0xF0B8] {
            for len in 0..=buf.len() {
                let mut expected = init;
                for &b in &buf[..len] {
                    expected = fcs16_update(expected, b);
                }
                assert_eq!(
                    fcs16_update_slice(init, &buf[..len]),
                    expected,
                    "init={init:#06x} len={len}"
                );
            }
        }
    }

    #[test]
    fn swar_helpers_match_scalar_across_all_byte_lanes() {
        // Test find_flag_or_escape at every position in a 24-byte buffer.
        for pos in 0..24usize {
            for special in [HDLC_FLAG, HDLC_ESCAPE] {
                let mut buf = [0x33u8; 24];
                buf[pos] = special;
                assert_eq!(find_flag_or_escape(&buf), pos);
            }
        }
        assert_eq!(find_flag_or_escape(&[0x33u8; 23]), 23);

        // Test has_escaped_byte_u64 across all 8 lanes and all 256 byte values.
        for lane in 0..8usize {
            for b in 0..=255u8 {
                let mut bytes = [0x42u8; 8];
                bytes[lane] = b;
                let word = u64::from_ne_bytes(bytes);
                assert_eq!(
                    has_escaped_byte_u64(word),
                    needs_escape(b),
                    "lane={lane} byte={b:#04x}"
                );
            }
        }
    }
}
