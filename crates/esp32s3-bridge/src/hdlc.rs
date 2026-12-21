// SPDX-License-Identifier: MIT OR Apache-2.0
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
    /// Frame was aborted by an invalid escape sequence (`0x7D 0x7E` or `0x7D 0x7D`).
    Aborted,
}

impl core::fmt::Display for HdlcDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CrcMismatch => f.write_str("HDLC-Lite FCS-16 mismatch"),
            Self::FrameTooShort => f.write_str("HDLC frame shorter than 2-byte FCS"),
            Self::FrameOverflow => f.write_str("HDLC frame exceeds decoder capacity"),
            Self::Aborted => f.write_str("HDLC frame aborted by invalid escape sequence"),
        }
    }
}

impl core::error::Error for HdlcDecodeError {}

/// Compile-time slice-by-4 lookup tables for reflected PPP FCS-16 (poly `0x8408`, 2 KB ROM).
#[cfg(target_pointer_width = "64")]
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

/// 256-entry byte lookup table for reflected PPP FCS-16 (poly `0x8408`, 512 B ROM).
#[cfg(not(target_pointer_width = "64"))]
const FCS16_LUT: [u16; 256] = {
    let mut table = [0u16; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut v = i as u16;
        let mut bit = 0;
        while bit < 8 {
            let mask = (v & 1).wrapping_neg();
            v = (v >> 1) ^ (0x8408 & mask);
            bit += 1;
        }
        table[i] = v;
        i += 1;
    }
    table
};

/// 256-entry byte lookup table for reflected PPP FCS-16 (poly `0x8408`).
#[cfg(all(test, target_pointer_width = "64"))]
const FCS16_LUT: [u16; 256] = FCS16_SLICE4[0];

/// Updates a running PPP FCS-16 (CRC-16/X-25, reflected polynomial `0x8408`) with one byte.
#[cfg(target_pointer_width = "64")]
#[inline]
pub const fn fcs16_update(fcs: u16, byte: u8) -> u16 {
    (fcs >> 8) ^ FCS16_SLICE4[0][((fcs as u8) ^ byte) as usize]
}

/// Updates a running PPP FCS-16 (CRC-16/X-25, reflected polynomial `0x8408`) with one byte.
#[cfg(not(target_pointer_width = "64"))]
#[inline]
pub const fn fcs16_update(fcs: u16, byte: u8) -> u16 {
    (fcs >> 8) ^ FCS16_LUT[((fcs as u8) ^ byte) as usize]
}

/// Updates a running PPP FCS-16 over a byte slice using slice-by-4 lookup tables.
#[cfg(target_pointer_width = "64")]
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

/// Updates a running PPP FCS-16 over a byte slice using the compact 512 B LUT.
#[cfg(not(target_pointer_width = "64"))]
#[inline]
const fn fcs16_update_slice(mut fcs: u16, data: &[u8]) -> u16 {
    let mut i = 0usize;
    let len = data.len();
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

/// Borrow-free exact per-lane zero-byte mask (bit 7 of lane `k` is 1 iff lane `k` == 0).
#[cfg(target_pointer_width = "64")]
#[inline]
const fn zero_lane_mask_u64(x: u64) -> u64 {
    const MASK7: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    const HI: u64 = 0x8080_8080_8080_8080;
    !(((x & MASK7) + MASK7) | x) & HI
}

/// SWAR mask: bit 7 of each byte lane is set iff that byte in `word` must be HDLC-escaped.
#[cfg(target_pointer_width = "64")]
#[inline]
const fn escaped_byte_mask_u64(word: u64) -> u64 {
    const LO: u64 = 0x0101_0101_0101_0101;
    const M_FLAG: u64 = LO * (HDLC_FLAG as u64);
    const M_ESC: u64 = LO * (HDLC_ESCAPE as u64);
    const M_02: u64 = LO * 0x02;
    const M_XOFF: u64 = LO * (HDLC_XOFF as u64);
    const M_SPEC: u64 = LO * (HDLC_SPECIAL as u64);

    let x0 = word ^ M_FLAG;
    let x1 = word ^ M_ESC;
    // 0x11 (XON) and 0x13 (XOFF) differ only in bit 1 (0x02):
    // (b | 0x02) ^ 0x13 == 0 iff b is 0x11 or 0x13 (zero false positives/negatives across 0..=255).
    let x2 = (word | M_02) ^ M_XOFF;
    let x3 = word ^ M_SPEC;
    zero_lane_mask_u64(x0)
        | zero_lane_mask_u64(x1)
        | zero_lane_mask_u64(x2)
        | zero_lane_mask_u64(x3)
}

/// SWAR check: returns `true` if any of the 8 bytes in `word` must be HDLC-escaped.
#[cfg(all(test, target_pointer_width = "64"))]
#[inline]
const fn has_escaped_byte_u64(word: u64) -> bool {
    escaped_byte_mask_u64(word) != 0
}

/// Borrow-free exact per-lane zero-byte mask (bit 7 of lane `k` is 1 iff lane `k` == 0).
#[cfg(any(test, not(target_pointer_width = "64")))]
#[inline]
const fn zero_lane_mask_u32(x: u32) -> u32 {
    const MASK7: u32 = 0x7F7F_7F7F;
    const HI: u32 = 0x8080_8080;
    !(((x & MASK7) + MASK7) | x) & HI
}

/// SWAR mask: bit 7 of each byte lane is set iff that byte in `word` must be HDLC-escaped.
#[cfg(any(test, not(target_pointer_width = "64")))]
#[inline]
const fn escaped_byte_mask_u32(word: u32) -> u32 {
    const LO: u32 = 0x0101_0101;
    const M_FLAG: u32 = LO * (HDLC_FLAG as u32);
    const M_ESC: u32 = LO * (HDLC_ESCAPE as u32);
    const M_02: u32 = LO * 0x02;
    const M_XOFF: u32 = LO * (HDLC_XOFF as u32);
    const M_SPEC: u32 = LO * (HDLC_SPECIAL as u32);

    let x0 = word ^ M_FLAG;
    let x1 = word ^ M_ESC;
    // 0x11 (XON) and 0x13 (XOFF) differ only in bit 1 (0x02):
    // (b | 0x02) ^ 0x13 == 0 iff b is 0x11 or 0x13 (zero false positives/negatives across 0..=255).
    let x2 = (word | M_02) ^ M_XOFF;
    let x3 = word ^ M_SPEC;
    zero_lane_mask_u32(x0)
        | zero_lane_mask_u32(x1)
        | zero_lane_mask_u32(x2)
        | zero_lane_mask_u32(x3)
}

/// SWAR check: returns `true` if any of the 4 bytes in `word` must be HDLC-escaped.
#[cfg(test)]
#[inline]
const fn has_escaped_byte_u32(word: u32) -> bool {
    escaped_byte_mask_u32(word) != 0
}

/// SWAR scan: returns the index of the first `HDLC_FLAG` (`0x7E`) or `HDLC_ESCAPE` (`0x7D`)
/// byte in `src`, or `src.len()` if none is present.
#[cfg(target_pointer_width = "64")]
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

/// SWAR scan: returns the index of the first `HDLC_FLAG` (`0x7E`) or `HDLC_ESCAPE` (`0x7D`)
/// byte in `src`, or `src.len()` if none is present.
#[cfg(not(target_pointer_width = "64"))]
#[inline]
fn find_flag_or_escape(src: &[u8]) -> usize {
    const LO: u32 = 0x0101_0101;
    const HI: u32 = 0x8080_8080;
    const M_ESC: u32 = LO * (HDLC_ESCAPE as u32);
    const M_FLAG: u32 = LO * (HDLC_FLAG as u32);

    let mut i = 0usize;
    let (chunks, rem) = src.as_chunks::<4>();
    for chunk in chunks {
        let word = u32::from_le_bytes(*chunk);
        let x_esc = word ^ M_ESC;
        let x_flag = word ^ M_FLAG;
        let hits = ((x_esc.wrapping_sub(LO) & !x_esc) | (x_flag.wrapping_sub(LO) & !x_flag)) & HI;
        if hits != 0 {
            return i + ((hits.trailing_zeros() as usize) >> 3);
        }
        i += 4;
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
    #[cfg(target_pointer_width = "64")]
    #[inline]
    unsafe fn escape_slice_unchecked(src: &[u8], mut dst: *mut u8) -> *mut u8 {
        let mut i = 0usize;
        let len = src.len();
        // SAFETY: Caller guarantees `dst` has at least `2 * len` writable bytes.
        // Each 8-byte step writes 8 bytes (unescaped) or <= 16 bytes (escaped), preserving
        // the remaining capacity invariant `2 * (len - i)` at every step.
        unsafe {
            while i + 8 <= len {
                let chunk_ptr = src.as_ptr().add(i);
                let word = core::ptr::read_unaligned(chunk_ptr.cast::<u64>());
                let mut hits = escaped_byte_mask_u64(u64::from_le(word));
                if hits == 0 {
                    core::ptr::write_unaligned(dst.cast::<u64>(), word);
                    dst = dst.add(8);
                } else {
                    // Jump directly to each escaped lane via `trailing_zeros() >> 3`
                    // without scalar-rechecking unescaped bytes.
                    let mut cur = 0usize;
                    while hits != 0 {
                        let pos = (hits.trailing_zeros() as usize) >> 3;
                        let run = pos - cur;
                        if run > 0 {
                            core::ptr::copy_nonoverlapping(chunk_ptr.add(cur), dst, run);
                            dst = dst.add(run);
                        }
                        let b = *chunk_ptr.add(pos);
                        dst.write(HDLC_ESCAPE);
                        dst.add(1).write(b ^ HDLC_ESCAPE_XOR);
                        dst = dst.add(2);
                        cur = pos + 1;
                        hits &= hits - 1;
                    }
                    let tail = 8 - cur;
                    if tail > 0 {
                        core::ptr::copy_nonoverlapping(chunk_ptr.add(cur), dst, tail);
                        dst = dst.add(tail);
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

    /// HDLC-escapes `src` directly into `dst` using a 4-byte SWAR fast path for unescaped runs.
    ///
    /// # Safety
    ///
    /// `dst` must be valid for writes of at least `2 * src.len()` bytes.
    #[cfg(not(target_pointer_width = "64"))]
    #[inline]
    unsafe fn escape_slice_unchecked(src: &[u8], mut dst: *mut u8) -> *mut u8 {
        let mut i = 0usize;
        let len = src.len();
        // SAFETY: Caller guarantees `dst` has at least `2 * len` writable bytes.
        // Each 4-byte step writes 4 bytes (unescaped) or <= 8 bytes (escaped), preserving
        // the remaining capacity invariant `2 * (len - i)` at every step.
        unsafe {
            while i + 4 <= len {
                let chunk_ptr = src.as_ptr().add(i);
                let word = core::ptr::read_unaligned(chunk_ptr.cast::<u32>());
                let mut hits = escaped_byte_mask_u32(u32::from_le(word));
                if hits == 0 {
                    core::ptr::write_unaligned(dst.cast::<u32>(), word);
                    dst = dst.add(4);
                } else {
                    // Jump directly to each escaped lane via `trailing_zeros() >> 3`
                    // without scalar-rechecking unescaped bytes.
                    let mut cur = 0usize;
                    while hits != 0 {
                        let pos = (hits.trailing_zeros() as usize) >> 3;
                        let run = pos - cur;
                        if run > 0 {
                            core::ptr::copy_nonoverlapping(chunk_ptr.add(cur), dst, run);
                            dst = dst.add(run);
                        }
                        let b = *chunk_ptr.add(pos);
                        dst.write(HDLC_ESCAPE);
                        dst.add(1).write(b ^ HDLC_ESCAPE_XOR);
                        dst = dst.add(2);
                        cur = pos + 1;
                        hits &= hits - 1;
                    }
                    let tail = 4 - cur;
                    if tail > 0 {
                        core::ptr::copy_nonoverlapping(chunk_ptr.add(cur), dst, tail);
                        dst = dst.add(tail);
                    }
                }
                i += 4;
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
    aborted: bool,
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
            aborted: false,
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
            core::ptr::addr_of_mut!((*dst).aborted).write(false);
        }
    }

    /// Resets decoder state, discarding any partially received frame.
    pub fn reset(&mut self) {
        self.len = 0;
        self.fcs = HDLC_FCS_INIT;
        self.escaped = false;
        self.overflowed = false;
        self.aborted = false;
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
            let was_aborted = self.aborted;
            let total_len = self.len;
            let fcs = self.fcs;

            // Always reset frame state immediately so the next byte starts a fresh frame.
            self.len = 0;
            self.fcs = HDLC_FCS_INIT;
            self.escaped = false;
            self.overflowed = false;
            self.aborted = false;

            if was_escaped {
                return Err(HdlcDecodeError::Aborted);
            }
            if was_overflowed {
                return Err(HdlcDecodeError::FrameOverflow);
            }
            if was_aborted {
                // Double-escape (0x7D 0x7D) already reported `Aborted`; resync silently.
                return Ok(None);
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

        if self.overflowed || self.aborted {
            // Drain bytes until the closing 0x7E flag.
            return Ok(None);
        }

        let decoded = if self.escaped {
            self.escaped = false;
            if byte == HDLC_ESCAPE {
                // RFC 1662 invalid double-escape (0x7D 0x7D): abort frame and drain until next 0x7E.
                self.len = 0;
                self.fcs = HDLC_FCS_INIT;
                self.aborted = true;
                return Err(HdlcDecodeError::Aborted);
            }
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
        let mut aborted = self.aborted;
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
                    aborted = false;
                    on_frame(Err(HdlcDecodeError::FrameOverflow));
                }
                continue;
            }

            if aborted {
                while i < n && bytes[i] != HDLC_FLAG {
                    i += 1;
                }
                if i < n {
                    i += 1;
                    len = 0;
                    fcs = HDLC_FCS_INIT;
                    escaped = false;
                    overflowed = false;
                    aborted = false;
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
                    aborted = false;
                    on_frame(Err(HdlcDecodeError::Aborted));
                    continue;
                }
                if b == HDLC_ESCAPE {
                    // RFC 1662 invalid double-escape (0x7D 0x7D): abort frame and drain until next 0x7E.
                    len = 0;
                    fcs = HDLC_FCS_INIT;
                    escaped = false;
                    overflowed = false;
                    aborted = true;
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
                aborted = false;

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
        self.aborted = aborted;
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

        #[cfg(target_pointer_width = "64")]
        {
            // Test has_escaped_byte_u64 across all 8 lanes and all 256 byte values.
            for lane in 0..8usize {
                for b in 0..=255u8 {
                    let mut bytes = [0x42u8; 8];
                    bytes[lane] = b;
                    let word = u64::from_ne_bytes(bytes);
                    assert_eq!(
                        has_escaped_byte_u64(word),
                        needs_escape(b),
                        "u64 lane={lane} byte={b:#04x}"
                    );
                }
            }
        }

        // Test has_escaped_byte_u32 across all 4 lanes and all 256 byte values.
        for lane in 0..4usize {
            for b in 0..=255u8 {
                let mut bytes = [0x42u8; 4];
                bytes[lane] = b;
                let word = u32::from_ne_bytes(bytes);
                assert_eq!(
                    has_escaped_byte_u32(word),
                    needs_escape(b),
                    "u32 lane={lane} byte={b:#04x}"
                );
            }
        }
    }

    struct TestRng(u64);

    impl TestRng {
        const fn new(seed: u64) -> Self {
            Self(if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            })
        }

        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn next_u8(&mut self) -> u8 {
            (self.next_u64() >> 56) as u8
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            (self.next_u64() as usize) % bound
        }
    }

    fn run_hdlc_differential_fuzz<const MAX_FRAME: usize>(
        seed: u64,
        min_wire_bytes: usize,
    ) -> usize {
        const SPECIALS: [u8; 5] = [HDLC_FLAG, HDLC_ESCAPE, HDLC_XON, HDLC_XOFF, HDLC_SPECIAL];
        let mut rng = TestRng::new(seed);
        let mut stream = Vec::with_capacity(min_wire_bytes + 512);
        let mut enc_buf = [0u8; 320];

        // Seed deterministic adversarial edge-case vectors first:
        // 1) Empty valid frame
        let n = HdlcEncoder::encode(&[], &mut enc_buf).unwrap();
        stream.extend_from_slice(&enc_buf[..n]);

        // 2) Exact MAX_FRAME all-special bytes
        let all_special: Vec<u8> = (0..MAX_FRAME)
            .map(|i| SPECIALS[i % SPECIALS.len()])
            .collect();
        let n = HdlcEncoder::encode(&all_special, &mut enc_buf).unwrap();
        stream.extend_from_slice(&enc_buf[..n]);

        // 3) MAX_FRAME + 1 overlong frame
        let over1: Vec<u8> = (0..MAX_FRAME + 1)
            .map(|i| (i as u8).wrapping_mul(31))
            .collect();
        let n = HdlcEncoder::encode(&over1, &mut enc_buf).unwrap();
        stream.extend_from_slice(&enc_buf[..n]);

        // 4) Explicit 0x7D at FCS boundary (payload length MAX_FRAME with crafted bytes
        //    and explicit escape sequences right before closing flag)
        if MAX_FRAME > 0 {
            for b in 0..=255u8 {
                let mut p = vec![b; MAX_FRAME];
                p[0] = b.wrapping_add(1);
                let n = HdlcEncoder::encode(&p, &mut enc_buf).unwrap();
                // Look for a frame where the last 4 bytes before closing 0x7E contain 0x7D (escaped FCS).
                if enc_buf[n.saturating_sub(5)..n - 1].contains(&HDLC_ESCAPE) {
                    stream.extend_from_slice(&enc_buf[..n]);
                    break;
                }
            }
        }

        // 5) Explicit FrameTooShort (1 byte), Aborted (0x7D 0x7E), and double-escape abort (0x7D 0x7D)
        stream.extend_from_slice(&[HDLC_FLAG, 0x42, HDLC_FLAG]);
        stream.extend_from_slice(&[HDLC_FLAG, 0x80, HDLC_ESCAPE, HDLC_FLAG]);
        stream.extend_from_slice(&[
            HDLC_FLAG,
            0x80,
            HDLC_ESCAPE,
            HDLC_ESCAPE,
            HDLC_ESCAPE,
            0x11,
            0x22,
            HDLC_FLAG,
        ]);

        // 6) Generate adversarial randomized corpus until >= min_wire_bytes.
        let mut payload = Vec::with_capacity(MAX_FRAME + 16);
        while stream.len() < min_wire_bytes {
            match rng.next_usize(10) {
                0 => {
                    // Empty frame
                    let n = HdlcEncoder::encode(&[], &mut enc_buf).unwrap();
                    stream.extend_from_slice(&enc_buf[..n]);
                }
                1 | 2 => {
                    // Valid frame (including exact MAX_FRAME) with mixed specials
                    let len = if MAX_FRAME == 0 {
                        0
                    } else {
                        rng.next_usize(MAX_FRAME + 1)
                    };
                    payload.clear();
                    for _ in 0..len {
                        if rng.next_usize(3) == 0 {
                            payload.push(SPECIALS[rng.next_usize(SPECIALS.len())]);
                        } else {
                            payload.push(rng.next_u8());
                        }
                    }
                    let n = HdlcEncoder::encode(&payload, &mut enc_buf).unwrap();
                    stream.extend_from_slice(&enc_buf[..n]);
                }
                3 => {
                    // All-special payload up to MAX_FRAME + 2
                    let len = rng.next_usize(MAX_FRAME + 3);
                    payload.clear();
                    for _ in 0..len {
                        payload.push(SPECIALS[rng.next_usize(SPECIALS.len())]);
                    }
                    let n = HdlcEncoder::encode(&payload, &mut enc_buf).unwrap();
                    stream.extend_from_slice(&enc_buf[..n]);
                }
                4 => {
                    // Single or multi bit-flip corrupted valid frame
                    let len = if MAX_FRAME == 0 {
                        0
                    } else {
                        rng.next_usize(MAX_FRAME + 1)
                    };
                    payload.clear();
                    for _ in 0..len {
                        payload.push(rng.next_u8());
                    }
                    let n = HdlcEncoder::encode(&payload, &mut enc_buf).unwrap();
                    if n > 2 {
                        let idx = 1 + rng.next_usize(n - 2);
                        enc_buf[idx] ^= 1u8 << rng.next_usize(8);
                    }
                    stream.extend_from_slice(&enc_buf[..n]);
                }
                5 => {
                    // Overlong frame (MAX_FRAME + 1 ..= MAX_FRAME + 12)
                    let len = MAX_FRAME + 1 + rng.next_usize(12);
                    payload.clear();
                    for _ in 0..len {
                        payload.push(rng.next_u8());
                    }
                    let n = HdlcEncoder::encode(&payload, &mut enc_buf).unwrap();
                    stream.extend_from_slice(&enc_buf[..n]);
                }
                6 => {
                    // Truncated frame (no closing flag) or 1-byte FrameTooShort
                    if rng.next_usize(2) == 0 {
                        stream.extend_from_slice(&[HDLC_FLAG, rng.next_u8() & 0x7C, HDLC_FLAG]);
                    } else {
                        let len = 1 + rng.next_usize(MAX_FRAME.max(4));
                        stream.push(HDLC_FLAG);
                        for _ in 0..len {
                            let b = rng.next_u8();
                            if b != HDLC_FLAG {
                                stream.push(b);
                            }
                        }
                    }
                }
                7 => {
                    // Escape abort: 0x7D followed immediately by 0x7E
                    let prefix_len = rng.next_usize(MAX_FRAME + 3);
                    stream.push(HDLC_FLAG);
                    for _ in 0..prefix_len {
                        let b = rng.next_u8();
                        if b != HDLC_FLAG && b != HDLC_ESCAPE {
                            stream.push(b);
                        }
                    }
                    stream.push(HDLC_ESCAPE);
                    stream.push(HDLC_FLAG);
                }
                8 => {
                    // Consecutive flags + raw garbage
                    let count = 1 + rng.next_usize(6);
                    stream.resize(stream.len() + count, HDLC_FLAG);
                }
                _ => {
                    // Pure random wire noise (including 0x7D and 0x7E)
                    let count = 1 + rng.next_usize(16);
                    for _ in 0..count {
                        stream.push(rng.next_u8());
                    }
                }
            }
        }
        // End with a closing flag so any trailing partial frame terminates deterministically.
        stream.push(HDLC_FLAG);

        // Reference 1: byte-by-byte feed_byte_mut.
        let mut ref_dec: HdlcDecoder<MAX_FRAME> = HdlcDecoder::new();
        let mut ref_events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
        for &b in &stream {
            match ref_dec.feed_byte_mut(b) {
                Ok(Some(frame)) => {
                    if let Some(first) = frame.first_mut() {
                        *first ^= 0x5A;
                    }
                    ref_events.push(Ok(frame.to_vec()));
                }
                Ok(None) => {}
                Err(e) => ref_events.push(Err(e)),
            }
        }

        // Implementation 2: single-shot feed_slice_mut.
        let mut full_dec: HdlcDecoder<MAX_FRAME> = HdlcDecoder::new();
        let mut full_events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
        full_dec.feed_slice_mut(&stream, |res| match res {
            Ok(frame) => {
                if let Some(first) = frame.first_mut() {
                    *first ^= 0x5A;
                }
                full_events.push(Ok(frame.to_vec()));
            }
            Err(e) => full_events.push(Err(e)),
        });
        assert_eq!(
            full_events, ref_events,
            "single-shot feed_slice_mut diverged from feed_byte_mut for MAX_FRAME={MAX_FRAME}"
        );

        // Implementation 3: randomly chunked feed_slice_mut (including 0-byte chunks and
        // deliberate splits right after 0x7D escape bytes).
        let mut chunk_dec: HdlcDecoder<MAX_FRAME> = HdlcDecoder::new();
        let mut chunk_events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
        let mut pos = 0usize;
        while pos < stream.len() {
            let mut chunk_len = if rng.next_usize(16) == 0 {
                0
            } else if rng.next_usize(4) == 0 {
                // Force split right after next 0x7D if one appears within 12 bytes.
                if let Some(rel) = stream[pos..(pos + 12).min(stream.len())]
                    .iter()
                    .position(|&b| b == HDLC_ESCAPE)
                {
                    rel + 1
                } else {
                    1 + rng.next_usize(19)
                }
            } else {
                1 + rng.next_usize(37)
            };
            chunk_len = chunk_len.min(stream.len() - pos);
            chunk_dec.feed_slice_mut(&stream[pos..pos + chunk_len], |res| match res {
                Ok(frame) => {
                    if let Some(first) = frame.first_mut() {
                        *first ^= 0x5A;
                    }
                    chunk_events.push(Ok(frame.to_vec()));
                }
                Err(e) => chunk_events.push(Err(e)),
            });
            pos += chunk_len;
        }
        assert_eq!(
            chunk_events, ref_events,
            "randomly chunked feed_slice_mut diverged from feed_byte_mut for MAX_FRAME={MAX_FRAME}"
        );

        // Ensure all event categories were actually exercised.
        assert!(ref_events.iter().any(|e| e.is_ok()));
        assert!(ref_events.contains(&Err(HdlcDecodeError::FrameOverflow)));
        assert!(ref_events.contains(&Err(HdlcDecodeError::Aborted)));
        assert!(ref_events.contains(&Err(HdlcDecodeError::FrameTooShort)));
        assert!(ref_events.contains(&Err(HdlcDecodeError::CrcMismatch)));

        stream.len()
    }

    #[test]
    fn adversarial_hdlc_byte_stream_differential_fuzzer() {
        let mut total_wire_bytes = 0usize;
        total_wire_bytes += run_hdlc_differential_fuzz::<0>(0x1001, 8_000);
        total_wire_bytes += run_hdlc_differential_fuzz::<1>(0x1002, 8_000);
        total_wire_bytes += run_hdlc_differential_fuzz::<2>(0x1003, 8_000);
        total_wire_bytes += run_hdlc_differential_fuzz::<7>(0x1004, 8_000);
        total_wire_bytes += run_hdlc_differential_fuzz::<8>(0x1005, 8_000);
        total_wire_bytes += run_hdlc_differential_fuzz::<16>(0x1006, 8_000);
        total_wire_bytes += run_hdlc_differential_fuzz::<64>(0x1007, 8_000);
        assert!(
            total_wire_bytes >= 50_000,
            "expected >= 50k wire bytes fuzzed, got {total_wire_bytes}"
        );
    }

    #[test]
    fn encode_slices_unaligned_swar_vs_tight_fallback_fuzzer() {
        const SPECIALS: [u8; 5] = [HDLC_FLAG, HDLC_ESCAPE, HDLC_XON, HDLC_XOFF, HDLC_SPECIAL];
        const CANARY: u8 = 0xA5;
        let mut rng = TestRng::new(0x5EED_CAFE_BEEF_1234);
        let mut payloads_tested = 0usize;

        for len in 0..=129usize {
            // 4 distinct patterns per length -> 130 * 4 = 520 payloads.
            for variant in 0..4usize {
                let src_align = rng.next_usize(8);
                let dst_align = rng.next_usize(8);
                let mut backing = vec![0x33u8; src_align + len + 16];
                let payload = &mut backing[src_align..src_align + len];

                match variant {
                    0 => {
                        // Pure unescaped bytes (exercises 8-byte SWAR fast-copy path maximally).
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b = 0x20 + ((i as u8) % 0x50);
                        }
                    }
                    1 => {
                        // All-special bytes (every byte escaped).
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b = SPECIALS[(i + len) % SPECIALS.len()];
                        }
                    }
                    2 => {
                        // Unescaped run with a single special byte at a varying offset.
                        for b in payload.iter_mut() {
                            *b = 0x41;
                        }
                        if len > 0 {
                            let pos = rng.next_usize(len);
                            payload[pos] = SPECIALS[rng.next_usize(SPECIALS.len())];
                        }
                    }
                    _ => {
                        // Random bytes with ~1/8 specials.
                        for b in payload.iter_mut() {
                            *b = if rng.next_usize(8) == 0 {
                                SPECIALS[rng.next_usize(SPECIALS.len())]
                            } else {
                                rng.next_u8()
                            };
                        }
                    }
                }

                let split_at = if len == 0 { 0 } else { rng.next_usize(len + 1) };
                let (first, second) = payload.split_at(split_at);
                let worst_case = 2 * len + 6;

                // 1. SWAR fast path: exact worst_case buffer + unaligned offset + trailing canaries.
                let mut fast_backing = vec![CANARY; dst_align + worst_case + 16];
                let fast_len = HdlcEncoder::encode_slices(
                    first,
                    second,
                    &mut fast_backing[dst_align..dst_align + worst_case],
                )
                .unwrap();
                assert!(fast_len <= worst_case);
                assert!(
                    fast_backing[..dst_align].iter().all(|&b| b == CANARY),
                    "leading canary corrupted on fast path (len={len}, variant={variant})"
                );
                assert!(
                    fast_backing[dst_align + fast_len..]
                        .iter()
                        .all(|&b| b == CANARY),
                    "trailing canary corrupted on fast path (len={len}, variant={variant})"
                );

                // 2. Tight-buffer fallback: exact encoded length + unaligned offset + canaries.
                let mut tight_backing = vec![CANARY; dst_align + fast_len + 16];
                let tight_len = HdlcEncoder::encode_slices(
                    first,
                    second,
                    &mut tight_backing[dst_align..dst_align + fast_len],
                )
                .unwrap();
                assert_eq!(tight_len, fast_len);
                assert_eq!(
                    &fast_backing[dst_align..dst_align + fast_len],
                    &tight_backing[dst_align..dst_align + tight_len],
                    "fast path vs tight fallback mismatch (len={len}, split_at={split_at})"
                );
                assert!(tight_backing[..dst_align].iter().all(|&b| b == CANARY));
                assert!(tight_backing[dst_align + tight_len..]
                    .iter()
                    .all(|&b| b == CANARY));

                // 3. Also test worst_case - 1 whenever fast_len < worst_case.
                if fast_len < worst_case {
                    let mut mid_backing = vec![CANARY; dst_align + worst_case + 8];
                    let mid_len = HdlcEncoder::encode_slices(
                        first,
                        second,
                        &mut mid_backing[dst_align..dst_align + worst_case - 1],
                    )
                    .unwrap();
                    assert_eq!(mid_len, fast_len);
                    assert_eq!(
                        &mid_backing[dst_align..dst_align + mid_len],
                        &fast_backing[dst_align..dst_align + fast_len]
                    );
                    assert!(mid_backing[dst_align + mid_len..]
                        .iter()
                        .all(|&b| b == CANARY));
                }

                // 4. Buffer 1 byte smaller than exact encoded length must fail without touching canaries.
                let mut small_backing = vec![CANARY; dst_align + fast_len + 8];
                assert_eq!(
                    HdlcEncoder::encode_slices(
                        first,
                        second,
                        &mut small_backing[dst_align..dst_align + fast_len - 1],
                    ),
                    Err(HdlcEncodeError::BufferTooSmall)
                );
                assert!(small_backing[..dst_align].iter().all(|&b| b == CANARY));
                assert!(small_backing[dst_align + fast_len - 1..]
                    .iter()
                    .all(|&b| b == CANARY));

                // 5. Round-trip decode verification.
                let mut dec: HdlcDecoder<129> = HdlcDecoder::new();
                let mut decoded = None;
                dec.feed_slice(&fast_backing[dst_align..dst_align + fast_len], |res| {
                    let f = res.expect("encoded frame must decode cleanly");
                    assert!(decoded.is_none());
                    decoded = Some(f.to_vec());
                });
                assert_eq!(decoded.as_deref(), Some(&*payload));

                payloads_tested += 1;
            }
        }
        assert!(payloads_tested >= 500);
    }

    #[test]
    fn double_escape_aborts_and_drains_until_next_flag() {
        let valid = [0x81, 0x02, 0xDE, 0xAD];
        let mut wire_valid = [0u8; 32];
        let nv = HdlcEncoder::encode(&valid, &mut wire_valid).unwrap();

        // Stream: [0x7E, 0x80, 0x7D, 0x7D, 0x7D, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x7E] + valid frame.
        // Note: MAX_FRAME = 4, and we append > MAX_FRAME + 2 garbage bytes after 0x7D 0x7D
        // to prove it drains cleanly without falsely reporting FrameOverflow or double-counting Aborted.
        let mut stream = vec![
            HDLC_FLAG,
            0x80,
            HDLC_ESCAPE,
            HDLC_ESCAPE,
            HDLC_ESCAPE,
            0xAA,
            0xBB,
            0xCC,
            0xDD,
            0xEE,
            0xFF,
            HDLC_FLAG,
        ];
        stream.extend_from_slice(&wire_valid[..nv]);

        // 1. Byte-by-byte feed_byte_mut.
        let mut byte_dec: HdlcDecoder<4> = HdlcDecoder::new();
        let mut byte_events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
        for &b in &stream {
            match byte_dec.feed_byte_mut(b) {
                Ok(Some(f)) => byte_events.push(Ok(f.to_vec())),
                Ok(None) => {}
                Err(e) => byte_events.push(Err(e)),
            }
        }
        assert_eq!(
            byte_events,
            vec![Err(HdlcDecodeError::Aborted), Ok(valid.to_vec())]
        );

        // 2. Single-shot feed_slice_mut.
        let mut slice_dec: HdlcDecoder<4> = HdlcDecoder::new();
        let mut slice_events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
        slice_dec.feed_slice_mut(&stream, |res| match res {
            Ok(f) => slice_events.push(Ok(f.to_vec())),
            Err(e) => slice_events.push(Err(e)),
        });
        assert_eq!(slice_events, byte_events);

        // 3. Chunked feed_slice_mut splitting right between the two 0x7D bytes (chunk size 1, 2, 3).
        for chunk_size in [1usize, 2, 3, 4] {
            let mut dec: HdlcDecoder<4> = HdlcDecoder::new();
            let mut events: Vec<Result<Vec<u8>, HdlcDecodeError>> = Vec::new();
            for chunk in stream.chunks(chunk_size) {
                dec.feed_slice_mut(chunk, |res| match res {
                    Ok(f) => events.push(Ok(f.to_vec())),
                    Err(e) => events.push(Err(e)),
                });
            }
            assert_eq!(events, byte_events, "chunk_size={chunk_size} mismatch");
        }
    }
}
