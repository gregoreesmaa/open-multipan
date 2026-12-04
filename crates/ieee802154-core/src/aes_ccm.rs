//! Clean-room FIPS-197 AES-128 block cipher and IEEE 802.15.4 / RFC 3610 AES-128-CCM*.
//!
//! Supports all 8 IEEE 802.15.4 security levels (`0..=7`), MIC sizes 0/4/8/16 bytes,
//! and `L = 2` (13-byte nonces). Zero external dependencies, `#![no_std]`.

/// AES-128 forward S-box (FIPS-197 Section 5.1.1).
const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

/// AES-128 round constants (FIPS-197 Section 5.2).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// FIPS-197 AES-128 block cipher (encryption direction, sufficient for CCM*).
#[derive(Clone)]
pub struct Aes128 {
    round_keys: [[u32; 4]; 11],
}

impl core::fmt::Debug for Aes128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Aes128([REDACTED])")
    }
}

impl Drop for Aes128 {
    fn drop(&mut self) {
        for round in &mut self.round_keys {
            for word in round {
                // SAFETY: `word` is a valid, aligned mutable reference to a `u32` owned by `self`.
                unsafe {
                    core::ptr::write_volatile(word, 0);
                }
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

impl Aes128 {
    /// Expand a 128-bit key into 11 round keys (stored as little-endian column words).
    pub fn new(key: &[u8; 16]) -> Self {
        let mut round_keys = [[0u32; 4]; 11];
        round_keys[0] = [
            u32::from_le_bytes([key[0], key[1], key[2], key[3]]),
            u32::from_le_bytes([key[4], key[5], key[6], key[7]]),
            u32::from_le_bytes([key[8], key[9], key[10], key[11]]),
            u32::from_le_bytes([key[12], key[13], key[14], key[15]]),
        ];

        for round in 1..=10 {
            let prev = round_keys[round - 1];
            let p3 = prev[3].to_le_bytes();

            // RotWord + SubWord + Rcon on the last word of previous round key
            let t = u32::from_le_bytes([
                SBOX[p3[1] as usize] ^ RCON[round - 1],
                SBOX[p3[2] as usize],
                SBOX[p3[3] as usize],
                SBOX[p3[0] as usize],
            ]);

            let w0 = prev[0] ^ t;
            let w1 = prev[1] ^ w0;
            let w2 = prev[2] ^ w1;
            let w3 = prev[3] ^ w2;
            round_keys[round] = [w0, w1, w2, w3];
        }

        Self { round_keys }
    }

    /// Reconstruct the original 16-byte key from round key 0 without extra storage.
    pub fn raw_key(&self) -> [u8; 16] {
        let rk = &self.round_keys[0];
        let b0 = rk[0].to_le_bytes();
        let b1 = rk[1].to_le_bytes();
        let b2 = rk[2].to_le_bytes();
        let b3 = rk[3].to_le_bytes();
        [
            b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3],
            b3[0], b3[1], b3[2], b3[3],
        ]
    }

    /// Encrypt a single 16-byte block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let s = self.encrypt_state(bytes_to_state(block));
        *block = state_to_bytes(s);
    }

    /// Encrypt a single 128-bit state represented as 4 little-endian column words.
    ///
    /// Manually unrolled 10-round AES-128 with zero secret-dependent branches.
    #[inline]
    fn encrypt_state(&self, mut s: [u32; 4]) -> [u32; 4] {
        let rk = &self.round_keys;
        let k0 = &rk[0];
        s[0] ^= k0[0];
        s[1] ^= k0[1];
        s[2] ^= k0[2];
        s[3] ^= k0[3];

        macro_rules! aes_round {
            ($r:expr) => {{
                let t = sub_shift_rows(s);
                let k = &rk[$r];
                s = [
                    mix_column(t[0]) ^ k[0],
                    mix_column(t[1]) ^ k[1],
                    mix_column(t[2]) ^ k[2],
                    mix_column(t[3]) ^ k[3],
                ];
            }};
        }

        aes_round!(1);
        aes_round!(2);
        aes_round!(3);
        aes_round!(4);
        aes_round!(5);
        aes_round!(6);
        aes_round!(7);
        aes_round!(8);
        aes_round!(9);

        let t = sub_shift_rows(s);
        let k10 = &rk[10];
        [t[0] ^ k10[0], t[1] ^ k10[1], t[2] ^ k10[2], t[3] ^ k10[3]]
    }

    /// Encrypt two independent 128-bit states in lockstep, sharing `round_keys` loads
    /// and exposing instruction-level parallelism across manually unrolled rounds 1..=10.
    #[inline(never)]
    fn encrypt_two_states(&self, mut s0: [u32; 4], mut s1: [u32; 4]) -> ([u32; 4], [u32; 4]) {
        let rk = &self.round_keys;
        let k0 = &rk[0];
        s0 = [s0[0] ^ k0[0], s0[1] ^ k0[1], s0[2] ^ k0[2], s0[3] ^ k0[3]];
        s1 = [s1[0] ^ k0[0], s1[1] ^ k0[1], s1[2] ^ k0[2], s1[3] ^ k0[3]];

        macro_rules! aes_round2 {
            ($r:expr) => {{
                let k = &rk[$r];
                let t0 = sub_shift_rows(s0);
                s0 = [
                    mix_column(t0[0]) ^ k[0],
                    mix_column(t0[1]) ^ k[1],
                    mix_column(t0[2]) ^ k[2],
                    mix_column(t0[3]) ^ k[3],
                ];
                let t1 = sub_shift_rows(s1);
                s1 = [
                    mix_column(t1[0]) ^ k[0],
                    mix_column(t1[1]) ^ k[1],
                    mix_column(t1[2]) ^ k[2],
                    mix_column(t1[3]) ^ k[3],
                ];
            }};
        }

        aes_round2!(1);
        aes_round2!(2);
        aes_round2!(3);
        aes_round2!(4);
        aes_round2!(5);
        aes_round2!(6);
        aes_round2!(7);
        aes_round2!(8);
        aes_round2!(9);

        let k10 = &rk[10];
        let t0 = sub_shift_rows(s0);
        let t1 = sub_shift_rows(s1);
        (
            [
                t0[0] ^ k10[0],
                t0[1] ^ k10[1],
                t0[2] ^ k10[2],
                t0[3] ^ k10[3],
            ],
            [
                t1[0] ^ k10[0],
                t1[1] ^ k10[1],
                t1[2] ^ k10[2],
                t1[3] ^ k10[3],
            ],
        )
    }

    /// Encrypt and/or authenticate `payload` in place using this pre-expanded cipher.
    pub fn ccm_star_encrypt(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        sec_level: SecurityLevel,
        mic_out: &mut [u8],
    ) -> Result<usize, CcmError> {
        ccm_star_encrypt_with_cipher(self, nonce, aad, payload, sec_level, mic_out)
    }

    /// Decrypt and/or verify `payload` in place using this pre-expanded cipher.
    pub fn ccm_star_decrypt(
        &self,
        nonce: &[u8; 13],
        aad: &[u8],
        payload: &mut [u8],
        mic: &[u8],
        sec_level: SecurityLevel,
    ) -> Result<(), CcmError> {
        ccm_star_decrypt_with_cipher(self, nonce, aad, payload, mic, sec_level)
    }
}

/// Pack a 16-byte block into 4 little-endian column words.
#[inline(always)]
fn bytes_to_state(b: &[u8; 16]) -> [u32; 4] {
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

/// Unpack 4 little-endian column words into a 16-byte block.
#[inline(always)]
fn state_to_bytes(s: [u32; 4]) -> [u8; 16] {
    let b0 = s[0].to_le_bytes();
    let b1 = s[1].to_le_bytes();
    let b2 = s[2].to_le_bytes();
    let b3 = s[3].to_le_bytes();
    [
        b0[0], b0[1], b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3], b3[0],
        b3[1], b3[2], b3[3],
    ]
}

/// Fused `SubBytes` + `ShiftRows` constructing 4 little-endian column words
/// via direct shift/mask indexing into `SBOX`.
#[inline(always)]
fn sub_shift_rows(s: [u32; 4]) -> [u32; 4] {
    let s0 = s[0];
    let s1 = s[1];
    let s2 = s[2];
    let s3 = s[3];
    [
        (SBOX[(s0 & 0xFF) as usize] as u32)
            | ((SBOX[((s1 >> 8) & 0xFF) as usize] as u32) << 8)
            | ((SBOX[((s2 >> 16) & 0xFF) as usize] as u32) << 16)
            | ((SBOX[(s3 >> 24) as usize] as u32) << 24),
        (SBOX[(s1 & 0xFF) as usize] as u32)
            | ((SBOX[((s2 >> 8) & 0xFF) as usize] as u32) << 8)
            | ((SBOX[((s3 >> 16) & 0xFF) as usize] as u32) << 16)
            | ((SBOX[(s0 >> 24) as usize] as u32) << 24),
        (SBOX[(s2 & 0xFF) as usize] as u32)
            | ((SBOX[((s3 >> 8) & 0xFF) as usize] as u32) << 8)
            | ((SBOX[((s0 >> 16) & 0xFF) as usize] as u32) << 16)
            | ((SBOX[(s1 >> 24) as usize] as u32) << 24),
        (SBOX[(s3 & 0xFF) as usize] as u32)
            | ((SBOX[((s0 >> 8) & 0xFF) as usize] as u32) << 8)
            | ((SBOX[((s1 >> 16) & 0xFF) as usize] as u32) << 16)
            | ((SBOX[(s2 >> 24) as usize] as u32) << 24),
    ]
}

/// Branchless, constant-time 4-lane SWAR GF(2^8) multiplication by `x` (`0x02`).
#[inline(always)]
fn xtime_u32(x: u32) -> u32 {
    let hi = x & 0x8080_8080;
    ((x & 0x7F7F_7F7F) << 1) ^ ((hi >> 7) * 0x1b)
}

/// Branchless, constant-time 32-bit SWAR `MixColumns` for one little-endian column word.
#[inline(always)]
fn mix_column(c: u32) -> u32 {
    let d = c ^ c.rotate_right(8);
    xtime_u32(d) ^ c.rotate_right(8) ^ d.rotate_right(16)
}

/// IEEE 802.15.4-2015 security level (`0..=7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SecurityLevel {
    /// No encryption, no MIC.
    None = 0,
    /// No encryption, 32-bit (4-byte) MIC.
    Mic32 = 1,
    /// No encryption, 64-bit (8-byte) MIC.
    Mic64 = 2,
    /// No encryption, 128-bit (16-byte) MIC.
    Mic128 = 3,
    /// Encryption only, no MIC.
    Enc = 4,
    /// Encryption + 32-bit (4-byte) MIC (Thread / Zigbee default).
    EncMic32 = 5,
    /// Encryption + 64-bit (8-byte) MIC.
    EncMic64 = 6,
    /// Encryption + 128-bit (16-byte) MIC.
    EncMic128 = 7,
}

impl SecurityLevel {
    /// Decode a 3-bit security level (`0..=7`).
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::None),
            1 => Some(Self::Mic32),
            2 => Some(Self::Mic64),
            3 => Some(Self::Mic128),
            4 => Some(Self::Enc),
            5 => Some(Self::EncMic32),
            6 => Some(Self::EncMic64),
            7 => Some(Self::EncMic128),
            _ => None,
        }
    }

    /// Length of the Message Integrity Code (MIC) in bytes (`0`, `4`, `8`, or `16`).
    pub const fn mic_len(self) -> usize {
        match self {
            Self::None | Self::Enc => 0,
            Self::Mic32 | Self::EncMic32 => 4,
            Self::Mic64 | Self::EncMic64 => 8,
            Self::Mic128 | Self::EncMic128 => 16,
        }
    }

    /// Whether payload encryption is enabled.
    pub const fn is_encrypted(self) -> bool {
        (self as u8) >= 4
    }
}

/// Errors returned by CCM* operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CcmError {
    /// Output or MIC buffer is too small for the security level's MIC length.
    BufferTooSmall,
    /// Input data exceeds the `L = 2` (65535-byte) or AAD (`0xFEFF`-byte) limit.
    InputTooLong,
    /// MIC verification failed during decryption/authentication.
    AuthFailed,
}

impl core::fmt::Display for CcmError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BufferTooSmall => f.write_str("output or MIC buffer too small"),
            Self::InputTooLong => f.write_str("input exceeds CCM* length limit"),
            Self::AuthFailed => f.write_str("CCM* MIC authentication failed"),
        }
    }
}

impl core::error::Error for CcmError {}

/// Build an IEEE 802.15.4-2015 13-byte CCM* nonce (`L = 2`):
/// `source_ext_addr (8B BE) || frame_counter (4B BE) || sec_level (1B)`.
#[inline]
pub fn build_nonce(source_ext_addr: u64, frame_counter: u32, sec_level: SecurityLevel) -> [u8; 13] {
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&source_ext_addr.to_be_bytes());
    nonce[8..12].copy_from_slice(&frame_counter.to_be_bytes());
    nonce[12] = sec_level as u8;
    nonce
}

/// Validate `aad` and `payload` lengths against IEEE 802.15.4 CCM* (`L = 2`) limits
/// before any encryption/decryption or CBC-MAC work begins.
#[inline]
fn validate_lengths(
    aad_len: usize,
    payload_len: usize,
    sec_level: SecurityLevel,
) -> Result<(), CcmError> {
    if payload_len > u16::MAX as usize {
        return Err(CcmError::InputTooLong);
    }
    if !sec_level.is_encrypted() && sec_level.mic_len() > 0 {
        let total_aad = aad_len
            .checked_add(payload_len)
            .ok_or(CcmError::InputTooLong)?;
        if total_aad >= 0xFF00 {
            return Err(CcmError::InputTooLong);
        }
    } else if aad_len >= 0xFF00 {
        return Err(CcmError::InputTooLong);
    }
    Ok(())
}

/// Pre-pack `A_0 = [0x01, nonce[0..13], 0x00, 0x00]` into 4 little-endian column words.
#[inline(always)]
fn build_a_base(nonce: &[u8; 13]) -> [u32; 4] {
    [
        u32::from_le_bytes([0x01, nonce[0], nonce[1], nonce[2]]),
        u32::from_le_bytes([nonce[3], nonce[4], nonce[5], nonce[6]]),
        u32::from_le_bytes([nonce[7], nonce[8], nonce[9], nonce[10]]),
        u32::from_le_bytes([nonce[11], nonce[12], 0, 0]),
    ]
}

/// Construct `B_0 = [flags, nonce[0..13], msg_len_be]` directly from pre-packed `a_base`.
#[inline(always)]
fn build_b0(a_base: [u32; 4], has_aad: bool, mic_len: usize, msg_len: u16) -> [u32; 4] {
    // L = 2 => L' = L - 1 = 1
    let flags: u8 = (if has_aad { 0x40 } else { 0x00 })
        | (if mic_len > 0 {
            (((mic_len - 2) / 2) as u8) << 3
        } else {
            0
        })
        | 0x01;
    let ml = msg_len.to_be_bytes();
    let hi = ((ml[0] as u32) << 16) | ((ml[1] as u32) << 24);
    [
        (a_base[0] & 0xFFFF_FF00) | (flags as u32),
        a_base[1],
        a_base[2],
        a_base[3] | hi,
    ]
}

/// Construct counter block `A_counter` from pre-packed `a_base` (`L = 2`, big-endian counter).
#[inline(always)]
fn ctr_block(a_base: [u32; 4], counter: u16) -> [u32; 4] {
    let ctr_be = counter.to_be_bytes();
    let hi = ((ctr_be[0] as u32) << 16) | ((ctr_be[1] as u32) << 24);
    [a_base[0], a_base[1], a_base[2], a_base[3] | hi]
}

/// XOR a full 16-byte slice into a `[u32; 4]` CBC-MAC state.
#[inline(always)]
fn cbc_xor_block(state: &mut [u32; 4], chunk: &[u8]) {
    state[0] ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    state[1] ^= u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
    state[2] ^= u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
    state[3] ^= u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
}

/// XOR a partial (`< 16` byte) slice into a `[u32; 4]` CBC-MAC state starting at byte `offset`.
#[inline(always)]
fn cbc_xor_partial(state: &mut [u32; 4], offset: usize, data: &[u8]) {
    for (i, &b) in data.iter().enumerate() {
        let pos = offset + i;
        state[pos >> 2] ^= (b as u32) << ((pos & 3) * 8);
    }
}

/// Absorb non-empty single-slice `aad` (with 2-byte big-endian length prefix) into `cbc`,
/// leaving the **final** AAD block XORed into `cbc` but **not yet encrypted**, so the caller
/// can either encrypt it alone or pair it with `A_1` via `encrypt_two_states`.
#[inline]
fn cbc_absorb_aad_leave_last(aes: &Aes128, mut cbc: [u32; 4], aad: &[u8]) -> [u32; 4] {
    let la = (aad.len() as u16).to_be_bytes();
    if aad.len() >= 14 {
        let (first14, mut rest) = aad.split_at(14);
        cbc[0] ^= u32::from_le_bytes([la[0], la[1], first14[0], first14[1]]);
        cbc[1] ^= u32::from_le_bytes([first14[2], first14[3], first14[4], first14[5]]);
        cbc[2] ^= u32::from_le_bytes([first14[6], first14[7], first14[8], first14[9]]);
        cbc[3] ^= u32::from_le_bytes([first14[10], first14[11], first14[12], first14[13]]);
        if rest.is_empty() {
            return cbc;
        }
        cbc = aes.encrypt_state(cbc);
        while rest.len() > 16 {
            let (chunk, next) = rest.split_at(16);
            cbc_xor_block(&mut cbc, chunk);
            cbc = aes.encrypt_state(cbc);
            rest = next;
        }
        if rest.len() == 16 {
            cbc_xor_block(&mut cbc, rest);
        } else {
            cbc_xor_partial(&mut cbc, 0, rest);
        }
        cbc
    } else {
        cbc[0] ^= (la[0] as u32) | ((la[1] as u32) << 8);
        cbc_xor_partial(&mut cbc, 2, aad);
        cbc
    }
}

/// Absorb two concatenated AAD slices (`aad1 || aad2`, total > 0) with 2-byte big-endian length
/// prefix into `cbc`, encrypting all blocks including the final padded block.
fn cbc_absorb_two_aad(aes: &Aes128, mut cbc: [u32; 4], aad1: &[u8], aad2: &[u8]) -> [u32; 4] {
    let total_aad = aad1.len() + aad2.len();
    let la = (total_aad as u16).to_be_bytes();
    cbc[0] ^= (la[0] as u32) | ((la[1] as u32) << 8);
    let mut pos = 2usize;

    for mut data in [aad1, aad2] {
        if pos > 0 && !data.is_empty() {
            let take = (16 - pos).min(data.len());
            cbc_xor_partial(&mut cbc, pos, &data[..take]);
            pos += take;
            data = &data[take..];
            if pos == 16 {
                cbc = aes.encrypt_state(cbc);
                pos = 0;
            }
        }
        while data.len() >= 16 {
            let (chunk, rest) = data.split_at(16);
            cbc_xor_block(&mut cbc, chunk);
            cbc = aes.encrypt_state(cbc);
            data = rest;
        }
        if !data.is_empty() {
            cbc_xor_partial(&mut cbc, pos, data);
            pos += data.len();
        }
    }
    if pos > 0 {
        cbc = aes.encrypt_state(cbc);
    }
    cbc
}

/// Write `mic_len` (`4`, `8`, or `16`) bytes of `tag ^ s0` directly into `mic_out`.
#[inline(always)]
fn write_mic(tag: [u32; 4], s0: [u32; 4], mic_len: usize, mic_out: &mut [u8]) {
    match mic_len {
        4 => mic_out[..4].copy_from_slice(&(tag[0] ^ s0[0]).to_le_bytes()),
        8 => {
            mic_out[..4].copy_from_slice(&(tag[0] ^ s0[0]).to_le_bytes());
            mic_out[4..8].copy_from_slice(&(tag[1] ^ s0[1]).to_le_bytes());
        }
        16 => {
            mic_out[..4].copy_from_slice(&(tag[0] ^ s0[0]).to_le_bytes());
            mic_out[4..8].copy_from_slice(&(tag[1] ^ s0[1]).to_le_bytes());
            mic_out[8..12].copy_from_slice(&(tag[2] ^ s0[2]).to_le_bytes());
            mic_out[12..16].copy_from_slice(&(tag[3] ^ s0[3]).to_le_bytes());
        }
        _ => {}
    }
}

/// Constant-time verification of `mic_len` (`4`, `8`, or `16`) bytes of `tag ^ s0` against `mic`.
#[inline(always)]
fn verify_mic_ct(tag: [u32; 4], s0: [u32; 4], mic: &[u8]) -> bool {
    let diff = match mic.len() {
        4 => (tag[0] ^ s0[0]) ^ u32::from_le_bytes([mic[0], mic[1], mic[2], mic[3]]),
        8 => {
            ((tag[0] ^ s0[0]) ^ u32::from_le_bytes([mic[0], mic[1], mic[2], mic[3]]))
                | ((tag[1] ^ s0[1]) ^ u32::from_le_bytes([mic[4], mic[5], mic[6], mic[7]]))
        }
        16 => {
            ((tag[0] ^ s0[0]) ^ u32::from_le_bytes([mic[0], mic[1], mic[2], mic[3]]))
                | ((tag[1] ^ s0[1]) ^ u32::from_le_bytes([mic[4], mic[5], mic[6], mic[7]]))
                | ((tag[2] ^ s0[2]) ^ u32::from_le_bytes([mic[8], mic[9], mic[10], mic[11]]))
                | ((tag[3] ^ s0[3]) ^ u32::from_le_bytes([mic[12], mic[13], mic[14], mic[15]]))
        }
        _ => return false,
    };
    diff == 0
}

/// XOR a full 16-byte slice in place with 4 little-endian keystream words.
#[inline(always)]
fn xor_block_16(chunk: &mut [u8], ks: [u32; 4]) {
    let w0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ ks[0];
    let w1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]) ^ ks[1];
    let w2 = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]) ^ ks[2];
    let w3 = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]) ^ ks[3];
    chunk[0..4].copy_from_slice(&w0.to_le_bytes());
    chunk[4..8].copy_from_slice(&w1.to_le_bytes());
    chunk[8..12].copy_from_slice(&w2.to_le_bytes());
    chunk[12..16].copy_from_slice(&w3.to_le_bytes());
}

/// XOR a partial (`< 16` byte) slice in place with a keystream block.
#[inline(always)]
fn xor_block_partial(chunk: &mut [u8], ks: [u32; 4]) {
    let ks_bytes = state_to_bytes(ks);
    for (dst, &k) in chunk.iter_mut().zip(ks_bytes.iter()) {
        *dst ^= k;
    }
}

/// XOR `data` in place with AES-CTR keystream starting at `start_counter`, pairing
/// `(A_i, A_{i+1})` via `encrypt_two_states` whenever `remaining >= 17` bytes.
fn ctr_crypt_from(aes: &Aes128, a_base: [u32; 4], data: &mut [u8], mut counter: u16) {
    let mut offset = 0;
    let len = data.len();
    while len - offset >= 17 {
        let (ks0, ks1) = aes.encrypt_two_states(
            ctr_block(a_base, counter),
            ctr_block(a_base, counter.wrapping_add(1)),
        );
        xor_block_16(&mut data[offset..offset + 16], ks0);
        offset += 16;
        let rem = len - offset;
        if rem >= 16 {
            xor_block_16(&mut data[offset..offset + 16], ks1);
            offset += 16;
        } else {
            xor_block_partial(&mut data[offset..], ks1);
            offset = len;
        }
        counter = counter.wrapping_add(2);
    }
    if offset < len {
        let ks = aes.encrypt_state(ctr_block(a_base, counter));
        if len - offset == 16 {
            xor_block_16(&mut data[offset..offset + 16], ks);
        } else {
            xor_block_partial(&mut data[offset..], ks);
        }
    }
}

/// Encrypt and/or authenticate `payload` in place using a pre-expanded [`Aes128`] cipher
/// and IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// - For MIC-only levels (`Mic32`/`Mic64`/`Mic128`), `payload` is not modified and is
///   authenticated together with `aad` (`a = aad || payload`, `m = []`).
/// - For encryption levels (`Enc`/`EncMic*`), `aad` is authenticated and `payload` is
///   encrypted in place.
/// - Writes `sec_level.mic_len()` bytes into `mic_out` and returns the MIC length.
pub fn ccm_star_encrypt_with_cipher(
    aes: &Aes128,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    sec_level: SecurityLevel,
    mic_out: &mut [u8],
) -> Result<usize, CcmError> {
    validate_lengths(aad.len(), payload.len(), sec_level)?;
    let mic_len = sec_level.mic_len();
    if mic_out.len() < mic_len {
        return Err(CcmError::BufferTooSmall);
    }
    if sec_level == SecurityLevel::None {
        return Ok(0);
    }

    let a_base = build_a_base(nonce);

    // Hot path: EncMic* with non-empty payload — fuse CBC-MAC and CTR keystream
    // generation via lockstep `encrypt_two_states`, hiding all CTR blocks behind CBC-MAC.
    if sec_level.is_encrypted() && mic_len > 0 && !payload.is_empty() {
        let b0 = build_b0(a_base, !aad.is_empty(), mic_len, payload.len() as u16);
        let (mut cbc, s0) = aes.encrypt_two_states(b0, a_base);

        let mut ks = if !aad.is_empty() {
            cbc = cbc_absorb_aad_leave_last(aes, cbc, aad);
            let (next_cbc, ks1) = aes.encrypt_two_states(cbc, ctr_block(a_base, 1));
            cbc = next_cbc;
            ks1
        } else {
            aes.encrypt_state(ctr_block(a_base, 1))
        };

        let mut counter = 2u16;
        let mut rem = payload;
        while rem.len() > 16 {
            let (chunk, next_rem) = rem.split_at_mut(16);
            let p0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let p1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
            let p2 = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
            let p3 = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
            cbc[0] ^= p0;
            cbc[1] ^= p1;
            cbc[2] ^= p2;
            cbc[3] ^= p3;
            chunk[0..4].copy_from_slice(&(p0 ^ ks[0]).to_le_bytes());
            chunk[4..8].copy_from_slice(&(p1 ^ ks[1]).to_le_bytes());
            chunk[8..12].copy_from_slice(&(p2 ^ ks[2]).to_le_bytes());
            chunk[12..16].copy_from_slice(&(p3 ^ ks[3]).to_le_bytes());
            let (next_cbc, next_ks) = aes.encrypt_two_states(cbc, ctr_block(a_base, counter));
            cbc = next_cbc;
            ks = next_ks;
            counter = counter.wrapping_add(1);
            rem = next_rem;
        }
        if rem.len() == 16 {
            let p0 = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]);
            let p1 = u32::from_le_bytes([rem[4], rem[5], rem[6], rem[7]]);
            let p2 = u32::from_le_bytes([rem[8], rem[9], rem[10], rem[11]]);
            let p3 = u32::from_le_bytes([rem[12], rem[13], rem[14], rem[15]]);
            cbc[0] ^= p0;
            cbc[1] ^= p1;
            cbc[2] ^= p2;
            cbc[3] ^= p3;
            rem[0..4].copy_from_slice(&(p0 ^ ks[0]).to_le_bytes());
            rem[4..8].copy_from_slice(&(p1 ^ ks[1]).to_le_bytes());
            rem[8..12].copy_from_slice(&(p2 ^ ks[2]).to_le_bytes());
            rem[12..16].copy_from_slice(&(p3 ^ ks[3]).to_le_bytes());
        } else {
            let ks_bytes = state_to_bytes(ks);
            for (i, b) in rem.iter_mut().enumerate() {
                let pt = *b;
                cbc[i >> 2] ^= (pt as u32) << ((i & 3) * 8);
                *b = pt ^ ks_bytes[i];
            }
        }
        cbc = aes.encrypt_state(cbc);
        write_mic(cbc, s0, mic_len, mic_out);
        return Ok(mic_len);
    }

    // Authenticated without encrypted payload (EncMic* with empty payload, e.g. Thread Enh-Ack,
    // or MIC-only levels Mic32/Mic64/Mic128): pair (B_0, A_0) in lockstep.
    if mic_len > 0 {
        let has_aad = if sec_level.is_encrypted() {
            !aad.is_empty()
        } else {
            !aad.is_empty() || !payload.is_empty()
        };
        let b0 = build_b0(a_base, has_aad, mic_len, 0);
        let (mut cbc, s0) = aes.encrypt_two_states(b0, a_base);
        if sec_level.is_encrypted() {
            if !aad.is_empty() {
                cbc = cbc_absorb_aad_leave_last(aes, cbc, aad);
                cbc = aes.encrypt_state(cbc);
            }
        } else if has_aad {
            if payload.is_empty() {
                cbc = cbc_absorb_aad_leave_last(aes, cbc, aad);
                cbc = aes.encrypt_state(cbc);
            } else {
                cbc = cbc_absorb_two_aad(aes, cbc, aad, payload);
            }
        }
        write_mic(cbc, s0, mic_len, mic_out);
        return Ok(mic_len);
    }

    // Enc-only (no MIC).
    if sec_level.is_encrypted() && !payload.is_empty() {
        ctr_crypt_from(aes, a_base, payload, 1);
    }

    Ok(mic_len)
}

/// Encrypt and/or authenticate `payload` in place using IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// - For MIC-only levels (`Mic32`/`Mic64`/`Mic128`), `payload` is not modified and is
///   authenticated together with `aad` (`a = aad || payload`, `m = []`).
/// - For encryption levels (`Enc`/`EncMic*`), `aad` is authenticated and `payload` is
///   encrypted in place.
/// - Writes `sec_level.mic_len()` bytes into `mic_out` and returns the MIC length.
pub fn ccm_star_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    sec_level: SecurityLevel,
    mic_out: &mut [u8],
) -> Result<usize, CcmError> {
    validate_lengths(aad.len(), payload.len(), sec_level)?;
    let mic_len = sec_level.mic_len();
    if mic_out.len() < mic_len {
        return Err(CcmError::BufferTooSmall);
    }
    if sec_level == SecurityLevel::None {
        return Ok(0);
    }

    let aes = Aes128::new(key);
    ccm_star_encrypt_with_cipher(&aes, nonce, aad, payload, sec_level, mic_out)
}

/// Decrypt and/or verify `payload` in place using a pre-expanded [`Aes128`] cipher
/// and IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// Uses constant-time MIC comparison. On [`CcmError::AuthFailed`], any decrypted
/// bytes in `payload` are zeroed out so unauthenticated plaintext is never exposed.
pub fn ccm_star_decrypt_with_cipher(
    aes: &Aes128,
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic: &[u8],
    sec_level: SecurityLevel,
) -> Result<(), CcmError> {
    validate_lengths(aad.len(), payload.len(), sec_level)?;
    let mic_len = sec_level.mic_len();
    if mic.len() != mic_len {
        return Err(CcmError::AuthFailed);
    }
    if sec_level == SecurityLevel::None {
        return Ok(());
    }

    let a_base = build_a_base(nonce);

    // Hot path: EncMic* with non-empty payload — fuse CTR decryption and CBC-MAC
    // authentication via lockstep `encrypt_two_states`.
    if sec_level.is_encrypted() && mic_len > 0 && !payload.is_empty() {
        let b0 = build_b0(a_base, !aad.is_empty(), mic_len, payload.len() as u16);
        let (mut cbc, s0) = aes.encrypt_two_states(b0, a_base);

        let mut ks = if !aad.is_empty() {
            cbc = cbc_absorb_aad_leave_last(aes, cbc, aad);
            let (next_cbc, ks1) = aes.encrypt_two_states(cbc, ctr_block(a_base, 1));
            cbc = next_cbc;
            ks1
        } else {
            aes.encrypt_state(ctr_block(a_base, 1))
        };

        let mut counter = 2u16;
        let mut rem = &mut payload[..];
        while rem.len() > 16 {
            let (chunk, next_rem) = rem.split_at_mut(16);
            let pt0 = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ ks[0];
            let pt1 = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]) ^ ks[1];
            let pt2 = u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]) ^ ks[2];
            let pt3 = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]) ^ ks[3];
            cbc[0] ^= pt0;
            cbc[1] ^= pt1;
            cbc[2] ^= pt2;
            cbc[3] ^= pt3;
            chunk[0..4].copy_from_slice(&pt0.to_le_bytes());
            chunk[4..8].copy_from_slice(&pt1.to_le_bytes());
            chunk[8..12].copy_from_slice(&pt2.to_le_bytes());
            chunk[12..16].copy_from_slice(&pt3.to_le_bytes());
            let (next_cbc, next_ks) = aes.encrypt_two_states(cbc, ctr_block(a_base, counter));
            cbc = next_cbc;
            ks = next_ks;
            counter = counter.wrapping_add(1);
            rem = next_rem;
        }
        if rem.len() == 16 {
            let pt0 = u32::from_le_bytes([rem[0], rem[1], rem[2], rem[3]]) ^ ks[0];
            let pt1 = u32::from_le_bytes([rem[4], rem[5], rem[6], rem[7]]) ^ ks[1];
            let pt2 = u32::from_le_bytes([rem[8], rem[9], rem[10], rem[11]]) ^ ks[2];
            let pt3 = u32::from_le_bytes([rem[12], rem[13], rem[14], rem[15]]) ^ ks[3];
            cbc[0] ^= pt0;
            cbc[1] ^= pt1;
            cbc[2] ^= pt2;
            cbc[3] ^= pt3;
            rem[0..4].copy_from_slice(&pt0.to_le_bytes());
            rem[4..8].copy_from_slice(&pt1.to_le_bytes());
            rem[8..12].copy_from_slice(&pt2.to_le_bytes());
            rem[12..16].copy_from_slice(&pt3.to_le_bytes());
        } else {
            let ks_bytes = state_to_bytes(ks);
            for (i, b) in rem.iter_mut().enumerate() {
                let pt = *b ^ ks_bytes[i];
                cbc[i >> 2] ^= (pt as u32) << ((i & 3) * 8);
                *b = pt;
            }
        }
        cbc = aes.encrypt_state(cbc);
        if !verify_mic_ct(cbc, s0, mic) {
            for b in payload.iter_mut() {
                *b = 0;
            }
            return Err(CcmError::AuthFailed);
        }
        return Ok(());
    }

    if mic_len > 0 {
        let has_aad = if sec_level.is_encrypted() {
            !aad.is_empty()
        } else {
            !aad.is_empty() || !payload.is_empty()
        };
        let b0 = build_b0(a_base, has_aad, mic_len, 0);
        let (mut cbc, s0) = aes.encrypt_two_states(b0, a_base);
        if sec_level.is_encrypted() {
            if !aad.is_empty() {
                cbc = cbc_absorb_aad_leave_last(aes, cbc, aad);
                cbc = aes.encrypt_state(cbc);
            }
        } else if has_aad {
            if payload.is_empty() {
                cbc = cbc_absorb_aad_leave_last(aes, cbc, aad);
                cbc = aes.encrypt_state(cbc);
            } else {
                cbc = cbc_absorb_two_aad(aes, cbc, aad, payload);
            }
        }
        if !verify_mic_ct(cbc, s0, mic) {
            return Err(CcmError::AuthFailed);
        }
        return Ok(());
    }

    if sec_level.is_encrypted() && !payload.is_empty() {
        ctr_crypt_from(aes, a_base, payload, 1);
    }

    Ok(())
}

/// Decrypt and/or verify `payload` in place using IEEE 802.15.4 AES-128-CCM* (`L = 2`).
///
/// Uses constant-time MIC comparison. On [`CcmError::AuthFailed`], any decrypted
/// bytes in `payload` are zeroed out so unauthenticated plaintext is never exposed.
pub fn ccm_star_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    mic: &[u8],
    sec_level: SecurityLevel,
) -> Result<(), CcmError> {
    validate_lengths(aad.len(), payload.len(), sec_level)?;
    let mic_len = sec_level.mic_len();
    if mic.len() != mic_len {
        return Err(CcmError::AuthFailed);
    }
    if sec_level == SecurityLevel::None {
        return Ok(());
    }

    let aes = Aes128::new(key);
    ccm_star_decrypt_with_cipher(&aes, nonce, aad, payload, mic, sec_level)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips_197_appendix_c1_aes128() {
        let key: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let mut block: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let aes = Aes128::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(block, expected);
    }

    #[test]
    fn fips_197_appendix_b_aes128() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let mut block: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let expected: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        let aes = Aes128::new(&key);
        aes.encrypt_block(&mut block);
        assert_eq!(block, expected);
    }

    #[test]
    fn ieee802154_annex_c211_data_enc_only() {
        // IEEE 802.15.4-2015 Annex C.2.1.1 (Data frame, ENC-only, level 4)
        let key: [u8; 16] = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let nonce = build_nonce(0xacde_4800_0000_0001, 5, SecurityLevel::Enc);
        assert_eq!(
            nonce,
            [0xac, 0xde, 0x48, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x05, 0x04]
        );
        let aad = [
            0x69, 0xdc, 0x84, 0x21, 0x43, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0x01,
            0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0x04, 0x05, 0x00, 0x00, 0x00,
        ];
        let mut payload = [0x61, 0x62, 0x63, 0x64];
        let mut mic = [0u8; 0];

        let mic_len = ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut payload,
            SecurityLevel::Enc,
            &mut mic,
        )
        .unwrap();
        assert_eq!(mic_len, 0);
        assert_eq!(payload, [0xd4, 0x3e, 0x02, 0x2b]);

        ccm_star_decrypt(&key, &nonce, &aad, &mut payload, &[], SecurityLevel::Enc).unwrap();
        assert_eq!(payload, [0x61, 0x62, 0x63, 0x64]);
    }

    #[test]
    fn ieee802154_annex_c221_beacon_mic64() {
        // IEEE 802.15.4-2015 Annex C.2.2.1 (Beacon frame, MIC-64, level 2)
        let key: [u8; 16] = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let nonce = build_nonce(0xacde_4800_0000_0001, 5, SecurityLevel::Mic64);
        let aad = [
            0x08, 0xd0, 0x84, 0x21, 0x43, 0x01, 0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0x02,
            0x05, 0x00, 0x00, 0x00,
        ];
        let mut payload = [0x55, 0xcf, 0x00, 0x00, 0x51, 0x52, 0x53, 0x54];
        let mut mic = [0u8; 8];

        let mic_len = ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut payload,
            SecurityLevel::Mic64,
            &mut mic,
        )
        .unwrap();
        assert_eq!(mic_len, 8);
        assert_eq!(payload, [0x55, 0xcf, 0x00, 0x00, 0x51, 0x52, 0x53, 0x54]);
        assert_eq!(mic, [0x22, 0x3b, 0xc1, 0xec, 0x84, 0x1a, 0xb5, 0x53]);

        // Verify valid MIC
        ccm_star_decrypt(&key, &nonce, &aad, &mut payload, &mic, SecurityLevel::Mic64).unwrap();

        // Tamper 1 bit in payload -> AuthFailed
        payload[0] ^= 0x01;
        assert_eq!(
            ccm_star_decrypt(&key, &nonce, &aad, &mut payload, &mic, SecurityLevel::Mic64),
            Err(CcmError::AuthFailed)
        );
    }

    #[test]
    fn ieee802154_annex_c231_command_enc_mic64() {
        // IEEE 802.15.4-2015 Annex C.2.3.1 (MAC Command frame, ENC-MIC-64, level 6)
        let key: [u8; 16] = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd,
            0xce, 0xcf,
        ];
        let nonce = build_nonce(0xacde_4800_0000_0001, 5, SecurityLevel::EncMic64);
        let aad = [
            0x2b, 0xdc, 0x84, 0x21, 0x43, 0x02, 0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0xff,
            0xff, 0x01, 0x00, 0x00, 0x00, 0x00, 0x48, 0xde, 0xac, 0x06, 0x05, 0x00, 0x00, 0x00,
            0x01,
        ];
        let mut payload = [0xce];
        let mut mic = [0u8; 8];

        let mic_len = ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut payload,
            SecurityLevel::EncMic64,
            &mut mic,
        )
        .unwrap();
        assert_eq!(mic_len, 8);
        assert_eq!(payload, [0xd8]);
        assert_eq!(mic, [0x4f, 0xde, 0x52, 0x90, 0x61, 0xf9, 0xc6, 0xf1]);

        ccm_star_decrypt(
            &key,
            &nonce,
            &aad,
            &mut payload,
            &mic,
            SecurityLevel::EncMic64,
        )
        .unwrap();
        assert_eq!(payload, [0xce]);
    }

    #[test]
    fn ccm_star_all_levels_roundtrip_and_tamper_rejection() {
        let key = [0x5a; 16];
        let aad = b"ieee802154-header-bytes";
        let orig = *b"zigbee-and-thread-multipan-payload-data!";

        for level_raw in 0u8..=7 {
            let level = SecurityLevel::from_u8(level_raw).unwrap();
            let nonce = build_nonce(0x0012_4b00_1234_5678, 0x0000_1234, level);
            let mut buf = orig;
            let mut mic = [0u8; 16];

            let mic_len = ccm_star_encrypt(&key, &nonce, aad, &mut buf, level, &mut mic).unwrap();
            assert_eq!(mic_len, level.mic_len());

            if level.is_encrypted() {
                assert_ne!(buf, orig);
            } else {
                assert_eq!(buf, orig);
            }

            // Tamper rejection when MIC is present
            if mic_len > 0 {
                let mut bad_buf = buf;
                bad_buf[0] ^= 0x01;
                assert_eq!(
                    ccm_star_decrypt(&key, &nonce, aad, &mut bad_buf, &mic[..mic_len], level),
                    Err(CcmError::AuthFailed)
                );
                if level.is_encrypted() {
                    // Must zero out unauthenticated plaintext
                    assert!(bad_buf.iter().all(|&b| b == 0));
                }

                let mut bad_mic = mic;
                bad_mic[mic_len - 1] ^= 0x80;
                let mut copy = buf;
                assert_eq!(
                    ccm_star_decrypt(&key, &nonce, aad, &mut copy, &bad_mic[..mic_len], level),
                    Err(CcmError::AuthFailed)
                );

                let mut bad_aad = *aad;
                bad_aad[0] ^= 0x04;
                let mut copy2 = buf;
                assert_eq!(
                    ccm_star_decrypt(&key, &nonce, &bad_aad, &mut copy2, &mic[..mic_len], level),
                    Err(CcmError::AuthFailed)
                );
            }

            // Valid decrypt
            ccm_star_decrypt(&key, &nonce, aad, &mut buf, &mic[..mic_len], level).unwrap();
            assert_eq!(buf, orig);
        }
    }

    #[test]
    fn ccm_star_rejects_oversized_inputs_before_ctr_crypt() {
        extern crate alloc;
        use alloc::vec;

        let key = [0x42u8; 16];
        let nonce = build_nonce(0x0012_4b00_0000_0001, 1, SecurityLevel::Enc);

        // SecurityLevel::Enc must reject payload > u16::MAX (prevents u16 counter wrap)
        // and leave payload completely untouched.
        let mut big_payload = vec![0xA5u8; u16::MAX as usize + 1];
        let mut empty_mic = [];
        assert_eq!(
            ccm_star_encrypt(
                &key,
                &nonce,
                &[],
                &mut big_payload,
                SecurityLevel::Enc,
                &mut empty_mic,
            ),
            Err(CcmError::InputTooLong)
        );
        assert!(big_payload.iter().all(|&b| b == 0xA5));

        assert_eq!(
            ccm_star_decrypt(&key, &nonce, &[], &mut big_payload, &[], SecurityLevel::Enc),
            Err(CcmError::InputTooLong)
        );
        assert!(big_payload.iter().all(|&b| b == 0xA5));

        // SecurityLevel::EncMic32 decrypt with oversized AAD must fail BEFORE ctr_crypt
        // so ciphertext is never decrypted into plaintext on InputTooLong.
        let big_aad = vec![0x11u8; 0xFF00];
        let mut ct = [0xDE, 0xAD, 0xBE, 0xEF];
        let mic = [0u8; 4];
        assert_eq!(
            ccm_star_decrypt(
                &key,
                &nonce,
                &big_aad,
                &mut ct,
                &mic,
                SecurityLevel::EncMic32,
            ),
            Err(CcmError::InputTooLong)
        );
        assert_eq!(ct, [0xDE, 0xAD, 0xBE, 0xEF]);

        // MIC-only level with aad.len() + payload.len() >= 0xFF00 must return InputTooLong.
        let half_aad = vec![0x22u8; 0x8000];
        let mut half_payload = vec![0x33u8; 0x7F00];
        let mut mic_out = [0u8; 4];
        assert_eq!(
            ccm_star_encrypt(
                &key,
                &nonce,
                &half_aad,
                &mut half_payload,
                SecurityLevel::Mic32,
                &mut mic_out,
            ),
            Err(CcmError::InputTooLong)
        );
    }

    #[test]
    fn aes128_raw_key_and_preexpanded_ccm_star_parity() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let aes = Aes128::new(&key);
        assert_eq!(aes.raw_key(), key);

        // Exercise multi-block AAD + multi-block payload to cover CbcMac fast-path and ctr_crypt loop.
        let aad = [0xA1u8; 37];
        let orig = [0x5Cu8; 53];
        let nonce = build_nonce(0x0102_0304_0506_0708, 0xDEAD_BEEF, SecurityLevel::EncMic128);

        let mut ct_free = orig;
        let mut mic_free = [0u8; 16];
        let n_free = ccm_star_encrypt(
            &key,
            &nonce,
            &aad,
            &mut ct_free,
            SecurityLevel::EncMic128,
            &mut mic_free,
        )
        .unwrap();

        let mut ct_method = orig;
        let mut mic_method = [0u8; 16];
        let n_method = aes
            .ccm_star_encrypt(
                &nonce,
                &aad,
                &mut ct_method,
                SecurityLevel::EncMic128,
                &mut mic_method,
            )
            .unwrap();

        assert_eq!(n_free, 16);
        assert_eq!(n_method, 16);
        assert_eq!(ct_method, ct_free);
        assert_eq!(mic_method, mic_free);

        aes.ccm_star_decrypt(
            &nonce,
            &aad,
            &mut ct_method,
            &mic_method,
            SecurityLevel::EncMic128,
        )
        .unwrap();
        assert_eq!(ct_method, orig);
    }

    #[test]
    fn encrypt_two_states_matches_single_and_multiblock_ccm_star_parity() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let aes = Aes128::new(&key);

        let mut b0: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let mut b1: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];

        let (o0, o1) = aes.encrypt_two_states(bytes_to_state(&b0), bytes_to_state(&b1));
        aes.encrypt_block(&mut b0);
        aes.encrypt_block(&mut b1);
        assert_eq!(state_to_bytes(o0), b0);
        assert_eq!(state_to_bytes(o1), b1);

        // Multi-block (>32B) and boundary-length CCM* roundtrip parity against single-block CTR.
        let aad = [0x3Au8; 29];
        let mut full_plain = [0u8; 73];
        for (i, b) in full_plain.iter_mut().enumerate() {
            *b = ((i * 37 + 11) & 0xFF) as u8;
        }

        for &len in &[0usize, 1, 15, 16, 17, 31, 32, 33, 48, 49, 64, 65, 73] {
            for level in [
                SecurityLevel::Enc,
                SecurityLevel::EncMic32,
                SecurityLevel::EncMic64,
                SecurityLevel::EncMic128,
                SecurityLevel::Mic32,
            ] {
                let nonce = build_nonce(0xAABB_CCDD_EEFF_0011, 0x1234_5678, level);
                let mut buf = [0u8; 73];
                buf[..len].copy_from_slice(&full_plain[..len]);
                let mut mic = [0u8; 16];

                let mic_len = aes
                    .ccm_star_encrypt(&nonce, &aad, &mut buf[..len], level, &mut mic)
                    .unwrap();
                assert_eq!(mic_len, level.mic_len());

                // Verify ciphertext matches reference single-block AES-CTR keystream.
                if level.is_encrypted() {
                    let mut ref_ct = [0u8; 73];
                    ref_ct[..len].copy_from_slice(&full_plain[..len]);
                    let mut counter: u16 = 1;
                    let mut off = 0;
                    while off < len {
                        let mut ctr = [0u8; 16];
                        ctr[0] = 0x01;
                        ctr[1..14].copy_from_slice(&nonce);
                        ctr[14..16].copy_from_slice(&counter.to_be_bytes());
                        aes.encrypt_block(&mut ctr);
                        let take = (len - off).min(16);
                        for j in 0..take {
                            ref_ct[off + j] ^= ctr[j];
                        }
                        off += take;
                        counter = counter.wrapping_add(1);
                    }
                    assert_eq!(&buf[..len], &ref_ct[..len]);
                }

                aes.ccm_star_decrypt(&nonce, &aad, &mut buf[..len], &mic[..mic_len], level)
                    .unwrap();
                assert_eq!(&buf[..len], &full_plain[..len]);
            }
        }
    }
}
