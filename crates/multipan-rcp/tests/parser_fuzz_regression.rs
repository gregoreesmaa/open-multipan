// SPDX-License-Identifier: MIT OR Apache-2.0
//! R3-6: Property-Based & Adversarial Fuzz-Style Parser Regression Suite (`multipan-rcp` & `ieee802154-core`).
//!
//! Uses a deterministic, zero-dependency `xorshift64` PRNG so CI is 100% reproducible and fast
//! (`< 2 s` total). Throws 10,000+ randomized, truncated, bit-flipped, length-mutated, and
//! boundary-value inputs at every public wire parser & RCP handler, asserting:
//! - Zero panics, zero integer overflows, zero OOB slices, zero infinite loops.
//! - Encode-decode roundtrip invariants on valid randomized inputs.
//! - Byte-by-byte vs chunked `HdlcDecoder` equivalence.

use ieee802154_core::aes_ccm::SecurityLevel;
use ieee802154_core::crc::ieee802154_fcs;
use ieee802154_core::frame::{
    build_frame, parse_frame, parse_frame_without_fcs_check, parse_header_prefix, Addr, AddrMode,
    AuxSecurityHeader, FrameBuilder, FrameControl, FrameType, FrameVersion, KeyIdentifier,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_rx, decode_stream_raw_tx, decode_uint21, encode_hdlc,
    encode_spinel_frame, encode_stream_raw_rx, encode_stream_raw_tx, encode_uint21, HdlcDecoder,
    Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp, StreamRawRxMeta, StreamRawTxMeta,
};
use multipan_rcp::{HalError, MatchAddr, MultipanRcp, RadioHal};

/// Deterministic zero-dependency xorshift64 PRNG.
#[derive(Clone, Copy)]
struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }

    #[inline]
    fn next_u16(&mut self) -> u16 {
        self.next_u64() as u16
    }

    #[inline]
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    #[inline]
    fn next_bool(&mut self) -> bool {
        (self.next_u64() & 1) != 0
    }

    #[inline]
    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.next_u8();
        }
    }

    fn rand_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len + 1);
        let mut v = vec![0u8; len];
        self.fill_bytes(&mut v);
        v
    }
}

struct FuzzRadioHal {
    now_us: u64,
    channel: u8,
    tx_power_dbm: i8,
}

impl FuzzRadioHal {
    fn new(now_us: u64) -> Self {
        Self {
            now_us,
            channel: 15,
            tx_power_dbm: 0,
        }
    }
}

impl RadioHal for FuzzRadioHal {
    fn now_us(&self) -> u64 {
        self.now_us
    }

    fn set_channel(&mut self, channel: u8) {
        self.channel = channel;
    }

    fn set_tx_power(&mut self, dbm: i8) {
        self.tx_power_dbm = dbm;
    }

    fn cca_clear(&mut self) -> bool {
        true
    }

    fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
        if frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        Ok(())
    }

    fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
        if frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        if tx_time_us < self.now_us {
            return Err(HalError::TxDeadlineMissed);
        }
        Ok(())
    }
}

fn append_valid_fcs(mut body: Vec<u8>) -> Vec<u8> {
    if body.len() > MAX_PSDU_LEN - 2 {
        body.truncate(MAX_PSDU_LEN - 2);
    }
    let fcs = ieee802154_fcs(&body);
    body.extend_from_slice(&fcs.to_le_bytes());
    body
}

fn mutate_bytes(rng: &mut XorShift64, src: &[u8]) -> Vec<u8> {
    let mut out = src.to_vec();
    match rng.gen_range(5) {
        0 => {
            if !out.is_empty() {
                let idx = rng.gen_range(out.len());
                out[idx] ^= 1u8 << rng.gen_range(8);
            }
        }
        1 => {
            if !out.is_empty() {
                let new_len = rng.gen_range(out.len());
                out.truncate(new_len);
            }
        }
        2 => {
            let extra = 1 + rng.gen_range(16);
            for _ in 0..extra {
                out.push(rng.next_u8());
            }
        }
        3 => {
            if !out.is_empty() {
                let flips = 1 + rng.gen_range(4);
                for _ in 0..flips {
                    let idx = rng.gen_range(out.len());
                    out[idx] = match rng.gen_range(3) {
                        0 => 0x00,
                        1 => 0xFF,
                        _ => rng.next_u8(),
                    };
                }
            }
        }
        _ => {
            if out.len() >= 2 {
                let idx = rng.gen_range(out.len());
                out.remove(idx);
            }
        }
    }
    out
}

#[test]
fn fuzz_ieee802154_parse_frame_roundtrip_and_adversarial() {
    let mut rng = XorShift64::new(0x4D50_5243_0001_0001);

    // 1. Boundary inputs
    let boundary: &[&[u8]] = &[
        &[],
        &[0x00],
        &[0xFF],
        &[0x00, 0x00],
        &[0xFF, 0xFF, 0xFF],
        &[0x41, 0x88, 0x00, 0x00, 0x00],
        &[0xFF; 127],
        &[0xFF; 128],
        &[0xFF; 160],
    ];
    for &b in boundary {
        let _ = parse_frame(b);
        let _ = parse_frame_without_fcs_check(b);
        let _ = parse_header_prefix(b);
    }

    // 2. 2,500 random & valid-FCS random PSDUs
    for i in 0..2_500 {
        let raw = if i % 2 == 0 {
            rng.rand_vec(140)
        } else {
            // Attach valid CRC-16 so parse_frame exercises full MHR/AuxSec/IE/MIC parsing!
            let body = rng.rand_vec(MAX_PSDU_LEN - 2);
            append_valid_fcs(body)
        };
        let _ = parse_frame(&raw);
        let _ = parse_frame_without_fcs_check(&raw);
        let _ = parse_header_prefix(&raw);
    }

    // 3. 1,000 valid random FrameBuilder -> build_frame -> parse_frame roundtrips + mutations
    let mut raw_buf = [0u8; MAX_PSDU_LEN];
    for iter in 0..1_000 {
        let frame_type = match rng.gen_range(4) {
            0 => FrameType::Beacon,
            1 => FrameType::Data,
            2 => FrameType::Ack,
            _ => FrameType::MacCommand,
        };
        let frame_version = match rng.gen_range(3) {
            0 => FrameVersion::Ieee2003,
            1 => FrameVersion::Ieee2006,
            _ => FrameVersion::Ieee2015,
        };
        let dst_addr_mode = match rng.gen_range(3) {
            0 => AddrMode::None,
            1 => AddrMode::Short,
            _ => AddrMode::Extended,
        };
        let src_addr_mode = match rng.gen_range(3) {
            0 => AddrMode::None,
            1 => AddrMode::Short,
            _ => AddrMode::Extended,
        };
        let pan_id_compression = rng.next_bool();
        let seq_num_suppression = frame_version == FrameVersion::Ieee2015 && rng.next_bool();
        let security_enabled = rng.next_bool();

        let dst_addr = match dst_addr_mode {
            AddrMode::None => Addr::None,
            AddrMode::Short => Addr::Short(rng.next_u16()),
            AddrMode::Extended => Addr::Extended(rng.next_u64()),
        };
        let src_addr = match src_addr_mode {
            AddrMode::None => Addr::None,
            AddrMode::Short => Addr::Short(rng.next_u16()),
            AddrMode::Extended => Addr::Extended(rng.next_u64()),
        };

        let aux_security = if security_enabled {
            let sec_level = match rng.gen_range(4) {
                0 => SecurityLevel::None,
                1 => SecurityLevel::Mic32,
                2 => SecurityLevel::EncMic32,
                _ => SecurityLevel::EncMic64,
            };
            let key_id = match rng.gen_range(4) {
                0 => KeyIdentifier::Implicit,
                1 => KeyIdentifier::KeyIndex(rng.next_u8()),
                2 => KeyIdentifier::KeySource4Index {
                    key_source: [rng.next_u8(), rng.next_u8(), rng.next_u8(), rng.next_u8()],
                    key_index: rng.next_u8(),
                },
                _ => KeyIdentifier::KeySource8Index {
                    key_source: [
                        rng.next_u8(),
                        rng.next_u8(),
                        rng.next_u8(),
                        rng.next_u8(),
                        rng.next_u8(),
                        rng.next_u8(),
                        rng.next_u8(),
                        rng.next_u8(),
                    ],
                    key_index: rng.next_u8(),
                },
            };
            Some(AuxSecurityHeader {
                sec_level,
                key_id,
                frame_counter: if frame_version == FrameVersion::Ieee2015 && rng.next_bool() {
                    None
                } else {
                    Some(rng.next_u32())
                },
                asn_in_nonce: false,
            })
        } else {
            None
        };

        let min_payload = aux_security.map_or(0, |a| a.sec_level.mic_len());
        let mut payload = rng.rand_vec(48);
        if payload.len() < min_payload {
            let extra = min_payload - payload.len();
            for _ in 0..extra {
                payload.push(rng.next_u8());
            }
        }
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type,
                security_enabled,
                frame_pending: rng.next_bool(),
                ack_request: rng.next_bool(),
                pan_id_compression,
                seq_num_suppression,
                ie_present: false,
                dst_addr_mode,
                frame_version,
                src_addr_mode,
            },
            seq_num: (!seq_num_suppression).then(|| rng.next_u8()),
            dst_pan_id: (dst_addr_mode != AddrMode::None).then(|| rng.next_u16()),
            dst_addr,
            src_pan_id: (src_addr_mode != AddrMode::None && !pan_id_compression)
                .then(|| rng.next_u16()),
            src_addr,
            aux_security,
            header_ies: &[],
            payload: &payload,
        };

        if let Ok(len) = build_frame(&fb, &mut raw_buf) {
            let parsed = parse_frame(&raw_buf[..len])
                .unwrap_or_else(|e| panic!("iter={iter} valid build_frame failed parse: {e:?}"));
            assert_eq!(parsed.prefix.fcf.frame_type, frame_type, "iter={iter}");
            assert_eq!(
                parsed.prefix.fcf.frame_version, frame_version,
                "iter={iter}"
            );
            assert_eq!(parsed.prefix.dst_addr, dst_addr, "iter={iter}");
            assert_eq!(parsed.prefix.src_addr, src_addr, "iter={iter}");
            assert_eq!(parsed.prefix.seq_num, fb.seq_num, "iter={iter}");

            // Mutated valid frame must never panic.
            let mutated = mutate_bytes(&mut rng, &raw_buf[..len]);
            let _ = parse_frame(&mutated);
            let _ = parse_frame_without_fcs_check(&mutated);
            let _ = parse_header_prefix(&mutated);
        }
    }
}

#[test]
fn fuzz_hdlc_decoder_byte_by_byte_and_chunked_equivalence() {
    let mut rng = XorShift64::new(0x4D50_5243_0002_0002);

    // 1. 1,500 valid random payloads (biased toward HDLC special bytes 0x7E, 0x7D, 0x11, 0x13, 0xF8)
    //    -> encode_hdlc -> decode byte-by-byte AND chunked -> exact roundtrip + equivalence!
    let special = [0x7Eu8, 0x7D, 0x11, 0x13, 0xF8];
    let mut wire = [0u8; 600];
    for iter in 0..1_500 {
        let len = rng.gen_range(220);
        let mut payload = vec![0u8; len];
        for b in payload.iter_mut() {
            *b = if rng.gen_range(4) == 0 {
                special[rng.gen_range(special.len())]
            } else {
                rng.next_u8()
            };
        }

        let n = encode_hdlc(&payload, &mut wire)
            .unwrap_or_else(|e| panic!("iter={iter} encode_hdlc failed: {e:?}"));
        let encoded = &wire[..n];

        // Byte-by-byte decode
        let mut dec_byte = HdlcDecoder::<256>::new();
        let mut out_byte: Vec<Vec<u8>> = Vec::new();
        for &b in encoded {
            if let Some(res) = dec_byte.push_byte(b) {
                out_byte.push(res.unwrap().to_vec());
            }
        }
        assert_eq!(out_byte.len(), 1, "iter={iter} expected 1 frame");
        assert_eq!(
            out_byte[0], payload,
            "iter={iter} byte-by-byte roundtrip mismatch"
        );

        // Random chunked decode
        let mut dec_chunk = HdlcDecoder::<256>::new();
        let mut out_chunk: Vec<Vec<u8>> = Vec::new();
        let mut pos = 0usize;
        while pos < encoded.len() {
            let step = (1 + rng.gen_range(23)).min(encoded.len() - pos);
            let mut rem = &encoded[pos..pos + step];
            while !rem.is_empty() {
                let (consumed, res) = dec_chunk.push_slice(rem);
                assert!(consumed > 0, "iter={iter} push_slice made zero progress!");
                if let Some(r) = res {
                    out_chunk.push(r.unwrap().to_vec());
                }
                rem = &rem[consumed..];
            }
            pos += step;
        }
        assert_eq!(
            out_chunk, out_byte,
            "iter={iter} chunked vs byte-by-byte mismatch"
        );
    }

    // 2. 1,500 adversarial random byte streams (including malformed escapes, overflows, flag storms)
    //    asserting zero panics, zero infinite loops, and exact byte-by-byte == chunked equivalence!
    let mut dec_b = HdlcDecoder::<64>::new();
    let mut dec_c = HdlcDecoder::<64>::new();
    for iter in 0..1_500 {
        let len = rng.gen_range(160);
        let mut stream = vec![0u8; len];
        for b in stream.iter_mut() {
            *b = match rng.gen_range(6) {
                0 => 0x7E,
                1 => 0x7D,
                2 => 0x5E,
                3 => 0x5D,
                _ => rng.next_u8(),
            };
        }

        let mut results_b: Vec<Result<Vec<u8>, _>> = Vec::new();
        for &b in &stream {
            if let Some(res) = dec_b.push_byte(b) {
                results_b.push(res.map(|s| s.to_vec()));
            }
        }

        let mut results_c: Vec<Result<Vec<u8>, _>> = Vec::new();
        let mut pos = 0usize;
        while pos < stream.len() {
            let step = (1 + rng.gen_range(19)).min(stream.len() - pos);
            let mut rem = &stream[pos..pos + step];
            while !rem.is_empty() {
                let (consumed, res) = dec_c.push_slice(rem);
                assert!(
                    consumed > 0,
                    "iter={iter} push_slice stalled on adversarial stream"
                );
                if let Some(r) = res {
                    results_c.push(r.map(|s| s.to_vec()));
                }
                rem = &rem[consumed..];
            }
            pos += step;
        }

        assert_eq!(
            results_c, results_b,
            "iter={iter} push_slice diverged from push_byte on adversarial stream"
        );
    }
}

#[test]
fn fuzz_spinel_frame_and_metadata_codecs_roundtrip_and_adversarial() {
    let mut rng = XorShift64::new(0x4D50_5243_0003_0003);

    // 1. uint21 boundary + 1,000 random roundtrips + 1,000 random decode_uint21 inputs
    let u21_boundaries = [0u32, 1, 127, 128, 16_383, 16_384, 0x1F_FFFF];
    let mut u21_buf = [0u8; 4];
    for &v in &u21_boundaries {
        let n = encode_uint21(v, &mut u21_buf).unwrap();
        let (dec, used) = decode_uint21(&u21_buf[..n]).unwrap();
        assert_eq!(dec, v);
        assert_eq!(used, n);
    }
    for _ in 0..1_000 {
        let v = rng.next_u32() & 0x1F_FFFF;
        let n = encode_uint21(v, &mut u21_buf).unwrap();
        let (dec, used) = decode_uint21(&u21_buf[..n]).unwrap();
        assert_eq!(dec, v);
        assert_eq!(used, n);

        let raw = rng.rand_vec(8);
        let _ = decode_uint21(&raw);
    }

    // 2. 2,000 pure random byte slices into decode_spinel_frame / decode_stream_raw_rx / decode_stream_raw_tx
    for _ in 0..2_000 {
        let raw = rng.rand_vec(180);
        let _ = decode_spinel_frame(&raw);
        let _ = decode_stream_raw_rx(&raw);
        let _ = decode_stream_raw_tx(&raw);
    }

    // 3. 1,000 valid random SpinelFrame + StreamRawRxMeta + StreamRawTxMeta roundtrips
    let all_props = [
        SpinelProp::LastStatus,
        SpinelProp::ProtocolVersion,
        SpinelProp::NcpVersion,
        SpinelProp::InterfaceType,
        SpinelProp::Caps,
        SpinelProp::HwAddr,
        SpinelProp::PhyEnabled,
        SpinelProp::PhyChan,
        SpinelProp::PhyChanSupported,
        SpinelProp::PhyCcaThreshold,
        SpinelProp::PhyTxPower,
        SpinelProp::PhyRssi,
        SpinelProp::PhyRxSensitivity,
        SpinelProp::PhyChanPreferred,
        SpinelProp::PhyRegionCode,
        SpinelProp::MacScanState,
        SpinelProp::MacScanMask,
        SpinelProp::MacScanPeriod,
        SpinelProp::Mac154Laddr,
        SpinelProp::Mac154Saddr,
        SpinelProp::Mac154PanId,
        SpinelProp::MacRawStreamEnabled,
        SpinelProp::MacPromiscuousMode,
        SpinelProp::MacRxOnWhenIdle,
        SpinelProp::MacRxAt,
        SpinelProp::MacSrcMatchEnabled,
        SpinelProp::MacSrcMatchShortEntries,
        SpinelProp::MacSrcMatchExtEntries,
        SpinelProp::RadioCaps,
        SpinelProp::StreamRaw,
        SpinelProp::RcpMacKey,
        SpinelProp::RcpMacFrameCounter,
        SpinelProp::RcpTimestamp,
        SpinelProp::RcpCslAccuracy,
        SpinelProp::RcpCslUncertainty,
        SpinelProp::RcpApiVersion,
        SpinelProp::RcpMinHostApiVersion,
        SpinelProp::MaxChildren,
        SpinelProp::ThreadCslPeriod,
        SpinelProp::ThreadCslTimeout,
        SpinelProp::ThreadCslChannel,
        SpinelProp::MacSecurityKey,
        SpinelProp::MacCslConfig,
        SpinelProp::MacCslWindowReserve,
        SpinelProp::StreamRawScheduled,
        SpinelProp::RcpEnableCsl,
        SpinelProp::RcpUpdateCslSampleTime,
        SpinelProp::Unknown(0x1234),
    ];
    let all_cmds = [
        SpinelCmd::Noop,
        SpinelCmd::Reset,
        SpinelCmd::PropValueGet,
        SpinelCmd::PropValueSet,
        SpinelCmd::PropValueInsert,
        SpinelCmd::PropValueRemove,
        SpinelCmd::PropValueIs,
        SpinelCmd::PropValueInserted,
        SpinelCmd::PropValueRemoved,
        SpinelCmd::SoftResetIid,
    ];
    let all_iids = [Iid::Thread, Iid::Zigbee, Iid::Control, Iid::Reserved];

    let mut sp_buf = [0u8; 320];
    for iter in 0..1_000 {
        let iid = all_iids[rng.gen_range(all_iids.len())];
        let tid = rng.gen_range(16) as u8;
        let cmd = all_cmds[rng.gen_range(all_cmds.len())];
        let prop = if cmd.has_prop() {
            Some(all_props[rng.gen_range(all_props.len())])
        } else {
            None
        };
        let payload = rng.rand_vec(128);
        let frame = SpinelFrame {
            header: SpinelHeader::new(iid, tid),
            cmd,
            prop,
            payload: &payload,
        };
        let n = encode_spinel_frame(&frame, &mut sp_buf).unwrap();
        let dec = decode_spinel_frame(&sp_buf[..n])
            .unwrap_or_else(|e| panic!("iter={iter} SpinelFrame roundtrip failed: {e:?}"));
        assert_eq!(dec, frame, "iter={iter}");

        // StreamRaw RX metadata roundtrip
        let rx_psdu = rng.rand_vec(127);
        let rx_meta = StreamRawRxMeta {
            rssi: rng.next_u8() as i8,
            noise_floor: rng.next_u8() as i8,
            flags: rng.next_u16(),
            channel: 11 + (rng.gen_range(16) as u8),
            lqi: rng.next_u8(),
            timestamp_us: rng.next_u64(),
            rx_error: rng.next_u8(),
            ack_key_id: rng.next_u8(),
            ack_frame_counter: rng.next_u32(),
        };
        let rx_n = encode_stream_raw_rx(&rx_psdu, &rx_meta, &mut sp_buf).unwrap();
        let (dec_psdu, dec_meta) = decode_stream_raw_rx(&sp_buf[..rx_n]).unwrap();
        assert_eq!(dec_psdu, rx_psdu.as_slice(), "iter={iter}");
        assert_eq!(dec_meta, rx_meta, "iter={iter}");

        // StreamRaw TX metadata roundtrip
        let tx_psdu = rng.rand_vec(127);
        let tx_meta = StreamRawTxMeta {
            channel: 11 + (rng.gen_range(16) as u8),
            max_csma_backoffs: rng.next_u8(),
            max_frame_retries: rng.next_u8(),
            csma_ca_enabled: rng.next_bool(),
            is_header_updated: rng.next_bool(),
            is_a_retransmit: rng.next_bool(),
            is_security_processed: rng.next_bool(),
            tx_delay_us: rng.next_u32(),
            tx_delay_base_time_us: rng.next_u32(),
        };
        let tx_n = encode_stream_raw_tx(&tx_psdu, &tx_meta, &mut sp_buf).unwrap();
        let (dec_tx_psdu, dec_tx_meta) = decode_stream_raw_tx(&sp_buf[..tx_n]).unwrap();
        assert_eq!(dec_tx_psdu, tx_psdu.as_slice(), "iter={iter}");
        assert_eq!(dec_tx_meta, tx_meta, "iter={iter}");
    }
}

#[test]
fn fuzz_multipan_rcp_handle_spinel_frame_all_properties() {
    let mut rng = XorShift64::new(0x4D50_5243_0004_0004);
    let mut rcp = MultipanRcp::new(FuzzRadioHal::new(10_000));

    // TEST-04: Seed an active Thread PAN + security key + OT metadata so StreamRaw
    // fuzzing exercises TX security stamping, AES-128-CCM*, and micro-hop paths.
    rcp.set_stream_raw_ot_metadata(Iid::Thread, true);
    {
        let tpan = rcp.pan_config_mut(Iid::Thread).unwrap();
        tpan.pan_id = 0xB18F;
        tpan.short_addr = 0x0400;
        tpan.ext_addr = 0xDEAD_BEEF_CAFE_0001;
        tpan.enabled = true;
        tpan.phy_enabled = true;
        tpan.security_key = Some([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        tpan.key_index = 1;
        tpan.frame_counter = 100;
    }

    // 1. 1,000 pure random raw bytes directly to handle_spinel_frame
    for _ in 0..1_000 {
        let raw = rng.rand_vec(180);
        let _ = rcp.handle_spinel_frame(&raw);
    }

    // 2. 2,500 structured Spinel envelopes across all properties (emphasis on MacSrcMatch*,
    //    RcpEnableCsl, StreamRaw, PhyChan, MacRxAt, RcpMacKey, etc.) with adversarial payloads
    let target_props = [
        SpinelProp::MacSrcMatchEnabled,
        SpinelProp::MacSrcMatchShortEntries,
        SpinelProp::MacSrcMatchExtEntries,
        SpinelProp::RcpEnableCsl,
        SpinelProp::RcpUpdateCslSampleTime,
        SpinelProp::StreamRaw,
        SpinelProp::StreamRawScheduled,
        SpinelProp::PhyChan,
        SpinelProp::MacRxAt,
        SpinelProp::RcpMacKey,
        SpinelProp::RcpMacFrameCounter,
        SpinelProp::RcpTimestamp,
        SpinelProp::MacSecurityKey,
        SpinelProp::MacCslConfig,
        SpinelProp::MacCslWindowReserve,
        SpinelProp::Mac154PanId,
        SpinelProp::Mac154Saddr,
        SpinelProp::Mac154Laddr,
        SpinelProp::PhyEnabled,
        SpinelProp::PhyTxPower,
        SpinelProp::MacRawStreamEnabled,
        SpinelProp::MacPromiscuousMode,
        SpinelProp::MacRxOnWhenIdle,
        SpinelProp::MacScanState,
        SpinelProp::MacScanMask,
        SpinelProp::MacScanPeriod,
        SpinelProp::ThreadCslPeriod,
        SpinelProp::ThreadCslTimeout,
        SpinelProp::ThreadCslChannel,
        SpinelProp::MaxChildren,
        SpinelProp::ProtocolVersion,
        SpinelProp::Caps,
        SpinelProp::RadioCaps,
        SpinelProp::Unknown(0x1FFF),
    ];
    let cmds = [
        SpinelCmd::PropValueGet,
        SpinelCmd::PropValueSet,
        SpinelCmd::PropValueInsert,
        SpinelCmd::PropValueRemove,
        SpinelCmd::Noop,
        SpinelCmd::Reset,
        SpinelCmd::SoftResetIid,
    ];
    let iids = [Iid::Thread, Iid::Zigbee, Iid::Control, Iid::Reserved];
    let mut sp_buf = [0u8; 320];

    for iter in 0..2_500 {
        let iid = iids[rng.gen_range(iids.len())];
        let tid = rng.gen_range(16) as u8;
        let cmd = cmds[rng.gen_range(cmds.len())];
        let prop = if cmd.has_prop() {
            Some(target_props[rng.gen_range(target_props.len())])
        } else {
            None
        };

        // Mix boundary lengths (0, 1, 2, 4, 8, 10, 12, 13, 16, 21) with random lengths up to 160
        let payload_len = match rng.gen_range(12) {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            4 => 8,
            5 => 10,
            6 => 12,
            7 => 13,
            8 => 16,
            9 => 21,
            _ => rng.gen_range(160),
        };
        let mut payload = vec![0u8; payload_len];
        rng.fill_bytes(&mut payload);

        let frame = SpinelFrame {
            header: SpinelHeader::new(iid, tid),
            cmd,
            prop,
            payload: &payload,
        };
        if let Ok(n) = encode_spinel_frame(&frame, &mut sp_buf) {
            let _ = rcp.handle_spinel_frame(&sp_buf[..n]);
        }

        if iter % 32 == 0 {
            rcp.hal_mut().now_us = rcp.hal().now_us.saturating_add(5_000);
            let _ = rcp.poll_tx();
        }
    }

    // 3. TEST-04: Dedicated StreamRaw TX fuzzer with seeded active Thread PAN + security key
    //    so malformed/mutated secured 2015 PSDUs exercise TX security & FC allocation without
    //    being wiped by random Reset/MacSecurityKey commands.
    let mut rcp_sec = MultipanRcp::new(FuzzRadioHal::new(100_000));
    rcp_sec.set_stream_raw_ot_metadata(Iid::Thread, true);
    {
        let tpan = rcp_sec.pan_config_mut(Iid::Thread).unwrap();
        tpan.pan_id = 0xB18F;
        tpan.short_addr = 0x0400;
        tpan.ext_addr = 0xDEAD_BEEF_CAFE_0001;
        tpan.enabled = true;
        tpan.phy_enabled = true;
        tpan.security_key = Some([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ]);
        tpan.key_index = 1;
        tpan.frame_counter = 100;
    }
    let mut seed_tx_psdu = [0u8; MAX_PSDU_LEN];
    let seed_tx_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x11),
            dst_pan_id: None,
            dst_addr: Addr::Extended(0x1122_3344_5566_7788),
            src_pan_id: None,
            src_addr: Addr::Extended(0xDEAD_BEEF_CAFE_0001),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(0),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"stream-raw-fuzz-seed",
        },
        &mut seed_tx_psdu,
    )
    .unwrap();
    let mut tx_pl_buf = [0u8; 256];
    let mut out_spinel = [0u8; 256];
    for iter in 0..1_000 {
        let psdu = match iter % 3 {
            0 => seed_tx_psdu[..seed_tx_len].to_vec(),
            1 => mutate_bytes(&mut rng, &seed_tx_psdu[..seed_tx_len]),
            _ => rng.rand_vec(MAX_PSDU_LEN),
        };
        let meta = StreamRawTxMeta {
            channel: if rng.next_bool() { 15 } else { rng.next_u8() },
            max_csma_backoffs: rng.gen_range(6) as u8,
            max_frame_retries: rng.gen_range(4) as u8,
            csma_ca_enabled: rng.next_bool(),
            is_header_updated: rng.next_bool(),
            is_a_retransmit: rng.next_bool(),
            is_security_processed: rng.next_bool(),
            tx_delay_us: if rng.gen_range(4) == 0 {
                rng.gen_range(50_000) as u32
            } else {
                0
            },
            tx_delay_base_time_us: rcp_sec.hal().now_us as u32,
        };
        if let Ok(pl_n) = encode_stream_raw_tx(&psdu, &meta, &mut tx_pl_buf) {
            let tid = (iter % 16) as u8;
            let frame = SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, tid),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::StreamRaw),
                payload: &tx_pl_buf[..pl_n],
            };
            if let Ok(sp_n) = encode_spinel_frame(&frame, &mut sp_buf) {
                let _ = rcp_sec.handle_spinel_frame(&sp_buf[..sp_n]);
            }
        }
        rcp_sec.hal_mut().now_us = rcp_sec.hal().now_us.saturating_add(10_000);
        let _ = rcp_sec.poll_tx_with_spinel(&mut out_spinel);
    }

    // Post-fuzz state-integrity assertions on both fuzzed RCP instances.
    for instance in [&mut rcp, &mut rcp_sec] {
        assert!(instance.pan_config(Iid::Thread).is_some());
        assert!(instance.pan_config(Iid::Zigbee).is_some());
        let get_ver = SpinelFrame {
            header: SpinelHeader::new(Iid::Thread, 7),
            cmd: SpinelCmd::PropValueGet,
            prop: Some(SpinelProp::ProtocolVersion),
            payload: &[],
        };
        let n = encode_spinel_frame(&get_ver, &mut sp_buf).unwrap();
        let resp = instance
            .handle_spinel_frame(&sp_buf[..n])
            .unwrap()
            .expect("ProtocolVersion query must still return PropValueIs after fuzzing");
        let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
        assert_eq!(dec.cmd, SpinelCmd::PropValueIs);
        assert_eq!(dec.prop, Some(SpinelProp::ProtocolVersion));
        assert_eq!(dec.header.iid, Iid::Thread);
        assert_eq!(dec.header.tid, 7);
    }
}

#[test]
fn fuzz_multipan_rcp_rx_header_prefix_and_frame_received_with_rssi() {
    let mut rng = XorShift64::new(0x4D50_5243_0005_0005);
    let mut rcp = MultipanRcp::new(FuzzRadioHal::new(100_000));

    let thread_key = [
        0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32,
        0x10,
    ];
    let coord_ext = 0xDEAD_BEEF_CAFE_0001u64;
    let child_ext = 0x1122_3344_5566_7788u64;

    // Configure both Thread (with security + CSL + src match) and Zigbee (with src match)
    {
        let tpan = rcp.pan_config_mut(Iid::Thread).unwrap();
        tpan.pan_id = 0xB18F;
        tpan.short_addr = 0x0400;
        tpan.ext_addr = coord_ext;
        tpan.enabled = true;
        tpan.src_match_enabled = true;
        tpan.security_key = Some(thread_key);
        tpan.key_index = 2;
        tpan.frame_counter = 100;
        tpan.csl_period = 3125;
        tpan.csl_phase_ref_us = 200_000;
    }
    {
        let zpan = rcp.pan_config_mut(Iid::Zigbee).unwrap();
        zpan.pan_id = 0x1234;
        zpan.short_addr = 0x0000;
        zpan.ext_addr = 0x0012_4B00_14A5_0001;
        zpan.enabled = true;
        zpan.src_match_enabled = true;
    }
    rcp.src_match_mut()
        .insert(Iid::Thread, 0xB18F, MatchAddr::Ext(child_ext))
        .unwrap();
    rcp.src_match_mut()
        .insert(Iid::Zigbee, 0x1234, MatchAddr::Short(0xABCD))
        .unwrap();

    // Build two valid seed frames (Thread 2015 secured + Zigbee 2006) to mutate as well
    let mut seed_thread = [0u8; MAX_PSDU_LEN];
    let seed_thread_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2015,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x33),
            dst_pan_id: None,
            dst_addr: Addr::Extended(coord_ext),
            src_pan_id: None,
            src_addr: Addr::Extended(child_ext),
            aux_security: Some(AuxSecurityHeader {
                sec_level: SecurityLevel::EncMic32,
                key_id: KeyIdentifier::KeyIndex(2),
                frame_counter: Some(55),
                asn_in_nonce: false,
            }),
            header_ies: &[],
            payload: b"thread-fuzz-seed",
        },
        &mut seed_thread,
    )
    .unwrap();

    let mut seed_zigbee = [0u8; MAX_PSDU_LEN];
    let seed_zigbee_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(0x44),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0xABCD),
            aux_security: None,
            header_ies: &[],
            payload: b"zigbee-fuzz-seed",
        },
        &mut seed_zigbee,
    )
    .unwrap();

    // 3,000 adversarial on_header_prefix + on_frame_received_with_rssi iterations
    let mut t_us: u64 = 100_000;
    for iter in 0..3_000 {
        let frame = match iter % 5 {
            0 => rng.rand_vec(140),
            1 => append_valid_fcs(rng.rand_vec(MAX_PSDU_LEN - 2)),
            2 => {
                let mut m = mutate_bytes(&mut rng, &seed_thread[..seed_thread_len]);
                if rng.next_bool() && m.len() >= 2 {
                    m.truncate(m.len() - 2);
                    m = append_valid_fcs(m);
                }
                m
            }
            3 => {
                let mut m = mutate_bytes(&mut rng, &seed_zigbee[..seed_zigbee_len]);
                if rng.next_bool() && m.len() >= 2 {
                    m.truncate(m.len() - 2);
                    m = append_valid_fcs(m);
                }
                m
            }
            _ => {
                // Exact valid Thread or Zigbee frame (tests repeated ACK/FC/CSL path)
                if rng.next_bool() {
                    seed_thread[..seed_thread_len].to_vec()
                } else {
                    seed_zigbee[..seed_zigbee_len].to_vec()
                }
            }
        };

        let rx_start_us = if iter % 250 == 0 {
            u64::MAX - rng.gen_range(5_000) as u64
        } else {
            t_us
        };
        let phr_len = match rng.gen_range(5) {
            0 => None,
            1 => Some(0),
            2 => Some(frame.len().min(MAX_PSDU_LEN)),
            3 => Some(MAX_PSDU_LEN),
            _ => Some(rng.gen_range(256)),
        };

        // Call BCMATCH on a random prefix of the frame
        if !frame.is_empty() && rng.gen_range(4) != 0 {
            let prefix_len = rng.gen_range(frame.len() + 1).min(32);
            let _ = rcp.on_header_prefix(&frame[..prefix_len], rx_start_us, phr_len);
        } else {
            let _ = rcp.on_header_prefix(&[], rx_start_us, phr_len);
        }

        let rx_end_us = rx_start_us.saturating_add(192 + (frame.len().min(127) as u64) * 32);
        rcp.hal_mut().now_us = rx_end_us;
        let rssi = rng.next_u8() as i8;
        let lqi = rng.next_u8();
        let _ = rcp.on_frame_received_with_rssi(&frame, rx_end_us, rssi, lqi);

        t_us = t_us.saturating_add(5_000);
    }

    // Post-fuzz state-integrity assertions.
    assert!(rcp.pan_config(Iid::Thread).is_some());
    assert!(rcp.pan_config(Iid::Zigbee).is_some());
    let mut sp_buf = [0u8; 64];
    let get_ver = SpinelFrame {
        header: SpinelHeader::new(Iid::Thread, 9),
        cmd: SpinelCmd::PropValueGet,
        prop: Some(SpinelProp::ProtocolVersion),
        payload: &[],
    };
    let n = encode_spinel_frame(&get_ver, &mut sp_buf).unwrap();
    let resp = rcp
        .handle_spinel_frame(&sp_buf[..n])
        .unwrap()
        .expect("ProtocolVersion query must still return PropValueIs after RX fuzzing");
    let dec = decode_spinel_frame(resp.as_bytes()).unwrap();
    assert_eq!(dec.cmd, SpinelCmd::PropValueIs);
    assert_eq!(dec.prop, Some(SpinelProp::ProtocolVersion));
    assert_eq!(dec.header.iid, Iid::Thread);
    assert_eq!(dec.header.tid, 9);
}
