// SPDX-License-Identifier: MIT OR Apache-2.0
//! Real-world USB/UART host-link fault injection and recovery integration tests
//! for `DualCdcBridge`.
//!
//! Covers:
//! 1. Linux `ModemManager` AT probe garbage + rapid DTR flap storms on Zigbee
//!    while Thread sustains continuous bidirectional Spinel traffic.
//! 2. Internal radio->bridge UART byte drops, bit-flips, and truncated frames
//!    interleaved with valid Thread (IID 0) and Zigbee (IID 1) frames.
//! 3. Zigbee host USB suspend/resume backpressure (`HighWater`/`Full` RX stall
//!    and `should_nak_usb_out` TX backpressure) isolating Thread.
//! 4. Exact 64-byte USB Full-Speed packet slicing across `0x7D` escape octets
//!    and mid-escape `SIGKILL` (`on_host_disconnect`) recovery.

use esp32s3_bridge::{
    BackpressureState, DualCdcBridge, HdlcDecoder, HdlcEncoder, HostPort, SchedulerConfig,
    HDLC_ESCAPE, SPINEL_HEADER_FLAG,
};

/// Fast deterministic PRNG (xorshift64*) with zero external dependencies.
struct Rng(u64);

impl Rng {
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
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    #[inline]
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

/// Builds a deterministic Spinel `PROP_VALUE_IS` payload for `iid` and `seq`.
fn build_spinel_payload(iid: u8, seq: u32, tag: u8, len: usize) -> Vec<u8> {
    assert!(len >= 7, "payload length must be at least 7 bytes");
    const SPECIALS: [u8; 5] = [0x7E, 0x7D, 0x11, 0x13, 0xF8];

    let mut out = vec![0u8; len];
    let tid = ((seq & 0x0E) as u8) | 0x01; // non-zero TID in 1..=15
    out[0] = SPINEL_HEADER_FLAG | ((iid & 0x03) << 4) | tid;
    out[1] = 0x06; // PROP_VALUE_IS (non-reset command)
    out[2] = tag;
    out[3..7].copy_from_slice(&seq.to_le_bytes());

    let mut mix = (seq as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(tag);
    for (i, slot) in out[7..].iter_mut().enumerate() {
        mix = mix
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let b = (mix >> 32) as u8;
        *slot = if (i & 3) == 0 {
            SPECIALS[(b as usize) % SPECIALS.len()]
        } else {
            b
        };
    }
    out
}

/// HDLC-encodes a Spinel payload into a newly allocated wire buffer.
fn encode_hdlc(payload: &[u8]) -> Vec<u8> {
    let mut wire = vec![0u8; payload.len() * 2 + 8];
    let n = HdlcEncoder::encode(payload, &mut wire).expect("HDLC encode must succeed");
    wire.truncate(n);
    wire
}

/// Decodes an HDLC-encoded buffer that must contain exactly one valid frame.
fn decode_single_hdlc<const MAX_FRAME: usize>(
    dec: &mut HdlcDecoder<MAX_FRAME>,
    wire: &[u8],
) -> Vec<u8> {
    let mut frame_out = None;
    dec.feed_slice(wire, |res| {
        let frame = res.expect("HDLC frame must decode without error");
        assert!(frame_out.is_none(), "expected exactly 1 HDLC frame");
        frame_out = Some(frame.to_vec());
    });
    frame_out.expect("expected 1 decoded HDLC frame")
}

/// Builds a valid Spinel payload (len in `64..=128`) whose HDLC-encoded wire form
/// has `HDLC_ESCAPE` (`0x7D`) at exact byte index `63` (the final byte of the
/// first 64-byte USB Full-Speed packet).
fn build_mid_escape_64b_frame(iid: u8, seq: u32, tag: u8) -> (Vec<u8>, Vec<u8>) {
    // Bytes 0..7 are header + tag + seq (none of bytes 0..3 need escaping if tag != special;
    // seq bytes might need escaping). Fill with non-escaped bytes `0x41` ('A') up to a
    // tunable prefix length, then place `0x7E` so its escape prefix `0x7D` lands at wire[63].
    for prefix_fill in 40..64 {
        let mut payload = Vec::with_capacity(prefix_fill + 32);
        let tid = ((seq & 0x0E) as u8) | 0x01;
        payload.push(SPINEL_HEADER_FLAG | ((iid & 0x03) << 4) | tid);
        payload.push(0x06);
        payload.push(tag);
        payload.extend_from_slice(&seq.to_le_bytes());
        payload.resize(prefix_fill, 0x41);
        // Trigger an escape sequence (`0x7D 0x5E`) and follow with more payload + specials.
        payload.push(0x7E);
        payload.extend_from_slice(&[0x7D, 0x11, 0x13, 0xF8, 0xAA, 0xBB, 0xCC, 0xDD]);
        payload.extend_from_slice(&[0x55; 20]);

        let wire = encode_hdlc(&payload);
        if wire.len() > 70 && wire[63] == HDLC_ESCAPE {
            return (payload, wire);
        }
    }
    panic!("failed to align HDLC_ESCAPE at wire index 63 for seq={seq}");
}

#[test]
fn modemmanager_at_garbage_and_dtr_flap_storm_preserves_thread() {
    const THREAD_FRAMES: u32 = 500;
    const DTR_FLAPS: u32 = 25;
    const POST_RECOVERY_ZIGBEE: u32 = 20;

    let mut bridge: DualCdcBridge<1024, 1024, 256> = DualCdcBridge::with_config(SchedulerConfig {
        max_consecutive_thread: 4,
    });
    bridge.on_control_line_state(HostPort::Thread, true, true);
    bridge.on_control_line_state(HostPort::Zigbee, true, true);

    let mut rng = Rng::new(0xA700_D7DF_1A90_5701);
    let mut radio_tx_dec: HdlcDecoder<256> = HdlcDecoder::new();
    let mut thread_rx_dec: HdlcDecoder<256> = HdlcDecoder::new();
    let mut zigbee_rx_dec: HdlcDecoder<256> = HdlcDecoder::new();

    let mut hdlc_buf = [0u8; 600];
    let mut thread_tx_observed = 0u32;
    let mut thread_rx_observed = 0u32;
    let mut zigbee_soft_resets_observed = 0u32;
    let mut flaps_triggered = 0u32;

    const MM_PROBES: [&[u8]; 5] = [
        b"AT\r\n",
        b"ATI\r\n",
        b"AT+CGMI\r\n",
        b"AT+CGMM\r\n",
        b"ATE0V1\r\n",
    ];
    const GARBAGE_POOL: [u8; 6] = [0x00, 0xFF, 0x7E, 0x7D, 0x0D, 0x0A];

    for seq in 0..THREAD_FRAMES {
        // 1. Feed one valid Thread host->radio Spinel frame.
        let tx_payload = build_spinel_payload(0, seq, 0xA1, 24 + (seq as usize % 32));
        let tx_wire = encode_hdlc(&tx_payload);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Thread, &tx_wire),
            1,
            "Thread TX frame {seq} must enqueue without drop"
        );

        // 2. Interleave ModemManager AT probe bytes and random 0x00/0xFF/0x7E/0x7D garbage on Port 1.
        let probe = MM_PROBES[(seq as usize) % MM_PROBES.len()];
        let _ = bridge.feed_host_bytes(HostPort::Zigbee, probe);

        let mut garbage = [0u8; 12];
        for slot in &mut garbage {
            *slot = if rng.next_usize(3) == 0 {
                rng.next_u8()
            } else {
                GARBAGE_POOL[rng.next_usize(GARBAGE_POOL.len())]
            };
        }
        let _ = bridge.feed_host_bytes(HostPort::Zigbee, &garbage);

        // 3. Inject 25 rapid DTR disconnect flaps on Port 1 across the 500-frame window.
        if seq % (THREAD_FRAMES / DTR_FLAPS) == 0 {
            bridge.on_host_disconnect(HostPort::Zigbee);
            bridge.on_control_line_state(HostPort::Zigbee, true, true);
            flaps_triggered += 1;
        }

        // 4. Drain radio TX and verify Thread frames + Zigbee SoftResetIid injections.
        while let Some((port, enc_len)) = bridge
            .poll_radio_tx_hdlc(&mut hdlc_buf)
            .expect("radio TX HDLC encode must succeed")
        {
            let decoded = decode_single_hdlc(&mut radio_tx_dec, &hdlc_buf[..enc_len]);
            match port {
                HostPort::Thread => {
                    let expected = build_spinel_payload(
                        0,
                        thread_tx_observed,
                        0xA1,
                        24 + (thread_tx_observed as usize % 32),
                    );
                    assert_eq!(
                        decoded, expected,
                        "Thread TX mismatch at seq={thread_tx_observed}"
                    );
                    thread_tx_observed += 1;
                }
                HostPort::Zigbee => {
                    assert_eq!((decoded[0] >> 4) & 0x03, HostPort::Zigbee.iid());
                    if decoded == HostPort::Zigbee.soft_reset_frame() {
                        zigbee_soft_resets_observed += 1;
                    }
                }
            }
        }

        // 5. Feed one valid Thread radio->host RX frame and drain Thread host RX.
        let rx_payload = build_spinel_payload(0, seq, 0xB2, 20 + (seq as usize % 28));
        let rx_wire = encode_hdlc(&rx_payload);
        assert_eq!(
            bridge.feed_radio_bytes(&rx_wire),
            1,
            "Thread RX frame {seq} must route without drop"
        );

        while let Some(enc_len) = bridge
            .poll_host_rx_hdlc(HostPort::Thread, &mut hdlc_buf)
            .expect("Thread host RX HDLC encode must succeed")
        {
            let decoded = decode_single_hdlc(&mut thread_rx_dec, &hdlc_buf[..enc_len]);
            let expected = build_spinel_payload(
                0,
                thread_rx_observed,
                0xB2,
                20 + (thread_rx_observed as usize % 28),
            );
            assert_eq!(
                decoded, expected,
                "Thread RX mismatch at seq={thread_rx_observed}"
            );
            thread_rx_observed += 1;
        }
    }

    assert_eq!(flaps_triggered, DTR_FLAPS);
    assert_eq!(thread_tx_observed, THREAD_FRAMES);
    assert_eq!(thread_rx_observed, THREAD_FRAMES);
    assert_eq!(zigbee_soft_resets_observed, DTR_FLAPS);

    let telem = *bridge.telemetry();
    assert_eq!(telem.port(HostPort::Thread).tx_drops, 0);
    assert_eq!(telem.port(HostPort::Thread).rx_drops, 0);
    assert_eq!(telem.port(HostPort::Thread).crc_errors, 0);
    assert_eq!(telem.port(HostPort::Thread).framing_errors, 0);
    assert_eq!(telem.port(HostPort::Thread).soft_resets_injected, 0);
    assert_eq!(
        telem.port(HostPort::Zigbee).soft_resets_injected,
        u64::from(DTR_FLAPS)
    );
    assert!(
        telem.port(HostPort::Zigbee).crc_errors + telem.port(HostPort::Zigbee).framing_errors > 0,
        "ModemManager garbage must be recorded as Zigbee HDLC errors"
    );

    // 6. Clean post-flap Zigbee recovery: flush any residual partial byte via one final
    //    disconnect/reconnect, then verify bidirectional Zigbee frames flow intact.
    bridge.on_host_disconnect(HostPort::Zigbee);
    bridge.on_control_line_state(HostPort::Zigbee, true, true);
    while let Some((port, enc_len)) = bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap() {
        let decoded = decode_single_hdlc(&mut radio_tx_dec, &hdlc_buf[..enc_len]);
        assert_eq!(port, HostPort::Zigbee);
        assert_eq!(decoded, HostPort::Zigbee.soft_reset_frame());
    }

    for seq in 0..POST_RECOVERY_ZIGBEE {
        // Host sends IID 0 in header; bridge stamps IID 1 for Port 1.
        let host_payload = build_spinel_payload(0, seq, 0x5C, 22 + (seq as usize % 16));
        let host_wire = encode_hdlc(&host_payload);
        assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &host_wire), 1);

        let (port, enc_len) = bridge
            .poll_radio_tx_hdlc(&mut hdlc_buf)
            .unwrap()
            .expect("expected post-flap Zigbee TX frame");
        assert_eq!(port, HostPort::Zigbee);
        let decoded = decode_single_hdlc(&mut radio_tx_dec, &hdlc_buf[..enc_len]);
        let mut expected_tx = host_payload.clone();
        expected_tx[0] = (expected_tx[0] & !0x30) | (HostPort::Zigbee.iid() << 4);
        assert_eq!(decoded, expected_tx);

        // Echo back from radio with IID 1 and verify Zigbee host RX delivery.
        assert_eq!(bridge.feed_radio_bytes(&hdlc_buf[..enc_len]), 1);
        let rx_len = bridge
            .poll_host_rx_hdlc(HostPort::Zigbee, &mut hdlc_buf)
            .unwrap()
            .expect("expected post-flap Zigbee RX frame");
        let rx_decoded = decode_single_hdlc(&mut zigbee_rx_dec, &hdlc_buf[..rx_len]);
        assert_eq!(rx_decoded, expected_tx);
    }
}

#[test]
fn internal_uart_byte_drop_bit_flip_and_recovery() {
    const ROUNDS: u32 = 50;
    const CORRUPT_TAG: u8 = 0xEE;

    let mut bridge: DualCdcBridge<1024, 1024, 256> = DualCdcBridge::new();
    let mut thread_rx_dec: HdlcDecoder<256> = HdlcDecoder::new();
    let mut zigbee_rx_dec: HdlcDecoder<256> = HdlcDecoder::new();
    let mut hdlc_buf = [0u8; 600];

    let mut thread_expected = Vec::with_capacity(ROUNDS as usize);
    let mut zigbee_expected = Vec::with_capacity(ROUNDS as usize);

    let mut thread_received = Vec::with_capacity(ROUNDS as usize);
    let mut zigbee_received = Vec::with_capacity(ROUNDS as usize);

    for round in 0..ROUNDS {
        // 1. Valid Thread (IID 0) frame.
        let t_payload = build_spinel_payload(0, round, 0x31, 18 + (round as usize % 24));
        let t_wire = encode_hdlc(&t_payload);
        thread_expected.push(t_payload);
        assert_eq!(bridge.feed_radio_bytes(&t_wire), 1);

        // 2. Deterministic single-byte drop on a radio frame (must be rejected).
        let drop_src = build_spinel_payload((round & 1) as u8, 0x1000 + round, CORRUPT_TAG, 24);
        let mut drop_wire = encode_hdlc(&drop_src);
        let drop_idx = 3 + (round as usize % (drop_wire.len() - 6));
        drop_wire.remove(drop_idx);
        assert_eq!(
            bridge.feed_radio_bytes(&drop_wire),
            0,
            "byte-dropped frame must never be forwarded"
        );

        // 3. Deterministic single-bit flip on a radio frame (must be rejected).
        let flip_src =
            build_spinel_payload(((round + 1) & 1) as u8, 0x2000 + round, CORRUPT_TAG, 26);
        let mut flip_wire = encode_hdlc(&flip_src);
        let flip_idx = 2 + (round as usize % (flip_wire.len() - 4));
        // Flip bit 0 (and if that collides with 0x7E/0x7D, flip bit 1 as well; still invalid CRC).
        flip_wire[flip_idx] ^= 0x01;
        if flip_wire[flip_idx] == 0x7E || flip_wire[flip_idx] == 0x7D {
            flip_wire[flip_idx] ^= 0x02;
        }
        assert_eq!(
            bridge.feed_radio_bytes(&flip_wire),
            0,
            "bit-flipped frame must never be forwarded"
        );

        // 4. Truncated frame (no closing 0x7E) immediately followed by a valid Zigbee (IID 1) frame.
        //    Alternate between mid-payload truncation, mid-escape truncation (0x7D), and 1-byte short frame.
        let truncated: Vec<u8> = match round % 3 {
            0 => {
                // Mid-payload truncation -> closed by next frame's leading 0x7E (CrcMismatch).
                let trunc_src = build_spinel_payload(1, 0x3000 + round, CORRUPT_TAG, 20);
                let trunc_wire = encode_hdlc(&trunc_src);
                trunc_wire[..trunc_wire.len() / 2].to_vec()
            }
            1 => {
                // Mid-escape truncation -> closed by next frame's leading 0x7E (Aborted).
                vec![0x7E, 0x91, 0x06, CORRUPT_TAG, HDLC_ESCAPE]
            }
            _ => {
                // 1-byte truncated frame -> closed by next frame's leading 0x7E (FrameTooShort).
                vec![0x7E, 0x81]
            }
        };

        let z_payload = build_spinel_payload(1, round, 0x42, 18 + (round as usize % 24));
        let z_wire = encode_hdlc(&z_payload);
        zigbee_expected.push(z_payload);

        let mut combined = truncated;
        combined.extend_from_slice(&z_wire);
        assert_eq!(
            bridge.feed_radio_bytes(&combined),
            1,
            "only the valid post-truncation Zigbee frame must be forwarded"
        );

        // Drain both host RX rings each round.
        while let Some(n) = bridge
            .poll_host_rx_hdlc(HostPort::Thread, &mut hdlc_buf)
            .unwrap()
        {
            let frame = decode_single_hdlc(&mut thread_rx_dec, &hdlc_buf[..n]);
            assert_ne!(frame[2], CORRUPT_TAG, "corrupted frame leaked to Thread");
            thread_received.push(frame);
        }
        while let Some(n) = bridge
            .poll_host_rx_hdlc(HostPort::Zigbee, &mut hdlc_buf)
            .unwrap()
        {
            let frame = decode_single_hdlc(&mut zigbee_rx_dec, &hdlc_buf[..n]);
            assert_ne!(frame[2], CORRUPT_TAG, "corrupted frame leaked to Zigbee");
            zigbee_received.push(frame);
        }
    }

    assert_eq!(thread_received, thread_expected);
    assert_eq!(zigbee_received, zigbee_expected);

    let telem = *bridge.telemetry();
    let radio_hdlc_errors = telem.radio_crc_errors + telem.radio_framing_errors;
    assert!(
        radio_hdlc_errors > 0,
        "expected radio_hdlc_errors > 0, got 0"
    );
    assert!(
        telem.radio_crc_errors > 0,
        "expected radio_crc_errors > 0 from byte-drops and bit-flips"
    );
    assert!(
        telem.radio_framing_errors > 0,
        "expected radio_framing_errors > 0 from mid-escape/short truncations"
    );
    assert_eq!(telem.port(HostPort::Thread).frames_rx, u64::from(ROUNDS));
    assert_eq!(telem.port(HostPort::Zigbee).frames_rx, u64::from(ROUNDS));
    assert_eq!(telem.port(HostPort::Thread).rx_drops, 0);
    assert_eq!(telem.port(HostPort::Zigbee).rx_drops, 0);
}

#[test]
fn usb_suspend_resume_nak_backpressure_isolates_thread() {
    const THREAD_DURING_SUSPEND: u32 = 200;
    const POST_RESUME_FRAMES: u32 = 50;

    // 256-byte rings -> HighWater at 192B (75%), Full when next frame cannot fit.
    let mut bridge: DualCdcBridge<256, 256, 128> = DualCdcBridge::with_config(SchedulerConfig {
        max_consecutive_thread: 4,
    });
    bridge.on_control_line_state(HostPort::Thread, true, true);
    bridge.on_control_line_state(HostPort::Zigbee, true, true);

    let mut radio_tx_dec: HdlcDecoder<128> = HdlcDecoder::new();
    let mut thread_rx_dec: HdlcDecoder<128> = HdlcDecoder::new();
    let mut zigbee_rx_dec: HdlcDecoder<128> = HdlcDecoder::new();
    let mut hdlc_buf = [0u8; 320];

    let mut saw_zigbee_rx_high_water = false;
    let mut saw_zigbee_rx_full = false;
    let mut saw_zigbee_nak_usb_out = false;

    // Phase 1a: Simulate Zigbee host USB suspend (stop draining Port 1 host RX)
    // while radio sends a burst of IID 1 frames until HighWater and Full trigger.
    // Payload len 30 -> 32-byte ring record (2B len prefix + 30B), dividing 256B evenly.
    for seq in 0..24u32 {
        let z_rx = build_spinel_payload(1, seq, 0x71, 30);
        let z_wire = encode_hdlc(&z_rx);
        let _ = bridge.feed_radio_bytes(&z_wire);

        match bridge.host_rx_backpressure(HostPort::Zigbee) {
            BackpressureState::HighWater => saw_zigbee_rx_high_water = true,
            BackpressureState::Full => saw_zigbee_rx_full = true,
            BackpressureState::Normal => {}
        }
    }
    assert!(
        saw_zigbee_rx_high_water,
        "expected Zigbee host RX ring to cross HighWater during suspend"
    );
    assert!(
        saw_zigbee_rx_full,
        "expected Zigbee host RX ring to reach Full during suspend"
    );
    assert!(
        bridge.telemetry().port(HostPort::Zigbee).rx_drops > 0,
        "expected Zigbee rx_drops > 0 while host RX is suspended"
    );
    assert_eq!(
        bridge.host_rx_backpressure(HostPort::Thread),
        BackpressureState::Normal
    );

    // Phase 1b: Also fill Zigbee host->radio TX ring until `should_nak_usb_out(Zigbee)` triggers,
    // verifying `should_nak_usb_out(Thread)` stays false.
    for seq in 0..10u32 {
        if bridge.should_nak_usb_out(HostPort::Zigbee) {
            saw_zigbee_nak_usb_out = true;
            break;
        }
        let z_tx = build_spinel_payload(0, seq, 0x72, 28);
        let z_wire = encode_hdlc(&z_tx);
        let _ = bridge.feed_host_bytes(HostPort::Zigbee, &z_wire);
    }
    if bridge.should_nak_usb_out(HostPort::Zigbee) {
        saw_zigbee_nak_usb_out = true;
    }
    assert!(
        saw_zigbee_nak_usb_out,
        "expected should_nak_usb_out(Zigbee) to trigger under Zigbee TX pressure"
    );
    assert!(
        !bridge.should_nak_usb_out(HostPort::Thread),
        "Thread USB OUT must not be NAKed when only Zigbee is backpressured"
    );

    // Phase 1c: Sustain 200 bidirectional Thread frames while Zigbee RX remains completely stalled.
    let mut thread_tx_done = 0u32;
    let mut thread_rx_done = 0u32;
    for seq in 0..THREAD_DURING_SUSPEND {
        // Keep hammering Zigbee RX with fresh radio IID 1 frames while suspended.
        let z_stall_rx = build_spinel_payload(1, 0x1000 + seq, 0x71, 28);
        let _ = bridge.feed_radio_bytes(&encode_hdlc(&z_stall_rx));

        // Thread TX must never block or drop.
        assert!(!bridge.should_nak_usb_out(HostPort::Thread));
        let t_tx = build_spinel_payload(0, seq, 0xA5, 24);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Thread, &encode_hdlc(&t_tx)),
            1,
            "Thread TX frame {seq} must never drop during Zigbee suspend"
        );

        // Poll radio TX until this Thread frame is transmitted (allowing any anti-starvation Zigbee yields).
        let mut got_thread_tx = false;
        for _ in 0..8 {
            let Some((port, enc_len)) = bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap() else {
                break;
            };
            let decoded = decode_single_hdlc(&mut radio_tx_dec, &hdlc_buf[..enc_len]);
            if port == HostPort::Thread {
                assert_eq!(decoded, t_tx);
                thread_tx_done += 1;
                got_thread_tx = true;
                break;
            }
        }
        assert!(
            got_thread_tx,
            "Thread TX frame {seq} must be scheduled without blocking"
        );

        // Thread RX must never drop or backpressure.
        let t_rx = build_spinel_payload(0, seq, 0xB6, 24);
        assert_eq!(
            bridge.feed_radio_bytes(&encode_hdlc(&t_rx)),
            1,
            "Thread RX frame {seq} must never drop during Zigbee suspend"
        );
        let rx_len = bridge
            .poll_host_rx_hdlc(HostPort::Thread, &mut hdlc_buf)
            .unwrap()
            .expect("expected Thread RX frame");
        let rx_decoded = decode_single_hdlc(&mut thread_rx_dec, &hdlc_buf[..rx_len]);
        assert_eq!(rx_decoded, t_rx);
        thread_rx_done += 1;
    }

    assert_eq!(thread_tx_done, THREAD_DURING_SUSPEND);
    assert_eq!(thread_rx_done, THREAD_DURING_SUSPEND);
    assert_eq!(bridge.telemetry().port(HostPort::Thread).tx_drops, 0);
    assert_eq!(bridge.telemetry().port(HostPort::Thread).rx_drops, 0);

    // Phase 2: Zigbee host USB resumes draining.
    let mut drained_stale = 0usize;
    while let Some(n) = bridge
        .poll_host_rx_hdlc(HostPort::Zigbee, &mut hdlc_buf)
        .unwrap()
    {
        let decoded = decode_single_hdlc(&mut zigbee_rx_dec, &hdlc_buf[..n]);
        assert_eq!((decoded[0] >> 4) & 0x03, HostPort::Zigbee.iid());
        drained_stale += 1;
    }
    assert!(
        drained_stale > 0,
        "expected buffered Zigbee RX frames on resume"
    );
    while bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap().is_some() {}

    assert_eq!(
        bridge.host_rx_backpressure(HostPort::Zigbee),
        BackpressureState::Normal
    );
    assert!(!bridge.should_nak_usb_out(HostPort::Zigbee));

    // Verify fresh IID 1 frames flow cleanly in both directions after resume.
    let drops_before_resume = bridge.telemetry().port(HostPort::Zigbee).rx_drops;
    for seq in 0..POST_RESUME_FRAMES {
        let fresh_rx = build_spinel_payload(1, 0x2000 + seq, 0x79, 26);
        assert_eq!(bridge.feed_radio_bytes(&encode_hdlc(&fresh_rx)), 1);

        let rx_len = bridge
            .poll_host_rx_hdlc(HostPort::Zigbee, &mut hdlc_buf)
            .unwrap()
            .expect("fresh post-resume Zigbee RX frame must arrive");
        let decoded = decode_single_hdlc(&mut zigbee_rx_dec, &hdlc_buf[..rx_len]);
        assert_eq!(decoded, fresh_rx);

        let fresh_tx = build_spinel_payload(0, 0x2000 + seq, 0x7A, 26);
        assert_eq!(
            bridge.feed_host_bytes(HostPort::Zigbee, &encode_hdlc(&fresh_tx)),
            1
        );
        let (port, tx_len) = bridge
            .poll_radio_tx_hdlc(&mut hdlc_buf)
            .unwrap()
            .expect("fresh post-resume Zigbee TX frame must schedule");
        assert_eq!(port, HostPort::Zigbee);
        let decoded_tx = decode_single_hdlc(&mut radio_tx_dec, &hdlc_buf[..tx_len]);
        let mut expected_tx = fresh_tx;
        expected_tx[0] = (expected_tx[0] & !0x30) | (HostPort::Zigbee.iid() << 4);
        assert_eq!(decoded_tx, expected_tx);
    }

    assert_eq!(
        bridge.telemetry().port(HostPort::Zigbee).rx_drops,
        drops_before_resume,
        "no additional Zigbee RX drops after resume"
    );
    assert_eq!(bridge.telemetry().port(HostPort::Thread).tx_drops, 0);
    assert_eq!(bridge.telemetry().port(HostPort::Thread).rx_drops, 0);
}

#[test]
fn usb_64byte_packet_slicing_and_mid_escape_sigkill() {
    const USB_FS_MPS: usize = 64;
    const THREAD_FRAMES: u32 = 20;

    let mut bridge: DualCdcBridge<2048, 2048, 256> = DualCdcBridge::new();
    bridge.on_control_line_state(HostPort::Thread, true, true);
    bridge.on_control_line_state(HostPort::Zigbee, true, true);

    // Build 20 concurrent Thread frames, every one spanning multiple 64-byte USB FS packets
    // and splitting directly after an `0x7D` escape byte on its first 64-byte boundary.
    let mut thread_expected = Vec::with_capacity(THREAD_FRAMES as usize);
    let mut thread_stream = Vec::new();
    for seq in 0..THREAD_FRAMES {
        let (payload, wire) = build_mid_escape_64b_frame(0, seq, 0x33);
        assert_eq!(wire[USB_FS_MPS - 1], HDLC_ESCAPE);
        thread_expected.push(payload);
        thread_stream.extend_from_slice(&wire);
    }

    // Build the Zigbee pre-crash victim frame whose 64-byte USB FS packet ends right on `0x7D`.
    let (zigbee_victim_payload, zigbee_victim_wire) = build_mid_escape_64b_frame(0, 0xDEAD, 0x66);
    assert_eq!(zigbee_victim_wire[USB_FS_MPS - 1], HDLC_ESCAPE);
    let mut zigbee_victim_stamped = zigbee_victim_payload;
    zigbee_victim_stamped[0] = (zigbee_victim_stamped[0] & !0x30) | (HostPort::Zigbee.iid() << 4);

    // Build the fresh post-reconnect Zigbee frame (also spanning a 64-byte mid-escape boundary).
    let (zigbee_fresh_payload, zigbee_fresh_wire) = build_mid_escape_64b_frame(0, 0x0042, 0x67);
    assert_eq!(zigbee_fresh_wire[USB_FS_MPS - 1], HDLC_ESCAPE);
    let mut zigbee_fresh_expected = zigbee_fresh_payload;
    zigbee_fresh_expected[0] = (zigbee_fresh_expected[0] & !0x30) | (HostPort::Zigbee.iid() << 4);

    let mut radio_tx_dec: HdlcDecoder<256> = HdlcDecoder::new();
    let mut hdlc_buf = [0u8; 600];
    let mut thread_received = Vec::with_capacity(THREAD_FRAMES as usize);
    let mut zigbee_events: Vec<Vec<u8>> = Vec::new();

    let mut drain_radio_tx = |bridge: &mut DualCdcBridge<2048, 2048, 256>| {
        while let Some((port, enc_len)) = bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap() {
            let decoded = decode_single_hdlc(&mut radio_tx_dec, &hdlc_buf[..enc_len]);
            match port {
                HostPort::Thread => thread_received.push(decoded),
                HostPort::Zigbee => zigbee_events.push(decoded),
            }
        }
    };

    let thread_chunks: Vec<&[u8]> = thread_stream.chunks(USB_FS_MPS).collect();
    let zigbee_fresh_chunks: Vec<&[u8]> = zigbee_fresh_wire.chunks(USB_FS_MPS).collect();
    let sigkill_at_chunk = thread_chunks.len() / 3;
    let mut zigbee_fresh_idx = 0usize;
    let mut sigkill_done = false;

    for (chunk_idx, t_chunk) in thread_chunks.iter().enumerate() {
        let _ = bridge.feed_host_bytes(HostPort::Thread, t_chunk);

        if chunk_idx == sigkill_at_chunk {
            // Feed exact 64-byte chunk ending immediately on `0x7D` (HDLC_ESCAPE).
            assert_eq!(
                bridge.feed_host_bytes(HostPort::Zigbee, &zigbee_victim_wire[..USB_FS_MPS]),
                0,
                "half-transmitted Zigbee frame ending on 0x7D must not complete"
            );
            // Simulate SIGKILL of zigbeed right after the 0x7D escape byte.
            bridge.on_host_disconnect(HostPort::Zigbee);
            bridge.on_control_line_state(HostPort::Zigbee, true, true);
            sigkill_done = true;
        } else if sigkill_done && zigbee_fresh_idx < zigbee_fresh_chunks.len() {
            let _ = bridge.feed_host_bytes(HostPort::Zigbee, zigbee_fresh_chunks[zigbee_fresh_idx]);
            zigbee_fresh_idx += 1;
        }

        drain_radio_tx(&mut bridge);
    }

    // Finish any remaining fresh Zigbee 64-byte chunks.
    while zigbee_fresh_idx < zigbee_fresh_chunks.len() {
        let _ = bridge.feed_host_bytes(HostPort::Zigbee, zigbee_fresh_chunks[zigbee_fresh_idx]);
        zigbee_fresh_idx += 1;
        drain_radio_tx(&mut bridge);
    }
    drain_radio_tx(&mut bridge);

    assert!(sigkill_done);
    assert_eq!(
        zigbee_events.len(),
        2,
        "expected exactly [SoftResetIid(Zigbee), fresh_zigbee_frame], got {zigbee_events:?}"
    );
    assert_eq!(
        zigbee_events[0],
        HostPort::Zigbee.soft_reset_frame(),
        "SoftResetIid(Zigbee) must be emitted before post-reconnect Zigbee frame"
    );
    assert_eq!(
        zigbee_events[1], zigbee_fresh_expected,
        "post-reconnect Zigbee frame must decode intact"
    );
    assert!(
        !zigbee_events.contains(&zigbee_victim_stamped),
        "truncated pre-crash Zigbee frame must be discarded"
    );

    assert_eq!(
        thread_received, thread_expected,
        "all 20 concurrent 64-byte-sliced Thread frames must arrive with zero corruption"
    );

    let telem = *bridge.telemetry();
    assert_eq!(telem.port(HostPort::Thread).tx_drops, 0);
    assert_eq!(telem.port(HostPort::Thread).crc_errors, 0);
    assert_eq!(telem.port(HostPort::Thread).framing_errors, 0);
    assert_eq!(telem.port(HostPort::Thread).soft_resets_injected, 0);
    assert_eq!(telem.port(HostPort::Zigbee).soft_resets_injected, 1);
    assert_eq!(telem.port(HostPort::Zigbee).crc_errors, 0);
    assert_eq!(telem.port(HostPort::Zigbee).framing_errors, 0);
}
