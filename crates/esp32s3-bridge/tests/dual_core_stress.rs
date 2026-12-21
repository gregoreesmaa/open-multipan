// SPDX-License-Identifier: MIT OR Apache-2.0
//! Dual-core concurrency, chaos stress, and asymmetric stall/recovery integration tests
//! for `DualCdcBridge` (`UsbCoreHalf` + `RadioCoreHalf`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;

use esp32s3_bridge::{
    DualCdcBridge, HdlcDecodeError, HdlcDecoder, HdlcEncodeError, HdlcEncoder, HostPort, RingError,
    SchedulerConfig, SPINEL_CMD_RESET, SPINEL_RESET_STACK,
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
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }

    #[inline]
    fn chance(&mut self, one_in: usize) -> bool {
        self.next_usize(one_in) == 0
    }
}

/// Builds a deterministic variable-length Spinel payload for a given sequence number.
/// Length is in `6..=46` bytes (fits in `HOST_TX_CAP = 192` with `high_water = 144`:
/// `192 - 143 = 49 >= 2 + 46 = 48`, guaranteeing zero TX drops when `should_nak_usb_out` gates writes).
fn build_spinel_payload(seq: u32, tag: u8, out: &mut [u8; 46]) -> usize {
    const SPECIALS: [u8; 5] = [0x7E, 0x7D, 0x11, 0x13, 0xF8];
    let len = 6 + ((seq as usize).wrapping_mul(17) ^ (tag as usize)) % 41; // 6..=46
    let tid = ((seq & 0x0E) as u8) | 0x01; // non-zero TID in 1..=15
    out[0] = 0x80 | tid; // IID 0 from host; bridge stamps port IID
    out[1] = 0x06; // PROP_VALUE_IS (normal non-reset Spinel command)
    out[2..6].copy_from_slice(&seq.to_le_bytes());

    let mut mix = (seq as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (tag as u64);
    for (i, slot) in out[6..len].iter_mut().enumerate() {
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
    len
}

fn verify_thread_payload(expected_seq: u32, got: &[u8]) {
    let mut expected = [0u8; 46];
    let exp_len = build_spinel_payload(expected_seq, 0xA1, &mut expected);
    assert_eq!(
        got,
        &expected[..exp_len],
        "Thread frame mismatch at seq={expected_seq}"
    );
}

#[test]
fn dual_core_100k_frame_chaos_stress() {
    const THREAD_FRAMES: u32 = 30_000;
    const ZIGBEE_FRAMES: u32 = 25_000;
    // Bridge ring capacity 192 -> high_water = 144 -> free at high_water - 1 is 49 bytes.
    // Max payload 46B -> 48B in ring <= 49B, so should_nak_usb_out guarantees 0 Thread tx_drops.
    let mut bridge: DualCdcBridge<192, 192, 64> = DualCdcBridge::with_config(SchedulerConfig {
        max_consecutive_thread: 4,
    });
    let (mut usb, mut radio) = bridge.split();

    let usb_done = AtomicBool::new(false);
    let observed_zigbee_soft_resets = AtomicU64::new(0);
    let observed_spoofed_resets_normalized = AtomicU64::new(0);
    let observed_radio_corruptions = AtomicU64::new(0);

    let (usb_telem, radio_telem) = thread::scope(|s| {
        let radio_handle = s.spawn(|| {
            let mut rng = Rng::new(0xBADC_0FFE_E0DD_F00D);
            let mut radio_hdlc_dec: HdlcDecoder<64> = HdlcDecoder::new();
            let mut raw_buf = [0u8; 64];
            let mut hdlc_buf = [0u8; 160];
            let mut small_raw = [0u8; 2];
            let mut small_hdlc = [0u8; 4];

            let mut soft_reset_count = 0u64;
            let mut spoofed_norm_count = 0u64;
            let mut radio_corrupt_count = 0u64;
            let mut idle_spins = 0u32;

            loop {
                let mut progressed = false;

                // Alternate between poll_radio_tx_hdlc and poll_radio_tx_frame,
                // injecting random BufferTooSmall retries on both paths.
                let use_hdlc = rng.chance(2);
                let frame_opt: Option<(HostPort, Vec<u8>, Vec<u8>)> = if use_hdlc {
                    if rng.chance(16) {
                        let _ = radio.poll_radio_tx_hdlc(&mut small_hdlc);
                    }
                    match radio.poll_radio_tx_hdlc(&mut hdlc_buf) {
                        Ok(Some((port, enc_len))) => {
                            let mut decoded_payload = None;
                            radio_hdlc_dec.feed_slice(&hdlc_buf[..enc_len], |res| {
                                let frame = res.expect("radio TX HDLC must decode cleanly");
                                assert!(decoded_payload.is_none());
                                decoded_payload = Some(frame.to_vec());
                            });
                            let payload = decoded_payload.expect("expected 1 HDLC frame");
                            Some((port, payload, hdlc_buf[..enc_len].to_vec()))
                        }
                        Ok(None) => None,
                        Err(HdlcEncodeError::BufferTooSmall) => {
                            panic!("160-byte HDLC buffer must fit 64-byte max Spinel frame")
                        }
                    }
                } else {
                    if rng.chance(16) {
                        let _ = radio.poll_radio_tx_frame(&mut small_raw);
                    }
                    match radio.poll_radio_tx_frame(&mut raw_buf) {
                        Ok(Some((port, len))) => {
                            let enc_len = HdlcEncoder::encode(&raw_buf[..len], &mut hdlc_buf)
                                .expect("encode raw radio frame");
                            Some((port, raw_buf[..len].to_vec(), hdlc_buf[..enc_len].to_vec()))
                        }
                        Ok(None) => None,
                        Err(RingError::BufferTooSmall { .. }) => {
                            panic!("64-byte raw buffer must fit 64-byte max Spinel frame")
                        }
                        Err(e) => panic!("unexpected radio TX ring error: {e:?}"),
                    }
                };

                if let Some((port, payload, encoded_wire)) = frame_opt {
                    progressed = true;
                    assert!(!payload.is_empty(), "empty Spinel payload on radio TX");
                    let iid = (payload[0] >> 4) & 0x03;
                    assert_eq!(iid, port.iid(), "Spinel IID must match scheduled HostPort");

                    match port {
                        HostPort::Thread => {
                            // Zero leaked IID-0 resets ever!
                            assert_ne!(
                                payload[1], SPINEL_CMD_RESET,
                                "leaked CMD_RESET on Thread IID 0: {payload:02X?}"
                            );
                            if payload.len() >= 3 && payload[1] == 0x80 && payload[2] == 0x78 {
                                panic!("leaked SoftResetIid on Thread IID 0: {payload:02X?}");
                            }
                        }
                        HostPort::Zigbee => {
                            if payload == HostPort::Zigbee.soft_reset_frame() {
                                // Exact SoftResetIid(1) injected by on_host_disconnect(Zigbee).
                                soft_reset_count += 1;
                            } else if payload.len() >= 2 && payload[1] == SPINEL_CMD_RESET {
                                // Normalized spoofed Zigbee CMD_RESET (TID != 0).
                                assert_eq!(
                                    payload.len(),
                                    3,
                                    "spoofed CMD_RESET must normalize to 3-byte RESET_STACK"
                                );
                                assert_eq!(payload[2], SPINEL_RESET_STACK);
                                assert_eq!(iid, 1);
                                spoofed_norm_count += 1;
                            } else if payload.len() >= 4 && payload[1] == 0x80 && payload[2] == 0x78
                            {
                                // Normalized spoofed Zigbee SoftResetIid(0) -> target IID 1.
                                assert_eq!(
                                    payload[3], 1,
                                    "spoofed SoftResetIid leaked non-Zigbee target IID: {payload:02X?}"
                                );
                                spoofed_norm_count += 1;
                            }
                        }
                    }

                    // Periodically inject radio-link HDLC corruption (CRC error, abort, short frame,
                    // unknown IID 2) before feeding the valid echoed frame.
                    if rng.chance(256) {
                        match rng.next_usize(4) {
                            0 => {
                                // Corrupted CRC frame
                                let mut bad = [0u8; 24];
                                let n = HdlcEncoder::encode(&[0x80, 0x06, 0xDE, 0xAD], &mut bad)
                                    .unwrap();
                                bad[2] ^= 0x40;
                                assert_eq!(radio.feed_radio_bytes(&bad[..n]), 0);
                            }
                            1 => {
                                // Aborted escape sequence
                                assert_eq!(radio.feed_radio_bytes(&[0x7E, 0x80, 0x7D, 0x7E]), 0);
                            }
                            2 => {
                                // Too-short frame
                                assert_eq!(radio.feed_radio_bytes(&[0x7E, 0x42, 0x7E]), 0);
                            }
                            _ => {
                                // Unknown IID 2 frame
                                let mut unk = [0u8; 24];
                                let n = HdlcEncoder::encode(&[0xA0, 0x06, 0x12], &mut unk).unwrap();
                                assert_eq!(radio.feed_radio_bytes(&unk[..n]), 0);
                            }
                        }
                        radio_corrupt_count += 1;
                    }

                    // Echo normal Thread frames back (and echo Zigbee non-reset frames back).
                    if port == HostPort::Thread
                        || (payload.len() >= 6 && payload[1] == 0x06)
                    {
                        let routed = radio.feed_radio_bytes(&encoded_wire);
                        if port == HostPort::Thread {
                            assert_eq!(routed, 1, "Thread RX frame must never be dropped");
                        }
                    }
                }

                if !progressed {
                    if usb_done.load(Ordering::Acquire) {
                        idle_spins += 1;
                        if idle_spins > 64 {
                            break;
                        }
                    }
                    thread::yield_now();
                } else {
                    idle_spins = 0;
                }
            }

            observed_zigbee_soft_resets.store(soft_reset_count, Ordering::Release);
            observed_spoofed_resets_normalized.store(spoofed_norm_count, Ordering::Release);
            observed_radio_corruptions.store(radio_corrupt_count, Ordering::Release);
            *radio.telemetry()
        });

        // Thread A: UsbCoreHalf
        let mut rng = Rng::new(0x1234_5678_9ABC_DEF0);
        let mut thread_rx_dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut zigbee_rx_dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut payload_buf = [0u8; 46];
        let mut wire_buf = [0u8; 128];
        let mut rx_hdlc_buf = [0u8; 160];
        let mut small_rx_buf = [0u8; 3];

        let mut thread_sent = 0u32;
        let mut thread_recv = 0u32;
        let mut thread_in_flight_ring_bytes = 0usize;
        let mut zigbee_sent = 0u32;
        let mut nak_gated_events = 0u64;
        let mut disconnect_storms = 0u64;

        usb.on_control_line_state(HostPort::Thread, true, true);
        usb.on_control_line_state(HostPort::Zigbee, true, true);

        while thread_recv < THREAD_FRAMES || zigbee_sent < ZIGBEE_FRAMES {
            let mut progressed = false;

            // 1. Always drain Thread RX (with occasional BufferTooSmall retry).
            loop {
                if rng.chance(32) {
                    let _ = usb.poll_host_rx_hdlc(HostPort::Thread, &mut small_rx_buf);
                }
                match usb.poll_host_rx_hdlc(HostPort::Thread, &mut rx_hdlc_buf) {
                    Ok(Some(n)) => {
                        progressed = true;
                        thread_rx_dec.feed_slice(&rx_hdlc_buf[..n], |res| {
                            let frame = res.expect("Thread host RX HDLC must decode cleanly");
                            verify_thread_payload(thread_recv, frame);
                            thread_in_flight_ring_bytes -= 2 + frame.len();
                            thread_recv += 1;
                        });
                    }
                    Ok(None) => break,
                    Err(HdlcEncodeError::BufferTooSmall) => {
                        panic!("160-byte RX buffer must fit 64-byte frame")
                    }
                }
            }

            // 2. Drain Zigbee RX (with occasional BufferTooSmall retry).
            for _ in 0..4 {
                if rng.chance(32) {
                    let _ = usb.poll_host_rx_hdlc(HostPort::Zigbee, &mut small_rx_buf);
                }
                match usb.poll_host_rx_hdlc(HostPort::Zigbee, &mut rx_hdlc_buf) {
                    Ok(Some(n)) => {
                        progressed = true;
                        zigbee_rx_dec.feed_slice(&rx_hdlc_buf[..n], |res| match res {
                            Ok(frame) => {
                                assert!(!frame.is_empty());
                                assert_eq!((frame[0] >> 4) & 0x03, 1);
                            }
                            Err(e) => panic!("Zigbee host RX HDLC decode error: {e:?}"),
                        });
                    }
                    Ok(None) => break,
                    Err(HdlcEncodeError::BufferTooSmall) => {
                        panic!("160-byte RX buffer must fit 64-byte frame")
                    }
                }
            }

            // 3. Feed Thread TX if below NAK high-water mark and in-flight RX budget fits.
            if thread_sent < THREAD_FRAMES {
                let len = build_spinel_payload(thread_sent, 0xA1, &mut payload_buf);
                let ring_need = 2 + len;
                if usb.should_nak_usb_out(HostPort::Thread) {
                    nak_gated_events += 1;
                } else if thread_in_flight_ring_bytes + ring_need <= 192 {
                    let wire_len = HdlcEncoder::encode(&payload_buf[..len], &mut wire_buf).unwrap();
                    let enq = usb.feed_host_bytes(HostPort::Thread, &wire_buf[..wire_len]);
                    assert_eq!(enq, 1, "Thread TX must never drop when NAK-gated");
                    thread_in_flight_ring_bytes += ring_need;
                    thread_sent += 1;
                    progressed = true;
                }
            }

            // 4. Feed Zigbee TX + spoofed resets + disconnect storms.
            if zigbee_sent < ZIGBEE_FRAMES {
                if rng.chance(400) {
                    // Disconnect storm: 1 to 3 back-to-back disconnects + immediate post-reconnect frame.
                    let burst = 1 + rng.next_usize(3);
                    for _ in 0..burst {
                        usb.on_host_disconnect(HostPort::Zigbee);
                    }
                    usb.on_control_line_state(HostPort::Zigbee, true, true);
                    disconnect_storms += 1;

                    // Immediately push a post-reconnect Zigbee frame.
                    if !usb.should_nak_usb_out(HostPort::Zigbee) {
                        let len = build_spinel_payload(zigbee_sent, 0x5B, &mut payload_buf);
                        let wire_len =
                            HdlcEncoder::encode(&payload_buf[..len], &mut wire_buf).unwrap();
                        let _ = usb.feed_host_bytes(HostPort::Zigbee, &wire_buf[..wire_len]);
                        zigbee_sent += 1;
                    }
                    progressed = true;
                } else if !usb.should_nak_usb_out(HostPort::Zigbee) {
                    if rng.chance(200) {
                        // Spoofed Zigbee CMD_RESET or SoftResetIid(0) (non-zero TID 0x07).
                        let spoof: &[u8] = match rng.next_usize(4) {
                            0 => &[0x87, SPINEL_CMD_RESET, 0x01], // MCU reset attempt
                            1 => &[0x87, SPINEL_CMD_RESET],       // bare reset
                            2 => &[0x87, 0x80, 0x78, 0x00],       // SoftResetIid(0)
                            _ => &[0x87, 0x80, 0xF8, 0x00, 0x00], // overlong SoftResetIid(0)
                        };
                        let wire_len = HdlcEncoder::encode(spoof, &mut wire_buf).unwrap();
                        let _ = usb.feed_host_bytes(HostPort::Zigbee, &wire_buf[..wire_len]);
                    } else {
                        let len = build_spinel_payload(zigbee_sent, 0x5B, &mut payload_buf);
                        let wire_len =
                            HdlcEncoder::encode(&payload_buf[..len], &mut wire_buf).unwrap();
                        let _ = usb.feed_host_bytes(HostPort::Zigbee, &wire_buf[..wire_len]);
                        zigbee_sent += 1;
                    }
                    progressed = true;
                } else {
                    nak_gated_events += 1;
                }
            }

            if !progressed {
                thread::yield_now();
            }
        }

        usb_done.store(true, Ordering::Release);
        let usb_telem = *usb.telemetry();
        let radio_telem = radio_handle.join().expect("radio thread panicked");

        assert!(disconnect_storms > 0, "expected Zigbee disconnect storms");
        let _ = nak_gated_events;
        (usb_telem, radio_telem)
    });

    // Final invariant assertions.
    assert_eq!(usb_telem.port(HostPort::Thread).tx_drops, 0);
    assert_eq!(usb_telem.port(HostPort::Thread).crc_errors, 0);
    assert_eq!(usb_telem.port(HostPort::Thread).framing_errors, 0);
    assert_eq!(usb_telem.port(HostPort::Thread).soft_resets_injected, 0);

    assert_eq!(radio_telem.port(HostPort::Thread).rx_drops, 0);
    assert_eq!(
        radio_telem.port(HostPort::Thread).frames_tx,
        u64::from(THREAD_FRAMES)
    );
    assert_eq!(
        radio_telem.port(HostPort::Thread).frames_rx,
        u64::from(THREAD_FRAMES)
    );

    let injected = usb_telem.port(HostPort::Zigbee).soft_resets_injected;
    let observed = observed_zigbee_soft_resets.load(Ordering::Acquire);
    assert!(injected > 0, "expected Zigbee soft resets to be injected");
    assert_eq!(
        observed, injected,
        "exact SoftResetIid(1) count on radio must equal soft_resets_injected"
    );
    assert!(
        observed_spoofed_resets_normalized.load(Ordering::Acquire) > 0,
        "expected spoofed Zigbee resets to be normalized and verified"
    );
    assert!(
        observed_radio_corruptions.load(Ordering::Acquire) > 0,
        "expected radio HDLC corruption injection"
    );
    assert!(
        radio_telem.radio_crc_errors
            + radio_telem.radio_framing_errors
            + radio_telem.unknown_iid_drops
            > 0,
        "expected radio error telemetry to record injected faults"
    );
}

#[test]
fn dual_core_asymmetric_zigbee_rx_stall_and_hot_recovery() {
    const PHASE1_THREAD: u32 = 400;
    const PHASE1_ZIGBEE: u32 = 400;
    const PHASE2_THREAD: u32 = 200;
    const PHASE2_ZIGBEE: u32 = 200;

    let mut bridge: DualCdcBridge<192, 192, 64> = DualCdcBridge::with_config(SchedulerConfig {
        max_consecutive_thread: 4,
    });
    let (mut usb, mut radio) = bridge.split();

    let usb_done = AtomicBool::new(false);
    let observed_zigbee_soft_resets = AtomicU64::new(0);

    let (usb_telem, radio_telem, phase2_zigbee_received) = thread::scope(|s| {
        let radio_handle = s.spawn(|| {
            let mut hdlc_buf = [0u8; 160];
            let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
            let mut soft_resets = 0u64;
            let mut idle_spins = 0u32;

            loop {
                match radio.poll_radio_tx_hdlc(&mut hdlc_buf) {
                    Ok(Some((port, enc_len))) => {
                        idle_spins = 0;
                        let mut is_soft_reset = false;
                        dec.feed_slice(&hdlc_buf[..enc_len], |res| {
                            let frame = res.expect("valid radio TX HDLC");
                            if port == HostPort::Zigbee
                                && frame == HostPort::Zigbee.soft_reset_frame()
                            {
                                is_soft_reset = true;
                            }
                        });
                        if is_soft_reset {
                            soft_resets += 1;
                        } else {
                            let routed = radio.feed_radio_bytes(&hdlc_buf[..enc_len]);
                            if port == HostPort::Thread {
                                assert_eq!(
                                    routed, 1,
                                    "Thread RX must never drop during Zigbee stall"
                                );
                            }
                        }
                    }
                    Ok(None) => {
                        if usb_done.load(Ordering::Acquire) {
                            idle_spins += 1;
                            if idle_spins > 64 {
                                break;
                            }
                        }
                        thread::yield_now();
                    }
                    Err(HdlcEncodeError::BufferTooSmall) => panic!("buffer too small"),
                }
            }

            observed_zigbee_soft_resets.store(soft_resets, Ordering::Release);
            *radio.telemetry()
        });

        let mut thread_rx_dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut zigbee_rx_dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut payload_buf = [0u8; 46];
        let mut wire_buf = [0u8; 128];
        let mut rx_buf = [0u8; 160];

        usb.on_control_line_state(HostPort::Thread, true, true);
        usb.on_control_line_state(HostPort::Zigbee, true, true);

        // Phase 1: Wedge Zigbee RX (never pop Zigbee RX), stream both Thread and Zigbee TX.
        let mut thread_sent = 0u32;
        let mut thread_recv = 0u32;
        let mut thread_in_flight_bytes = 0usize;
        let mut zigbee_sent = 0u32;

        while thread_recv < PHASE1_THREAD || zigbee_sent < PHASE1_ZIGBEE {
            let mut progressed = false;

            while let Ok(Some(n)) = usb.poll_host_rx_hdlc(HostPort::Thread, &mut rx_buf) {
                progressed = true;
                thread_rx_dec.feed_slice(&rx_buf[..n], |res| {
                    let frame = res.expect("Thread RX decode");
                    verify_thread_payload(thread_recv, frame);
                    thread_in_flight_bytes -= 2 + frame.len();
                    thread_recv += 1;
                });
            }

            // Interleave Thread and Zigbee TX bursts to ensure scheduler contention -> priority_yields > 0.
            for _ in 0..4 {
                if thread_sent < PHASE1_THREAD && !usb.should_nak_usb_out(HostPort::Thread) {
                    let len = build_spinel_payload(thread_sent, 0xA1, &mut payload_buf);
                    let ring_need = 2 + len;
                    if thread_in_flight_bytes + ring_need <= 192 {
                        let wlen = HdlcEncoder::encode(&payload_buf[..len], &mut wire_buf).unwrap();
                        assert_eq!(usb.feed_host_bytes(HostPort::Thread, &wire_buf[..wlen]), 1);
                        thread_in_flight_bytes += ring_need;
                        thread_sent += 1;
                        progressed = true;
                    }
                }
            }

            if zigbee_sent < PHASE1_ZIGBEE && !usb.should_nak_usb_out(HostPort::Zigbee) {
                let len = build_spinel_payload(zigbee_sent, 0x11, &mut payload_buf);
                let wlen = HdlcEncoder::encode(&payload_buf[..len], &mut wire_buf).unwrap();
                let _ = usb.feed_host_bytes(HostPort::Zigbee, &wire_buf[..wlen]);
                zigbee_sent += 1;
                progressed = true;
            }

            if !progressed {
                thread::yield_now();
            }
        }

        // Phase 2: Hot recovery via DTR falling edge -> rising edge on Zigbee, then resume draining.
        usb.on_control_line_state(HostPort::Zigbee, false, false);
        usb.on_control_line_state(HostPort::Zigbee, true, true);
        zigbee_rx_dec.reset();

        let total_thread = PHASE1_THREAD + PHASE2_THREAD;
        let mut p2_zigbee_sent = 0u32;
        let mut p2_zigbee_recv = 0u32;
        let mut p2_zigbee_in_flight = 0usize;
        let mut p2_zigbee_expected_seq = 0u32;

        while thread_recv < total_thread || p2_zigbee_recv < PHASE2_ZIGBEE {
            let mut progressed = false;

            while let Ok(Some(n)) = usb.poll_host_rx_hdlc(HostPort::Thread, &mut rx_buf) {
                progressed = true;
                thread_rx_dec.feed_slice(&rx_buf[..n], |res| {
                    let frame = res.expect("Thread RX decode phase 2");
                    verify_thread_payload(thread_recv, frame);
                    thread_in_flight_bytes -= 2 + frame.len();
                    thread_recv += 1;
                });
            }

            while let Ok(Some(n)) = usb.poll_host_rx_hdlc(HostPort::Zigbee, &mut rx_buf) {
                progressed = true;
                zigbee_rx_dec.feed_slice(&rx_buf[..n], |res| match res {
                    Ok(frame) => {
                        assert_eq!((frame[0] >> 4) & 0x03, 1);
                        // Phase 2 Zigbee frames carry seq >= 0x10000 to distinguish from any
                        // in-flight Phase 1 frame echoed right across the disconnect boundary.
                        if frame.len() >= 6 && frame[1] == 0x06 {
                            let seq = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
                            if seq >= 0x0001_0000 {
                                let p2_seq = seq - 0x0001_0000;
                                assert_eq!(
                                    p2_seq, p2_zigbee_expected_seq,
                                    "Phase 2 Zigbee frame out of order"
                                );
                                p2_zigbee_expected_seq += 1;
                                p2_zigbee_in_flight -= 2 + frame.len();
                                p2_zigbee_recv += 1;
                            }
                        }
                    }
                    Err(
                        HdlcDecodeError::CrcMismatch
                        | HdlcDecodeError::Aborted
                        | HdlcDecodeError::FrameOverflow
                        | HdlcDecodeError::FrameTooShort,
                    ) => {
                        panic!("unexpected Zigbee HDLC decode error after hot recovery");
                    }
                });
            }

            if thread_sent < total_thread && !usb.should_nak_usb_out(HostPort::Thread) {
                let len = build_spinel_payload(thread_sent, 0xA1, &mut payload_buf);
                let ring_need = 2 + len;
                if thread_in_flight_bytes + ring_need <= 192 {
                    let wlen = HdlcEncoder::encode(&payload_buf[..len], &mut wire_buf).unwrap();
                    assert_eq!(usb.feed_host_bytes(HostPort::Thread, &wire_buf[..wlen]), 1);
                    thread_in_flight_bytes += ring_need;
                    thread_sent += 1;
                    progressed = true;
                }
            }

            if p2_zigbee_sent < PHASE2_ZIGBEE && !usb.should_nak_usb_out(HostPort::Zigbee) {
                let tagged_seq = 0x0001_0000 + p2_zigbee_sent;
                let len = build_spinel_payload(tagged_seq, 0x22, &mut payload_buf);
                let ring_need = 2 + len;
                if p2_zigbee_in_flight + ring_need <= 160 {
                    let wlen = HdlcEncoder::encode(&payload_buf[..len], &mut wire_buf).unwrap();
                    assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &wire_buf[..wlen]), 1);
                    p2_zigbee_in_flight += ring_need;
                    p2_zigbee_sent += 1;
                    progressed = true;
                }
            }

            if !progressed {
                thread::yield_now();
            }
        }

        usb_done.store(true, Ordering::Release);
        let usb_telem = *usb.telemetry();
        let radio_telem = radio_handle.join().expect("radio thread panicked");
        (usb_telem, radio_telem, p2_zigbee_recv)
    });

    assert_eq!(usb_telem.port(HostPort::Thread).tx_drops, 0);
    assert_eq!(radio_telem.port(HostPort::Thread).rx_drops, 0);
    assert_eq!(
        radio_telem.port(HostPort::Thread).frames_tx,
        u64::from(PHASE1_THREAD + PHASE2_THREAD)
    );
    assert_eq!(
        radio_telem.port(HostPort::Thread).frames_rx,
        u64::from(PHASE1_THREAD + PHASE2_THREAD)
    );

    assert!(
        radio_telem.port(HostPort::Zigbee).rx_drops > 0,
        "stalled Zigbee RX must absorb rx_drops (got 0)"
    );
    assert!(
        radio_telem.priority_yields > 0,
        "expected scheduler anti-starvation priority_yields > 0"
    );
    assert_eq!(usb_telem.port(HostPort::Zigbee).soft_resets_injected, 1);
    assert_eq!(observed_zigbee_soft_resets.load(Ordering::Acquire), 1);
    assert_eq!(phase2_zigbee_received, PHASE2_ZIGBEE);
}

/// Regression test for the dual-core TOCTOU race between `pending_soft_reset`
/// and `host_tx_consumers` popping in `RadioCoreHalf::poll_radio_tx_frame` and
/// `RadioCoreHalf::poll_radio_tx_hdlc`, exercised on a tight 32-byte ring
/// (`DualCdcBridge<32, 32, 32>`) so `flush_to` wraparound is heavily stressed.
#[test]
fn soft_reset_toctou_ordering_and_tight_ring_wraparound() {
    fn run_mode(use_hdlc: bool) {
        const EPOCHS: u32 = 4_000;
        let mut bridge: DualCdcBridge<32, 32, 32> = DualCdcBridge::new();
        let (mut usb, mut radio) = bridge.split();

        let radio_completed_epoch = AtomicU64::new(0);
        let port = HostPort::Thread;
        let expected_reset = port.soft_reset_frame();

        let (usb_telem, radio_telem) = thread::scope(|s| {
            let radio_handle = s.spawn(|| {
                let mut frame_buf = [0u8; 32];
                let mut wire_buf = [0u8; 80];
                let mut hdlc_dec: HdlcDecoder<32> = HdlcDecoder::new();
                let mut observed_epoch = 0u32;
                let mut saw_soft_reset = false;

                let handle_frame = |rx_port: HostPort,
                                    frame: &[u8],
                                    observed_epoch: &mut u32,
                                    saw_soft_reset: &mut bool| {
                    assert_eq!(rx_port, port);
                    if frame == expected_reset {
                        assert!(
                            !*saw_soft_reset,
                            "duplicate SoftResetIid before post-reconnect frame (epoch={}, hdlc={use_hdlc})",
                            *observed_epoch
                        );
                        *saw_soft_reset = true;
                        return;
                    }

                    assert_eq!(frame.len(), 6, "unexpected frame len: {frame:?}");
                    assert_eq!(frame[1], 0x06, "unexpected spinel cmd: {frame:?}");
                    let seq = u32::from_le_bytes([frame[2], frame[3], frame[4], frame[5]]);
                    if seq == 0 {
                        // Pre-disconnect frame: legal ONLY before SoftResetIid is emitted.
                        assert!(
                            !*saw_soft_reset,
                            "stale pre-disconnect frame leaked after SoftResetIid (epoch={}, hdlc={use_hdlc})",
                            *observed_epoch
                        );
                    } else {
                        assert_eq!(
                            seq,
                            *observed_epoch + 1,
                            "post-reconnect frame lost or reordered (hdlc={use_hdlc})"
                        );
                        assert!(
                            *saw_soft_reset,
                            "post-reconnect frame epoch={seq} delivered BEFORE SoftResetIid (TOCTOU race, hdlc={use_hdlc})"
                        );
                        *saw_soft_reset = false;
                        *observed_epoch = seq;
                        radio_completed_epoch.store(u64::from(seq), Ordering::Release);
                    }
                };

                while observed_epoch < EPOCHS {
                    if use_hdlc {
                        match radio.poll_radio_tx_hdlc(&mut wire_buf) {
                            Ok(Some((rx_port, n))) => {
                                let mut decoded_any = false;
                                hdlc_dec.feed_slice(&wire_buf[..n], |res| {
                                    let frame = res.expect("valid radio TX HDLC frame");
                                    decoded_any = true;
                                    handle_frame(
                                        rx_port,
                                        frame,
                                        &mut observed_epoch,
                                        &mut saw_soft_reset,
                                    );
                                });
                                assert!(decoded_any);
                            }
                            Ok(None) => core::hint::spin_loop(),
                            Err(e) => panic!("unexpected poll_radio_tx_hdlc error: {e:?}"),
                        }
                    } else {
                        match radio.poll_radio_tx_frame(&mut frame_buf) {
                            Ok(Some((rx_port, n))) => {
                                handle_frame(
                                    rx_port,
                                    &frame_buf[..n],
                                    &mut observed_epoch,
                                    &mut saw_soft_reset,
                                );
                            }
                            Ok(None) => core::hint::spin_loop(),
                            Err(e) => panic!("unexpected poll_radio_tx_frame error: {e:?}"),
                        }
                    }
                }

                *radio.telemetry()
            });

            // Core 0: race disconnect + immediate post-reconnect frame against Core 1's tight poll loop.
            let mut wire_buf = [0u8; 32];
            let pre_payload = [0x81u8, 0x06, 0x00, 0x00, 0x00, 0x00];
            let pre_wlen = HdlcEncoder::encode(&pre_payload, &mut wire_buf).unwrap();
            let mut pre_wire = [0u8; 32];
            pre_wire[..pre_wlen].copy_from_slice(&wire_buf[..pre_wlen]);

            for epoch in 1..=EPOCHS {
                while radio_completed_epoch.load(Ordering::Acquire) < u64::from(epoch - 1) {
                    core::hint::spin_loop();
                }

                // Alternate between empty-ring TOCTOU race and pre-disconnect-frame flush + wraparound.
                if epoch % 2 == 0 {
                    assert_eq!(usb.feed_host_bytes(port, &pre_wire[..pre_wlen]), 1);
                }

                // Disconnect and immediately push post-reconnect frame back-to-back.
                usb.on_host_disconnect(port);
                let mut post_payload = [0x81u8, 0x06, 0, 0, 0, 0];
                post_payload[2..6].copy_from_slice(&epoch.to_le_bytes());
                let post_wlen = HdlcEncoder::encode(&post_payload, &mut wire_buf).unwrap();
                assert_eq!(usb.feed_host_bytes(port, &wire_buf[..post_wlen]), 1);
            }

            let usb_telem = *usb.telemetry();
            let radio_telem = radio_handle.join().expect("radio thread panicked");
            (usb_telem, radio_telem)
        });

        assert_eq!(usb_telem.port(port).tx_drops, 0);
        assert_eq!(usb_telem.port(port).soft_resets_injected, u64::from(EPOCHS));
        assert!(
            radio_telem.port(port).frames_tx >= u64::from(EPOCHS) * 2,
            "expected at least SoftResetIid + post-reconnect frame per epoch"
        );
    }

    run_mode(false);
    run_mode(true);
}
