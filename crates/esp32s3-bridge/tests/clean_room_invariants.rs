// SPDX-License-Identifier: MIT OR Apache-2.0
//! Clean-room invariant integration test suite for `esp32s3-bridge`.
//!
//! Covers P0 formal-verification and real-world fault-isolation invariants:
//! - CR-20 / CR-21: `SpscRing` `2*N` virtual index wraparound + `flush_to` / `flush_consumer_to`
//! - CR-22: `DualCdcBridge` priority & anti-starvation fairness across quota boundaries
//! - CR-23: 25x rapid Zigbee disconnect storm (`pending_soft_reset`) with Thread sibling isolation
//! - CR-24: `DualCdcBridge::init_in_place` on poisoned (`0xA5` / `0xFF`) memory
//! - RW-44: 3-second host CPU starvation stall on Zigbee RX isolating Thread RX

#![deny(unsafe_op_in_unsafe_fn)]

use std::collections::VecDeque;
use std::mem::MaybeUninit;

use esp32s3_bridge::{
    BackpressureState, BridgeTelemetry, DualCdcBridge, HdlcDecoder, HdlcEncoder, HostPort,
    RingError, SchedulerConfig, SpscRing,
};

/// Encodes a Spinel payload into an HDLC-Lite frame.
fn encode_hdlc(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; payload.len() * 2 + 8];
    let n = HdlcEncoder::encode(payload, &mut out).expect("HDLC encode must fit");
    out.truncate(n);
    out
}

/// Builds a tagged Spinel frame with a 4-byte sequence number and deterministic integrity tag.
fn make_spinel_frame(header: u8, tag: u8, seq: u32, payload_len: usize) -> Vec<u8> {
    assert!(payload_len >= 7, "tagged frame needs at least 7 bytes");
    let mut frame = Vec::with_capacity(payload_len);
    frame.push(header);
    frame.push(0x06); // SPINEL_CMD_PROP_VALUE_IS (non-reset command)
    frame.push(tag);
    frame.extend_from_slice(&seq.to_le_bytes());
    for i in 7..payload_len {
        let mix = (seq as u8).wrapping_add(tag).wrapping_add(i as u8);
        frame.push(mix ^ 0x5A);
    }
    frame
}

/// Extracts `(tag, seq)` and validates the integrity tail of a frame built by `make_spinel_frame`.
fn verify_spinel_frame(frame: &[u8], expected_iid: u8, expected_tag: u8, expected_seq: u32) {
    assert!(frame.len() >= 7, "frame too short: {}", frame.len());
    let actual_iid = (frame[0] & 0x30) >> 4;
    assert_eq!(actual_iid, expected_iid, "unexpected Spinel IID");
    assert_eq!(frame[1], 0x06, "unexpected Spinel command");
    assert_eq!(frame[2], expected_tag, "unexpected frame tag");
    let seq = u32::from_le_bytes([frame[3], frame[4], frame[5], frame[6]]);
    assert_eq!(seq, expected_seq, "out-of-order frame sequence");
    for (offset, &byte) in frame[7..].iter().enumerate() {
        let i = offset + 7;
        let expected = ((seq as u8).wrapping_add(expected_tag).wrapping_add(i as u8)) ^ 0x5A;
        assert_eq!(byte, expected, "payload corruption at byte {i}");
    }
}

/// Builds a small deterministic ring test frame containing a sequence ID and checksum bytes.
fn make_ring_frame(seq: u32, len: usize) -> Vec<u8> {
    let mut frame = Vec::with_capacity(len);
    let seq_bytes = seq.to_le_bytes();
    for i in 0..len {
        let b = seq_bytes[i % 4].wrapping_add((i as u8).wrapping_mul(17));
        frame.push(b);
    }
    frame
}

/// Drives both unsplit (`flush_consumer_to`) and split (`flush_to`) `SpscRing<N>`
/// across >= 24 full `2*N` virtual index wraparounds with interleaved partial flushes.
fn run_spsc_2n_wraparound_and_flush_stress<const N: usize>() {
    // --- Phase A: Unsplit SpscRing with flush_consumer_to ---
    {
        let ring: SpscRing<N> = SpscRing::new();
        let mut model: VecDeque<Vec<u8>> = VecDeque::new();
        let mut seq = 0u32;
        let mut total_bytes_pushed = 0usize;
        let target_bytes = 24 * (2 * N);
        let mut scratch = [0u8; 32];

        while total_bytes_pushed < target_bytes {
            // Push 1..=3 pre-flush frames.
            let pre_count = (seq as usize % 3) + 1;
            let mut pushed_pre = 0usize;
            for _ in 0..pre_count {
                let payload_len = (seq as usize) % 9; // 0..=8 bytes (+2 header = 2..=10)
                let frame = make_ring_frame(seq, payload_len);
                if ring.push_frame(&frame).is_ok() {
                    total_bytes_pushed += 2 + payload_len;
                    model.push_back(frame);
                    seq += 1;
                    pushed_pre += 1;
                } else {
                    break;
                }
            }

            // Capture snapshot tail before pushing post-flush frames.
            let flush_target = ring.tail_snapshot();
            let pre_live_count = model.len();

            // Push 1..=2 post-flush frames that MUST survive flush_consumer_to(flush_target).
            let post_count = (seq as usize % 2) + 1;
            for _ in 0..post_count {
                let payload_len = ((seq as usize) * 3) % 8; // 0..=7 bytes
                let frame = make_ring_frame(seq, payload_len);
                if ring.push_frame(&frame).is_ok() {
                    total_bytes_pushed += 2 + payload_len;
                    model.push_back(frame);
                    seq += 1;
                } else {
                    break;
                }
            }

            // Out-of-bounds flush targets must be harmless no-ops.
            ring.flush_consumer_to(2 * N);
            ring.flush_consumer_to(usize::MAX);

            // Execute partial flush on every odd cycle, or normal FIFO pop on even cycles.
            if (seq % 2) == 1 && pushed_pre > 0 {
                ring.flush_consumer_to(flush_target);
                for _ in 0..pre_live_count {
                    model.pop_front();
                }
            }

            // Drain all remaining frames and verify exact FIFO order and zero corruption.
            while let Some(expected) = model.pop_front() {
                let n = ring
                    .pop_frame(&mut scratch)
                    .expect("expected post-flush frame must pop cleanly");
                assert_eq!(
                    &scratch[..n],
                    expected.as_slice(),
                    "FIFO/data mismatch in unsplit SpscRing<{N}>"
                );
            }
            assert!(ring.is_empty());
            assert_eq!(ring.pop_frame(&mut scratch), Err(RingError::Empty));
        }
    }

    // --- Phase B: Split (SpscProducer, SpscConsumer) with flush_to ---
    {
        let mut ring: SpscRing<N> = SpscRing::new();
        let (mut prod, mut cons) = ring.split();
        let mut model: VecDeque<Vec<u8>> = VecDeque::new();
        let mut seq = 10_000u32;
        let mut total_bytes_pushed = 0usize;
        let target_bytes = 24 * (2 * N);
        let mut scratch = [0u8; 32];

        while total_bytes_pushed < target_bytes {
            // Leave 1 frame already queued across iterations to exercise non-zero head
            // crossing the 2*N wrap boundary while target_tail wraps past 2*N.
            let pre_count = (seq as usize % 3) + 1;
            for _ in 0..pre_count {
                let payload_len = (seq as usize) % 10;
                let frame = make_ring_frame(seq, payload_len);
                if prod.push_frame(&frame).is_ok() {
                    total_bytes_pushed += 2 + payload_len;
                    model.push_back(frame);
                    seq += 1;
                } else {
                    break;
                }
            }

            let stale_tail = prod.tail_snapshot();
            let stale_count = model.len();

            // Push post-flush frames.
            let post_count = (seq as usize % 2) + 1;
            for _ in 0..post_count {
                let payload_len = ((seq as usize) + 5) % 9;
                let frame = make_ring_frame(seq, payload_len);
                if prod.push_frame(&frame).is_ok() {
                    total_bytes_pushed += 2 + payload_len;
                    model.push_back(frame);
                    seq += 1;
                } else {
                    break;
                }
            }

            // Invalid targets must not corrupt state.
            cons.flush_to(2 * N);
            cons.flush_to(usize::MAX);

            // Flush stale prefix.
            cons.flush_to(stale_tail);
            for _ in 0..stale_count {
                model.pop_front();
            }

            // Pop all but at most 1 frame using alternating pop_frame and try_pop_frame_with
            // so the ring cursor advances continuously with non-empty carryover across 2*N.
            while model.len() > 1 {
                let expected = model.pop_front().unwrap();
                if (expected.len() & 1) == 0 {
                    let n = cons
                        .pop_frame(&mut scratch)
                        .expect("split pop_frame must succeed");
                    assert_eq!(&scratch[..n], expected.as_slice());
                } else {
                    let mut assembled = Vec::new();
                    let popped = cons
                        .try_pop_frame_with(|first, second| -> Result<usize, ()> {
                            assembled.extend_from_slice(first);
                            assembled.extend_from_slice(second);
                            Ok(first.len() + second.len())
                        })
                        .expect("closure never fails")
                        .expect("expected frame must be present");
                    assert_eq!(popped, expected.len());
                    assert_eq!(assembled, expected);
                }
            }

            // Calling flush_to with an already-passed stale_tail (when consumer is ahead
            // and producer has not wrapped onto it) must be a no-op if out of [head, tail].
            // Drain if we are near capacity so next iteration always makes progress.
            if prod.free() < 16 {
                while let Some(expected) = model.pop_front() {
                    let n = cons.pop_frame(&mut scratch).expect("drain must succeed");
                    assert_eq!(&scratch[..n], expected.as_slice());
                }
            }
        }

        // Final drain.
        while let Some(expected) = model.pop_front() {
            let n = cons
                .pop_frame(&mut scratch)
                .expect("final drain must succeed");
            assert_eq!(&scratch[..n], expected.as_slice());
        }
        assert!(cons.is_empty());
        assert!(!cons.has_data());
        assert_eq!(cons.pop_frame(&mut scratch), Err(RingError::Empty));
    }
}

#[test]
fn cr20_cr21_spsc_ring_2n_virtual_wraparound_and_flush_to_stress() {
    // Power-of-two size
    run_spsc_2n_wraparound_and_flush_stress::<64>();
    // Non-power-of-two sizes (prime, odd composite, even non-power-of-two)
    run_spsc_2n_wraparound_and_flush_stress::<53>();
    run_spsc_2n_wraparound_and_flush_stress::<77>();
    run_spsc_2n_wraparound_and_flush_stress::<100>();
}

#[test]
fn cr22_dual_cdc_fairness_saturated_quota_boundaries() {
    const TOTAL_FRAMES: usize = 1_000;

    for quota in [0u8, 1, 4, 255] {
        let effective_quota = usize::from(quota.max(1));
        let mut bridge: DualCdcBridge<512, 512, 128> =
            DualCdcBridge::with_config(SchedulerConfig {
                max_consecutive_thread: quota,
            });

        let mut next_thread_in = 0u32;
        let mut next_zigbee_in = 0u32;
        let mut expected_thread_out = 0u32;
        let mut expected_zigbee_out = 0u32;

        let mut thread_count = 0usize;
        let mut zigbee_count = 0usize;
        let mut consecutive_thread_run = 0usize;
        let mut max_thread_run = 0usize;
        let mut consecutive_zigbee_run = 0usize;
        let mut max_zigbee_run = 0usize;

        let mut out = [0u8; 128];

        // Pre-saturate both TX rings before starting.
        for _ in 0..8 {
            let tf = encode_hdlc(&make_spinel_frame(0x81, 0x10, next_thread_in, 12));
            assert_eq!(bridge.feed_host_bytes(HostPort::Thread, &tf), 1);
            next_thread_in += 1;

            let zf = encode_hdlc(&make_spinel_frame(0x82, 0x20, next_zigbee_in, 12));
            assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &zf), 1);
            next_zigbee_in += 1;
        }

        for _ in 0..TOTAL_FRAMES {
            let (port, len) = bridge
                .poll_radio_tx_frame(&mut out)
                .expect("poll_radio_tx_frame must not fail")
                .expect("both rings are saturated so a frame must always be ready");

            match port {
                HostPort::Thread => {
                    verify_spinel_frame(&out[..len], 0, 0x10, expected_thread_out);
                    expected_thread_out += 1;
                    thread_count += 1;
                    consecutive_thread_run += 1;
                    max_thread_run = max_thread_run.max(consecutive_thread_run);
                    consecutive_zigbee_run = 0;

                    // Replenish Thread immediately so both rings remain continuously saturated.
                    let tf = encode_hdlc(&make_spinel_frame(0x81, 0x10, next_thread_in, 12));
                    assert_eq!(bridge.feed_host_bytes(HostPort::Thread, &tf), 1);
                    next_thread_in += 1;
                }
                HostPort::Zigbee => {
                    verify_spinel_frame(&out[..len], 1, 0x20, expected_zigbee_out);
                    expected_zigbee_out += 1;
                    zigbee_count += 1;
                    consecutive_zigbee_run += 1;
                    max_zigbee_run = max_zigbee_run.max(consecutive_zigbee_run);
                    consecutive_thread_run = 0;

                    // Replenish Zigbee immediately so both rings remain continuously saturated.
                    let zf = encode_hdlc(&make_spinel_frame(0x82, 0x20, next_zigbee_in, 12));
                    assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &zf), 1);
                    next_zigbee_in += 1;
                }
            }
        }

        assert_eq!(thread_count + zigbee_count, TOTAL_FRAMES);
        assert!(
            max_thread_run <= effective_quota,
            "quota={quota}: Zigbee delayed by {max_thread_run} Thread frames (limit {effective_quota})"
        );
        assert_eq!(
            max_thread_run, effective_quota,
            "quota={quota}: saturated Thread should reach exact quota boundary"
        );
        assert_eq!(
            max_zigbee_run, 1,
            "quota={quota}: Thread must never be starved (Zigbee yields after 1 slot)"
        );
        assert!(
            thread_count > 0 && zigbee_count > 0,
            "quota={quota}: neither protocol may starve"
        );

        let expected_zigbee = TOTAL_FRAMES / (effective_quota + 1);
        assert_eq!(zigbee_count, expected_zigbee, "quota={quota}");
        assert_eq!(
            thread_count,
            TOTAL_FRAMES - expected_zigbee,
            "quota={quota}"
        );

        let tel = bridge.telemetry();
        assert_eq!(tel.port(HostPort::Thread).frames_tx, thread_count as u64);
        assert_eq!(tel.port(HostPort::Zigbee).frames_tx, zigbee_count as u64);
        assert_eq!(tel.priority_yields, zigbee_count as u64);
        assert_eq!(tel.port(HostPort::Thread).tx_drops, 0);
        assert_eq!(tel.port(HostPort::Zigbee).tx_drops, 0);
    }
}

#[test]
fn cr23_pending_soft_reset_25x_rapid_disconnect_storm_and_sibling_isolation() {
    const DISCONNECT_CYCLES: usize = 25;
    const THREAD_FRAMES_PER_CYCLE: u32 = 20;
    const TOTAL_THREAD_FRAMES: u32 = (DISCONNECT_CYCLES as u32) * THREAD_FRAMES_PER_CYCLE;
    const TAG_THREAD_TX: u8 = 0x31;
    const TAG_THREAD_RX: u8 = 0x32;
    const TAG_ZIGBEE_STALE: u8 = 0xEE;
    const TAG_ZIGBEE_FRESH: u8 = 0xAA;

    let mut bridge: DualCdcBridge<1024, 1024, 128> = DualCdcBridge::new();
    let (mut usb, mut radio) = bridge.split();

    usb.on_control_line_state(HostPort::Thread, true, false);
    usb.on_control_line_state(HostPort::Zigbee, true, false);

    let mut next_thread_tx = 0u32;
    let mut expected_thread_tx = 0u32;
    let mut next_thread_rx = 0u32;
    let mut expected_thread_rx = 0u32;
    let mut stale_zigbee_seq = 0u32;
    let mut zigbee_soft_resets_seen = 0usize;

    let mut frame_buf = [0u8; 128];
    let zigbee_reset = HostPort::Zigbee.soft_reset_frame();
    let thread_reset = HostPort::Thread.soft_reset_frame();

    for cycle in 0..DISCONNECT_CYCLES {
        // Re-assert Zigbee DTR for this cycle.
        usb.on_control_line_state(HostPort::Zigbee, true, false);

        // Saturate Zigbee TX ring with stale pre-disconnect frames.
        // On the final cycle, leave headroom so we can also push fresh post-reconnect
        // frames *before* Core 1 polls the pending soft reset (testing flush_to precision).
        let max_stale_pushes = if cycle + 1 == DISCONNECT_CYCLES {
            10
        } else {
            64
        };
        for _ in 0..max_stale_pushes {
            let stale = encode_hdlc(&make_spinel_frame(
                0x81,
                TAG_ZIGBEE_STALE,
                stale_zigbee_seq,
                24,
            ));
            let enq = usb.feed_host_bytes(HostPort::Zigbee, &stale);
            stale_zigbee_seq += 1;
            if enq == 0 {
                break;
            }
        }
        if cycle + 1 < DISCONNECT_CYCLES {
            assert!(
                matches!(
                    usb.host_tx_backpressure(HostPort::Zigbee),
                    BackpressureState::HighWater | BackpressureState::Full
                ),
                "Zigbee TX ring should be saturated before disconnect on cycle {cycle}"
            );
        }

        // Send first half of Thread TX/RX batch for this cycle.
        for _ in 0..(THREAD_FRAMES_PER_CYCLE / 2) {
            let t_tx = encode_hdlc(&make_spinel_frame(0x81, TAG_THREAD_TX, next_thread_tx, 16));
            assert_eq!(usb.feed_host_bytes(HostPort::Thread, &t_tx), 1);
            next_thread_tx += 1;

            let t_rx = encode_hdlc(&make_spinel_frame(0x81, TAG_THREAD_RX, next_thread_rx, 16));
            assert_eq!(radio.feed_radio_bytes(&t_rx), 1);
            next_thread_rx += 1;
        }

        // Trigger rapid Zigbee disconnect (pending_soft_reset mailbox + flush_until_tail).
        usb.on_host_disconnect(HostPort::Zigbee);
        assert!(!usb.is_host_connected(HostPort::Zigbee));
        assert!(usb.is_host_connected(HostPort::Thread));

        // Send second half of Thread TX/RX batch for this cycle while Zigbee reset is pending.
        for _ in 0..(THREAD_FRAMES_PER_CYCLE / 2) {
            let t_tx = encode_hdlc(&make_spinel_frame(0x81, TAG_THREAD_TX, next_thread_tx, 16));
            assert_eq!(usb.feed_host_bytes(HostPort::Thread, &t_tx), 1);
            next_thread_tx += 1;

            let t_rx = encode_hdlc(&make_spinel_frame(0x81, TAG_THREAD_RX, next_thread_rx, 16));
            assert_eq!(radio.feed_radio_bytes(&t_rx), 1);
            next_thread_rx += 1;
        }

        // On all cycles except the final one (and intentionally skipping radio poll on every
        // 5th cycle so pending_soft_reset accumulates > 1), drain radio TX and Thread RX.
        if cycle + 1 < DISCONNECT_CYCLES && (cycle % 5) != 2 {
            while let Some((port, len)) = radio
                .poll_radio_tx_frame(&mut frame_buf)
                .expect("poll_radio_tx_frame must succeed")
            {
                match port {
                    HostPort::Thread => {
                        assert_ne!(
                            &frame_buf[..len],
                            &thread_reset,
                            "spurious Thread soft reset during Zigbee storm"
                        );
                        verify_spinel_frame(
                            &frame_buf[..len],
                            0,
                            TAG_THREAD_TX,
                            expected_thread_tx,
                        );
                        expected_thread_tx += 1;
                    }
                    HostPort::Zigbee => {
                        assert_eq!(
                            &frame_buf[..len],
                            &zigbee_reset,
                            "stale Zigbee frame leaked instead of SoftResetIid"
                        );
                        zigbee_soft_resets_seen += 1;
                    }
                }
            }
        }

        // Drain Thread RX continuously so Thread RX ring never fills.
        while let Some(len) = usb
            .pop_host_rx_frame(HostPort::Thread, &mut frame_buf)
            .expect("Thread RX pop must succeed")
        {
            verify_spinel_frame(&frame_buf[..len], 0, TAG_THREAD_RX, expected_thread_rx);
            expected_thread_rx += 1;
        }
    }

    // Final reconnect: enqueue fresh Zigbee frames immediately *before* Core 1 drains the
    // final pending soft reset, verifying flush_to discards stale pre-disconnect frames
    // while preserving post-reconnect frames in exact FIFO order.
    usb.on_control_line_state(HostPort::Zigbee, true, false);
    const FRESH_ZIGBEE_FRAMES: u32 = 8;
    for seq in 0..FRESH_ZIGBEE_FRAMES {
        let fresh = encode_hdlc(&make_spinel_frame(0x81, TAG_ZIGBEE_FRESH, seq, 16));
        assert_eq!(usb.feed_host_bytes(HostPort::Zigbee, &fresh), 1);
    }

    let mut expected_fresh_zigbee = 0u32;
    while let Some((port, len)) = radio
        .poll_radio_tx_frame(&mut frame_buf)
        .expect("final radio drain must succeed")
    {
        match port {
            HostPort::Thread => {
                assert_ne!(
                    &frame_buf[..len],
                    &thread_reset,
                    "spurious Thread soft reset on final drain"
                );
                verify_spinel_frame(&frame_buf[..len], 0, TAG_THREAD_TX, expected_thread_tx);
                expected_thread_tx += 1;
            }
            HostPort::Zigbee => {
                if frame_buf[..len] == zigbee_reset {
                    zigbee_soft_resets_seen += 1;
                } else {
                    verify_spinel_frame(
                        &frame_buf[..len],
                        1,
                        TAG_ZIGBEE_FRESH,
                        expected_fresh_zigbee,
                    );
                    expected_fresh_zigbee += 1;
                }
            }
        }
    }

    // Drain any remaining Thread RX frames.
    while let Some(len) = usb
        .pop_host_rx_frame(HostPort::Thread, &mut frame_buf)
        .expect("final Thread RX drain must succeed")
    {
        verify_spinel_frame(&frame_buf[..len], 0, TAG_THREAD_RX, expected_thread_rx);
        expected_thread_rx += 1;
    }

    assert_eq!(expected_thread_tx, TOTAL_THREAD_FRAMES);
    assert_eq!(expected_thread_rx, TOTAL_THREAD_FRAMES);
    assert_eq!(expected_fresh_zigbee, FRESH_ZIGBEE_FRAMES);
    assert_eq!(zigbee_soft_resets_seen, DISCONNECT_CYCLES);

    // Sibling isolation telemetry assertions.
    let usb_tel = usb.telemetry();
    let radio_tel = radio.telemetry();
    assert_eq!(usb_tel.port(HostPort::Thread).tx_drops, 0);
    assert_eq!(usb_tel.port(HostPort::Thread).soft_resets_injected, 0);
    assert_eq!(usb_tel.port(HostPort::Thread).crc_errors, 0);
    assert_eq!(usb_tel.port(HostPort::Thread).framing_errors, 0);
    assert_eq!(
        usb_tel.port(HostPort::Zigbee).soft_resets_injected,
        DISCONNECT_CYCLES as u64
    );

    assert_eq!(
        radio_tel.port(HostPort::Thread).frames_tx,
        u64::from(TOTAL_THREAD_FRAMES)
    );
    assert_eq!(
        radio_tel.port(HostPort::Thread).frames_rx,
        u64::from(TOTAL_THREAD_FRAMES)
    );
    assert_eq!(radio_tel.port(HostPort::Thread).rx_drops, 0);
    assert_eq!(
        radio_tel.port(HostPort::Zigbee).frames_tx,
        (DISCONNECT_CYCLES as u64) + u64::from(FRESH_ZIGBEE_FRAMES)
    );
}

#[test]
fn cr24_dual_cdc_init_in_place_on_poisoned_memory() {
    const FRAMES_PER_PORT: u32 = 32;

    for poison_byte in [0xA5u8, 0xFFu8] {
        let mut storage: Box<MaybeUninit<DualCdcBridge>> = Box::new(MaybeUninit::uninit());

        // SAFETY: `storage.as_mut_ptr()` points to valid, aligned, writable uninitialized
        // memory of size `size_of::<DualCdcBridge>()`. Poisoning every byte and then calling
        // `DualCdcBridge::init_in_place` initializes all fields without reading uninit memory.
        let bridge: &mut DualCdcBridge = unsafe {
            core::ptr::write_bytes(
                storage.as_mut_ptr().cast::<u8>(),
                poison_byte,
                core::mem::size_of::<DualCdcBridge>(),
            );
            DualCdcBridge::init_in_place(storage.as_mut_ptr());
            storage.assume_init_mut()
        };

        // 1. Verify completely clean initial state (no poison residue).
        assert_eq!(*bridge.telemetry(), BridgeTelemetry::default());
        assert_eq!(bridge.config(), SchedulerConfig::default());
        assert!(!bridge.is_host_connected(HostPort::Thread));
        assert!(!bridge.is_host_connected(HostPort::Zigbee));
        assert_eq!(
            bridge.host_tx_backpressure(HostPort::Thread),
            BackpressureState::Normal
        );
        assert_eq!(
            bridge.host_tx_backpressure(HostPort::Zigbee),
            BackpressureState::Normal
        );
        assert_eq!(
            bridge.host_rx_backpressure(HostPort::Thread),
            BackpressureState::Normal
        );
        assert_eq!(
            bridge.host_rx_backpressure(HostPort::Zigbee),
            BackpressureState::Normal
        );
        assert!(!bridge.should_nak_usb_out(HostPort::Thread));
        assert!(!bridge.should_nak_usb_out(HostPort::Zigbee));

        let mut frame_buf = [0u8; 512];
        let mut hdlc_buf = [0u8; 1040];
        assert_eq!(bridge.poll_radio_tx_frame(&mut frame_buf).unwrap(), None);
        assert_eq!(
            bridge
                .pop_host_rx_frame(HostPort::Thread, &mut frame_buf)
                .unwrap(),
            None
        );
        assert_eq!(
            bridge
                .pop_host_rx_frame(HostPort::Zigbee, &mut frame_buf)
                .unwrap(),
            None
        );

        // 2. Full bidirectional Thread + Zigbee traffic over HDLC.
        let mut radio_rx_decoder: HdlcDecoder<512> = HdlcDecoder::new();
        let mut host_thread_decoder: HdlcDecoder<512> = HdlcDecoder::new();
        let mut host_zigbee_decoder: HdlcDecoder<512> = HdlcDecoder::new();

        let mut expected_thread_tx = 0u32;
        let mut expected_zigbee_tx = 0u32;
        let mut expected_thread_rx = 0u32;
        let mut expected_zigbee_rx = 0u32;

        for seq in 0..FRAMES_PER_PORT {
            // Host -> Radio (both Thread and Zigbee).
            let t_tx = encode_hdlc(&make_spinel_frame(0x81, 0x41, seq, 20));
            let z_tx = encode_hdlc(&make_spinel_frame(0x81, 0x42, seq, 20));
            assert_eq!(bridge.feed_host_bytes(HostPort::Thread, &t_tx), 1);
            assert_eq!(bridge.feed_host_bytes(HostPort::Zigbee, &z_tx), 1);

            while let Some((port, enc_len)) = bridge.poll_radio_tx_hdlc(&mut hdlc_buf).unwrap() {
                let mut decoded_count = 0usize;
                radio_rx_decoder.feed_slice(&hdlc_buf[..enc_len], |res| {
                    let frame = res.expect("radio HDLC frame must decode cleanly");
                    decoded_count += 1;
                    match port {
                        HostPort::Thread => {
                            verify_spinel_frame(frame, 0, 0x41, expected_thread_tx);
                            expected_thread_tx += 1;
                        }
                        HostPort::Zigbee => {
                            verify_spinel_frame(frame, 1, 0x42, expected_zigbee_tx);
                            expected_zigbee_tx += 1;
                        }
                    }
                });
                assert_eq!(decoded_count, 1);
            }

            // Radio -> Host (both IID 0 Thread and IID 1 Zigbee).
            let mut radio_wire = encode_hdlc(&make_spinel_frame(0x81, 0x51, seq, 22));
            radio_wire.extend_from_slice(&encode_hdlc(&make_spinel_frame(0x91, 0x52, seq, 22)));
            assert_eq!(bridge.feed_radio_bytes(&radio_wire), 2);

            while let Some(enc_len) = bridge
                .poll_host_rx_hdlc(HostPort::Thread, &mut hdlc_buf)
                .unwrap()
            {
                let mut decoded_count = 0usize;
                host_thread_decoder.feed_slice(&hdlc_buf[..enc_len], |res| {
                    let frame = res.expect("Thread host HDLC frame must decode cleanly");
                    decoded_count += 1;
                    verify_spinel_frame(frame, 0, 0x51, expected_thread_rx);
                    expected_thread_rx += 1;
                });
                assert_eq!(decoded_count, 1);
            }

            while let Some(enc_len) = bridge
                .poll_host_rx_hdlc(HostPort::Zigbee, &mut hdlc_buf)
                .unwrap()
            {
                let mut decoded_count = 0usize;
                host_zigbee_decoder.feed_slice(&hdlc_buf[..enc_len], |res| {
                    let frame = res.expect("Zigbee host HDLC frame must decode cleanly");
                    decoded_count += 1;
                    verify_spinel_frame(frame, 1, 0x52, expected_zigbee_rx);
                    expected_zigbee_rx += 1;
                });
                assert_eq!(decoded_count, 1);
            }
        }

        assert_eq!(expected_thread_tx, FRAMES_PER_PORT);
        assert_eq!(expected_zigbee_tx, FRAMES_PER_PORT);
        assert_eq!(expected_thread_rx, FRAMES_PER_PORT);
        assert_eq!(expected_zigbee_rx, FRAMES_PER_PORT);

        let tel = bridge.telemetry();
        assert_eq!(
            tel.port(HostPort::Thread).frames_tx,
            u64::from(FRAMES_PER_PORT)
        );
        assert_eq!(
            tel.port(HostPort::Thread).frames_rx,
            u64::from(FRAMES_PER_PORT)
        );
        assert_eq!(
            tel.port(HostPort::Zigbee).frames_tx,
            u64::from(FRAMES_PER_PORT)
        );
        assert_eq!(
            tel.port(HostPort::Zigbee).frames_rx,
            u64::from(FRAMES_PER_PORT)
        );
        assert_eq!(tel.port(HostPort::Thread).tx_drops, 0);
        assert_eq!(tel.port(HostPort::Thread).rx_drops, 0);
        assert_eq!(tel.port(HostPort::Zigbee).tx_drops, 0);
        assert_eq!(tel.port(HostPort::Zigbee).rx_drops, 0);
        assert_eq!(tel.radio_crc_errors, 0);
        assert_eq!(tel.radio_framing_errors, 0);
        assert_eq!(tel.unknown_iid_drops, 0);

        // SAFETY: `storage` was fully initialized above by `init_in_place`.
        unsafe {
            storage.assume_init_drop();
        }
    }
}

#[test]
fn rw44_host_cpu_starvation_3s_stalled_zigbee_reader_isolates_thread() {
    // Default 2048-byte per-port RX rings.
    // Each Zigbee IID 1 frame is 30 bytes payload + 2 bytes ring header = 32 bytes,
    // so 2048 / 32 = 64 frames fit cleanly before Zigbee RX hits BackpressureState::Full
    // and drops the remaining 136 of 200 frames during the 3-second stall.
    const STALL_TICKS: u32 = 100; // 100 x 30 ms simulated ticks = 3,000 ms stall
    const THREAD_PER_TICK: u32 = 5; // 500 IID 0 frames during stall
    const ZIGBEE_PER_TICK: u32 = 2; // 200 IID 1 frames during stall
    const TOTAL_STALL_THREAD: u32 = STALL_TICKS * THREAD_PER_TICK;
    const TOTAL_STALL_ZIGBEE: u32 = STALL_TICKS * ZIGBEE_PER_TICK;
    const ZIGBEE_RING_FRAME_CAP: u32 = 2048 / 32; // 64 frames

    let mut bridge: DualCdcBridge = DualCdcBridge::new();
    let mut thread_seq_in = 0u32;
    let mut zigbee_seq_in = 0u32;
    let mut expected_thread_rx = 0u32;
    let mut out = [0u8; 512];

    // --- Phase 1: 3-second simulated CPU starvation stall on Zigbee reader ---
    for _tick in 0..STALL_TICKS {
        // Interleave IID 0 (Thread) and IID 1 (Zigbee) frames on the single radio link.
        let mut wire = Vec::new();
        for i in 0..THREAD_PER_TICK {
            wire.extend_from_slice(&encode_hdlc(&make_spinel_frame(
                0x81,
                0x70,
                thread_seq_in,
                24,
            )));
            thread_seq_in += 1;

            if i < ZIGBEE_PER_TICK {
                wire.extend_from_slice(&encode_hdlc(&make_spinel_frame(
                    0x91,
                    0x71,
                    zigbee_seq_in,
                    30,
                )));
                zigbee_seq_in += 1;
            }
        }
        let _ = bridge.feed_radio_bytes(&wire);

        // Thread host actively reads every tick; Zigbee host is completely stalled.
        while let Some(len) = bridge
            .pop_host_rx_frame(HostPort::Thread, &mut out)
            .expect("Thread RX pop must succeed")
        {
            verify_spinel_frame(&out[..len], 0, 0x70, expected_thread_rx);
            expected_thread_rx += 1;
        }
    }

    // Verify complete Thread isolation during the 3-second Zigbee stall.
    assert_eq!(expected_thread_rx, TOTAL_STALL_THREAD);
    assert_eq!(
        bridge.telemetry().port(HostPort::Thread).frames_rx,
        u64::from(TOTAL_STALL_THREAD)
    );
    assert_eq!(bridge.telemetry().port(HostPort::Thread).rx_drops, 0);
    assert_eq!(
        bridge.host_rx_backpressure(HostPort::Thread),
        BackpressureState::Normal
    );

    // Verify Zigbee RX ring saturated and dropped excess frames cleanly.
    assert_eq!(
        bridge.host_rx_backpressure(HostPort::Zigbee),
        BackpressureState::Full
    );
    assert_eq!(
        bridge.telemetry().port(HostPort::Zigbee).frames_rx,
        u64::from(ZIGBEE_RING_FRAME_CAP)
    );
    assert_eq!(
        bridge.telemetry().port(HostPort::Zigbee).rx_drops,
        u64::from(TOTAL_STALL_ZIGBEE - ZIGBEE_RING_FRAME_CAP)
    );
    assert_eq!(bridge.telemetry().radio_crc_errors, 0);
    assert_eq!(bridge.telemetry().radio_framing_errors, 0);

    // --- Phase 2: Zigbee host resumes polling and recovers cleanly ---
    let mut drained_zigbee = 0u32;
    while let Some(len) = bridge
        .pop_host_rx_frame(HostPort::Zigbee, &mut out)
        .expect("Zigbee RX drain after stall must succeed")
    {
        verify_spinel_frame(&out[..len], 1, 0x71, drained_zigbee);
        drained_zigbee += 1;
    }
    assert_eq!(drained_zigbee, ZIGBEE_RING_FRAME_CAP);
    assert_eq!(
        bridge.host_rx_backpressure(HostPort::Zigbee),
        BackpressureState::Normal
    );

    // Stream post-recovery traffic on both ports and verify zero additional drops.
    const RECOVERY_FRAMES: u32 = 50;
    let drops_before_recovery = bridge.telemetry().port(HostPort::Zigbee).rx_drops;
    let recovery_zigbee_start = zigbee_seq_in;
    for recovery_zigbee_seq in recovery_zigbee_start..(recovery_zigbee_start + RECOVERY_FRAMES) {
        let mut wire = encode_hdlc(&make_spinel_frame(0x81, 0x70, thread_seq_in, 24));
        thread_seq_in += 1;
        wire.extend_from_slice(&encode_hdlc(&make_spinel_frame(
            0x91,
            0x71,
            recovery_zigbee_seq,
            30,
        )));
        assert_eq!(bridge.feed_radio_bytes(&wire), 2);

        let t_len = bridge
            .pop_host_rx_frame(HostPort::Thread, &mut out)
            .unwrap()
            .expect("post-recovery Thread frame must be present");
        verify_spinel_frame(&out[..t_len], 0, 0x70, expected_thread_rx);
        expected_thread_rx += 1;

        let z_len = bridge
            .pop_host_rx_frame(HostPort::Zigbee, &mut out)
            .unwrap()
            .expect("post-recovery Zigbee frame must be present");
        verify_spinel_frame(&out[..z_len], 1, 0x71, recovery_zigbee_seq);
    }

    assert_eq!(expected_thread_rx, TOTAL_STALL_THREAD + RECOVERY_FRAMES);
    assert_eq!(bridge.telemetry().port(HostPort::Thread).rx_drops, 0);
    assert_eq!(
        bridge.telemetry().port(HostPort::Zigbee).rx_drops,
        drops_before_recovery,
        "no additional Zigbee drops should occur once polling resumes"
    );
    assert_eq!(
        bridge.telemetry().port(HostPort::Zigbee).frames_rx,
        u64::from(ZIGBEE_RING_FRAME_CAP + RECOVERY_FRAMES)
    );
}
