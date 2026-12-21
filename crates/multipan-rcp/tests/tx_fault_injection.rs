// SPDX-License-Identifier: MIT OR Apache-2.0
//! SIM-04: Asynchronous RAIL TX fault-injection and 1:1 Spinel `LastStatus` accounting suite.
//!
//! Mirrors the real EFR32MG24 ZBT-2 `open_multipan_rcp_tick` loop (2-pass drain +
//! `LAST_TX_POLL` single-slot latch) with a `FaultInjectingRailHal` (`ASYNC_TX = true`,
//! `HW_CSMA_BACKOFF = true`, `HW_FCS = true`) and a strict `TxLedger` asserting:
//! - 1:1 `(iid, tid)` `PropValueIs(LastStatus, ...)` accounting (no lost or duplicate replies)
//! - `status != SPINEL_STATUS_FAILURE` (never triggers OpenThread `SubMac::HandleTransmitDone` SIGABRT)
//! - Every TX completes in `< 5_000_000 us` (below `otbr-agent`'s 5 s `radio tx timeout`).

use std::collections::{HashMap, VecDeque};

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_tx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawTxMeta,
};
use multipan_rcp::{
    CsmaParams, HalError, MultipanRcp, RadioHal, DEFAULT_QUEUE_CAP, MAX_SPINEL_PACKET_LEN,
    SPINEL_STATUS_CCA_FAILURE, SPINEL_STATUS_FAILURE, SPINEL_STATUS_NO_ACK, SPINEL_STATUS_OK,
};

const THREAD_PAN_ID: u16 = 0x1234;
const THREAD_SHORT_ADDR: u16 = 0x1111;
const THREAD_EXT_ADDR: u64 = 0x0200_0000_0000_1111;
const THREAD_PEER_SHORT: u16 = 0x2222;

const ZIGBEE_PAN_ID: u16 = 0x5678;
const ZIGBEE_SHORT_ADDR: u16 = 0x3333;
const ZIGBEE_EXT_ADDR: u64 = 0x0200_0000_0000_3333;
const ZIGBEE_PEER_SHORT: u16 = 0x4444;

/// Maximum allowed TX completion latency (5 s `otbr-agent` radio tx timeout).
const MAX_ALLOWED_TX_LATENCY_US: u64 = 5_000_000;

/// Deterministic xorshift64 PRNG for reproducible fault-injection runs.
struct XorShift64(u64);

impl XorShift64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

#[derive(Clone, Debug)]
struct HwInFlightTx {
    complete_at_us: u64,
    outcome: Result<(), HalError>,
    seq_num: Option<u8>,
    ack_requested: bool,
    is_2015: bool,
    dst_pan_id: u16,
    src_short: u16,
}

#[derive(Clone, Debug)]
struct DecodedTxDone {
    iid: Iid,
    tid: u8,
    status: u8,
}

/// Fault-injecting asynchronous RAIL HAL modeling EFR32MG24 (`ASYNC_TX = true`,
/// `HW_CSMA_BACKOFF = true`, `HW_FCS = true`) plus the C shim's `LAST_TX_POLL` latch.
struct FaultInjectingRailHal {
    now_us: u64,
    channel: u8,
    tx_power_dbm: i8,
    cca_threshold_dbm: i8,
    /// Mirrors `LAST_TX_POLL` in `firmware/efr32mg24-rail-shim/src/lib.rs`.
    last_tx_poll: Option<Result<(), HalError>>,
    /// Mirrors the C shim's deferred completion returned by `rail_hal_poll_tx_complete_ex`.
    hw_latched_completion: Option<Result<(), HalError>>,
    /// Currently active hardware TX operation.
    in_flight_hw_tx: Option<HwInFlightTx>,
    /// Optional scripted synchronous error queue for `transmit_*`.
    sync_tx_errors: VecDeque<Option<HalError>>,
    /// Optional scripted `(duration_us, async_outcome)` queue for launched TXs.
    async_outcomes: VecDeque<(u64, Result<(), HalError>)>,
    /// Default duration for async TXs when `async_outcomes` is empty.
    default_tx_duration_us: u64,
    tx_launches: u64,
    abort_count: u64,
}

impl FaultInjectingRailHal {
    fn new(now_us: u64) -> Self {
        Self {
            now_us,
            channel: 15,
            tx_power_dbm: 10,
            cca_threshold_dbm: -75,
            last_tx_poll: None,
            hw_latched_completion: None,
            in_flight_hw_tx: None,
            sync_tx_errors: VecDeque::new(),
            async_outcomes: VecDeque::new(),
            default_tx_duration_us: 1_200,
            tx_launches: 0,
            abort_count: 0,
        }
    }

    fn advance_us(&mut self, delta: u64) {
        self.now_us = self.now_us.saturating_add(delta);
    }

    fn launch_hw_tx(&mut self, tx_time_us: Option<u64>, frame: &[u8]) -> Result<(), HalError> {
        if let Some(Some(err)) = self.sync_tx_errors.pop_front() {
            return Err(err);
        }
        if frame.len() > MAX_PSDU_LEN {
            return Err(HalError::FrameTooLong);
        }
        let start = tx_time_us.map_or(self.now_us, |ts| ts.max(self.now_us));
        let (dur, outcome) = self
            .async_outcomes
            .pop_front()
            .unwrap_or((self.default_tx_duration_us, Ok(())));
        let fcf = if frame.len() >= 2 {
            u16::from_le_bytes([frame[0], frame[1]])
        } else {
            0
        };
        let ack_requested = (fcf & (1 << 5)) != 0;
        let is_2015 = ((fcf >> 12) & 0x03) == 2;
        let seq_num = frame.get(2).copied();
        let dst_pan_id = if frame.len() >= 5 {
            u16::from_le_bytes([frame[3], frame[4]])
        } else {
            0xFFFF
        };
        let src_short = if frame.len() >= 9 {
            u16::from_le_bytes([frame[7], frame[8]])
        } else {
            0xFFFF
        };

        self.in_flight_hw_tx = Some(HwInFlightTx {
            complete_at_us: start.saturating_add(dur),
            outcome,
            seq_num,
            ack_requested,
            is_2015,
            dst_pan_id,
            src_short,
        });
        self.tx_launches += 1;
        Ok(())
    }

    /// Mirrors `rail_hal_poll_tx_complete_ex(allow_cal)` in `rail_hal_shim.c`.
    fn poll_hw_tx_complete_ex(&mut self) -> Option<Result<(), HalError>> {
        if let Some(ref tx) = self.in_flight_hw_tx {
            if self.now_us >= tx.complete_at_us {
                let done = self.in_flight_hw_tx.take().unwrap();
                return Some(done.outcome);
            }
        }
        self.hw_latched_completion.take()
    }
}

impl RadioHal for FaultInjectingRailHal {
    const HW_FCS: bool = true;
    const HW_CSMA_BACKOFF: bool = true;
    const ASYNC_TX: bool = true;

    fn now_us(&self) -> u64 {
        self.now_us
    }

    fn set_channel(&mut self, channel: u8) {
        self.channel = channel;
    }

    fn set_tx_power(&mut self, dbm: i8) {
        self.tx_power_dbm = dbm;
    }

    fn set_cca_threshold(&mut self, dbm: i8) -> Result<(), HalError> {
        self.cca_threshold_dbm = dbm;
        Ok(())
    }

    fn abort_tx(&mut self) {
        // Mirrors `Efr32RailHal::abort_tx`: clear `LAST_TX_POLL` so stale pre-reset
        // completions never leak into the first post-reset TX.
        self.last_tx_poll = None;
        self.hw_latched_completion = None;
        self.in_flight_hw_tx = None;
        self.abort_count += 1;
    }

    fn cca_clear(&mut self) -> bool {
        true
    }

    fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError> {
        self.launch_hw_tx(None, frame)
    }

    fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError> {
        self.launch_hw_tx(Some(tx_time_us), frame)
    }

    fn transmit_with_cca(
        &mut self,
        tx_time_us: Option<u64>,
        frame: &[u8],
        _csma: CsmaParams,
    ) -> Result<(), HalError> {
        self.launch_hw_tx(tx_time_us, frame)
    }

    fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
        self.last_tx_poll.take()
    }
}

/// Strict 1:1 `(iid, tid)` Spinel `LastStatus` accounting ledger.
struct TxLedger {
    in_flight: HashMap<(u8, u8), VecDeque<u64>>,
    total_submitted: usize,
    total_completed: usize,
    total_cancelled: usize,
    max_latency_us: u64,
    status_counts: HashMap<u8, usize>,
}

impl TxLedger {
    fn new() -> Self {
        Self {
            in_flight: HashMap::new(),
            total_submitted: 0,
            total_completed: 0,
            total_cancelled: 0,
            max_latency_us: 0,
            status_counts: HashMap::new(),
        }
    }

    fn record_submit(&mut self, iid: Iid, tid: u8, now_us: u64) {
        let key = (iid as u8, tid & 0x0F);
        self.in_flight.entry(key).or_default().push_back(now_us);
        self.total_submitted += 1;
    }

    fn record_done(&mut self, iid: Iid, tid: u8, status: u8, now_us: u64) {
        assert_ne!(
            status, SPINEL_STATUS_FAILURE,
            "TX-done for ({iid:?}, tid={tid}) MUST NEVER emit SPINEL_STATUS_FAILURE (SIGABRT in OpenThread)"
        );
        let key = (iid as u8, tid & 0x0F);
        let submitted_at = self
            .in_flight
            .get_mut(&key)
            .and_then(|q| q.pop_front())
            .unwrap_or_else(|| {
                panic!(
                    "unexpected/duplicate LastStatus={status} for ({iid:?}, tid={tid}) at {now_us} us"
                )
            });
        if self.in_flight.get(&key).is_some_and(|q| q.is_empty()) {
            self.in_flight.remove(&key);
        }
        let latency = now_us.saturating_sub(submitted_at);
        assert!(
            latency < MAX_ALLOWED_TX_LATENCY_US,
            "TX ({iid:?}, tid={tid}) latency {latency} us exceeded {MAX_ALLOWED_TX_LATENCY_US} us timeout"
        );
        if latency > self.max_latency_us {
            self.max_latency_us = latency;
        }
        self.total_completed += 1;
        *self.status_counts.entry(status).or_insert(0) += 1;
    }

    fn cancel_iid(&mut self, iid: Iid) {
        let iid_u8 = iid as u8;
        let mut cancelled = 0usize;
        self.in_flight.retain(|&(k_iid, _), q| {
            if k_iid == iid_u8 {
                cancelled += q.len();
                false
            } else {
                true
            }
        });
        self.total_cancelled += cancelled;
    }

    fn is_in_flight(&self, iid: Iid, tid: u8) -> bool {
        self.in_flight
            .get(&(iid as u8, tid & 0x0F))
            .is_some_and(|q| !q.is_empty())
    }

    fn in_flight_count(&self) -> usize {
        self.in_flight.values().map(|q| q.len()).sum()
    }

    fn assert_all_accounted_for(&self) {
        assert!(
            self.in_flight.is_empty(),
            "lost LastStatus for {} in-flight TX frames: {:?}",
            self.in_flight_count(),
            self.in_flight
        );
        assert_eq!(
            self.total_completed + self.total_cancelled,
            self.total_submitted,
            "1:1 TX accounting mismatch"
        );
    }
}

/// Mirrors `open_multipan_rcp_tick` in `firmware/efr32mg24-rail-shim/src/lib.rs`:
/// - Loads `LAST_TX_POLL` only when empty (`InFlight`)
/// - Runs up to 2 `poll_tx_with_spinel` passes so early `pending_tx_done` drain
///   never leaves `LAST_TX_POLL` stale across ticks.
struct RailTickDriver;

impl RailTickDriver {
    fn tick(
        rcp: &mut MultipanRcp<FaultInjectingRailHal>,
        ledger: &mut TxLedger,
    ) -> Vec<DecodedTxDone> {
        if rcp.hal().last_tx_poll.is_none() {
            if let Some(polled) = rcp.hal_mut().poll_hw_tx_complete_ex() {
                rcp.hal_mut().last_tx_poll = Some(polled);
            }
        }

        let mut emitted = Vec::new();
        let mut spinel_buf = [0u8; MAX_SPINEL_PACKET_LEN];
        for _ in 0..2 {
            let (_outcome, maybe_len) = rcp.poll_tx_with_spinel(&mut spinel_buf);
            if let Some(n) = maybe_len {
                let dec = decode_spinel_frame(&spinel_buf[..n]).expect("valid TX-done Spinel");
                assert_eq!(dec.cmd, SpinelCmd::PropValueIs);
                assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
                assert!(!dec.payload.is_empty());
                let status = dec.payload[0];
                let now_us = rcp.hal().now_us();
                ledger.record_done(dec.header.iid, dec.header.tid, status, now_us);
                emitted.push(DecodedTxDone {
                    iid: dec.header.iid,
                    tid: dec.header.tid,
                    status,
                });
            } else {
                break;
            }
        }
        emitted
    }
}

fn spinel_cmd(
    iid: Iid,
    tid: u8,
    cmd: SpinelCmd,
    prop: Option<SpinelProp>,
    payload: &[u8],
) -> Vec<u8> {
    let f = SpinelFrame {
        header: SpinelHeader::new(iid, tid),
        cmd,
        prop,
        payload,
    };
    let mut buf = [0u8; MAX_SPINEL_PACKET_LEN];
    let n = encode_spinel_frame(&f, &mut buf).unwrap();
    buf[..n].to_vec()
}

fn configure_pan(
    rcp: &mut MultipanRcp<FaultInjectingRailHal>,
    iid: Iid,
    pan_id: u16,
    short_addr: u16,
    ext_addr: u64,
    channel: u8,
) {
    rcp.set_hw_addr(iid, ext_addr);
    let cmds = [
        spinel_cmd(
            iid,
            1,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyChan),
            &[channel],
        ),
        spinel_cmd(
            iid,
            2,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154PanId),
            &pan_id.to_le_bytes(),
        ),
        spinel_cmd(
            iid,
            3,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Saddr),
            &short_addr.to_le_bytes(),
        ),
        spinel_cmd(
            iid,
            4,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::Mac154Laddr),
            &ext_addr.to_be_bytes(),
        ),
        spinel_cmd(
            iid,
            5,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::PhyEnabled),
            &[1],
        ),
        spinel_cmd(
            iid,
            6,
            SpinelCmd::PropValueSet,
            Some(SpinelProp::MacRawStreamEnabled),
            &[1],
        ),
    ];
    for c in &cmds {
        let resp = rcp.handle_spinel_frame(c).unwrap();
        assert!(resp.is_some());
    }
}

fn build_data_psdu(
    version: FrameVersion,
    ack_request: bool,
    seq: u8,
    pan_id: u16,
    dst_short: u16,
    src_short: u16,
    payload: &[u8],
) -> Vec<u8> {
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: version,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(dst_short),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload,
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut raw).unwrap();
    raw[..n].to_vec()
}

fn build_imm_ack(seq: u8) -> Vec<u8> {
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Ack,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::None,
            frame_version: FrameVersion::Ieee2006,
            src_addr_mode: AddrMode::None,
        },
        seq_num: Some(seq),
        dst_pan_id: None,
        dst_addr: Addr::None,
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &[],
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut raw).unwrap();
    raw[..n].to_vec()
}

fn build_enh_ack(seq: u8, dst_pan_id: u16, dst_short: u16) -> Vec<u8> {
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Ack,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::None,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(dst_pan_id),
        dst_addr: Addr::Short(dst_short),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &[],
    };
    let mut raw = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut raw).unwrap();
    raw[..n].to_vec()
}

/// Submits a `PROP_STREAM_RAW` TX frame with OpenThread metadata (`ot_meta = true`)
/// through `handle_spinel_frame`, recording it in `TxLedger` unless an immediate
/// Spinel error reply (e.g., `NOMEM`) was returned.
fn submit_stream_raw_tx(
    rcp: &mut MultipanRcp<FaultInjectingRailHal>,
    ledger: &mut TxLedger,
    iid: Iid,
    tid: u8,
    psdu: &[u8],
    max_frame_retries: u8,
) -> Option<u8> {
    let meta = StreamRawTxMeta {
        channel: 15,
        max_csma_backoffs: 4,
        max_frame_retries,
        csma_ca_enabled: true,
        is_header_updated: true,
        is_a_retransmit: false,
        is_security_processed: true,
        tx_delay_us: 0,
        tx_delay_base_time_us: 0,
    };
    let mut raw_payload = [0u8; MAX_SPINEL_PACKET_LEN];
    let plen = encode_stream_raw_tx(psdu, &meta, &mut raw_payload).unwrap();
    let cmd = spinel_cmd(
        iid,
        tid,
        SpinelCmd::PropValueSet,
        Some(SpinelProp::StreamRaw),
        &raw_payload[..plen],
    );
    let resp = rcp.handle_spinel_frame(&cmd).unwrap();
    if let Some(pkt) = resp {
        let dec = decode_spinel_frame(pkt.as_bytes()).unwrap();
        assert_eq!(dec.cmd, SpinelCmd::PropValueIs);
        assert_eq!(dec.prop, Some(SpinelProp::LastStatus));
        Some(dec.payload[0])
    } else {
        ledger.record_submit(iid, tid, rcp.hal().now_us());
        None
    }
}

#[test]
fn fault_1_async_bcast_window_expiry_and_stray_ack() {
    let mut rcp = MultipanRcp::new(FaultInjectingRailHal::new(10_000));
    configure_pan(
        &mut rcp,
        Iid::Thread,
        THREAD_PAN_ID,
        THREAD_SHORT_ADDR,
        THREAD_EXT_ADDR,
        15,
    );
    let mut ledger = TxLedger::new();

    // Script a slow CSMA broadcast (150 ms > 80 ms ASYNC_TX_PRE_CSMA_DEADLINE_US).
    rcp.hal_mut().async_outcomes.push_back((150_000, Ok(())));
    rcp.hal_mut().async_outcomes.push_back((2_000, Ok(())));

    let bcast1 = build_data_psdu(
        FrameVersion::Ieee2006,
        false,
        0x2A,
        THREAD_PAN_ID,
        0xFFFF,
        THREAD_SHORT_ADDR,
        b"bcast-1",
    );
    let bcast2 = build_data_psdu(
        FrameVersion::Ieee2006,
        false,
        0x2B,
        THREAD_PAN_ID,
        0xFFFF,
        THREAD_SHORT_ADDR,
        b"bcast-2",
    );

    assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 1, &bcast1, 0).is_none());
    assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 2, &bcast2, 0).is_none());

    // Tick 1: launches bcast1 (tid=1).
    let d1 = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(d1.is_empty());
    assert_eq!(rcp.hal().tx_launches, 1);

    // Inject stray Imm-Ack with matching seq 0x2A while bcast1 (AckReq=0) is in flight.
    rcp.hal_mut().advance_us(1_000);
    let stray_imm = build_imm_ack(0x2A);
    let now = rcp.hal().now_us();
    let _ = rcp.on_frame_received(&stray_imm, now);

    // Also inject stray Enh-Ack addressed directly to our PAN + short addr with seq 0x2A.
    rcp.hal_mut().advance_us(1_000);
    let stray_enh = build_enh_ack(0x2A, THREAD_PAN_ID, THREAD_SHORT_ADDR);
    let now = rcp.hal().now_us();
    let _ = rcp.on_frame_received(&stray_enh, now);

    // Advance past ASYNC_TX_PRE_CSMA_DEADLINE_US (80 ms) while bcast1 is still in HW CSMA.
    rcp.hal_mut().advance_us(100_000);
    let d2 = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(d2.is_empty());
    assert_eq!(
        rcp.hal().tx_launches,
        1,
        "bcast2 must NOT launch while bcast1 is still in flight"
    );

    // Complete bcast1 at 150 ms -> must emit SPINEL_STATUS_OK for tid=1 (not lost!).
    rcp.hal_mut().advance_us(60_000);
    let d3 = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(d3.len(), 1);
    assert_eq!(d3[0].iid, Iid::Thread);
    assert_eq!(d3[0].tid, 1);
    assert_eq!(d3[0].status, SPINEL_STATUS_OK);
    // Pass 2 of tick launches bcast2.
    assert_eq!(rcp.hal().tx_launches, 2);

    // Complete bcast2.
    rcp.hal_mut().advance_us(5_000);
    let d4 = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(d4.len(), 1);
    assert_eq!(d4[0].tid, 2);
    assert_eq!(d4[0].status, SPINEL_STATUS_OK);

    ledger.assert_all_accounted_for();
}

#[test]
fn fault_2_requeue_front_full_queue_all_paths() {
    let mut rcp = MultipanRcp::new(FaultInjectingRailHal::new(10_000));
    configure_pan(
        &mut rcp,
        Iid::Thread,
        THREAD_PAN_ID,
        THREAD_SHORT_ADDR,
        THREAD_EXT_ADDR,
        15,
    );
    let mut ledger = TxLedger::new();

    let bcast = build_data_psdu(
        FrameVersion::Ieee2006,
        false,
        0x10,
        THREAD_PAN_ID,
        0xFFFF,
        THREAD_SHORT_ADDR,
        b"qfull",
    );
    let unicast = build_data_psdu(
        FrameVersion::Ieee2006,
        true,
        0x11,
        THREAD_PAN_ID,
        THREAD_PEER_SHORT,
        THREAD_SHORT_ADDR,
        b"u-qfull",
    );

    // --- Path A: Async `poll_tx_complete()` -> `Err(HalError::RadioBusy)` with full queue ---
    rcp.hal_mut()
        .async_outcomes
        .push_back((1_000, Err(HalError::RadioBusy)));
    assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 1, &bcast, 0).is_none());
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger); // launches tid=1

    // Saturate thread_normal up to the active-TX headroom limit (`DEFAULT_QUEUE_CAP - 1` = 15).
    for i in 0..(DEFAULT_QUEUE_CAP - 1) {
        let tid = ((i % 14) + 2) as u8;
        assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, tid, &bcast, 0).is_none());
    }
    // The 16th enqueue while tid=1 is active MUST be rejected with NOMEM to preserve the retry slot.
    let overflow_a = submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 15, &bcast, 0);
    assert!(
        overflow_a.is_some(),
        "16th enqueue while active_tx is in flight must return NOMEM to reserve requeue_front headroom"
    );
    // Complete tid=1 with async RadioBusy -> reserved slot allows requeue_front() to succeed and retry cleanly.
    rcp.hal_mut().advance_us(2_000);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);

    // Drain tid=1 retry and all remaining queued frames — all must be accounted for with zero drops.
    for _ in 0..64 {
        rcp.hal_mut().advance_us(5_000);
        let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    }
    ledger.assert_all_accounted_for();

    // --- Path C: `PendingAckWait` timeout with `retries_remaining > 0` and headroom-saturated queue ---
    rcp.hal_mut().async_outcomes.push_back((1_000, Ok(())));
    assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 10, &unicast, 2).is_none());
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger); // launches tid=10 (AckReq=1, retries=2)
    rcp.hal_mut().advance_us(2_000);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger); // TX_PACKET_SENT -> arms ACK timeout

    // Saturate thread_normal up to the active-TX headroom limit (`DEFAULT_QUEUE_CAP - 1` = 15).
    for i in 0..(DEFAULT_QUEUE_CAP - 1) {
        let tid = ((i % 14) + 1) as u8;
        let tid = if tid == 10 { 15 } else { tid };
        assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, tid, &bcast, 0).is_none());
    }
    // 16th enqueue while tid=10 is waiting for ACK must return NOMEM to preserve retry headroom.
    let overflow_c = submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 14, &bcast, 0);
    assert!(
        overflow_c.is_some(),
        "16th enqueue during PendingAckWait must return NOMEM to reserve retry headroom"
    );
    // Expire ACK timeout for tid=10 -> requeue_front succeeds via reserved slot and retries (no premature drop).
    rcp.hal_mut().advance_us(10_000);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    // Drain retries and remaining queued frames — every accepted frame must complete cleanly.
    for _ in 0..64 {
        rcp.hal_mut().advance_us(10_000);
        let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    }
    ledger.assert_all_accounted_for();

    // Drain remaining frames.
    for _ in 0..64 {
        rcp.hal_mut().advance_us(5_000);
        let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    }

    // --- Path B (sync RadioBusy + sync HardwareFault): verify no silent drop ---
    rcp.hal_mut()
        .sync_tx_errors
        .push_back(Some(HalError::RadioBusy));
    rcp.hal_mut()
        .sync_tx_errors
        .push_back(Some(HalError::HardwareFault));
    assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 11, &bcast, 0).is_none());
    // First tick hits sync RadioBusy -> requeues tid=11; second tick hits sync HardwareFault
    // -> must emit CCA_FAILURE (never SPINEL_STATUS_FAILURE).
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    rcp.hal_mut().advance_us(2_000);
    let done_b = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(
        done_b
            .iter()
            .any(|d| d.tid == 11 && d.status == SPINEL_STATUS_CCA_FAILURE),
        "sync HardwareFault must emit CCA_FAILURE for tid=11"
    );

    ledger.assert_all_accounted_for();
}

#[test]
fn fault_3_last_tx_poll_stale_slot_on_early_pending_tx_done() {
    let mut rcp = MultipanRcp::new(FaultInjectingRailHal::new(10_000));
    configure_pan(
        &mut rcp,
        Iid::Thread,
        THREAD_PAN_ID,
        THREAD_SHORT_ADDR,
        THREAD_EXT_ADDR,
        15,
    );
    let mut ledger = TxLedger::new();

    let unicast1 = build_data_psdu(
        FrameVersion::Ieee2006,
        true,
        0x44,
        THREAD_PAN_ID,
        THREAD_PEER_SHORT,
        THREAD_SHORT_ADDR,
        b"u-early-ack",
    );
    let bcast2 = build_data_psdu(
        FrameVersion::Ieee2006,
        false,
        0x45,
        THREAD_PAN_ID,
        0xFFFF,
        THREAD_SHORT_ADDR,
        b"after-early-ack",
    );

    // Launch unicast1 (tid=3).
    rcp.hal_mut().async_outcomes.push_back((1_000, Ok(())));
    rcp.hal_mut().async_outcomes.push_back((5_000, Ok(())));
    assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 3, &unicast1, 1).is_none());
    assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 4, &bcast2, 0).is_none());

    let d0 = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(d0.is_empty());
    assert_eq!(rcp.hal().tx_launches, 1);

    // Simulate real hardware race: TX finishes in HW (1_000 us) AND peer Imm-Ack arrives
    // in ISR BEFORE `open_multipan_rcp_tick` polls `rail_hal_poll_tx_complete_ex`!
    rcp.hal_mut().advance_us(1_500);
    let ack = build_imm_ack(0x44);
    let now = rcp.hal().now_us();
    let _ = rcp.on_frame_received(&ack, now);

    // Single tick:
    // - Loads `Ok(())` from HW into `LAST_TX_POLL`
    // - Pass 1 drains `pending_tx_done` (emits OK for tid=3)
    // - Pass 2 consumes stale `LAST_TX_POLL` cleanly AND launches tid=4!
    let d1 = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(d1.len(), 1);
    assert_eq!(d1[0].tid, 3);
    assert_eq!(d1[0].status, SPINEL_STATUS_OK);
    assert!(
        rcp.hal().last_tx_poll.is_none(),
        "2-pass tick must consume stale LAST_TX_POLL in the same tick"
    );
    assert_eq!(
        rcp.hal().tx_launches,
        2,
        "tid=4 must launch on pass 2 without being poisoned by stale LAST_TX_POLL"
    );

    // Verify tid=4 does NOT complete prematurely before its 5_000 us HW duration!
    rcp.hal_mut().advance_us(1_000);
    let d2 = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(d2.is_empty(), "tid=4 must still be in flight at +1 ms");

    // Now complete tid=4 at +5 ms.
    rcp.hal_mut().advance_us(5_000);
    let d3 = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(d3.len(), 1);
    assert_eq!(d3[0].tid, 4);
    assert_eq!(d3[0].status, SPINEL_STATUS_OK);

    ledger.assert_all_accounted_for();
}

#[test]
fn fault_4_soft_reset_iid_mid_tx_then_burst() {
    let mut rcp = MultipanRcp::new(FaultInjectingRailHal::new(10_000));
    configure_pan(
        &mut rcp,
        Iid::Thread,
        THREAD_PAN_ID,
        THREAD_SHORT_ADDR,
        THREAD_EXT_ADDR,
        15,
    );
    configure_pan(
        &mut rcp,
        Iid::Zigbee,
        ZIGBEE_PAN_ID,
        ZIGBEE_SHORT_ADDR,
        ZIGBEE_EXT_ADDR,
        15,
    );
    let mut ledger = TxLedger::new();

    let thread_frame = build_data_psdu(
        FrameVersion::Ieee2006,
        false,
        0x60,
        THREAD_PAN_ID,
        0xFFFF,
        THREAD_SHORT_ADDR,
        b"pre-reset",
    );
    let zigbee_frame = build_data_psdu(
        FrameVersion::Ieee2006,
        false,
        0x70,
        ZIGBEE_PAN_ID,
        0xFFFF,
        ZIGBEE_SHORT_ADDR,
        b"zb-survive",
    );

    // Launch Thread tid=5, enqueue Zigbee tid=6.
    rcp.hal_mut().async_outcomes.push_back((10_000, Ok(())));
    assert!(
        submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 5, &thread_frame, 0).is_none()
    );
    assert!(
        submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Zigbee, 6, &zigbee_frame, 0).is_none()
    );
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(rcp.hal().tx_launches, 1);

    // Latch a stale completion in `LAST_TX_POLL` right before soft-resetting Thread!
    rcp.hal_mut().last_tx_poll = Some(Ok(()));

    // Soft-reset ONLY Thread mid-TX.
    rcp.soft_reset_iid(Iid::Thread);
    ledger.cancel_iid(Iid::Thread);

    assert_eq!(
        rcp.hal().abort_count,
        1,
        "soft_reset_iid must call abort_tx"
    );
    assert!(
        rcp.hal().last_tx_poll.is_none(),
        "abort_tx must clear stale LAST_TX_POLL on soft_reset_iid"
    );

    // Re-enable Thread PAN after soft reset.
    configure_pan(
        &mut rcp,
        Iid::Thread,
        THREAD_PAN_ID,
        THREAD_SHORT_ADDR,
        THREAD_EXT_ADDR,
        15,
    );

    // Zigbee tid=6 must still transmit and complete cleanly!
    rcp.hal_mut().advance_us(2_000);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    rcp.hal_mut().advance_us(2_000);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(!ledger.is_in_flight(Iid::Zigbee, 6));

    // Burst 16 post-reset frames across both Thread and Zigbee.
    for i in 0..16u8 {
        let iid = if i % 2 == 0 { Iid::Thread } else { Iid::Zigbee };
        let tid = (i % 15) + 1;
        // Drain if this (iid, tid) is still in flight.
        while ledger.is_in_flight(iid, tid) {
            rcp.hal_mut().advance_us(2_000);
            let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
        }
        let (pan, src) = if iid == Iid::Thread {
            (THREAD_PAN_ID, THREAD_SHORT_ADDR)
        } else {
            (ZIGBEE_PAN_ID, ZIGBEE_SHORT_ADDR)
        };
        let psdu = build_data_psdu(
            FrameVersion::Ieee2006,
            false,
            0x80u8.wrapping_add(i),
            pan,
            0xFFFF,
            src,
            b"post-reset",
        );
        rcp.hal_mut().async_outcomes.push_back((1_500, Ok(())));
        assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, iid, tid, &psdu, 0).is_none());
        rcp.hal_mut().advance_us(2_000);
        let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    }

    for _ in 0..32 {
        rcp.hal_mut().advance_us(3_000);
        let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    }

    ledger.assert_all_accounted_for();
}

#[test]
fn exhaustive_256_frame_fault_injection_no_lost_status() {
    let mut rng = XorShift64::new(0x51A0_0400_2026_1205);
    let mut rcp = MultipanRcp::new(FaultInjectingRailHal::new(100_000));
    configure_pan(
        &mut rcp,
        Iid::Thread,
        THREAD_PAN_ID,
        THREAD_SHORT_ADDR,
        THREAD_EXT_ADDR,
        15,
    );
    configure_pan(
        &mut rcp,
        Iid::Zigbee,
        ZIGBEE_PAN_ID,
        ZIGBEE_SHORT_ADDR,
        ZIGBEE_EXT_ADDR,
        15,
    );
    let mut ledger = TxLedger::new();

    const TARGET_FRAMES: usize = 280;
    let mut next_tid_thread: u8 = 1;
    let mut next_tid_zigbee: u8 = 1;
    let mut seq: u8 = 1;

    let mut stray_acks_injected = 0usize;
    let mut early_acks_injected = 0usize;
    let mut radio_busy_injected = 0usize;
    let mut cca_busy_injected = 0usize;
    let mut hw_fault_injected = 0usize;

    let mut submitted = 0usize;
    let mut ticks = 0usize;

    while submitted < TARGET_FRAMES || !ledger.in_flight.is_empty() {
        ticks += 1;
        assert!(
            ticks < 200_000,
            "simulation stalled with in-flight: {:?}",
            ledger.in_flight
        );

        // Submit 1..=2 new frames when capacity allows.
        if submitted < TARGET_FRAMES && ledger.in_flight_count() < 6 {
            let iid = if rng.next_usize(3) != 0 {
                Iid::Thread
            } else {
                Iid::Zigbee
            };
            let tid_slot = if iid == Iid::Thread {
                &mut next_tid_thread
            } else {
                &mut next_tid_zigbee
            };
            let tid = *tid_slot;
            if !ledger.is_in_flight(iid, tid) {
                let (pan, src, peer) = if iid == Iid::Thread {
                    (THREAD_PAN_ID, THREAD_SHORT_ADDR, THREAD_PEER_SHORT)
                } else {
                    (ZIGBEE_PAN_ID, ZIGBEE_SHORT_ADDR, ZIGBEE_PEER_SHORT)
                };
                let ack_req = rng.next_usize(2) == 0;
                let is_2015 = rng.next_usize(2) == 0;
                let version = if is_2015 {
                    FrameVersion::Ieee2015
                } else {
                    FrameVersion::Ieee2006
                };
                let dst = if ack_req { peer } else { 0xFFFF };
                let retries = if ack_req {
                    (rng.next_usize(3)) as u8
                } else {
                    0
                };
                let psdu = build_data_psdu(version, ack_req, seq, pan, dst, src, b"sim04-payload");
                seq = seq.wrapping_add(1);

                // Script fault profile for this launch.
                let roll = rng.next_usize(20);
                match roll {
                    0 => {
                        rcp.hal_mut().async_outcomes.push_back((120_000, Ok(())));
                        // > 80 ms pre-CSMA deadline
                    }
                    1 | 2 => {
                        cca_busy_injected += 1;
                        rcp.hal_mut()
                            .async_outcomes
                            .push_back((2_000, Err(HalError::ChannelBusy)));
                    }
                    3 | 4 => {
                        radio_busy_injected += 1;
                        rcp.hal_mut()
                            .async_outcomes
                            .push_back((1_500, Err(HalError::RadioBusy)));
                    }
                    5 => {
                        hw_fault_injected += 1;
                        rcp.hal_mut()
                            .async_outcomes
                            .push_back((1_000, Err(HalError::HardwareFault)));
                    }
                    6 => {
                        radio_busy_injected += 1;
                        rcp.hal_mut()
                            .sync_tx_errors
                            .push_back(Some(HalError::RadioBusy));
                    }
                    _ => {
                        let dur = 800 + (rng.next_u64() % 3_000);
                        rcp.hal_mut().async_outcomes.push_back((dur, Ok(())));
                    }
                }

                if submit_stream_raw_tx(&mut rcp, &mut ledger, iid, tid, &psdu, retries).is_none() {
                    submitted += 1;
                    *tid_slot = if tid >= 15 { 1 } else { tid + 1 };
                }
            }
        }

        // Advance time and optionally inject radio RX events (stray ACKs or matched ACKs).
        rcp.hal_mut().advance_us(1_500);
        let now = rcp.hal().now_us();

        if let Some(hw_tx) = rcp.hal().in_flight_hw_tx.clone() {
            if !hw_tx.ack_requested && rng.next_usize(3) == 0 {
                // Inject stray Imm-Ack or Enh-Ack while AckReq=0 broadcast is in flight!
                stray_acks_injected += 1;
                let ack_seq = hw_tx.seq_num.unwrap_or(0);
                let stray = if rng.next_usize(2) == 0 {
                    build_imm_ack(ack_seq)
                } else {
                    build_enh_ack(ack_seq, hw_tx.dst_pan_id, hw_tx.src_short)
                };
                let _ = rcp.on_frame_received(&stray, now);
            } else if hw_tx.ack_requested
                && hw_tx.outcome.is_ok()
                && now >= hw_tx.complete_at_us
                && rng.next_usize(4) != 0
            {
                // Deliver a matched ACK (sometimes BEFORE tick polls TX_PACKET_SENT!).
                let ack_seq = hw_tx.seq_num.unwrap_or(0);
                let ack = if hw_tx.is_2015 {
                    build_enh_ack(ack_seq, hw_tx.dst_pan_id, hw_tx.src_short)
                } else {
                    build_imm_ack(ack_seq)
                };
                early_acks_injected += 1;
                let _ = rcp.on_frame_received(&ack, now);
            }
        } else if rcp.has_pending_ack_wait() && rng.next_usize(3) == 0 {
            // Deliver a matched ACK after TX_PACKET_SENT armed PendingAckWait (or let some time out).
            let ack_seq = seq.wrapping_sub(1);
            let ack = build_imm_ack(ack_seq);
            let _ = rcp.on_frame_received(&ack, now);
        }

        let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    }

    assert!(ledger.total_submitted >= 256);
    ledger.assert_all_accounted_for();

    assert!(stray_acks_injected > 0, "must exercise stray ACK injection");
    assert!(
        early_acks_injected > 0,
        "must exercise early ACK + 2-pass drain"
    );
    assert!(radio_busy_injected > 0, "must exercise RadioBusy injection");
    assert!(cca_busy_injected > 0, "must exercise ChannelBusy injection");
    assert!(
        hw_fault_injected > 0,
        "must exercise HardwareFault injection"
    );
    assert!(
        ledger
            .status_counts
            .get(&SPINEL_STATUS_OK)
            .copied()
            .unwrap_or(0)
            > 0,
        "must observe OK completions"
    );
    assert!(
        ledger
            .status_counts
            .get(&SPINEL_STATUS_CCA_FAILURE)
            .copied()
            .unwrap_or(0)
            > 0,
        "must observe CCA_FAILURE completions"
    );
    assert!(
        ledger
            .status_counts
            .get(&SPINEL_STATUS_NO_ACK)
            .copied()
            .unwrap_or(0)
            > 0,
        "must observe NO_ACK completions"
    );
    assert!(ledger.max_latency_us < MAX_ALLOWED_TX_LATENCY_US);
}

#[test]
fn fault_5_no_ack_retry_backoff_survives_15ms_peer_busy_window() {
    const START_US: u64 = 100_000;
    const PEER_BUSY_WINDOW_US: u64 = 15_000;

    let run_scenario = |backoff_enabled: bool| -> (u8, u64, u64) {
        let mut rcp = MultipanRcp::new(FaultInjectingRailHal::new(START_US));
        rcp.hal_mut().default_tx_duration_us = 1_000;
        rcp.set_ack_timeout_us(2_000);
        rcp.set_no_ack_retry_backoff_enabled(backoff_enabled);
        configure_pan(
            &mut rcp,
            Iid::Thread,
            THREAD_PAN_ID,
            THREAD_SHORT_ADDR,
            THREAD_EXT_ADDR,
            15,
        );
        let mut ledger = TxLedger::new();

        let thread_unicast = build_data_psdu(
            FrameVersion::Ieee2015,
            true,
            0xA5,
            THREAD_PAN_ID,
            THREAD_PEER_SHORT,
            THREAD_SHORT_ADDR,
            b"busy-peer-15ms",
        );
        assert!(
            submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 1, &thread_unicast, 3)
                .is_none()
        );

        let peer_ready_at = START_US + PEER_BUSY_WINDOW_US;
        let mut final_status = None;
        let mut elapsed_us = 0u64;

        for _ in 0..400 {
            let done = RailTickDriver::tick(&mut rcp, &mut ledger);
            if let Some(d) = done
                .into_iter()
                .find(|d| d.iid == Iid::Thread && d.tid == 1)
            {
                final_status = Some(d.status);
                elapsed_us = rcp.hal().now_us().saturating_sub(START_US);
                break;
            }

            // Once the 15 ms peer busy window ends and the TX is on-air awaiting its Enh-Ack,
            // the peer responds with a genuine IEEE 802.15.4-2015 Enh-Ack.
            let now = rcp.hal().now_us();
            if now >= peer_ready_at
                && rcp.has_pending_ack_wait()
                && rcp.hal().in_flight_hw_tx.is_none()
            {
                let enh_ack = build_enh_ack(0xA5, THREAD_PAN_ID, THREAD_SHORT_ADDR);
                let _ = rcp.on_frame_received(&enh_ack, now);
                let done = RailTickDriver::tick(&mut rcp, &mut ledger);
                if let Some(d) = done
                    .into_iter()
                    .find(|d| d.iid == Iid::Thread && d.tid == 1)
                {
                    final_status = Some(d.status);
                    elapsed_us = rcp.hal().now_us().saturating_sub(START_US);
                    break;
                }
            }

            rcp.hal_mut().advance_us(250);
        }

        ledger.assert_all_accounted_for();
        (
            final_status.expect("Thread TX must reach terminal status"),
            elapsed_us,
            rcp.hal().tx_launches,
        )
    };

    // Negative control: with NO_ACK retry backoff disabled, all 3 retries burn out in < 15 ms
    // and emit SPINEL_STATUS_NO_ACK before the peer wakes up.
    let (status_off, elapsed_off, launches_off) = run_scenario(false);
    assert_eq!(status_off, SPINEL_STATUS_NO_ACK);
    assert_eq!(launches_off, 4);
    assert!(
        elapsed_off < PEER_BUSY_WINDOW_US,
        "backoff=false should burn out all 3 retries in < 15 ms, took {elapsed_off} us"
    );

    // Production default: with NO_ACK retry backoff enabled, retries outlive the 15 ms window
    // and complete SPINEL_STATUS_OK in < 35 ms.
    let (status_on, elapsed_on, launches_on) = run_scenario(true);
    assert_eq!(status_on, SPINEL_STATUS_OK);
    assert_eq!(launches_on, 4);
    assert!(
        (PEER_BUSY_WINDOW_US..35_000).contains(&elapsed_on),
        "backoff=true should outlive 15 ms window and complete < 35 ms, took {elapsed_on} us"
    );
}

#[test]
fn fault_6_cross_pan_zigbee_transmits_immediately_during_thread_no_ack_backoff() {
    let mut rcp = MultipanRcp::new(FaultInjectingRailHal::new(10_000));
    rcp.hal_mut().default_tx_duration_us = 800;
    rcp.set_ack_timeout_us(2_000);
    configure_pan(
        &mut rcp,
        Iid::Thread,
        THREAD_PAN_ID,
        THREAD_SHORT_ADDR,
        THREAD_EXT_ADDR,
        15,
    );
    configure_pan(
        &mut rcp,
        Iid::Zigbee,
        ZIGBEE_PAN_ID,
        ZIGBEE_SHORT_ADDR,
        ZIGBEE_EXT_ADDR,
        15,
    );
    let mut ledger = TxLedger::new();

    let thread_unicast = build_data_psdu(
        FrameVersion::Ieee2015,
        true,
        0xB1,
        THREAD_PAN_ID,
        THREAD_PEER_SHORT,
        THREAD_SHORT_ADDR,
        b"th-backoff-yield",
    );
    let zigbee_unicast = build_data_psdu(
        FrameVersion::Ieee2006,
        true,
        0xC2,
        ZIGBEE_PAN_ID,
        ZIGBEE_PEER_SHORT,
        ZIGBEE_SHORT_ADDR,
        b"zb-during-backoff",
    );

    // Launch Thread attempt 1 (800 us TX) and let its ACK timeout expire so it enters NO_ACK backoff.
    rcp.hal_mut().async_outcomes.push_back((800, Ok(())));
    assert!(
        submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 1, &thread_unicast, 2).is_none()
    );
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(rcp.hal().tx_launches, 1);

    rcp.hal_mut().advance_us(1_000);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger); // TX_PACKET_SENT -> arms PendingAckWait
    assert!(rcp.has_pending_ack_wait());

    // Expire Thread's ACK timeout -> Thread enters NO_ACK backoff (>= 1_024 us).
    rcp.hal_mut().advance_us(2_500);
    let d_timeout = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(d_timeout.is_empty());
    assert!(
        !rcp.has_pending_ack_wait(),
        "Thread must be waiting in NO_ACK backoff, not PendingAckWait"
    );
    assert_eq!(
        rcp.hal().tx_launches,
        1,
        "Thread retry must NOT launch immediately before backoff expires"
    );

    // While Thread is in NO_ACK backoff, submit a Zigbee frame (400 us TX + Imm-Ack) and prove
    // it launches and completes SPINEL_STATUS_OK before Thread's retry fires.
    rcp.hal_mut().async_outcomes.push_back((400, Ok(())));
    assert!(
        submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Zigbee, 2, &zigbee_unicast, 0).is_none()
    );
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(
        rcp.hal().tx_launches,
        2,
        "Zigbee must launch immediately during Thread NO_ACK backoff"
    );

    // Complete Zigbee TX + Imm-Ack at +500 us (still strictly inside Thread's >= 1_024 us backoff).
    rcp.hal_mut().advance_us(500);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger); // Zigbee TX_PACKET_SENT -> PendingAckWait
    let zb_ack = build_imm_ack(0xC2);
    let now = rcp.hal().now_us();
    let _ = rcp.on_frame_received(&zb_ack, now);
    let d_zb = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(d_zb.len(), 1);
    assert_eq!(d_zb[0].iid, Iid::Zigbee);
    assert_eq!(d_zb[0].tid, 2);
    assert_eq!(d_zb[0].status, SPINEL_STATUS_OK);
    assert!(
        ledger.is_in_flight(Iid::Thread, 1),
        "Thread retry must still be pending while Zigbee completes"
    );
    assert_eq!(
        rcp.hal().tx_launches,
        2,
        "Thread retry must still be in backoff at +500 us"
    );

    // Advance past Thread's [1_024..2_047] us backoff window so Thread's retry launches cleanly.
    let mut thread_retried = false;
    for _ in 0..20 {
        rcp.hal_mut().advance_us(200);
        let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
        if rcp.hal().tx_launches == 3 {
            thread_retried = true;
            break;
        }
    }
    assert!(
        thread_retried,
        "Thread retry must launch promptly once NO_ACK backoff expires"
    );

    // Complete Thread retry TX and deliver its genuine 2015 Enh-Ack -> SPINEL_STATUS_OK.
    rcp.hal_mut().advance_us(1_000);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger); // TX_PACKET_SENT -> PendingAckWait
    let th_ack = build_enh_ack(0xB1, THREAD_PAN_ID, THREAD_SHORT_ADDR);
    let now = rcp.hal().now_us();
    let _ = rcp.on_frame_received(&th_ack, now);
    let d_th = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(d_th.len(), 1);
    assert_eq!(d_th[0].iid, Iid::Thread);
    assert_eq!(d_th[0].tid, 1);
    assert_eq!(d_th[0].status, SPINEL_STATUS_OK);

    ledger.assert_all_accounted_for();
}

#[test]
fn fault_7_zigbee_2006_imm_ack_never_matches_thread_2015_pending_ack_wait() {
    let mut rcp = MultipanRcp::new(FaultInjectingRailHal::new(10_000));
    configure_pan(
        &mut rcp,
        Iid::Thread,
        THREAD_PAN_ID,
        THREAD_SHORT_ADDR,
        THREAD_EXT_ADDR,
        15,
    );
    configure_pan(
        &mut rcp,
        Iid::Zigbee,
        ZIGBEE_PAN_ID,
        ZIGBEE_SHORT_ADDR,
        ZIGBEE_EXT_ADDR,
        15,
    );
    let mut ledger = TxLedger::new();

    const SHARED_SEQ: u8 = 0x55;
    let thread_2015 = build_data_psdu(
        FrameVersion::Ieee2015,
        true,
        SHARED_SEQ,
        THREAD_PAN_ID,
        THREAD_PEER_SHORT,
        THREAD_SHORT_ADDR,
        b"th-2015-enh-ack",
    );

    rcp.hal_mut().async_outcomes.push_back((1_000, Ok(())));
    assert!(submit_stream_raw_tx(&mut rcp, &mut ledger, Iid::Thread, 1, &thread_2015, 1).is_none());

    // Launch Thread 2015 TX and advance to TX_PACKET_SENT -> PendingAckWait armed.
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(rcp.hal().tx_launches, 1);
    rcp.hal_mut().advance_us(1_500);
    let _ = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(rcp.has_pending_ack_wait());

    // Inject a concurrent Zigbee 2006 addressless Imm-Ack with the exact same sequence number.
    let zigbee_imm_ack = build_imm_ack(SHARED_SEQ);
    let now = rcp.hal().now_us();
    let _ = rcp.on_frame_received(&zigbee_imm_ack, now);

    // The 2006 Imm-Ack MUST NOT match or abort Thread's 2015 PendingAckWait!
    let d_spurious = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert!(
        d_spurious.is_empty(),
        "Zigbee 2006 Imm-Ack must NEVER fake SPINEL_STATUS_OK for a Thread 2015 TX"
    );
    assert!(
        rcp.has_pending_ack_wait(),
        "Thread 2015 PendingAckWait must remain active after stray 2006 Imm-Ack"
    );
    assert!(ledger.is_in_flight(Iid::Thread, 1));

    // Now deliver the genuine IEEE 802.15.4-2015 Enh-Ack -> completes SPINEL_STATUS_OK.
    rcp.hal_mut().advance_us(500);
    let thread_enh_ack = build_enh_ack(SHARED_SEQ, THREAD_PAN_ID, THREAD_SHORT_ADDR);
    let now = rcp.hal().now_us();
    let _ = rcp.on_frame_received(&thread_enh_ack, now);
    let d_ok = RailTickDriver::tick(&mut rcp, &mut ledger);
    assert_eq!(d_ok.len(), 1);
    assert_eq!(d_ok[0].iid, Iid::Thread);
    assert_eq!(d_ok[0].tid, 1);
    assert_eq!(d_ok[0].status, SPINEL_STATUS_OK);
    assert!(!rcp.has_pending_ack_wait());

    ledger.assert_all_accounted_for();
}
