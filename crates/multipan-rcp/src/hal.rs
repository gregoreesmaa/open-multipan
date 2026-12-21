// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hardware Abstraction Layer (`RadioHal`) for deterministic IEEE 802.15.4 radio timing & TX.

/// IEEE 802.15.4 `aTurnaroundTime` (12 symbol periods at 16 us/symbol = 192 us).
///
/// Both Imm-Ack and IEEE 802.15.4-2015 Enh-Ack transmissions MUST start at
/// `rx_end_us + A_TURNAROUND_TIME_US`.
pub const A_TURNAROUND_TIME_US: u64 = 192;

/// Maximum CPU budget for ACK frame generation & AES-128-CCM* encryption (152 us),
/// leaving 40 us for radio RX->TX synthesizer ramp-up inside the 192 us turnaround window.
pub const MAX_ACK_GEN_BUDGET_US: u64 = 152;

/// Errors returned by [`RadioHal`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HalError {
    /// Clear Channel Assessment reported energy/carrier above threshold.
    ChannelBusy,
    /// Radio peripheral is currently busy with an in-flight TX/RX operation.
    RadioBusy,
    /// Scheduled `tx_time_us` was already in the past or too close for TX ramp-up.
    TxDeadlineMissed,
    /// Frame exceeds IEEE 802.15.4 PHY PSDU limit (127 bytes).
    FrameTooLong,
    /// Radio peripheral is disabled or not initialized.
    RadioDisabled,
    /// Unspecified hardware peripheral fault.
    HardwareFault,
}

impl core::fmt::Display for HalError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ChannelBusy => f.write_str("clear channel assessment reported channel busy"),
            Self::RadioBusy => f.write_str("radio peripheral busy"),
            Self::TxDeadlineMissed => f.write_str("scheduled TX deadline missed"),
            Self::FrameTooLong => f.write_str("frame exceeds IEEE 802.15.4 PSDU limit"),
            Self::RadioDisabled => f.write_str("radio peripheral disabled"),
            Self::HardwareFault => f.write_str("radio hardware peripheral fault"),
        }
    }
}

impl core::error::Error for HalError {}

/// IEEE 802.15.4 CSMA-CA parameters passed to [`RadioHal::transmit_with_cca`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CsmaParams {
    pub max_backoffs: u8,
    pub min_be: u8,
    pub max_be: u8,
    pub cca_enabled: bool,
}

impl CsmaParams {
    /// Standard IEEE 802.15.4-2015 CSMA-CA defaults (`macMaxCSMABackoffs = 4`,
    /// `macMinBE = 3`, `macMaxBE = 5`, CCA enabled).
    pub const DEFAULT_802154: Self = Self {
        max_backoffs: 4,
        min_be: 3,
        max_be: 5,
        cca_enabled: true,
    };
}

/// Hardware abstraction trait for an IEEE 802.15.4 2.4 GHz radio transceiver
/// (e.g., Silicon Labs EFR32MG24 RAIL, ESP32-H2, or Nordic nRF52840/nRF5340/nRF54L15).
///
/// # Embedded ISR vs Main-Loop Concurrency Boundary
///
/// On bare-metal and RTOS targets, radio RX callbacks execute at high interrupt priority
/// to meet the 192 us IEEE 802.15.4 `aTurnaroundTime` deadline, while Spinel command
/// handling and TX arbitration execute in the main loop (or a lower-priority task):
///
/// - **Radio ISR priority** (critical-section or single-owner discipline):
///   [`RadioHal::on_rx_frame_start`], [`crate::MultipanRcp::on_header_prefix`] (`BCMATCH`),
///   [`crate::MultipanRcp::on_frame_received`] (RX EOF), [`crate::MultipanRcp::on_rx_abort`],
///   [`RadioHal::on_rx_frame_end`], and [`RadioHal::transmit_at`] for pre-built Imm-Ack /
///   Enh-Ack replies.
/// - **Main-loop / task priority** (synchronized with the radio ISR via critical section,
///   RTIC resource lock, or SPSC queue so `&mut MultipanRcp<H>` is never aliased):
///   [`crate::MultipanRcp::handle_spinel_frame`], [`crate::MultipanRcp::poll_tx`],
///   [`crate::MultipanRcp::poll_tx_with_spinel`], and [`RadioHal::poll_tx_complete`] for
///   asynchronous DMA TX completion polling.
pub trait RadioHal {
    /// Set to `true` when the transceiver hardware performs IEEE 802.15.4 FCS (CRC-16)
    /// verification on RX and generation on TX automatically (e.g., ESP32-H2 / nRF54L15).
    ///
    /// When `true`, [`crate::MultipanRcp`] skips software FCS verification on RX (still
    /// enforcing `raw_frame.len() >= 5`) and skips software FCS computation on TX (still
    /// writing 2 trailing zero placeholder bytes so PSDU length stays intact for `load_tx_fifo`).
    const HW_FCS: bool = false;

    /// Set to `true` when the transceiver hardware performs the full IEEE 802.15.4
    /// CSMA-CA backoff sequence (`max_backoffs + 1` CCA attempts) inside
    /// [`transmit_with_cca`](Self::transmit_with_cca).
    ///
    /// When `true`, [`crate::MultipanRcp`] treats `HalError::ChannelBusy` as a terminal
    /// `SPINEL_STATUS_CCA_FAILURE` rather than multiplying retries in software.
    const HW_CSMA_BACKOFF: bool = false;

    /// Set to `true` when [`transmit_with_cca`](Self::transmit_with_cca) initiates an
    /// asynchronous hardware TX whose completion is reported later via
    /// [`poll_tx_complete`](Self::poll_tx_complete).
    ///
    /// When `true`, [`crate::MultipanRcp`] arms `PendingAckWait`'s ACK deadline upon
    /// `poll_tx_complete() == Some(Ok(()))` (using a pre-TX CSMA safety deadline until
    /// then) and defers `AckReq == 0` TX-done emission until `poll_tx_complete()` fires.
    const ASYNC_TX: bool = false;

    /// Returns the monotonic hardware radio timer in microseconds.
    fn now_us(&self) -> u64;

    /// Tunes the radio transceiver to IEEE 802.15.4 channel `channel` (`11..=26`).
    fn set_channel(&mut self, channel: u8);

    /// Sets the radio transmit output power in dBm.
    fn set_tx_power(&mut self, dbm: i8);

    /// Returns the instantaneous ambient / noise-floor RSSI in dBm (used for
    /// `SPINEL_PROP_PHY_RSSI` and `StreamRawRxMeta::noise_floor`).
    fn ambient_rssi_dbm(&self) -> i8 {
        -95
    }

    /// Samples peak energy (RSSI in dBm) on `channel` (`11..=26`) over a bounded
    /// window of at most `duration_us` microseconds.
    ///
    /// Called by [`crate::MultipanRcp`] during `SPINEL_PROP_MAC_SCAN_STATE = 2` (ENERGY)
    /// after tuning the radio to `channel` (or directly on the home channel without
    /// hopping). Implementations MUST return promptly within `duration_us` (strictly
    /// bounded below `MICRO_HOP_LISTEN_US`).
    ///
    /// Default fallback returns [`ambient_rssi_dbm`](Self::ambient_rssi_dbm).
    fn sample_energy_dbm(&mut self, _channel: u8, _duration_us: u32) -> i8 {
        self.ambient_rssi_dbm()
    }

    /// Returns the transceiver receiver sensitivity in dBm (used for
    /// `SPINEL_PROP_PHY_RX_SENSITIVITY`).
    fn rx_sensitivity_dbm(&self) -> i8 {
        -100
    }

    /// Configures the hardware CCA energy-detection threshold in dBm (used for
    /// `SPINEL_PROP_PHY_CCA_THRESHOLD`).
    fn set_cca_threshold(&mut self, _dbm: i8) -> Result<(), HalError> {
        Ok(())
    }

    /// Aborts any in-flight TX operation (e.g., during stack-isolated soft reset).
    fn abort_tx(&mut self) {}

    /// Performs Clear Channel Assessment (CCA). Returns `true` if the channel is clear.
    fn cca_clear(&mut self) -> bool;

    /// Transmits `frame` (including trailing 2-byte FCS) immediately.
    fn transmit_immediate(&mut self, frame: &[u8]) -> Result<(), HalError>;

    /// Schedules `frame` (including trailing 2-byte FCS) to begin over-the-air TX
    /// at exact hardware timestamp `tx_time_us`.
    fn transmit_at(&mut self, tx_time_us: u64, frame: &[u8]) -> Result<(), HalError>;

    /// Performs atomic hardware CCA + TX when overridden by a real transceiver HAL
    /// (e.g., ESP32-H2 / nRF54L15), eliminating software TOCTOU between CCA and TX.
    ///
    /// Default fallback checks [`cca_clear`](Self::cca_clear) and delegates to
    /// [`transmit_at`](Self::transmit_at) or [`transmit_immediate`](Self::transmit_immediate).
    fn transmit_with_cca(
        &mut self,
        tx_time_us: Option<u64>,
        frame: &[u8],
        csma: CsmaParams,
    ) -> Result<(), HalError> {
        if csma.cca_enabled && !self.cca_clear() {
            return Err(HalError::ChannelBusy);
        }
        match tx_time_us {
            Some(ts) => self.transmit_at(ts, frame),
            None => self.transmit_immediate(frame),
        }
    }

    /// Optional radio ISR lifecycle hook invoked when frame reception starts
    /// (e.g., SFD/PHR detected), allowing DMA RX descriptor or coexistence pin setup.
    fn on_rx_frame_start(&mut self) {}

    /// Optional radio ISR lifecycle hook invoked when frame reception ends
    /// (EOF or abort), allowing the HAL to recycle DMA RX buffers or re-arm RX.
    fn on_rx_frame_end(&mut self) {}

    /// Non-blocking poll for asynchronous DMA TX completion.
    ///
    /// Returns:
    /// - `None` if TX is still in flight or the HAL transmits synchronously,
    /// - `Some(Ok(()))` when an asynchronous DMA TX has completed cleanly,
    /// - `Some(Err(err))` if the hardware reported a TX fault.
    fn poll_tx_complete(&mut self) -> Option<Result<(), HalError>> {
        None
    }

    /// Returns `true` while an asynchronous hardware TX is still in flight
    /// (e.g., executing hardware CSMA-CA backoff or transmitting over the air
    /// before `TX_PACKET_SENT` has fired).
    ///
    /// Used when `ASYNC_TX == true` to prevent an unrelated incoming ACK with a
    /// colliding sequence number from aborting an un-transmitted frame still in CSMA.
    fn is_tx_in_flight(&self) -> bool {
        false
    }

    /// Returns a snapshot of low-level radio/UART hardware diagnostic counters
    /// reported in `SPINEL_PROP_VENDOR_MULTIPAN_TELEMETRY` (`0x3F00`).
    fn diag_counters(&self) -> crate::telemetry::RailDiagCounters {
        crate::telemetry::RailDiagCounters::default()
    }
}
