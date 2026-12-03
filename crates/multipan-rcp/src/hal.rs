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
/// (e.g., Silicon Labs EFR32MG24 RAIL or Nordic nRF52840/nRF5340).
pub trait RadioHal {
    /// Returns the monotonic hardware radio timer in microseconds.
    fn now_us(&self) -> u64;

    /// Tunes the radio transceiver to IEEE 802.15.4 channel `channel` (`11..=26`).
    fn set_channel(&mut self, channel: u8);

    /// Sets the radio transmit output power in dBm.
    fn set_tx_power(&mut self, dbm: i8);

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
}
