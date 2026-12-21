# `efr32mg24-rail-shim` – EFR32MG24 RAIL + CRYPTOACC BSP Scaffold

> **Status:** Production-verified bare-metal EFR32MG24 BSP (`open_multipan_zbt2.gbl`, `170,568 B`, live-verified on Connect ZBT-2 `v0.1.0` / `5a1bfd1`, `2026-12-07-microhop`; intentionally excluded from the root `Cargo.toml` workspace so host `cargo test --workspace` stays dependency-free and fast). Verified by **`10/10`** RAIL Rust tests and **`35/35`** C99 mock-RAIL tests (`tests/test_rail_hal_shim.c`).

This directory bridges Silicon Labs' **EFR32MG24** (Cortex-M33, `thumbv8m.main-none-eabihf` – the radio MCU inside Nabu Casa's **ZBT-2**) to the pure-Rust `open-multipan` core crates:

| File | Role |
|---|---|
| `include/rail_hal_shim.h` | C99 ABI contract mapping 1-to-1 to `multipan_rcp::RadioHal`, `HalError`, `CsmaParams`, and hardware AES-128-ECB |
| `src/rail_hal_shim.c` | Silicon Labs Simplicity SDK / Gecko SDK (`rail.h`, `rail_ieee802154.h`, `sli_protocol_crypto.h`) implementation |
| `src/lib.rs` | `#![no_std]` Rust FFI wrapper providing `Efr32RailHal` (`impl RadioHal`), `Efr32CryptoAccAes` (`impl Aes128BlockCipher`), and RAIL ISR trampolines into `MultipanRcp` |

## Why RAIL Auto-ACK & Address Filtering Are Disabled

Stock Silicon Labs MultiPAN firmware relies on RAIL's internal 16–32 entry hardware address-filter / source-match table and hardware auto-ACK state machine, which overflows when mixing Thread children and Zigbee sleepy end devices.

`rail_hal_shim.c` configures RAIL in **promiscuous IEEE 802.15.4 2.4 GHz mode** with `ackConfig.enable = false` and `RAIL_RX_OPTION_STORE_CRC`:

1. **`RAIL_EVENT_RX_SYNC1_DETECT`** latches `rx_start_us` and calls `RadioHal::on_rx_frame_start`.
2. **`RAIL_EVENT_RX_FIFO_ALMOST_FULL`** (24-byte `BCMATCH` threshold) peeks the PHR + MHR prefix while the frame payload is still on the air and calls `MultipanRcp::on_header_prefix`, which performs O(1) lookup in `SourceMatchTable<256>` and pre-builds the 5-byte Imm-Ack or encrypted Thread 2015 Enh-Ack (with CSL IE).
3. **`RAIL_EVENT_RX_PACKET_RECEIVED`** extracts the hardware `RAIL_PACKET_TIME_AT_PACKET_END` timestamp (`rx_end_us`) and calls `MultipanRcp::on_frame_received`, which verifies the trailing 2-byte FCS-16 and schedules `RadioHal::transmit_at(rx_end_us + 192, plan.ack_bytes())` via `RAIL_StartScheduledTx`.
4. **Atomic CCA + TX:** `Efr32RailHal::transmit_with_cca` overrides the default fallback with `RAIL_StartCcaCsmaTx` / `RAIL_StartScheduledCcaCsmaTx`, eliminating software TOCTOU between CCA and TX ramp-up.
5. **Hardware AES-128-ECB (`Efr32CryptoAccAes`):** Implements `ieee802154_core::aes_ccm::Aes128BlockCipher` over `sli_aes_crypt_ecb_radio` so Enh-Ack CCM\* authentication finishes well inside `MAX_ACK_GEN_BUDGET_US = 152` µs (leaving 40 µs for RX→TX synthesizer ramp inside the 192 µs `aTurnaroundTime` window).
6. **RAIL Shim Hardening (`v0.1.0` / `5a1bfd1`):**
   - **Atomic channel & TX-power synchronization** across bounded opportunistic micro-hops (`12 ms` post-TX listen / `20 ms` hard ceiling / `150 ms` cooldown) and immediate home-channel snap-back.
   - **FCC/ETSI Channel 26 `0 dBm` enforcement & restore:** Automatically clamps conducted TX power to `<= 0 dBm` on Channel 26 and restores the home-channel TX power on snap-back.
   - **Deferred RX FIFO overflow reset:** Latches overflow flags in ISR and executes FIFO reset safely outside active ISR context.
   - **Preempted calibration RX recovery & stuck ACK / host TX watchdogs:** Re-arms RX cleanly after preempted VCO/IR calibration and recovers deterministically if an ACK or host TX stalls.

## Integrating with Simplicity SDK / Gecko SDK

1. Generate a minimal EFR32MG24A420F1536IM40 platform project with Simplicity Studio / `slc` containing:
   - `rail_lib_singleprotocol` (2.4 GHz IEEE 802.15.4)
   - `sli_protocol_crypto` (direct-MMIO RADIOAES) + `rail_util_pa` (`SL_RAIL_UTIL_PA_VOLTAGE_MV = 3300`)
   - `emlib_core` + EUSART DMA (for the HDLC-Lite Spinel link to the ESP32-S3 bridge)
2. Compile `src/rail_hal_shim.c` with `-DEFR32MG24_GSDK_PRESENT` and link it as a static library (`librail_hal_shim.a`) alongside `librail_efr32xg24`.
3. Build your board crate for `thumbv8m.main-none-eabihf` depending on `multipan-rcp` (`default-features = false`), `ieee802154-core` (`default-features = false`), and this crate.
4. Run `multipan_rcp::hal_conformance` (`feature = "conformance"`) on bench silicon and verify the 192 µs `rx_end_us -> ACK SFD` turnaround on an IEEE 802.15.4 sniffer / logic analyzer.
