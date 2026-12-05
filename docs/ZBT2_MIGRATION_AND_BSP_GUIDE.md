# ZBT-2 Bare-Metal BSP Bring-Up & Production Migration Runbook

This runbook covers bare-metal bring-up of **Open-MultiPAN** on the **Nabu Casa Home Assistant Connect ZBT-2** (EFR32MG24 802.15.4 SoC + ESP32-S3 USB bridge) and safe migration from stock single-protocol firmware with a `< 30 s` rollback path.

---

## 1. Hardware Split & Wire Architecture

```text
Host (Pi 5 / Linux / HAOS)
  ├── /dev/open-multipan-thread  (USB CDC-ACM 0, iface 00 -> otbr-agent, IID 0)
  └── /dev/open-multipan-zigbee  (USB CDC-ACM 1, iface 02 -> zigbee-herdsman zoh / ZHA, IID 1)
            │
     [ESP32-S3 Bridge]  esp-hal + embassy-usb + esp32s3-bridge::DualCdcBridge::split()
            │  UART1 (460,800 bps, 8N1, FLOW_CTRL_NONE — see ZBT2_HARDWARE_REFERENCE.md, HDLC-Lite Multi-IID Spinel)
     [EFR32MG24 RCP]    multipan-rcp::MultipanRcp<RailRadioHal> + thin RAIL C shim
```

Install [`udev/70-open-multipan-zbt2.rules`](../udev/70-open-multipan-zbt2.rules) on the host first so ModemManager (`ID_MM_DEVICE_IGNORE=1`) never injects `AT\r` probes into either CDC endpoint and both `/dev/open-multipan-*` symlinks stay stable across reboots.

- **Standard Linux:** copy to `/etc/udev/rules.d/70-open-multipan-zbt2.rules` and run `sudo udevadm control --reload-rules && sudo udevadm trigger`.
- **Home Assistant OS (HAOS):** format a USB drive labeled `CONFIG` (FAT32/ext4), copy `udev/70-open-multipan-zbt2.rules` to `CONFIG/udev/70-open-multipan-zbt2.rules`, insert it into the HAOS host, and run *Settings -> System -> Hardware -> Import from USB* (or `ha os import` via the HAOS host console), then reboot so HAOS imports the rule into `/etc/udev/rules.d/`.

---

## 2. EFR32MG24 Thin RAIL C Shim (`multipan-rcp`)

Open-MultiPAN keeps all MAC parsing, `SourceMatchTable`, `BCMATCH` Enh-Ack synthesis, CSL `TxArbiter`, and Spinel framing in `#![no_std]` Rust (`multipan-rcp` + `ieee802154-core`). The EFR32MG24 BSP only supplies a minimal C shim over Silicon Labs `librail` (`RAIL_IEEE802154_*`) implementing `multipan_rcp::RadioHal` (`crates/multipan-rcp/src/hal.rs`).

### 2.1 `RadioHal` -> RAIL FFI Mapping

| `RadioHal` Method | RAIL C API / ISR Hook | Notes |
| :--- | :--- | :--- |
| `now_us(&self) -> u64` | `RAIL_GetTime()` extended to 64-bit | Track `u32` wraparound (`71.5 min`) via an overflow counter updated in ISR/poll; never truncate to `u32` before delta math. |
| `set_channel(&mut self, ch)` | `RAIL_StartRx(h, ch, NULL)` | Same-channel promiscuous mode (`RAIL_IEEE802154_SetPromiscuousMode(h, true)`). Disable RAIL's internal auto-ACK (`RAIL_IEEE802154_Config2p4GHzRadio` + `RAIL_SetRxTransitions`) so `MultipanRcp` owns Imm-Ack & Enh-Ack. |
| `set_tx_power(&mut self, dbm)` | `RAIL_SetTxPowerDbm(h, dbm * 10)` | RAIL takes deci-dBm (`RAIL_TxPower_t`); configure `SL_RAIL_UTIL_PA_VOLTAGE_MV = 3300` for the ZBT-2 3.3 V PA supply rail. |
| `cca_clear(&mut self)` | `RAIL_GetRssi(h, true)` | Compare against `-75 dBm` ED threshold (fallback only). |
| `transmit_immediate(&mut self, frame)` | `RAIL_WriteTxFifo` + `RAIL_StartTx` | Pass PSDU without trailing 2-byte FCS if RAIL appends hardware CRC (`RAIL_TX_OPTION_NONE`), or strip last 2 bytes consistently. |
| `transmit_at(&mut self, tx_time_us, frame)` | `RAIL_StartScheduledTx` (`RAIL_TIME_ABSOLUTE`) | Used for deterministic `rx_end_us + 192 us` Imm-Ack / Enh-Ack TX. Return `HalError::TxDeadlineMissed` if RAIL returns `RAIL_STATUS_SCHED_ERROR`. |
| `transmit_with_cca(&mut self, tx_time_us, frame, csma)` | `RAIL_StartCcaCsmaTx` / `RAIL_StartScheduledCcaCsmaTx` | Atomic hardware CCA + TX; eliminates software CCA-to-TX TOCTOU races. Map `CsmaParams` (`min_be`, `max_be`, `max_backoffs`) into `RAIL_CsmaConfig_t`. |
| `on_rx_frame_start` / `on_rx_frame_end` | `RAIL_EVENT_RX_SYNC1_DETECT` / `RAIL_EVENT_RX_PACKET_RECEIVED` | Arm/recycle RX FIFO descriptors and re-arm RX after EOF or abort (`MultipanRcp::on_rx_abort`). |
| `poll_tx_complete(&mut self)` | `RAIL_EVENT_TX_PACKET_SENT` / `TX_CHANNEL_BUSY` / `TX_ABORTED` | Latch completion status in an `AtomicU8` from the RAIL callback and drain in `poll_tx_complete()`. |

### 2.2 `BCMATCH` Pre-EOF Enh-Ack & `CRYPTOACC` Timing Budget

IEEE 802.15.4 mandates `A_TURNAROUND_TIME_US = 192 us` (`MAX_ACK_GEN_BUDGET_US = 152 us` CPU budget + `40 us` synth ramp-up):

1. Configure RAIL `RAIL_SetRxFifoThreshold(h, 23)` and enable `RAIL_EVENT_RX_FIFO_ALMOST_FULL` (mid-frame `BCMATCH` equivalent).
2. In the high-priority radio ISR, peek the first `<= 23` bytes and call `MultipanRcp::on_header_prefix(...)`. This performs O(1) `SourceMatchTable` FPB lookup and pre-builds + encrypts the full Enh-Ack (including CSL Phase IE) into `PendingAckPlan` while the rest of the RX payload is still arriving over the air.
3. **Hardware AES acceleration (`RADIOAES` / `sli_aes_crypt_ecb_radio`):** On EFR32MG24 (78 MHz Cortex-M33), RustCrypto's `#![no_std]` `Aes128Enc` already fits inside `152 us` for a 48-byte Enh-Ack, but binding the on-chip radio AES-128-ECB peripheral via `sli_aes_crypt_ecb_radio` (zero `sl_se_` Secure Engine mailbox latency/overhead, with `SL_RAIL_UTIL_PA_VOLTAGE_MV = 3300` for the PA) behind `ieee802154-core`'s cipher boundary cuts Enh-Ack encryption to `< 10 us` and frees ISR margin for back-to-back SED polls.
4. On `RAIL_EVENT_RX_PACKET_RECEIVED`, verify CRC/FCS and immediately call `MultipanRcp::on_frame_received(...)`, which submits `PendingAckPlan` via `transmit_at(rx_end_us + 192, ...)`.
5. Run the `multipan-rcp` HAL conformance suite (`crates/multipan-rcp/src/hal_conformance.rs`) against the hardware shim before enabling live traffic.

### 2.3 Gecko Bootloader `0x08006000+` & `.gbl` Flash Safety

> **CRITICAL:** Never erase or flash `0x0800_0000..0x0800_5FFF` on the EFR32MG24. That 24 KiB region holds the **Silicon Labs Gecko Bootloader** used by `universal-silabs-flasher` for UART XMODEM recovery. Overwriting it requires SWD probe recovery.

- **Linker script (`memory.x`):**
  ```ld
  MEMORY
  {
    /* 0x08000000..0x08005FFF reserved for Gecko Bootloader (24 KiB) */
    FLASH : ORIGIN = 0x08006000, LENGTH = 1512K
    RAM   : ORIGIN = 0x20000000, LENGTH = 256K
  }
  ```
- **Build and package as `.gbl` (never raw `.bin` over SWD for routine updates):**
  ```bash
  bash firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh
  ```
  This builds the Cortex-M33 `open-multipan` firmware linked at `0x08006000`, runs the ELF symbol gates, and packages `open_multipan_zbt2.gbl`.
- **Flash via Gecko Bootloader (XMODEM):**
  ```bash
  universal-silabs-flasher --device /dev/ttyACM0 flash --firmware open_multipan_zbt2.gbl
  ```

---

## 3. ESP32-S3 Bridge (`esp-hal` + `embassy-usb` + UART GDMA)

The ESP32-S3 replaces host-side `cpcd` by running `esp32s3-bridge::DualCdcBridge` (`no_std`, zero heap allocation) across its two Xtensa LX7 cores with zero mutexes:

1. **Dual-Core Split (`DualCdcBridge::split()`):**
   - Call `let (usb_half, radio_half) = bridge.split();` at startup (`crates/esp32s3-bridge/src/mux.rs`).
   - Pin `UsbCoreHalf` (`Send`, `!Sync`) to **Core 0** (USB OTG task) and `RadioCoreHalf` (`Send`, `!Sync`) to **Core 1** (UART GDMA task). Cache-line-aligned `CachePadded` SPSC rings (`64 B` alignment) eliminate false sharing.
2. **Composite Dual CDC-ACM (`embassy-usb`):**
   - Instantiate two `CdcAcmClass` functions on one `embassy_usb::Builder`:
     - **Function 0 (Interfaces `00`/`01`):** `HostPort::Thread` (`IID 0`) -> `/dev/open-multipan-thread`
     - **Function 1 (Interfaces `02`/`03`):** `HostPort::Zigbee` (`IID 1`) -> `/dev/open-multipan-zigbee`
   - **USB OUT NAK Backpressure:** Before calling `cdc.read_packet(...)` on a port, check `usb_half.should_nak_usb_out(port)`. When `true`, defer reading that endpoint so the USB OTG hardware automatically NAKs the stalled host without dropping bytes or starving the sibling port.
   - **Stack-Isolated Crash Recovery:** Watch CDC control-line `DTR`/`RTS` falling edges in `embassy-usb`. On a disconnect of `HostPort::Zigbee` (e.g., Zigbee2MQTT crash or HAOS add-on restart), inject `HostPort::Zigbee.soft_reset_frame()` (`SPINEL_CMD_RESET` + `SPINEL_RESET_STACK = 0x02`) via `DualCdcBridge` so `MultipanRcp` clears only `IID 1` state while `IID 0` (Thread) loses zero packets.
3. **UART Link to EFR32MG24 (`460,800 bps`, 8N1, `FLOW_CTRL_NONE`):**
   - Configure `UART1` (`GPIO14` TX / `GPIO13` RX) at `460,800 bps` (8N1) with `FLOW_CTRL_NONE` (`UART_HW_FLOWCTRL_DISABLE`) matching stock ZBT-2 pinout until the unverified ESP32-S3 RTS/CTS GPIOs are confirmed on the PCB (see [`ZBT2_HARDWARE_REFERENCE.md`](ZBT2_HARDWARE_REFERENCE.md)). Never rely on software XON/XOFF; HDLC-Lite escapes `0x11`/`0x13` as defense-in-depth.
   - Expose a GPIO bootloader-entry sequence (assert EFR32MG24 `BOOT` + pulse `nRESET`) triggered by a dedicated control command or 1200 bps touch so `.gbl` firmware updates and rollbacks work without opening the enclosure.

---

## 4. Pre-Flash Backups (Mandatory Before Touching Production)

Archive all three items to an off-host backup directory with `sha256sum` verification before flashing any dongle:

1. **Thread Active Operational Dataset (`thread.datasets`):**
   - Copy `/config/.storage/thread.datasets` from Home Assistant (contains active channel, PAN ID, Extended PAN ID, Network Key, and mesh-local prefix).
   - Also record `ot-ctl dataset active -x` from the OTBR add-on if accessible.
2. **Zigbee Coordinator Backup (`coordinator_backup.json` / ZHA backup):**
   - **Zigbee2MQTT:** Copy `data/coordinator_backup.json` and `data/database.db` (contains NWK key, PAN ID, Extended PAN ID, coordinator IEEE address, and `frame_counter`).
   - **ZHA:** Download the network backup JSON via *Settings -> Devices & Services -> ZHA -> Configure -> Download backup* and copy `/config/zigbee.db`.
3. **Stock ZBT-2 Firmware Images:**
   - Download and store the exact stock Nabu Casa ZBT-2 EFR32MG24 `.gbl` (OpenThread RCP / EmberZNet) and stock ESP32-S3 USB bridge binary locally so rollback requires zero internet access.

```bash
mkdir -p ~/zbt2-backup-$(date +%F) && cd ~/zbt2-backup-$(date +%F)
# Example: copy HA storage & Z2M backup, then record checksums
sha256sum thread.datasets coordinator_backup.json stock-zbt2-*.gbl > SHA256SUMS
```

---

## 5. 48-Hour Spare-Dongle Canary & Go/No-Go Gates

Never flash the primary production ZBT-2 first. Validate in two stages:

### Stage A — Virtual-RF 24h Burn-In (Pre-Hardware Gate)
```bash
SOAK_DURATION_S=86400 ./docker/run_soak.sh
```
Confirm `PASS`, `0` deadlocks, `u32` wraparound crossed cleanly (`--sim-time-offset-us 4234967295`), bounded `VmRSS`, and `0` FD runaway in `target/soak_metrics.csv`.

### Stage B — 48-Hour Spare ZBT-2 Canary Soak
Flash a **spare** ZBT-2 on a test Pi (or isolated test VLAN) running stock `otbr-agent` on `/dev/open-multipan-thread` and stock `zigbee-herdsman` (`adapter: zoh`) on `/dev/open-multipan-zigbee` on the same channel (e.g., Channel 15) with at least 2 Thread SEDs, 1 Thread FTD, and 5+ Zigbee bulbs/routers.

| Gate | Requirement (48h Continuous) | Pass/Fail |
| :--- | :--- | :--- |
| Deadlocks / Watchdog Resets | `0` RCP watchdog resets, `0` `ot-ctl` hangs | Must be `0` |
| `u32` Timer Wraparound (`71.5 min`) | `>= 40` clean wraps with `0` missed Enh-Acks or CSL dropouts | Must pass |
| Enh-Ack Turnaround (802.15.4 Sniffer) | Every Imm-Ack & Enh-Ack starts at `rx_end + 192 us` (`+/- 16 us`) | 100% within spec |
| ZoH `SIGKILL` Isolation | `>= 10` hard `SIGKILL` restarts of Zigbee host; Thread stays `leader`, SEDs stay `child`, `0` ping loss | `0` Thread drops |
| Keysequence Rotation | `>= 2` Thread `keysequence` rotations with all SEDs surviving | 100% survival |
| Host & Bridge Resource Stability | `0` FD runaway; flat `VmRSS` after warm-up; `0` UART framing/CRC errors | Bounded |
| Unexplained Device Dropouts | `0` permanent Thread or Zigbee dropouts requiring power-cycle | Must be `0` |

**Go/No-Go Rule:** Any single failed gate is a **NO-GO** for primary home migration.

---

## 6. `< 30 s` Rollback Procedure

Keep the untouched **stock ZBT-2** (or pre-verified stock `.gbl` + `universal-silabs-flasher`) physically next to the Raspberry Pi 5 during cutover.

### Path A — Hot Hardware Swap (`~15 s`, Recommended)
1. Stop the OTBR and Zigbee2MQTT/ZHA add-ons in Home Assistant (`~5 s`).
2. Unplug the Open-MultiPAN ZBT-2 and plug in the untouched stock ZBT-2 (`~5 s`).
3. Start the OTBR and Zigbee add-ons (`~5 s`); verify `ot-ctl state` returns `leader` and Zigbee coordinator reports online.

### Path B — In-Place Stock `.gbl` Reflash (`< 30 s`, Single Dongle)
1. Stop the OTBR and Zigbee add-ons so `/dev/open-multipan-*` / `/dev/ttyACM*` are released.
2. Flash the archived stock `.gbl` through the intact Gecko Bootloader:
   ```bash
   universal-silabs-flasher --device /dev/open-multipan-thread flash \
       --firmware ~/zbt2-backup-*/stock-zbt2-ot-rcp.gbl
   ```
3. Restore stock ESP32-S3 bridge firmware if changed (`esptool.py write_flash`), replug USB, and restart the add-ons.
4. Verify Thread `dataset active` matches `thread.datasets` and Zigbee devices respond.
