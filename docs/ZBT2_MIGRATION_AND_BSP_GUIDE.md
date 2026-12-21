# ZBT-2 Bare-Metal BSP Bring-Up & Production Migration Runbook

This runbook covers bare-metal bring-up of **Open-MultiPAN** on the **Nabu Casa Home Assistant Connect ZBT-2** (EFR32MG24 802.15.4 SoC + ESP32-S3 USB bridge) and safe migration from stock single-protocol firmware with a `< 30 s` rollback path.

---

## 1. Hardware Split & Wire Architecture

```text
Host (Pi 5 / Linux / HAOS)
  ├── /dev/open-multipan-thread  (USB CDC-ACM 0, iface 00 -> otbr-agent, IID 0)
  └── /dev/open-multipan-zigbee  (USB CDC-ACM 1, iface 02 -> Z2M zstack / ZHA znp via onboard NCP, or zoh, IID 1)
            │
     [ESP32-S3 Bridge]  firmware/zbt2-stock-multipan/esp32s3 (ESP-IDF v5.4.1 C, TinyUSB dual CDC-ACM)
            │  UART1 (460,800 bps internal PCB link, 8N1, FLOW_CTRL_NONE – 16 B MG24 EUSART0 RX FIFO without hardware RTS/CTS requires <=460,800 bps so the 347 us FIFO fill time stays well above ~150 us RAIL ISR latency; matches host USB CDC 460800)
     [EFR32MG24 RCP]    multipan-rcp::MultipanRcp<RailRadioHal> + thin RAIL C shim (open_multipan_zbt2.gbl)
```

**Mandatory udev rule:** Install [`udev/70-open-multipan-zbt2.rules`](../udev/70-open-multipan-zbt2.rules) on the host before starting OTBR or Zigbee2MQTT so ModemManager (`ID_MM_DEVICE_IGNORE=1`) never injects `AT\r` probes into either CDC endpoint (which corrupts Spinel framing) and both `/dev/open-multipan-*` symlinks stay stable across reboots.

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

1. Configure RAIL 2-stage dynamic `BCMATCH` (`RAIL_SetRxFifoThreshold` + `RAIL_EVENT_RX_FIFO_ALMOST_FULL`) and peek incoming header bytes via `RAIL_GetRxIncomingPacketInfo` (never `RAIL_RX_PACKET_HANDLE_NEWEST`, which only resolves after EOF).
2. In the high-priority radio ISR (NVIC priority `1`, preempting LDMA/EUSART at priority `4`), peek the header prefix and call `MultipanRcp::on_header_prefix(...)`. This performs O(1) `SourceMatchTable` FPB lookup and pre-builds + encrypts the full Enh-Ack (including CSL Phase IE) into `PendingAckPlan` while the rest of the RX payload is still arriving over the air.
3. **Hardware AES acceleration (single-shot DMA `RADIOAES` CCM\* via `sli_ccm_zigbee` / `sli_aes_crypt_ecb_radio`):** On EFR32MG24 (78 MHz Cortex-M33), RustCrypto's `#![no_std]` `Aes128Enc` already fits inside `152 us` for a 48-byte Enh-Ack, and binding the on-chip DMA `RADIOAES` peripheral directly (zero `sl_se_` Secure Engine mailbox latency/overhead, with `SL_RAIL_UTIL_PA_VOLTAGE_MV = 3300` for the PA) cuts Enh-Ack CCM\* encryption to `< 10 us` and frees ISR margin for back-to-back SED polls.
4. On `RAIL_EVENT_RX_PACKET_RECEIVED`, verify CRC/FCS and immediately call `MultipanRcp::on_frame_received(...)`, which submits `PendingAckPlan` via `transmit_at(rx_end_us + 192, ...)`.
5. **RAIL Shim Hardening (`v0.1.0`, 35/35 C99 + 10/10 Rust tests):** Enforces atomic channel & TX-power synchronization across micro-hops, automatic FCC/ETSI Channel 26 `0 dBm` enforcement and home-channel power restore, deferred RX FIFO overflow reset (never resetting inside an active ISR), preempted calibration RX recovery, and stuck ACK / host TX watchdogs.
6. Run the `multipan-rcp` HAL conformance suite (`crates/multipan-rcp/src/hal_conformance.rs`) against the hardware shim before enabling live traffic.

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
  1. Build the `#![no_std]` Cortex-M33 Rust staticlib (`libefr32mg24_rail_shim.a`):
     ```bash
     cargo build \
       --manifest-path firmware/efr32mg24-rail-shim/Cargo.toml \
       --release \
       --target thumbv8m.main-none-eabihf
     ```
  2. Link against Simplicity SDK (`simplicity_sdk_2026.6.1`), run the ELF symbol & RAM/Flash budget gates, and package `firmware/efr32mg24-rail-shim/zbt2_app/dist/open_multipan_zbt2.gbl` inside the official Nabu Casa builder image:
     ```bash
     docker run --rm \
       --entrypoint bash \
       -v "$PWD:/workspace" \
       -w /workspace \
       ghcr.io/nabucasa/silabs-firmware-builder:latest \
       -euo pipefail -c 'bash firmware/efr32mg24-rail-shim/zbt2_app/build_gbl.sh'
     ```
  This links `open_multipan_zbt2.elf` at `0x08006000`, enforces `0` `__rust_alloc`, `0` `nvm3_`, `0` `sl_se_aes_crypt_ecb` (while intentionally linking `SW_AES_CACHE` cached fixslice AES-128 in thread mode for zero-ISR-blackout host TX), and required `RAIL_*` / `sli_aes_crypt_ecb_radio` symbols, and emits CRC32-validated `firmware/efr32mg24-rail-shim/zbt2_app/dist/open_multipan_zbt2.gbl`.
- **Flash via Gecko Bootloader (XMODEM):**
  ```bash
  universal-silabs-flasher --device /dev/ttyACM0 flash \
      --firmware firmware/efr32mg24-rail-shim/zbt2_app/dist/open_multipan_zbt2.gbl
  ```

---

## 3. ESP32-S3 Dual-CDC Bridge (`firmware/zbt2-stock-multipan/esp32s3`, ESP-IDF v5.4.1)

The production CI-built ESP32-S3 bridge replaces host-side `cpcd` with an ESP-IDF v5.4.1 C firmware (`firmware/zbt2-stock-multipan/esp32s3` -> `build/zbt2_multipan_bridge.bin`, verified by `test_spinel_iid_mux.c` and `test_uart_460800_saturation.c`):

1. **Composite Dual CDC-ACM (TinyUSB) & Spinel IID Mux (`spinel_iid_mux.c`):**
   - Exposes two independent USB CDC-ACM interfaces on VID:PID `0x303A:0x831A`:
     - **CDC 0 (Interfaces `00`/`01`):** Thread (`IID 0`) -> `/dev/open-multipan-thread`
     - **CDC 1 (Interfaces `02`/`03`):** Zigbee (`IID 1`) -> `/dev/open-multipan-zigbee`
   - Multiplexes both host ports over HDLC-Lite Multi-IID Spinel onto `UART1` (`GPIO14` TX / `GPIO13` RX, **`460,800 bps`** internal PCB baud, 8N1, `FLOW_CTRL_NONE` / `UART_HW_FLOWCTRL_DISABLE`, matching stock ZBT-2 pinout – see [`ZBT2_HARDWARE_REFERENCE.md`](ZBT2_HARDWARE_REFERENCE.md)). The EFR32MG24 EUSART0 has a 16-byte RX FIFO without hardware RTS/CTS, which requires **`<= 460,800 bps`** so the `347 us` FIFO fill time (`16 B × 10 bits / 460,800 bps`) remains safely above `~150 us` RAIL ISR latency and prevents RX FIFO overruns during concurrent 802.15.4 Enh-Ack interrupts. Host USB CDC baud is also **`460800`**.
   - **Dual-Core Low-Latency Pipeline:** Core 0 services `UART1`/Spinel (`UART_TX_BUF_SIZE=512`, `rx_full=32`, `rx_tout=2`, `UART_ISR_IN_IRAM`) while Core 1 services TinyUSB (`CFG_TUD_CDC_TX_EPSIZE=512`), eliminating ~44 ms UART TX bufferbloat.
   - **Stack-Isolated Crash Recovery (`bridge_ctrl_fsm.c`):** Watches CDC control-line `DTR`/`RTS` transitions so a disconnect of the Zigbee host (`IID 1`) injects `SPINEL_CMD_RESET` (`SPINEL_RESET_STACK = 0x02`) for `IID 1` only, leaving Thread (`IID 0`) uninterrupted. On MG24 reset/crash, the bridge proactively injects dual-IID `LAST_STATUS(RESET_*)` for `< 50 ms` recovery (vs. 10–30 s host timeouts).
   - **Onboard Zigbee 3.0 NCP Mode (`-DZBT2_ZIGBEE_NCP=1` / `sdkconfig.ncp.defaults`):** Links `libzigbee_ncp.a` (`zigbee-ncp` + `zigbee-znp` + `zigbee-host v0.2.4` / `84e9ec4`) onto Core 1 so CDC 1 (`if02`) exposes dual-client TI Z-Stack 3.30 ZNP to both stock **Home Assistant ZHA (`zigpy-znp`, `radio_type: znp`)** and stock **Zigbee2MQTT (`adapter: zstack`)**, with `partitions_ncp.csv` (**8 MB dual-OTA + automatic rollback**: `nvs` `0x9000` / `128 KB`, `otadata` `0x29000` / `8 KB`, `phy_init` `0x2B000` / `4 KB`, `ota_0` `0x30000` / `2 MB`, `ota_1` `0x230000` / `2 MB`) and 30× NOR flash wear reduction.
2. **Build (`espressif/idf:v5.4.1`):**
   ```bash
   # Spinel passthrough mode (adapter: zoh):
   docker run --rm \
     -v "$PWD:/workspace" \
     -w /workspace/firmware/zbt2-stock-multipan/esp32s3 \
     espressif/idf:v5.4.1 \
     bash -euo pipefail -c 'idf.py set-target esp32s3 && idf.py build'

   # Onboard Zigbee 3.0 NCP mode (ZHA znp / Z2M zstack; requires prebuilt/libzigbee_ncp.a):
   docker run --rm \
     -v "$PWD:/workspace" \
     -w /workspace/firmware/zbt2-stock-multipan/esp32s3 \
     espressif/idf:v5.4.1 \
     bash -euo pipefail -c 'idf.py -B build-ncp -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ncp.defaults" set-target esp32s3 && idf.py -B build-ncp -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ncp.defaults" build'
   ```
   Output artifacts: `build/zbt2_multipan_bridge.bin` (passthrough) or `build-ncp/zbt2_multipan_bridge.bin` + `build-ncp/ota_data_initial.bin` (onboard NCP), plus `bootloader/bootloader.bin` and `partition_table/partition-table.bin`.
3. **Flash via `esptool` (ESP32-S3 ROM Download Bootloader `303a:0009`):**
   *(Always pass `--flash-size 8MB --after watchdog-reset` so ZBT-2 cleanly re-enumerates from USB-OTG ROM Download Mode `303a:0009` back to `303a:831a` without a physical USB replug. Commands below use `esptool` v5 hyphen syntax; `esptool.py` v4.x uses underscores: `--before default_reset --after watchdog_reset write_flash --flash_mode dio --flash_size 8MB --flash_freq 80m`. `--flash-mode dio` is passed for safe boot compatibility while the app switches to QIO at runtime.)*
   - **Onboard `zigbee-ncp` NVS-preserving app upgrade (NEVER erase `0x9000` NVS!):**
     ```bash
     cd firmware/zbt2-stock-multipan/esp32s3
     esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
       write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
       0x29000 build-ncp/ota_data_initial.bin \
       0x30000 build-ncp/zbt2_multipan_bridge.bin
     ```
     *(When flashing `v0.1.0` GitHub Release assets directly, use `0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin` and `0x30000 zbt2_multipan_bridge_ncp.bin`.)*
   - **Full initial onboard `zigbee-ncp` flash (bootloader + 8 MB dual-OTA partition table + `otadata` + `ota_0`):**
     ```bash
     cd firmware/zbt2-stock-multipan/esp32s3
     esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
       write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
       0x0 build-ncp/bootloader/bootloader.bin \
       0x8000 build-ncp/partition_table/partition-table.bin \
       0x29000 build-ncp/ota_data_initial.bin \
       0x30000 build-ncp/zbt2_multipan_bridge.bin
     ```
   - **Full initial Spinel passthrough flash (`adapter: zoh`):**
     ```bash
     cd firmware/zbt2-stock-multipan/esp32s3
     esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
       write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
       0x0 build/bootloader/bootloader.bin \
       0x8000 build/partition_table/partition-table.bin \
       0x10000 build/zbt2_multipan_bridge.bin
     ```
4. **Software `150 -> 300 -> 1200` Magic Baudrate Recovery (`cmd_mode_parser.c`):**
   - Opening CDC 0 with baudrate sequence **`150 -> 300 -> 1200`** within `5 s` enters command mode without opening the enclosure (at the `460,800 bps` internal UART link; `460800` boot-exit also continues working unchanged):
     - Send `bz` -> holds MG24 `PA06` (`ESP GPIO10`) `LOW` and pulses `RESETn` (`ESP GPIO4`) to drop the EFR32MG24 into XMODEM Gecko Bootloader (`115,200 bps`) for `.gbl` flashing or rollback.
     - Send `be` -> sets `RTC_CNTL_FORCE_DOWNLOAD_BOOT` and reboots the ESP32-S3 into its **USB-OTG ROM Download Mode (`303a:0009`, 8 MB flash)** for `esptool write-flash` recovery.

---

## 3.1 Home Assistant OS (HAOS) Device Paths & Zigbee Config (ZHA / Zigbee2MQTT)

On Home Assistant OS (and standard Linux), install the mandatory [`udev/70-open-multipan-zbt2.rules`](../udev/70-open-multipan-zbt2.rules) rule from Section 1 (`ID_MM_DEVICE_IGNORE=1` + persistent `/dev/open-multipan-thread` and `/dev/open-multipan-zigbee` symlinks), or bind directly to the `/dev/serial/by-id/` paths exported by the ESP32-S3 composite CDC-ACM descriptor:

- **OpenThread Border Router (OTBR) Add-on – CDC 0 (`IID 0`):**
  ```yaml
  device: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00
  baudrate: "460800"
  flow_control: false
  ```
- **Home Assistant ZHA – CDC 1 (`if02`, onboard `zigbee-ncp` `radio_type: znp`):**
  - Recommended `/config/configuration.yaml` settings (match OTBR channel):
    ```yaml
    zha:
      zigpy_config:
        network:
          channel: 15
          channels: [15]
        max_concurrent_requests: 8
        znp_config:
          skip_bootloader: false
    ```
  - **ZBT-2 VID/PID note (`0x303A:0x831A`):** HA's `homeassistant_connect_zbt2` discovery matches `if00` (OTBR Spinel). Ignore any auto-discovered ZBT-2 ZHA prompt on `if00` and manually configure **`...-if02`** (`460800`, flow control `None`, radio type **ZNP**).
  - **Zero-re-pair Z2M → ZHA migration (`reuse_settings`):** Stop Z2M, add ZHA on `...-if02`, and pick **Keep radio network settings** (`reuse_settings`). ZBT-2 NVS (`0x9000`) is preserved intact for `< 2 min` rollback back to Z2M if needed.
- **Zigbee2MQTT – CDC 1 (`if02`, `configuration.yaml`):**
  - Use **`adapter: zstack`** for onboard ESP32-S3 `zigbee-ncp` (`-DZBT2_ZIGBEE_NCP=1`, works directly in the HAOS Z2M add-on UI), or **`adapter: zoh`** for Spinel passthrough:
  ```yaml
  serial:
    port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02
    adapter: zstack # or zoh (Spinel passthrough)
    baudrate: 460800
    rtscts: false
  advanced:
    channel: 15
    adapter_concurrent: 2
    adapter_delay: 25
    transmit_power: 6
  ```
  - **MultiPAN stability tuning (`adapter_concurrent: 2`, `adapter_delay: 25`):** Bounding Zigbee2MQTT to `2` concurrent adapter transactions with a `25 ms` inter-command pacing delay prevents Zigbee command bursts from saturating the shared single-radio TDM channel and `460,800 bps` Spinel UART, preserving deterministic Thread CSL/Enh-Ack timing.
  - *(HAOS add-on note: the official `45df7312_zigbee2mqtt` Supervisor add-on UI schema regex currently lists `zstack|deconz|zigate|ezsp|ember|zboss` and rejects `zoh` in the add-on UI `serial.adapter` field; configure `serial.adapter: zoh` directly in `/addon_configs/45df7312_zigbee2mqtt/configuration.yaml` (or `/config/zigbee2mqtt/configuration.yaml` on legacy installs) instead and leave the add-on UI `serial` override empty – Zigbee2MQTT 2.14.4+ / `zigbee-herdsman 11.3.0+` loads `zoh` cleanly from `configuration.yaml`.)*
- **ESP32-S3 Recovery PID:** Triggering `150 -> 300 -> 1200` + `'be'` on CDC 0 re-enumerates the dongle as **`303a:0009`** (ESP32-S3 USB-OTG ROM Download Mode, **8 MB** SPI flash) for `esptool` recovery without opening the enclosure.

### 3.2 Real ZBT-2 Hardware Lessons Learned (2026-12-05)

Live silicon bring-up on a production ZBT-2 surfaced six hardware/ecosystem details that virtual-RF testing alone could not catch:

1. **HA OTBR 3.5.0 `DTR=0` Host-Ready Gate:** HA's OTBR 3.5.0 add-on (`otbr-agent` / `serialx`) explicitly clears `DTR=0, RTS=0` before sending Spinel `CMD_RESET`. Gating outbound USB TX on `tud_cdc_n_connected()` (`DTR == 1`) stalled OTBR boot; gating on `tud_cdc_n_ready()` (suppressing CDC 1 only during `in_boot`) fixed it immediately.
2. **ESP32-S3 USB-OTG ROM Download PID (`303a:0009`):** Unlike ESP32-S3 USB-Serial/JTAG (`303a:1001`), ZBT-2's USB-OTG port re-enumerates as **`303a:0009`** (8 MB flash) when `RTC_CNTL_FORCE_DOWNLOAD_BOOT` is triggered via `150 -> 300 -> 1200` + `'be'`.
3. **`NCP_VERSION` Semicolon Format for `aiospinel`:** Home Assistant's `aiospinel` / `universal-silabs-flasher` probes parse `SPINEL_PROP_NCP_VERSION` via `version.split(";", 1)`. Formatting as `OPENTHREAD/0.1.0-open-multipan; EFR32MG24; 2026-12-07-microhop` restores 100% compatibility across `otbr-agent`, `zoh`, and `universal-silabs-flasher`.
4. **`RAIL_GetRxIncomingPacketInfo` vs. `RAIL_RX_PACKET_HANDLE_NEWEST`:** Inside the mid-frame `BCMATCH` (`RAIL_EVENT_RX_FIFO_ALMOST_FULL`) ISR, `RAIL_RX_PACKET_HANDLE_NEWEST` only resolves *completed* packets; peeking the live in-flight MAC header requires `RAIL_GetRxIncomingPacketInfo()`.
5. **CSMA-Backoff ACK Preemption:** When an incoming frame requiring a 192 µs Imm-Ack/Enh-Ack arrives while `multipan-rcp` is waiting in a CSMA-CA backoff window, the ACK must preempt the pending backoff TX immediately (`RAIL_HAL_TX_COMPLETE_PREEMPTED` -> `RadioBusy` front-requeue) rather than dropping the ACK.
6. **HAOS Zigbee2MQTT Add-on Schema for `zoh`:** Configure `serial.adapter: zoh` in `/addon_configs/45df7312_zigbee2mqtt/configuration.yaml` (or `/config/zigbee2mqtt/configuration.yaml` on legacy installs) rather than the Supervisor add-on UI schema field, which omits `zoh` from its regex.

#### Live Production ZBT-2 Verification (`v0.1.0`, Simultaneous OTBR 3.5.0 + Matter 9.3.0 + Home Assistant ZHA `radio_type: znp` on Channel 15)

| Metric | Live Measured (`460,800 bps` Internal UART, Onboard `zigbee-ncp` / `zigbee-host v0.2.4`) |
| :--- | :---: |
| Thread Mesh (`otbr-agent` on CDC 0 `if00`, Ch 15, e.g. PAN `0xB100`) | **16/16 peer routers** (`LQ In = 3`), **32/43** Matter-over-Thread nodes online |
| Live Zigbee Coordinator (**Home Assistant ZHA `radio_type: znp`** on CDC 1 `if02`, Ch 15, e.g. PAN `0x1A2B`) | **Online** (`35/35` physical devices interviewed via zero-re-pair `reuse_settings` from Z2M; `max_concurrent_requests: 8`, `txPower=6 dBm`, ambient `rssi=-106 dBm`) |
| Matter Over-the-Air `read_attribute` (6 device classes incl. SED) | **6/6 PASS** (`27.8–29.6 ms` warm mains routers; `7.8 s` TIMMERFLOTTE SED) |
| Matter Bidirectional Thermostat Write-and-Restore (Aqara W500) | **PASS** (`77.5 ms` write + `92.6 ms` verified live readback + exact restore) |
| Matter `ping_node` (8 Matter-over-Thread devices: thermostats, air sensor, plug, bulb) | **8/8 PASS** while Zigbee active simultaneously on Ch 15 |
| RF Frame Integrity (`RxErrFcs` / `RxErrSec`) | **0 / 0** |
| MG24 Crash → Dual-IID Recovery Time | **`< 50 ms`** (proactive dual-IID `LAST_STATUS(RESET_*)` vs `10–30 s` stock timeout) |

#### Live Production ZBT-2 Release `v0.1.0` Verification (`2026-12-07-microhop` + `zigbee-host v0.2.4`)

| Metric | Live Measured Result |
| :--- | :---: |
| MG24 `.gbl` / ESP32-S3 NCP `.bin` Footprint (`v0.1.0`) | `open_multipan_zbt2.gbl` **`170,568 B`** / `zbt2_multipan_bridge_ncp.bin` **`766,512 B`** (`8 MB` dual-OTA `2 MB` slots + automatic rollback) |
| Live Off-Channel `ot-ctl scan` (Ch 11–26) | **`4.92 s`** discovering Ch 25 Apple Thread mesh, **`0` crashes** |
| Live Off-Channel Zigbee `touchlink/scan` (16 ch) | **`11.1 s`**, **`0` OTBR crashes**, **`160 ms`** instant Ch 15 home recovery |
| Live Group Rapid Slider (On-Chip `StormShaper`) | **`696 ms`** end-to-end (Two-Gear 9 s BTT `StormShaper`) |
| Workspace & RAIL Verification Gates | **`815/815`** Rust workspace + **`10/10`** RAIL Rust + **`35/35`** C99 RAIL tests, **`0` clippy warnings** |

#### Live Production ZBT-2 Scale & Coexistence Telemetry (OTBR + Onboard `zigbee-ncp` / ZHA on Channel 15)

| Metric | Live Measured Result |
| :--- | :---: |
| Aggregate Fleet on Single ZBT-2 (Ch 15 @ `6 dBm`) | **76 aggregate devices** (**42 Thread** + **34 Zigbee**) |
| Thread MAC CCA Failure Rate | **`0.16%`** (well below `5%` dual-radio split trigger) |
| Thread Unicast MAC ACK Success Rate | **`99.92%`** |
| Zigbee `APS_NO_ACK` (`0xB7`) / RCP Resets | **`0`** / **`0`** |
| Concurrent Traffic Profile | `~15 MAC pkt/s` on Thread (~75% broadcast from offline-node retries + 2 chatty power-metering plugs) alongside active Zigbee traffic |

---

## 4. Pre-Flash Backups (Mandatory Before Touching Production)

Archive all three items to an off-host backup directory and validate them offline with [`scripts/verify_backups.sh`](../scripts/verify_backups.sh) before flashing any dongle:

1. **Thread Active Operational Dataset (`thread_dataset.hex`):**
   - Export the active TLV hex via `ot-ctl dataset active -x > thread_dataset.hex` from the OTBR add-on (and also archive `/config/.storage/thread.datasets` from Home Assistant).
2. **Zigbee Coordinator Backup (`coordinator_backup.json`):**
   - **Zigbee2MQTT:** Copy `data/coordinator_backup.json` and `data/database.db` (contains `coordinator_ieee`, `pan_id`, `extended_pan_id`, `channel`, `network_key`, and `frame_counter`).
   - **ZHA:** Download the network backup JSON via *Settings -> Devices & Services -> ZHA -> Configure -> Download backup* as `coordinator_backup.json` and copy `/config/zigbee.db`.
3. **Stock ZBT-2 Firmware Images + `SHA256SUMS`:**
   - Store the exact stock Nabu Casa ZBT-2 EFR32MG24 `.gbl` (OpenThread RCP / EmberZNet) and stock ESP32-S3 bridge binary locally so rollback requires zero internet access.

```bash
BACKUP_DIR=~/zbt2-backup-$(date +%F)
mkdir -p "$BACKUP_DIR" && cd "$BACKUP_DIR"
# Populate thread_dataset.hex, coordinator_backup.json, and stock-zbt2-*.gbl, then:
sha256sum stock-zbt2-*.gbl > SHA256SUMS
bash /path/to/open-multipan/scripts/verify_backups.sh "$BACKUP_DIR"
```

Do not proceed to flashing unless `scripts/verify_backups.sh` exits `0`.

---

## 5. 48-Hour Spare-Dongle Canary & Go/No-Go Gates

Never flash the primary production ZBT-2 first. Validate in two stages:

### Stage A – Virtual-RF 24h Burn-In (Pre-Hardware Gate)
```bash
SOAK_DURATION_S=86400 ./docker/run_soak.sh
python3 scripts/zbt2_canary_check.py --min-duration-s 7200 target/soak_metrics.csv
```
Confirm `GO` (exit `0`), `0` deadlocks/dropouts, `u32` wraparound crossed cleanly (`--sim-time-offset-us 4234967295`), bounded `VmRSS` slope (`< 64 KB/hr`), FD delta `<= 2`, and `p99 RTT < 150 ms` in `target/soak_metrics.csv`.

### Stage B – 48-Hour Spare ZBT-2 Canary Soak
Flash a **spare** ZBT-2 on a test Pi (or isolated test VLAN) running stock `otbr-agent` on `/dev/open-multipan-thread` and stock `zigbee-herdsman` (`adapter: zoh`) on `/dev/open-multipan-zigbee` on the same channel (e.g., Channel 15) with at least 2 Thread SEDs, 1 Thread FTD, and 5+ Zigbee bulbs/routers. Evaluate the captured canary CSV with:

```bash
python3 scripts/zbt2_canary_check.py --min-duration-s 7200 target/canary_metrics.csv
```

| Gate | Requirement (48h Continuous) | Pass/Fail |
| :--- | :--- | :--- |
| Deadlocks / Watchdog Resets | `0` RCP watchdog resets, `0` `ot-ctl` hangs | Must be `0` |
| `u32` Timer Wraparound (`71.5 min`) | `>= 40` clean wraps with `0` missed Enh-Acks or CSL dropouts | Must pass |
| Enh-Ack Turnaround (802.15.4 Sniffer) | Every Imm-Ack & Enh-Ack starts at `rx_end + 192 us` (`+/- 16 us`) | 100% within spec |
| ZoH `SIGKILL` Isolation | `>= 10` hard `SIGKILL` restarts of Zigbee host; Thread stays `leader`, SEDs stay `child`, `0` ping loss | `0` Thread drops |
| Keysequence Rotation | `>= 2` Thread `keysequence` rotations with all SEDs surviving | 100% survival |
| Pi 5 RP1 xHCI 64 B MPS / ZLP Sweep (`AUDIT-10`) | Sweep `62..66 B` and `126..130 B` HDLC/Spinel frames (exact 64 B / 128 B multiples) under concurrent Thread + Zigbee load with `usbmon`: `0` URB gaps `> 5 ms`, explicit 0-byte Bulk IN ZLPs, `0` dropped frames over 10,000+ frames | Must pass |
| Host & Bridge Resource Stability | `zbt2_canary_check.py --min-duration-s 7200` returns `GO` (`0` dropouts, `VmRSS` slope `< 64 KB/hr`, FD delta `<= 2`, `p99 RTT < 150 ms`); `0` UART framing/CRC errors | Bounded |
| Unexplained Device Dropouts | `0` permanent Thread or Zigbee dropouts requiring power-cycle | Must be `0` |

**Go/No-Go Rule:** Any single failed gate is a **NO-GO** for primary home migration.

---

## 6. Audited Production Safety Boundaries (`RUNBOOK_OR_BOUNDARY`)

The 30-item deep audit ([`DEEP_AUDIT_30_RESOLUTIONS.md`](DEEP_AUDIT_30_RESOLUTIONS.md)) identified **12 physical, RF, and ecosystem boundaries** that cannot be solved in software alone and must be enforced operationally before deploying Open-MultiPAN on a single ZBT-2:

1. **Apple HomePod Mini Ch 25 vs. HA/Zigbee Shared Home Channel (`AUDIT-01`):**
   - A single-synthesizer EFR32MG24 cannot run steady-state Thread on Apple's Ch 25 and Zigbee on Ch 15 simultaneously. Whichever PAN activates first sets the dynamic home channel `self.channel` (`11..=26`), `PHY_CHAN_PREFERRED` advertises `[self.channel]` while a sibling IID is active, and off-channel `PhyChan` writes return non-fatal `PropValueIs(PhyChan, &[self.channel])` (preventing OTBR 3.5.0 crashes) while off-channel `PROP_STREAM_RAW` probes (`ot-ctl scan`, Zigbee Touchlink) execute bounded opportunistic micro-hops (`12 ms` listen / `20 ms` ceiling / `150 ms` cooldown, CSL-preemptible) before snapping back to `self.channel`.
   - **Rule:** On single-radio MultiPAN, pin OTBR and Zigbee to the same steady-state home channel (e.g., Ch 15), keep BR-to-BR dataset sync and automatic Matter 1.4 Apple credential adoption disabled, and commission Thread devices strictly to the shared home channel. Whenever Thread must join an Apple HomePod Mini Ch 25 fabric while Zigbee stays on Ch 15, use **separate physical radios** (e.g., ZBT-2 for Thread Ch 25 + dedicated coordinator/bridge for Zigbee Ch 15).
2. **SRP/mDNS Advertising Proxy Coherency & OTBR TREL (`AUDIT-02`):**
   - **Rule:** Keep OTBR TREL **disabled** unless all Border Routers are wired Ethernet on a single unified Thread mesh (never across Wi-Fi or split Ch 15 / Ch 25 meshes). Pair on-chip `StormShaper` (maintained in [`gregoreesmaa/zigbee-host`](https://github.com/gregoreesmaa/zigbee-host)) with Z2M reporting/polling interval caps. Monitor `ot-ctl counters mac` (`TxErrCca`, `TxErrNoAck`) and `ot-ctl srp server lease` churn during canary runs; split to a dedicated Thread-only RCP if thresholds trip.
3. **Wi-Fi (HomePod) vs. Ethernet (OTBR) IPv6 RA/RIO/PREF64 Coexistence (`AUDIT-03`):**
   - **Rule:** On the Raspberry Pi 5 / HAOS uplink, verify `sysctl net.ipv6.conf.<uplink>.accept_ra` == `2` and `accept_ra_rt_info_max_plen` == `64`. Verify AP MLD snooping/M2U does not drop ICMPv6 NS/NA multicast across Wi-Fi DTIM sleep, and confirm via `ip -6 route show` / `rdisc6` that OTBR and HomePod RIOs do not advertise conflicting `PREF64` NAT64 prefixes.
4. **Philips Hue Green Power (ZGP) `< 20 ms` `RxOffset` Boundary (`AUDIT-05`):**
   - Energy-harvested ZGP kinetic switches require `< 20 ms` commissioning/response timing that single-radio TDM and host-round-trip latency cannot guarantee directly at the coordinator.
   - **Rule:** Commission and receive ZGP switches strictly via a nearby mains-powered **Zigbee 3.0 Green Power Proxy Basic (GPPB)** router (verified via ZCL cluster `0x0021` GP Commissioning Notification) or a dedicated Hue Bridge / single-PAN coordinator.
5. **Same-Channel Half-Duplex Contention with Sonoff/IKEA Routers & Tuya Commissioning (`AUDIT-06`):**
   - Local `TxArbiter` prevents coordinator-originated collisions, but cannot eliminate half-duplex deaf windows while the single PHY is transmitting Thread frames – causing Link Status misses on chatty Sonoff/IKEA routers or Tuya magic-spell commissioning timeouts under heavy Thread bursts.
   - **Rule:** For production networks with dense COTS Sonoff/IKEA routers or Tuya devices, split Thread and Zigbee onto separate physical radios and non-overlapping 802.15.4 channels (e.g., Thread Ch 15 + Zigbee Ch 20/25).
6. **Pi 5 RP1 xHCI 64-Byte MPS & ZLP Framing Gate (`AUDIT-10`):**
   - USB Full-Speed Bulk endpoints use a 64-byte Max Packet Size (MPS); exact 64 B / 128 B HDLC/Spinel transfers without a trailing Zero-Length Packet (ZLP) can stall `cdc_acm` URBs on Pi 5 RP1 xHCI.
   - **Rule:** Pass the Stage B `62..66 B` and `126..130 B` `usbmon` ZLP sweep gate on spare ZBT-2 hardware before production cutover.
7. **2.4 GHz Wi-Fi Channel Plan & Coexistence (`AUDIT-16`):**
   - **Rule:** Enforce **20 MHz-only** 2.4 GHz Wi-Fi channel width on all APs; never overlap Wi-Fi and 802.15.4 channels (keep Wi-Fi off Ch 1/6 when 802.15.4 is Ch 15; keep Wi-Fi off Ch 11 when 802.15.4 is Ch 25). Maintain `>= 1.5 m` physical separation from Wi-Fi APs and HomePods, forbid CS-only CCA workarounds, and triage per-PAN `tx_err_cca` vs `rx_err_fcs` before adjusting ED thresholds.
8. **Pi 5 USB 3.0 Broadband 2.4 GHz EMI & Antenna Placement (`AUDIT-17`):**
   - **Rule:** Always connect ZBT-2 via a **shielded 1.5–2 m USB 2.0-only extension cable** (with ferrite choke) plugged into a Pi 5 **USB 2.0 (black)** port, physically separated from USB 3.0 ports and USB 3.0 SSDs. Mount ZBT-2 vertically in free air clear of metallic cases/heatsinks and confirm `<= 3 dB` idle noise-floor rise under sustained USB 3.0 I/O.
9. **RSSI/LQI Calibration & Noise-Floor Baselining (`AUDIT-18`):**
   - **Rule:** Verify `RAIL_SetRssiOffset()` on ZBT-2 hardware, capture a Ch 11–26 idle noise-floor scan (`ot-ctl channel monitor` / RAIL ED scan) before locking `PhyChan`, gate canary health on MAC TX-retry/CCA/PER counters rather than raw LQI/RSSI, and maintain dense mains-powered routers/REEDs for failover.
10. **Single-Radio Operating Envelope & Saturation Gates (`AUDIT-28`):**
    - **Rule:** Practical single-PHY capacity is governed by **shared 250 kbps airtime, packet rate & broadcast chatter** (~20–25% CSMA-CA saturation knee) and **2.4 GHz Wi-Fi overlap** (e.g., Wi-Fi Ch 1/6 vs. 802.15.4 Ch 15), not a raw `< 35–40` device count wall. Quiet sleepy sensors and bulbs barely add airtime, whereas chatty 1 Hz power-metering plugs or offline-node broadcast retry storms dominate channel load. Live ZBT-2 production telemetry (`2026-12-13`) verifies **76 aggregate devices** (42 Thread + 34 Zigbee on shared Ch 15 at `6 dBm`) running cleanly at **`0.16%` CCA failure**, **`99.92%` Thread unicast MAC ACK**, **`0` Zigbee `APS_NO_ACK` (`0xB7`)**, and **`0` RCP resets** even with `~15 MAC pkt/s` Thread load (~75% broadcast from offline-node retries + 2 chatty power plugs); empirical `virtual-rf-sim` scaling passes 400+ normal devices on a clean 1-hop channel and saturates at ~300 high-chatter devices / ~26% airtime while 25% uncoordinated Wi-Fi degrades even 40 devices (`SourceMatchTable<256>` holds 256 direct sleepy children; `zigbee-host` tables are sized to `MAX_DEVICES = 256`, `MAX_NEIGHBORS = 256`, `MAX_SOURCE_ROUTE_DESTS = 256`). Treat **~150–200 aggregate Thread + Zigbee devices** on a clean channel (`~200` confident ceiling for typical smart-home fleets; with `StormShaper`, steady-state `< 10–15 pkt/s` combined, `< 5%` CCA fail – `0.16%` CCA fail at 76 live devices leaves wide headroom) as the realistic real-world multi-hop envelope, while accounting for single-PHY half-duplex RX deafness during local TX and autonomous router CSMA-CA contention. Migrate to dual orthogonal radios (ZBT-2 for Thread + dedicated PoE SLZB-06 / Sonoff coordinator for Zigbee) whenever sustained CCA failures reach `>= 5%`, high broadcast storms or dense high-rate telemetry persist, any FPB indirect drops occur, or p99 actuation latency exceeds `250 ms`.
11. **Coupled Failure Blast Radius, Two-Phase Dual-Chip OTA & Spare ZBT-2 (`AUDIT-29`):**
    - Per-IID `SoftResetIid`, RAM-stateless RCP, and `StormShaper` isolate software faults, but both protocols still share one EFR32MG24 watchdog/RAIL RX FIFO, one ESP32-S3 USB-CDC link, and simultaneous firmware-update downtime.
    - **Rule:** Keep a **spare ZBT-2** on hand for `< 30 s` hot-swap recovery. Perform firmware upgrades strictly as a **two-phase dual-chip OTA**: (a) stop HA OTBR and Z2M/ZHA add-ons so containers release `/dev/open-multipan-*`; (b) **Phase 1:** flash EFR32MG24 `.gbl` via XMODEM through the known-good ESP32-S3 bridge and verify live Spinel `PROP_PROTOCOL_VERSION`; (c) **Phase 2:** flash ESP32-S3 `zbt2_multipan_bridge.bin`, wait for CDC re-enumeration, and re-verify Spinel before restarting add-ons. Use dedicated dual-radio hardware for critical deployments (thermostats, locks) or whenever sustained CCA fail `>= 5%`, heavy broadcast storms / dense high-rate telemetry, or congested 2.4 GHz Wi-Fi overlap exceed the single-PHY airtime envelope.
12. **Same-Channel Fate Sharing vs. Orthogonal Dual-Radio / PoE Topology (`AUDIT-30`):**
    - **Rule:** Run a real 2.4 GHz energy scan (Ch 11–26) at the final ZBT-2 mount point checking Wi-Fi 1/6/11 sidelobes and ETSI/FCC Ch 25/26 TX caps, and verify all Thread and legacy Zigbee (Aqara/IKEA) devices can migrate onto the single shared channel. Abort MultiPAN and deploy spatially decoupled dual radios on orthogonal channels (e.g., ZBT-2 Thread Ch 15 + PoE SLZB-06 Zigbee Ch 25) whenever two clean channels exist, channel lock-in prevents unification, or PoE placement is needed for RF coverage/EMI isolation.

---

## 7. `< 30 s` Rollback Procedure

Keep the untouched **stock ZBT-2** (or pre-verified stock `.gbl` + `universal-silabs-flasher`) physically next to the Raspberry Pi 5 during cutover.

### Path A – Hot Hardware Swap (`~15 s`, Recommended)
1. Stop the OTBR and Zigbee2MQTT/ZHA add-ons in Home Assistant (`~5 s`).
2. Unplug the Open-MultiPAN ZBT-2 and plug in the untouched stock ZBT-2 (`~5 s`).
3. Start the OTBR and Zigbee add-ons (`~5 s`); verify `ot-ctl state` returns `leader` and Zigbee coordinator reports online.

### Path B – In-Place Stock `.gbl` Reflash (`< 30 s`, Single Dongle)
1. Stop the OTBR and Zigbee add-ons so `/dev/open-multipan-*` / `/dev/ttyACM*` are released.
2. Flash the archived stock `.gbl` through the intact Gecko Bootloader:
   ```bash
   universal-silabs-flasher --device /dev/open-multipan-thread flash \
       --firmware ~/zbt2-backup-*/stock-zbt2-ot-rcp.gbl
   ```
3. Restore stock ESP32-S3 bridge firmware if changed (`esptool write-flash`), replug USB, and restart the add-ons.
4. Verify Thread `dataset active` matches `thread.datasets` and Zigbee devices respond.
