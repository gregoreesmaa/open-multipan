# Home Assistant Connect ZBT-2 (`NC-ZBT-9741` / FCC `2A8ZE04`) — Verified Hardware Reference

> Extracted directly from official Nabu Casa primary sources:
> - `NabuCasa/silabs-firmware-builder` (`manifests/nabucasa/zbt2/zbt2_{bootloader,openthread_rcp,zigbee_ncp}.yaml`, `src/openthread_rcp/sdk_patches/`)
> - `NabuCasa/zwave-esp-bridge` (`puddly/zbt2-final` & `puddly/flow-control` branches)
>
> **Safety Note:** Always keep the `150 → 300 → 1200` magic baudrate bootloader escape hatch active on CDC 0 so you can always re-enter Gecko Bootloader (`bz`) or ESP32-S3 USB-OTG ROM Download Mode (`be`) without opening the enclosure.

---

## 1. System-on-Chip & RF Components

| Subsystem | Exact Part / Value | Source |
| --- | --- | --- |
| **2.4 GHz Radio SoC** | Silicon Labs **`EFR32MG24A420F1536IM40`** (QFN40, 78 MHz Cortex-M33, 1536 KB Flash, 256 KB RAM, 20 dBm PA) | `zbt2_openthread_rcp.yaml` |
| **HFXO Crystal** | **`39,000,000 Hz`** (39 MHz), `10 ppm` precision, **`CTUNE = 108`** | `zbt2_openthread_rcp.yaml` |
| **Antenna** | External 4.16 dBi dipole on `RF2G4_IO` matching network | FCC `2A8ZE04` / datasheet |
| **USB-to-UART Bridge SoC** | Espressif **`ESP32-S3`** (`240 MHz`, 8 MB QIO Flash, unlocked bootloader, ESP-IDF `v5.4.1`) | `zwave-esp-bridge` (`puddly/zbt2-final`) / ZBT-2 hardware verify |
| **USB VID : PID** | **`0x303A : 0x831A`** runtime (`bcdDevice = 0x0101`, Manufacturer `"Open-MultiPAN"`, Product `"ZBT-2 Open-MultiPAN"`); **`0x303A : 0x0009`** USB-OTG ROM Download Mode | `sdkconfig.defaults` / ZBT-2 hardware verify |
| **Accelerometer** | **`QMA6100P`** on `I2C0` (`SCL = PC06`, `SDA = PC07`) | `zbt2_openthread_rcp.yaml` |
| **Status LEDs** | `4× WS2812` via `EUSART1` SPI @ `3.2 MHz` (`TX=PC02`, `RX=PC01`, `SCLK=PD02`, `EN=PC03`) | `zbt2_openthread_rcp.yaml` |
| **Pinhole Reset Button** | MG24 **`PC05`** (`gpioPortC`, pin 5) | `zbt2_openthread_rcp.yaml` |

---

## 2. Exact Inter-Chip Pinout (`ESP32-S3` ↔ `EFR32MG24A420F1536IM40`)

| Signal | EFR32MG24 Pin | EFR32 Peripheral / Mode | ESP32-S3 Pin | ESP32 Peripheral / Mode | Notes |
| --- | --- | --- | --- | --- | --- |
| **MG24 TX → ESP RX** | **`PA08`** | `EUSART0` (runtime) / `USART0` (btl) | **`GPIO13`** | `UART_NUM_1` RXD | **`460,800 bps`** (`FLOW_CTRL_NONE`, matching stock ZBT-2; 16 B MG24 EUSART0 RX FIFO without HW RTS/CTS requires `<= 460,800 bps` so the `347 µs` FIFO fill time stays well above `~150 µs` RAIL ISR latency), `115,200 bps` Gecko Bootloader |
| **MG24 RX ← ESP TX** | **`PA07`** | `EUSART0` (runtime) / `USART0` (btl) | **`GPIO14`** | `UART_NUM_1` TXD | **`460,800 bps`** (`FLOW_CTRL_NONE`, `2048 B` single-LDMA RX ring = `44.4 ms` stall survival at `460,800 bps`), `115,200 bps` Gecko Bootloader |
| **MG24 CTS ← ESP RTS** | **`PA05`** | `EUSART0` CTS / `USART0` CTS | **Not used (`-1`)** | `UART_HW_FLOWCTRL_DISABLE` | Unused in stock `puddly/zbt2-final` and Open-MultiPAN production (`FLOW_CTRL_NONE` @ `460,800 bps`) |
| **MG24 RTS → ESP CTS** | **`PA00`** | `EUSART0` RTS / `USART0` RTS | **Not used (`-1`)** | `UART_HW_FLOWCTRL_DISABLE` | Unused in stock `puddly/zbt2-final` and Open-MultiPAN production (`FLOW_CTRL_NONE` @ `460,800 bps`) |
| **MG24 nRESET** | **`RESETn`** | Hardware pull-up | **`GPIO4`** | **Open-Drain Output** (`GPIO_MODE_OUTPUT_OD`, init `1`) | **MUST be open-drain** so SWD debugger is not fought |
| **MG24 Bootloader** | **`PA06`** | `SL_BTL_BUTTON` (**active LOW**) | **`GPIO10`** | Output w/ pull-up (init `1`) | Hold `LOW` while releasing `GPIO4` to enter Gecko Bootloader |

> **Verified Production UART Configuration (Hardware-Verified on Live ZBT-2):**
> Open-MultiPAN runs the inter-chip `ESP32-S3 ↔ EFR32MG24` `UART_NUM_1` / `EUSART0` link at **`460,800 bps`, 8N1, `FLOW_CTRL_NONE` (`UART_HW_FLOWCTRL_DISABLE`)** on `GPIO14` (TX) / `GPIO13` (RX) — matching stock `NabuCasa/zwave-esp-bridge` (`puddly/zbt2-final`, which leaves RTS/CTS at `-1`). This configuration is hardware-verified on live ZBT-2 silicon under simultaneous OTBR + Zigbee load: the 16-byte MG24 EUSART0 RX FIFO fill time at `460,800 bps` (`347 µs`) stays well above `~150 µs` RAIL ISR latency, and the `2048 B` single-LDMA RX ring absorbs `44.4 ms` of stall with zero framing errors.

### 2.1 EFR32MG24 NVIC Priority Hierarchy (Open-MultiPAN)

To guarantee deterministic 192 µs IEEE 802.15.4 Imm-Ack / Enh-Ack turnaround without UART DMA starvation at `460,800 bps` (`FLOW_CTRL_NONE`):

| Interrupt / Parameter | NVIC Priority | Rationale |
| :--- | :---: | :--- |
| **`RAIL` Radio ISRs** (`BCMATCH`, RX EOF, TX) | **`1`** | Highest runtime priority; preempts UART/DMA to meet 192 µs ACK turnaround |
| **`CORE_ATOMIC_BASE_PRIORITY_LEVEL`** | **`1`** | Critical sections mask `>= 1`, keeping interrupt latency deterministic |
| **`LDMA` / `EUSART0`** (`2048 B` single-LDMA RX ring) | **`4`** | Preemptible by `RAIL`; `2048 B` ring absorbs `44.4 ms` of stall at `460,800 bps` (`46.08 B/ms`) |

---

## 3. Bootloader & Unbrickable Recovery Protocol

1. **EFR32MG24 Gecko Bootloader (`zbt2_bootloader.yaml`):**
   - Protocol: **XMODEM-CRC over `USART0` @ `115,200 bps`** (`PA08`/`PA07`, `SL_SERIAL_UART_FLOW_CONTROL = 1`).
   - Entry: Pull `PA06` (`ESP GPIO10`) `LOW`, pulse `RESETn` (`ESP GPIO4`) `LOW` for `100 ms`, release `RESETn`, wait, release `PA06`.
   - Application Product IDs (prevent accidental cross-flashing):
     - OpenThread RCP: `{0xE9, 0x92, 0x67, 0x94, 0xBB, 0x2C, 0x4E, 0xC8, 0x9F, 0x36, 0xD9, 0xC6, 0x79, 0x4A, 0x81, 0xFB}`
     - Zigbee NCP: `{0xF4, 0x5E, 0x03, 0x17, 0xD5, 0x84, 0xAD, 0xA4, 0x7D, 0xDA, 0x6C, 0x95, 0x11, 0x2F, 0x24, 0xFA}`
2. **ESP32-S3 Magic Baudrate Command Mode (`puddly/zbt2-final`):**
   - Opening the USB CDC port with baudrate sequence **`150 → 300 → 1200`** within `5 s` enters command mode:
     - `be` → sets `RTC_CNTL_FORCE_DOWNLOAD_BOOT` and calls `esp_restart()` into the **ESP32-S3 USB-OTG ROM Download Mode (`0x303A : 0x0009`, 8 MB flash)** (no physical boot button needed!).
     - `bz` → resets EFR32MG24 into XMODEM Gecko Bootloader.
   - **Rule for `firmware/zbt2-stock-multipan/esp32s3/`:** Always keep this `150 → 300 → 1200` escape hatch compiled into CDC 0 so a software bug can never lock you out of re-flashing stock firmware.

---

## 4. Mandatory Silicon Labs SDK Patches (`simplicity_sdk:2026.6.1`)

Nabu Casa's production `zbt2_openthread_rcp.yaml` requires three SDK patches that apply equally to our `efr32mg24-rail-shim`:
1. **`uart_tx_bounded_wait_eusart.patch`:** `EUSART_TX` spins forever if hardware flow control (`PA05` CTS) stalls when the host disconnects — bound the TX wait loop (`~12 ms`) and drop/return timeout instead of deadlocking the RCP.
2. **`uart_tx_drop_on_timeout.patch`:** Treat UART TX timeout as non-fatal so the radio/Spinel loop keeps servicing 192 µs ACKs while the host reconnects.
3. **`disable_gp_rx_filter.patch`:** Disable Simplicity SDK's Green Power RX filter (`sl_gp_intf_is_gp_pkt`), which reads past the end of zero-payload IEEE 802.15.4-2003 MAC commands.
