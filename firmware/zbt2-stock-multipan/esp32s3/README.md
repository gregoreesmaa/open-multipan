# ZBT-2 Dual-CDC Spinel Multi-IID Bridge (ESP32-S3)

ESP-IDF firmware for the Nabu Casa **Home Assistant Connect ZBT-2** ESP32-S3 USB bridge that exposes **two independent USB CDC-ACM serial ports** multiplexed over the single MG24 Multi-IID Spinel RCP UART:

- **CDC 0 (`TINYUSB_CDC_ACM_0`) — Thread (Spinel IID 0)**: Connects directly to stock `otbr-agent` (no `cpcd`, no `multipan` add-on required). Also owns the unbrickable `150 -> 300 -> 1200` magic command mode and MG24 XMODEM-CRC Gecko Bootloader pass-through.
- **CDC 1 (`TINYUSB_CDC_ACM_1`) — Zigbee (Spinel IID 1 or Onboard `zigbee-ncp` ZNP)**:
  - **Onboard Zigbee 3.0 NCP mode (`-DZBT2_ZIGBEE_NCP=1` / `CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y`):** Runs `zigbee-ncp` + `zigbee-znp` + `zigbee-host` (`v0.2.4` / `84e9ec4`: Two-Gear 9 s BTT `StormShaper`, Touchlink per-frame channel metadata, Green Power, direct SED restore/hardening, cold-boot/failover `MTORR`, 30× NOR flash wear reduction) onboard the ESP32-S3, exposing dual-client TI Z-Stack 3.30 ZNP over CDC 1 for stock **Home Assistant ZHA (`radio_type: znp`)** and stock **Zigbee2MQTT (`adapter: zstack`)** with NVS persistence at `0x9000` (`128 KB`). Verified `v0.1.0` (`5a1bfd1`) `zbt2_multipan_bridge_ncp.bin` = **`766,512 B`** (8 MB dual-OTA + automatic rollback).
  - **Spinel passthrough mode (default `idf.py build`; Onboard NCP is the recommended release default):** Connects directly to stock `zigbee-herdsman` (`adapter: zoh` / Spinel). Isolated from Thread:
    - Every host->RCP frame on CDC 1 is stamped with IID 1 (`bits 5..4`).
    - Any Zigbee `CMD_RESET` (`0x01`) is normalized to `RESET_STACK` (`0x02`) so Zigbee can never trigger a chip-wide hardware reset of Thread.
    - On CDC 1 DTR falling edge (Zigbee host disconnect/crash), the bridge automatically injects an IID 1 `CMD_RESET(RESET_STACK)` frame to cleanly reset only the Zigbee stack.
    - Every RCP->host frame is routed by IID (`0` -> CDC 0, `1` -> CDC 1, unknown `2`/`3` dropped) with its IID bits stripped back to `0` so each stock host daemon sees a standard IID 0 Spinel stream.

## Preserved ZBT-2 Hardware Configuration

Derived directly from Nabu Casa's `zwave-esp-bridge` (`puddly/zbt2-final`):

| Parameter | Value |
|---|---|
| MCU | ESP32-S3 @ 240 MHz (QIO flash, FreeRTOS 1000 Hz) |
| USB VID:PID | `0x303A:0x831A` (`bcdDevice = 0x0101`) |
| USB Strings | Manufacturer `"Open-MultiPAN"`, Product `"ZBT-2 Open-MultiPAN"` |
| UART | `UART_NUM_1`, `TXD = GPIO14`, `RXD = GPIO13`, `460800` 8N1 (switches to `115200` on `bz`) |
| MG24 RESET | `GPIO4` (open-drain output, initialized high `1`) |
| MG24 BTL | `GPIO10` (output with pull-up, initialized high `1`) |

## Unbrickable Recovery (Magic Command Mode on CDC 0)

Open CDC 0 sequentially at `150` -> `300` -> `1200` baud within 5 seconds to receive the `cmd> ` prompt:

- `i` — Print bridge version string (`USB2UART bridge\r\nversion <ver>\r\n`), stay in command mode.
- `s` — Print read-only bridge health counters (`usb_tx_drops`, `uart_tx_drops`, `uart_rx_ovf`, `nvs_writes`, `nvs_max_write_us`, `min_free_heap`, `reset_reason`), stay in command mode.
- `be` — Reboot ESP32-S3 into ROM USB Download Bootloader (`esptool` / `universal-silabs-flasher`).
- `bz` — Switch UART to `115200`, enter MG24 Gecko Bootloader via `GPIO4`/`GPIO10`, and enable raw XMODEM pass-through on CDC 0.
- `re` — Reboot ESP32-S3.
- `rz` — Reboot MG24 and restore `460800` baud MultiPAN mode.
- `x` — Exit command mode.

## Building & Testing

### Host Unit Tests (`spinel_iid_mux`, `cmd_mode_parser`, `bridge_ctrl_fsm`, strict C99)

```sh
cc -std=c99 -Wall -Wextra -Werror -Wpedantic -O2 -Imain \
    tests/test_spinel_iid_mux.c main/spinel_iid_mux.c \
    main/cmd_mode_parser.c main/bridge_ctrl_fsm.c \
    -o test_spinel_iid_mux
./test_spinel_iid_mux
```

### ESP32-S3 Firmware Build (ESP-IDF v5.4.1)

```sh
# Spinel passthrough mode (adapter: zoh):
idf.py set-target esp32s3
idf.py build

# Onboard Zigbee 3.0 NCP mode (ZHA radio_type: znp or Z2M adapter: zstack; fetch prebuilt libzigbee_ncp.a + zigbee_ncp_ffi.h first):
bash ../../../scripts/fetch_zigbee_ncp.sh
idf.py -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ncp.defaults" set-target esp32s3
idf.py -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ncp.defaults" build
```

### Flashing from Source (Onboard `zigbee-ncp` Mode)

`partitions_ncp.csv` places the `128 KB` Zigbee NVS partition at **`0x9000`**, `otadata` at **`0x29000`**, `ota_0` at **`0x30000`**, and `ota_1` at **`0x230000`** (dual-OTA-ready 8 MB partition layout with automatic rollback).

- **First-time merged flash from source (at `0x0`):**
  ```sh
  # Optionally produce a single merged binary with `idf.py merge-bin`, or flash the 4 offsets directly:
  esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
    write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
    0x0 build/bootloader/bootloader.bin \
    0x8000 build/partition_table/partition-table.bin \
    0x29000 build/ota_data_initial.bin \
    0x30000 build/zbt2_multipan_bridge.bin
  ```
- **In-place NVS-preserving upgrade (NEVER erase `0x9000` NVS):**
  Flash only `ota_data_initial.bin` (`0x29000`) and the app binary (`0x30000`):
  ```sh
  esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
    write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
    0x29000 build/ota_data_initial.bin \
    0x30000 build/zbt2_multipan_bridge.bin
  ```

*(Commands use `esptool` v5 hyphen syntax; `esptool.py` v4.x uses underscores: `--before default_reset --after watchdog_reset write_flash --flash_mode dio --flash_size 8MB --flash_freq 80m`. `--flash-mode dio` is passed for safe boot compatibility while the app switches to QIO at runtime.)*
