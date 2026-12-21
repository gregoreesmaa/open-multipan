# ZBT-2 EFR32MG24 OpenThread MultiPAN RCP Firmware

Builds a Silicon Labs `.gbl` image for the Home Assistant Connect ZBT-2 (`EFR32MG24A420F1536IM40`) based verbatim on Nabu Casa's stock `zbt2_openthread_rcp.yaml` manifest, with OpenThread MultiPAN / Multi-IID RCP enabled over Spinel-over-HDLC (460800 baud, RTS/CTS, no CPC).

## What Changes vs. Stock ZBT-2 OpenThread RCP

All board hardware configuration from Nabu Casa's `manifests/nabucasa/zbt2/zbt2_openthread_rcp.yaml` is preserved verbatim:
- **MCU / Clock:** `EFR32MG24A420F1536IM40`, 39 MHz HFXO (`SL_CLOCK_MANAGER_HFXO_CTUNE=108`, precision 10 ppm)
- **Host UART (EUSART0):** 460800 baud, HW flow control (`PA08` TX, `PA07` RX, `PA05` CTS, `PA00` RTS; bootloader pin `PA06` active-LOW is handled by `zbt2_bootloader.yaml`)
- **Board peripherals:** WS2812 LEDs (`EUSART1` PC02/PC01/PD02 + EN PC03), QMA6100P accelerometer (`I2C0` PC06/PC07), pinhole reset button (`PC05`), watchdog
- **SDK patches:** `disable_gp_rx_filter.patch`, `uart_tx_drop_on_timeout.patch`, `uart_tx_bounded_wait_eusart.patch`
- **Product ID:** `SL_APPLICATION_PRODUCT_ID` preserved so the ZBT-2 Gecko Bootloader accepts the image without cross-flash rejection

Enabled OpenThread MultiPAN / Multi-IID flags (`sl_openthread_features_config.h`, matching Silicon Labs `rcp-uart-802154.slcp` and `src/openthread_rcp/app.c`):
- `OPENTHREAD_CONFIG_MULTIPAN_RCP_ENABLE=1`
- `OPENTHREAD_CONFIG_MULTIPLE_INSTANCE_ENABLE=1`
- `OPENTHREAD_CONFIG_MULTIPLE_STATIC_INSTANCE_ENABLE=1`
- `OPENTHREAD_CONFIG_MULTIPLE_INSTANCE_NUM=2` (Spinel IID `0` = broadcast, IID `1` = Thread, IID `2` = Zigbee)
- `OPENTHREAD_SPINEL_CONFIG_BROADCAST_IID=0`
- `OPENTHREAD_CONFIG_MAC_CSL_RECEIVER_ENABLE=0`
- `OPENTHREAD_CONFIG_MAC_CSL_AUTO_SYNC_ENABLE=0`

## Build

Requires `git` and `docker` (with access to `ghcr.io/nabucasa/silabs-firmware-builder`).

```bash
./build_mg24_gbl.sh
```

The built `.gbl` is written to `./dist/zbt2_openthread_rcp_multipan_*.gbl`.

Useful options:
- `./build_mg24_gbl.sh --clean` – fresh clone of `NabuCasa/silabs-firmware-builder`
- `./build_mg24_gbl.sh --out-dir /path/to/out` – custom artifact directory
- `./build_mg24_gbl.sh --builder-ref <tag-or-sha>` – pin a specific `silabs-firmware-builder` revision

## Flash via XMODEM-CRC (Gecko Bootloader)

The Connect ZBT-2 exposes the EFR32MG24 Gecko Bootloader over the USB-CDC serial port (e.g. `/dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*-if00`). The ESP32-S3 bridge triggers `PA06` (bootloader entry) + reset via standard DTR/RTS signaling used by `universal-silabs-flasher`.

### Flash the MultiPAN RCP `.gbl`

```bash
uvx universal-silabs-flasher \
  --device /dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*-if00 \
  --probe-methods bootloader:115200 \
  --bootloader-reset yellow \
  flash \
  --firmware dist/zbt2_openthread_rcp_multipan_*.gbl
```

> **Note:** On Home Assistant Connect ZBT-2, `universal-silabs-flasher` (`>=0.0.30`) also supports native ZBT-2 bootloader entry (`--device <port> flash --firmware <file.gbl>`). Stop OTBR / Zigbee / `open-multipan` before flashing so nothing holds the serial port.

### Flash Back Stock ZBT-2 Firmware (Recovery)

Download the official stock `.gbl` from [NabuCasa/silabs-firmware-builder releases](https://github.com/NabuCasa/silabs-firmware-builder/releases) (e.g. `zbt2_openthread_rcp_*.gbl` or `zbt2_zigbee_ncp_*.gbl`) and flash it back over XMODEM-CRC:

```bash
uvx universal-silabs-flasher \
  --device /dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*-if00 \
  flash \
  --firmware zbt2_openthread_rcp_<version>.gbl
```

If using raw XMODEM-CRC directly against the Gecko Bootloader menu (115200 8N1 after asserting `PA06` LOW during reset):
1. Connect at `115200` baud and press Enter to see the `Gecko Bootloader` menu.
2. Send `1` (`upload gbl`) – the bootloader begins emitting `C` (XMODEM-CRC ready).
3. Transfer the `.gbl` with `sx --xmodem <firmware.gbl>` (`lrzsz`).
4. On `Serial upload complete`, send `2` (`run`) to boot the application.
