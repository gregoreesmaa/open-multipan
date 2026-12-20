# Reverting Connect ZBT-2 to Official Stock Firmware (`< 60 s`)

You can return your **Home Assistant Connect ZBT-2** to 100% official Nabu Casa stock firmware at any time in under 60 seconds — **without opening the enclosure or using a debug probe**.

---

## Why Your ZBT-2 Cannot Be Bricked by Open-MultiPAN

Two hardware/bootloader safety nets remain intact at all times:

1. **Silicon Labs Gecko Bootloader Untouched:** Open-MultiPAN's EFR32MG24 firmware links at `0x08006000+` and never touches the 24 KiB Gecko Bootloader (`0x08000000..0x08005FFF`). XMODEM-CRC `.gbl` flashing over `115,200 bps` always works.
2. **Unbrickable `150 → 300 → 1200` Magic Baudrate Escape Hatch:** Open-MultiPAN's ESP32-S3 bridge preserves Nabu Casa's `150 → 300 → 1200` command mode on CDC 0 (`if00`):
   - Sending **`bz`** resets the EFR32MG24 into its **Gecko Bootloader** for `.gbl` flashing.
   - Sending **`be`** sets `RTC_CNTL_FORCE_DOWNLOAD_BOOT` and reboots the ESP32-S3 into its immutable **USB-OTG ROM Download Mode (`303a:0009`)** for `esptool` flashing.

---

## Official Nabu Casa Stock Firmware Sources

Download the official stock images for **Connect ZBT-2** directly from Nabu Casa:

- **Stock EFR32MG24 Radio Firmware (`.gbl` — OpenThread RCP or Zigbee EmberZNet NCP):**
  <https://github.com/NabuCasa/silabs-firmware-builder/releases>
  *(Look for `zbt2_openthread_rcp_*.gbl` for Thread or `zbt2_zigbee_ncp_*.gbl` for Zigbee.)*
- **Stock ESP32-S3 USB Bridge Firmware (`.bin`):**
  <https://github.com/NabuCasa/zwave-esp-bridge/releases>
  *(Or use the official Home Assistant / Nabu Casa web flasher once the ESP32-S3 is in ROM Download Mode `303a:0009`.)*

---

## Exact 3-Step Revert Procedure

Ensure `universal-silabs-flasher`, `esptool`, and `pyserial` are installed (`pip install universal-silabs-flasher esptool pyserial`).

### Step 1: Stop Home Assistant Add-ons

In Home Assistant, **stop** both:
- **OpenThread Border Router**
- **Zigbee2MQTT** (and/or **ZHA**)

so no container holds `/dev/serial/by-id/*ZBT-2*` open. Identify your CDC 0 (`-if00`) port (e.g., `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00` or `/dev/ttyACM0`).

### Step 2: Flash Official Stock EFR32MG24 `.gbl` Firmware

Flash the official Nabu Casa `.gbl` through the intact Gecko Bootloader on CDC 0 (`-if00`):

```bash
universal-silabs-flasher --device /dev/ttyACM0 flash \
  --firmware zbt2_openthread_rcp_official.gbl
```

*(If `universal-silabs-flasher` does not auto-trigger the bootloader, send `150 → 300 → 1200` + `b"bz"` to CDC 0 first, then re-run `universal-silabs-flasher --probe-method bootloader`.)*

### Step 3: Flash Official Stock ESP32-S3 Bridge Firmware

1. Enter ESP32-S3 **USB-OTG ROM Download Mode (`303a:0009`)** via `150 → 300 → 1200` + `'be'` on CDC 0 (`-if00`):
   - **Linux / macOS (Python):**
     ```bash
     python3 -c '
     import serial, time
     port = "/dev/ttyACM0"  # CDC 0 (-if00); macOS: /dev/cu.usbmodem*
     for baud in (150, 300, 1200):
         s = serial.Serial(port, baudrate=baud)
         time.sleep(0.15)
         s.close()
         time.sleep(0.15)
     with serial.Serial(port, baudrate=115200, timeout=1) as s:
         s.write(b"be")
         time.sleep(0.2)
     '
     ```
   - **Windows (PowerShell — no Python required):**
     ```powershell
     $port = "COM5"  # replace with your CDC 0 COM port from Device Manager
     foreach ($baud in 150, 300, 1200) {
         $sp = New-Object System.IO.Ports.SerialPort $port, $baud, None, 8, One
         $sp.Open(); Start-Sleep -Milliseconds 150; $sp.Close(); Start-Sleep -Milliseconds 150
     }
     $sp = New-Object System.IO.Ports.SerialPort $port, 115200, None, 8, One
     $sp.Open(); $sp.Write("be"); Start-Sleep -Milliseconds 200; $sp.Close()
     ```
2. Wait ~2 seconds for `303a:0009` to appear, then flash the official stock ESP32-S3 merged `.bin` *(use `esptool` on `esptool` v5+, or `esptool.py` on v4.x)*:
   ```bash
   esptool --chip esp32s3 -b 460800 --before default_reset --after watchdog-reset \
     write_flash --flash_mode dio --flash_size 8MB --flash_freq 80m \
     0x0 zbt2_stock_esp32s3_merged.bin
   ```
3. With `--after watchdog-reset`, the ZBT-2 automatically re-enumerates as a standard single-port stock **Home Assistant Connect ZBT-2** (unplug and replug if moving it back to your Home Assistant host).
4. Point your **OTBR** (or **ZHA/Z2M**) add-on back to the stock `/dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*` port and start it. Verify `ot-ctl state` returns `leader` (or your Zigbee coordinator reports online).

> **Tip:** Only after completing this revert and reproducing an issue on 100% stock firmware should you open a support ticket with Nabu Casa.
