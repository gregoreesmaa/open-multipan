# Reverting Connect ZBT-2 to Official Stock Firmware (`< 60 s`)

You can return your **Home Assistant Connect ZBT-2** to 100% official Nabu Casa stock firmware at any time in under 60 seconds — **without opening the enclosure or using a debug probe**.

---

## Why Your ZBT-2 Is Soft-Recoverable

Two safety nets keep routine recovery possible without opening the enclosure:

1. **Silicon Labs Gecko Bootloader Untouched:** Open-MultiPAN's EFR32MG24 firmware links at `0x08006000+` and never touches the 24 KiB Gecko Bootloader (`0x08000000..0x08005FFF`). XMODEM-CRC `.gbl` flashing over `115,200 bps` remains intact.
2. **Software `150 → 300 → 1200` Magic Baudrate Escape Hatch:** Open-MultiPAN's ESP32-S3 bridge app preserves Nabu Casa's `150 → 300 → 1200` command mode on CDC 0 (`if00`):
   - Sending **`bz`** resets the EFR32MG24 into its **Gecko Bootloader** for `.gbl` flashing.
   - Sending **`be`** sets `RTC_CNTL_FORCE_DOWNLOAD_BOOT` and reboots the ESP32-S3 into its immutable **USB-OTG ROM Download Mode (`303a:0009`)** for `esptool` flashing.

> [!NOTE]
> Because `150 → 300 → 1200` is a software escape hatch inside the ESP32-S3 bridge firmware, soft recovery works without opening the case as long as the ESP32-S3 bridge boots. A power loss or interrupted write during a `0x0` ESP32-S3 flash still requires opening the enclosure to trigger physical `BOOT`-pin ROM download recovery.

---

## Official Nabu Casa Stock Firmware Sources

Download the official stock images for **Connect ZBT-2** directly from Nabu Casa:

- **Official Nabu Casa ZBT-2 Web Flasher (easiest once ESP32-S3 is in ROM Download Mode `303a:0009`):**
  <https://connectzbt2.home-assistant.io/>
- **Stock EFR32MG24 Radio Firmware (`.gbl` — OpenThread RCP or Zigbee EmberZNet NCP):**
  <https://github.com/NabuCasa/silabs-firmware-builder/releases>
  *(Look for `zbt2_openthread_rcp_*.gbl` for Thread or `zbt2_zigbee_ncp_*.gbl` for Zigbee.)*
- **Stock ESP32-S3 USB Bridge Firmware (`.bin`):**
  <https://github.com/NabuCasa/zwave-esp-bridge/releases>

---

## Exact 3-Step Revert Procedure

Ensure `universal-silabs-flasher`, `esptool`, and `pyserial` are installed (`pip install universal-silabs-flasher esptool pyserial`).

### Step 1: Stop Home Assistant Add-ons & Disable ZHA

In Home Assistant, release `/dev/serial/by-id/*ZBT-2*` by stopping/disabling your radio stacks:
- Stop the **OpenThread Border Router** add-on
- Stop the **Zigbee2MQTT** add-on (if installed)
- Disable the **ZHA** integration (if configured): **Settings → Devices & services → Zigbee Home Automation → ⋮ → Disable**

Identify your CDC 0 (`-if00`) port (e.g., `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00` or `/dev/ttyACM0`).

### Step 2: Flash Official Stock EFR32MG24 `.gbl` Firmware

Flash the official Nabu Casa `.gbl` through the intact Gecko Bootloader on CDC 0 (`-if00`):

```bash
universal-silabs-flasher --device /dev/ttyACM0 flash \
  --firmware zbt2_openthread_rcp_official.gbl
```

*(If `universal-silabs-flasher` does not auto-trigger the bootloader, send `150 → 300 → 1200` + `b"bz"` to CDC 0 first, then re-run `universal-silabs-flasher --device <PORT> --probe-method bootloader flash --firmware zbt2_openthread_rcp_official.gbl`.)*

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
   > [!TIP]
   > **Cross-Platform Helper Script:** If you cloned this repository, you can skip the inline Python/PowerShell snippets above and use [scripts/zbt2_enter_bootloader.py](../scripts/zbt2_enter_bootloader.py) on Linux, macOS, or Windows:
   > ```bash
   > python3 scripts/zbt2_enter_bootloader.py --port <PORT> --mode {mg24|esp32|stats}
   > ```
   > Use `--mode esp32` here for ESP32-S3 ROM Download Mode (`--mode mg24` enters the MG24 Gecko Bootloader; `--mode stats` queries live bridge telemetry).
2. Wait ~2 seconds for `303a:0009` to appear, then flash the official stock ESP32-S3 merged `.bin` (replace `<PORT>` with the ROM download port, e.g. `/dev/ttyACM0`, `/dev/cu.usbmodem*`, or `COM5`):
   ```bash
   esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
     write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
     0x0 zbt2_stock_esp32s3_merged.bin
   ```
   *(Uses `esptool` v5 hyphen syntax; `esptool.py` v4.x uses underscores: `--before default_reset --after watchdog_reset write_flash --flash_mode dio --flash_size 8MB --flash_freq 80m`. `--flash-mode dio` is passed for safe boot compatibility while the app switches to QIO at runtime.)*
3. With `--after watchdog-reset`, the ZBT-2 automatically re-enumerates as a standard single-port stock **Home Assistant Connect ZBT-2** (unplug and replug if moving it back to your Home Assistant host).
4. Point your **OTBR** or **Zigbee2MQTT** add-on (or re-enabled **ZHA** integration) back to the stock `/dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*` port and start it. Verify `ot-ctl state` returns `leader` (or your Zigbee coordinator reports online).

> **Tip:** Only after completing this revert and reproducing an issue on 100% stock firmware should you open a support ticket with Nabu Casa.
