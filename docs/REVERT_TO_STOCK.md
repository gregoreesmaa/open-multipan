# Return Your Connect ZBT-2 to Stock Firmware

You can return your **Home Assistant Connect ZBT-2** to 100% official Nabu Casa firmware in about a minute – normally no screwdrivers or special hardware needed unless power is lost partway through a first-time install. Your stick stays recoverable over USB, so you can try Open-MultiPAN and switch back whenever you like.

Before starting, pause your radio apps below. If you prefer manual CLI tools instead of the Web Flasher, install `pip install universal-silabs-flasher esptool pyserial` and note your stick's first USB port (`<PORT-IF00>`, e.g. `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00` or `/dev/ttyACM0`).

---

## Step 1: Pause Your Home Assistant Radio Apps

Free up the ZBT-2 USB ports in Home Assistant before flashing:

- Stop the **OpenThread Border Router (OTBR)** add-on.
- Stop **Zigbee2MQTT** (if you use it).
- Disable **ZHA** (if you use it): **Settings → Devices & services → Zigbee Home Automation → ⋮ → Disable**.

## Easiest Way (Guided Helpers)

Download the official Nabu Casa firmware images first:
- **Radio (MG24 `.gbl`):** [NabuCasa/silabs-firmware-builder](https://github.com/NabuCasa/silabs-firmware-builder/releases) (`zbt2_openthread_rcp_*.gbl` or `zbt2_zigbee_ncp_*.gbl`)
- **USB Bridge (ESP32-S3 `.bin`):** [NabuCasa/zwave-esp-bridge](https://github.com/NabuCasa/zwave-esp-bridge/releases) (`zbt2-esp-bridge.*.factory.bin`)

Then pick either guided helper:
- **1-Command CLI (replaces Steps 2 and 3.1–3.2; finish with Step 3.3):** Run `python3 scripts/zbt2_flash.py revert --mg24-gbl <STOCK_MG24.gbl> --esp32-bin <STOCK_ESP32.bin>` to flash both stock chips in order, then finish with Step 3.3 below.
- **Browser (Chrome / Edge – replaces Step 2 and Step 3.1; finish with Steps 3.2–3.3):** Open the **[Open-MultiPAN Web Flasher](https://gregoreesmaa.github.io/open-multipan/)**, select **Revert to stock**, optionally attach your downloaded stock MG24 `.gbl`, and let it place the ESP32-S3 into download mode (`303a:0009`), then finish with Steps 3.2 and 3.3 below.

Prefer manual commands? Follow Steps 2 and 3 below.

## Step 2: Restore the Radio Firmware

Download the official Connect ZBT-2 radio firmware from [NabuCasa/silabs-firmware-builder](https://github.com/NabuCasa/silabs-firmware-builder/releases) (`zbt2_openthread_rcp_*.gbl` for Thread or `zbt2_zigbee_ncp_*.gbl` for Zigbee), enter the MG24 Gecko Bootloader on `-if00`, and flash with `--probe-methods bootloader:115200`:

```bash
python3 scripts/zbt2_enter_bootloader.py --port <PORT-IF00> --mode mg24
universal-silabs-flasher --device <PORT-IF00> --probe-methods bootloader:115200 flash \
  --firmware zbt2_openthread_rcp_official.gbl
```

## Step 3: Restore the USB Bridge Firmware

1. Put the ZBT-2's USB bridge into download mode using the 1-line helper ([scripts/zbt2_enter_bootloader.py](../scripts/zbt2_enter_bootloader.py)):

   ```bash
   python3 scripts/zbt2_enter_bootloader.py --port <PORT-IF00> --mode esp32
   ```

   <details>
   <summary>Manual download-mode commands (if you haven't cloned this repo)</summary>

   **Linux / macOS (Python):**
   ```bash
   python3 -c '
   import serial, time
   port = "/dev/ttyACM0"  # your -if00 port (macOS: /dev/cu.usbmodem*)
   with serial.Serial(port, baudrate=150, timeout=1) as s:
       time.sleep(0.15)
       for baud in (300, 1200):
           s.baudrate = baud; time.sleep(0.15)
       s.write(b"be"); s.flush(); time.sleep(0.2)
   '
   ```

   **Windows (PowerShell – no Python required):**
   ```powershell
   $port = "COM5"  # replace with your -if00 COM port from Device Manager
   foreach ($baud in 150, 300, 1200) {
       $sp = New-Object System.IO.Ports.SerialPort $port, $baud, None, 8, One
       $sp.Open(); Start-Sleep -Milliseconds 150; $sp.Close(); Start-Sleep -Milliseconds 150
   }
   $sp = New-Object System.IO.Ports.SerialPort $port, 115200, None, 8, One
   $sp.Open(); $sp.Write("be"); Start-Sleep -Milliseconds 200; $sp.Close()
   ```

   </details>

2. Wait ~2 seconds for the stick to reconnect in ESP32-S3 ROM Download Mode (`303a:0009`; the USB/COM port name may change – check your port list before running `esptool`), then flash the official stock ESP32-S3 image (`zbt2-esp-bridge.*.factory.bin`, shown below as `<STOCK_ESP32.bin>`) from [NabuCasa/zwave-esp-bridge releases](https://github.com/NabuCasa/zwave-esp-bridge/releases):
   ```bash
   esptool --chip esp32s3 --port <PORT> --before default-reset --after watchdog-reset \
     write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
     0x0 <STOCK_ESP32.bin>
   ```
   *(Or run `python3 scripts/zbt2_flash.py revert --esp32-bin <STOCK_ESP32.bin>` directly while the stick is in `303a:0009` download mode.)*

   <details>
   <summary>Using older esptool.py v4.x?</summary>

   `esptool.py` v4.x uses underscores instead of hyphens:

   ```bash
   esptool.py --chip esp32s3 --port <PORT> --before default_reset --after watchdog_reset \
     write_flash --flash_mode dio --flash_size 8MB --flash_freq 80m \
     0x0 <STOCK_ESP32.bin>
   ```

   </details>

3. Point OTBR, ZHA, or Zigbee2MQTT back to the normal `/dev/serial/by-id/usb-Nabu_Casa_ZBT-2_*` port and restart it (unplug and replug if moving the stick back to your Home Assistant machine).
   - Need to restore your Thread dataset or Zigbee backup onto stock firmware? Follow [How to Restore Later](BACKUP_AND_RESTORE.md#how-to-restore-later-migrating-or-reverting-to-stock).

> **Tip:** If you need Nabu Casa support, revert to stock first and confirm the issue still happens on official firmware.

---

<details>
<summary>How recovery works / What if power fails mid-install?</summary>

- **Factory radio bootloader is untouched:** Open-MultiPAN links at `0x08006000+` and never modifies the 24 KiB Silicon Labs Gecko Bootloader (`0x08000000..0x08005FFF`), so `.gbl` flashing over XMODEM-CRC (`115,200 bps`) always remains intact.
- **Software escape hatch while the bridge boots:** The ESP32-S3 bridge preserves Nabu Casa's `150 → 300 → 1200` baud command mode on `-if00` (`bz` enters the MG24 Gecko Bootloader; `be` sets `RTC_CNTL_FORCE_DOWNLOAD_BOOT` and reboots into ESP32-S3 USB-OTG ROM Download Mode `303a:0009`).
- **If power fails during a `0x0` write:** Because `150 → 300 → 1200` is a software escape hatch, losing power or unplugging mid-flash while overwriting `0x0` on the ESP32-S3 requires opening the enclosure and holding the internal `BOOT` button while plugging in USB to enter ROM Download Mode.

</details>
