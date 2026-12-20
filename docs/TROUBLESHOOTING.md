# Troubleshooting & FAQ

This guide covers the most common setup, RF, flashing, and Home Assistant integration issues encountered on the **Nabu Casa Connect ZBT-2** running **Open-MultiPAN**.

> **Quick Reference — ZBT-2 USB Composite Map (`303a:831a`)**
> - **`if00`** (CDC-ACM 0, `/dev/open-multipan-thread`) → **Thread / OTBR** (Spinel IID 0, `460800` baud, no flow control) + ESP32-S3 command mode (`150 → 300 → 1200`)
> - **`if02`** (CDC-ACM 1, `/dev/open-multipan-zigbee`) → **Zigbee** (Onboard ESP32-S3 Zigbee 3.0 NCP via ZNP/Z-Stack, or Spinel IID 1 for `zoh`)

---

## 1. Home Assistant Auto-Discovery Grabs `if00` (Thread) Instead of `if02` (Zigbee)

### Symptom
When plugging in a ZBT-2 running Open-MultiPAN, Home Assistant's USB discovery prompt for **ZHA** (Zigbee Home Automation) defaults to the first CDC-ACM interface (`if00` / `/dev/ttyACM0`). Accepting the prompt either fails to probe the radio or causes ZHA and the OpenThread Border Router (OTBR) add-on to fight over the same port, triggering Spinel timeouts and Thread dropouts.

### Fix
Always bind each stack explicitly to its own USB interface by stable `/dev/serial/by-id/` path (or udev symlink):

1. **OTBR Add-on (Thread):** Select the **`if00`** path:
   ```text
   /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00
   ```
   (or `/dev/open-multipan-thread` if using `udev/70-open-multipan-zbt2.rules`).
2. **ZHA / Zigbee2MQTT (Zigbee):** Ignore the auto-discovered `if00` card, add ZHA manually (Settings → Devices & Services → Add Integration → **Zigbee Home Automation** → **Enter Manually**), and select:
   - **Serial device path:** `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02` (or `/dev/open-multipan-zigbee`)
   - **Radio type:** `ZNP` (Texas Instruments Z-Stack) when using the recommended onboard ESP32-S3 Zigbee NCP
   - **Speed:** `460800` (or `115200`; USB CDC ignores host baud on `if02`, `460800` matches `if00`)
   - **Data flow control:** `None` (unchecked)

---

## 2. Raspberry Pi 5 USB 3.0 2.4 GHz EMI

### Symptom
- High IEEE 802.15.4 CCA failures (`TxErrCca > 5%`), dropped MAC ACKs, or flaky Thread/Zigbee pairing when the ZBT-2 is plugged directly into a Raspberry Pi 5 (or Pi 4 / mini-PC) USB 3.0 (blue) port.
- Intermittent sensor dropouts or elevated LQI/RSSI noise floor on Channels 11–26.

### Why It Happens
Unshielded USB 3.0 SuperSpeed (5 Gbps) ports and cables radiate broadband RF noise directly across the **2.400–2.4835 GHz** ISM band — the exact spectrum used by both Thread and Zigbee.

### Fix
1. Move the ZBT-2 to a **USB 2.0 port** (black port on Raspberry Pi 5).
2. Use a **shielded USB 2.0 extension cable** (`1–2 m`) to keep the ZBT-2 antenna physically away from the Pi 5 board, NVMe HATs, SSD enclosures, and Wi-Fi routers.
3. Verify the noise floor with a live 16-channel energy scan from the OTBR container:
   ```bash
   docker exec app_core_openthread_border_router ot-ctl scan energy
   ```
   Healthy quiet channels typically read `-80 dBm` to `-95 dBm`. Readings above `-65 dBm` indicate strong local interference (USB 3.0 noise or overlapping 2.4 GHz Wi-Fi).

---

## 3. ESP32-S3 Stuck in `303a:0009` ROM Download Mode After Flashing

### Symptom
After flashing the ESP32-S3 bridge/NCP firmware with `esptool`, the ZBT-2 never comes back as `303a:831a` (dual CDC-ACM). `lsusb` continues to show:
```text
Bus 001 Device 0XX: ID 303a:0009 Espressif Systems ESP32-S3
```
and OTBR/ZHA cannot find `/dev/serial/by-id/...-if00` or `-if02`.

### Why It Happens
On ZBT-2 hardware, entering the ESP32-S3 bootloader via `150 → 300 → 1200` + `be` enumerates the native **USB-OTG ROM Download Mode (`303a:0009`)** rather than USB-Serial/JTAG (`303a:1001`). `esptool`'s default `--after hard-reset` uses RTS/DTR pin toggles that do not reset the ESP32-S3 over USB-OTG, leaving the chip parked in the ROM stub.

### Fix
Always pass **`--after watchdog-reset`** when flashing the ESP32-S3 over `303a:0009` (including `ota_data_initial.bin` at `0x29000` so `ota_0` is selected cleanly):
```bash
esptool --chip esp32s3 --port <PORT> --after watchdog-reset \
  write-flash 0x29000 zbt2_multipan_bridge_ncp_ota_data_initial.bin \
  0x30000 zbt2_multipan_bridge_ncp.bin
```
If the dongle is already stuck in `303a:0009`, either:
- **Unplug and replug** the ZBT-2 USB cable (power cycle), or
- Trigger a clean remote watchdog reset without reflashing:
  ```bash
  esptool --chip esp32s3 --port <PORT> --after watchdog-reset chip-id
  ```

---

## 4. OTBR & Zigbee Channel Alignment & Bounded Micro-Hopping

### Recommended Setup: Same Channel (Zero-Hop)
Pinning Thread (OTBR) and Zigbee (ZHA/Z2M) to the **same 802.15.4 channel** (e.g., **Channel 15** or **Channel 25**, chosen away from your 2.4 GHz Wi-Fi channels 1/6/11) gives the lowest latency, highest throughput, and zero radio-retune overhead because both PANs listen concurrently on the same RF channel.

### What to Expect When Channels Differ (Bounded Micro-Hopping Is for Scans Only)
**Steady-state Thread and Zigbee PANs must share one dynamic home channel (`11..=26`)** — continuous cross-channel MultiPAN (e.g., Apple HomePod Thread on Ch 25 + Zigbee on Ch 15) is **unsupported** due to single-synthesizer radio physics and requires two physical radios.

Open-MultiPAN's **bounded opportunistic micro-hopping** on the EFR32MG24 is strictly for **transient off-channel scans** (such as `ot-ctl scan` / `ot-ctl scan energy` and Zigbee Touchlink probes), NOT continuous cross-channel operation:
- **Timing budget:** `12 ms` post-TX listen window, `20 ms` hard ceiling, `150 ms` cooldown between hops, with immediate snap-back to the shared home channel.
- **Priority:** Thread CSL windows and `thread_high` frames preempt off-channel hops immediately so Thread border-router stability is never starved.
- **Best practice:** Align both Thread and Zigbee to the same clean channel (e.g., Channel 15 or 25). Avoid changing Thread's channel on an existing Matter fabric unless you also update all Thread border routers (Apple HomePod / Google Nest); if you cannot align both PANs to one channel, use two separate physical radios.

---

## 5. Linux ModemManager Probing `AT\r` on `/dev/ttyACM*`

### Symptom
- Random Spinel framing errors, unexpected RCP resets, or failed `esptool` / XMODEM flashes shortly after plugging in the ZBT-2 on Debian/Ubuntu/Fedora/Armbian hosts.
- `journalctl -u ModemManager` shows ModemManager probing `/dev/ttyACM0` or `/dev/ttyACM1`.

### Why It Happens
On standard Linux desktops and servers, `ModemManager` automatically opens newly attached CDC-ACM serial ports and sends `AT\r` modem probe strings. Those bytes corrupt active Spinel/HDLC frames and interfere with bootloader handshakes.

### Fix
Install the repository's udev rules ([`udev/70-open-multipan-zbt2.rules`](../udev/70-open-multipan-zbt2.rules)), which set `ENV{ID_MM_DEVICE_IGNORE}="1"` and `ENV{ID_MM_PORT_IGNORE}="1"` for all ZBT-2 / ESP32-S3 VID:PID pairs (`303a:831a`, `303a:0009`, `303a:1001`, `303a:4001`, `303a:8001`), disable USB autosuspend, and create stable `/dev/open-multipan-thread` and `/dev/open-multipan-zigbee` symlinks:

```bash
sudo cp udev/70-open-multipan-zbt2.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

Verify the symlinks appear:
```bash
ls -l /dev/open-multipan-thread /dev/open-multipan-zigbee
```

> **Note:** Home Assistant OS (HAOS) does not ship ModemManager, so this primarily affects Debian/Ubuntu/Docker hosts. On HAOS, you can still import the udev rules via a `CONFIG` USB drive (`CONFIG/udev/70-open-multipan-zbt2.rules` + `ha os import`) if you want the stable symlinks.

---

## 6. `esptool` (v5+) vs `esptool.py` (v4.x) CLI Differences

### Symptom
Copy-pasted flash commands fail with `command not found: esptool.py` or `unrecognized arguments: write_flash`.

### Fix
Espressif modernized the CLI in **esptool v5.0+**, replacing underscores with hyphens and dropping the `.py` suffix as the primary entrypoint:

| Action | `esptool` v5.x (current) | `esptool.py` v4.x (legacy) |
|---|---|---|
| Binary name | `esptool` | `esptool.py` |
| Flash firmware | `esptool --chip esp32s3 --port <PORT> --after watchdog-reset write-flash 0x29000 <OTA_DATA> 0x30000 <APP_BIN>` | `esptool.py --chip esp32s3 --port <PORT> --after watchdog_reset write_flash 0x29000 <OTA_DATA> 0x30000 <APP_BIN>` |
| Read chip ID | `esptool --chip esp32s3 --port <PORT> chip-id` | `esptool.py --chip esp32s3 --port <PORT> chip_id` |
| Read flash | `esptool --chip esp32s3 --port <PORT> read-flash 0x0 0x800000 backup.bin` | `esptool.py --chip esp32s3 --port <PORT> read_flash 0x0 0x800000 backup.bin` |

Check your installed version with:
```bash
esptool version 2>/dev/null || esptool.py version
```
Or invoke it portably via Python:
```bash
python3 -m esptool version
```

---

## 7. Zigbee2MQTT `adapter: zoh` Add-on UI Regex Rejection

### Symptom
When configuring the Home Assistant **Zigbee2MQTT** add-on UI with `adapter: zoh` (Zigbee-on-Host), the add-on configuration validator rejects `zoh` with a schema/regex error because the add-on's UI enum only lists legacy adapters (`zstack`, `ember`, `ezsp`, `deconz`, `zigate`, `zboss`).

### Fix (Two Options)

#### Option A (Recommended): Use the Onboard ESP32-S3 Zigbee NCP
With Open-MultiPAN's default onboard NCP build (`zbt2_multipan_bridge_ncp.bin`), the ESP32-S3 speaks standard **TI ZNP / Z-Stack** directly on `if02`:
- **Home Assistant ZHA:** Use `radio_type: znp` on `if02` (zero extra add-ons or MQTT required).
- **Zigbee2MQTT:** Set `adapter: zstack` in the add-on UI on `if02` — accepted natively by the UI validator with no workarounds.

#### Option B: If Using Host-Mode `zoh` in Zigbee2MQTT
Edit `/addon_configs/45df7312_zigbee2mqtt/configuration.yaml` (or `/config/zigbee2mqtt/configuration.yaml`) directly instead of through the add-on UI form, and leave the add-on UI's `serial` block blank so it does not overwrite your file:
```yaml
serial:
  port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02
  adapter: zoh
  baudrate: 460800
  rtscts: false
advanced:
  channel: 15 # Match your OTBR Thread channel
  adapter_concurrent: 2
  adapter_delay: 25
```

---

## 8. Capturing Clean Diagnostics for Bug Reports

Before opening a GitHub issue (see `.github/ISSUE_TEMPLATE/zbt2_runtime_bug.yml`), please collect the following four snapshots so maintainers can reproduce or pinpoint the root cause immediately:

### 1. Live OTBR Health Check
Run the built-in canary check against your OTBR container (locally or over SSH):
```bash
python3 scripts/zbt2_canary_check.py --live-otbr
# Or over SSH to a Home Assistant OS host:
python3 scripts/zbt2_canary_check.py --live-otbr --ssh user@homeassistant.local
```

### 2. Live ESP32-S3 Bridge Telemetry (`stats`)
Stop OTBR briefly (so `if00` is free), then query the ESP32-S3 bridge counters and version cleanly:
```bash
python3 scripts/zbt2_enter_bootloader.py --port /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if00 --mode stats --json
```
Key counters to check:
- `usb_tx_drops` (`if00`, `if02`) — should be `0,0`
- `uart_tx_drops` / `uart_rx_ovf` — should be `0`
- `nvs_writes` / `nvs_max_write_us` — tracks onboard NCP NVS health
- `min_free_heap` — minimum free SRAM watermark since boot
- `reset_reason` — ESP-IDF `esp_reset_reason_t` (`1` = power-on, `3` = software reset, `4` = panic, `5`/`6` = WDT)

### 3. OTBR Container Logs & Thread Counters
```bash
docker logs app_core_openthread_border_router --tail 200 2>&1
docker exec app_core_openthread_border_router ot-ctl state
docker exec app_core_openthread_border_router ot-ctl channel
docker exec app_core_openthread_border_router ot-ctl counters mac
docker exec app_core_openthread_border_router ot-ctl rcp version
```

### 4. ZHA / Zigbee2MQTT Logs
- **Home Assistant ZHA:** Settings → System → Logs (or enable debug logging for `zha`, `zigpy`, and `zigpy_znp` in `configuration.yaml` while reproducing).
- **Zigbee2MQTT (`zstack` / `zoh`):** Set `advanced.log_level: debug` in `configuration.yaml` (and enable `zigbee-herdsman` debug output via `DEBUG=zigbee-herdsman*` if reproducing adapter-layer issues), then capture container logs:
  ```bash
  docker logs addon_45df7312_zigbee2mqtt --tail 200 2>&1
  ```
- Include your **ZBT-2 firmware versions** (MG24 `ot-ctl rcp version` + ESP32-S3 `stats` version), **Home Assistant Core & OTBR / Z2M versions**, **Thread & Zigbee channels**, and **host hardware** (e.g., Raspberry Pi 5 + `1–2 m` shielded USB 2.0 extension).
